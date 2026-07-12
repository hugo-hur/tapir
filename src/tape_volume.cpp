// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

#include "tape_volume.hpp"

#include "tape.hpp"
#include "writer.hpp"

#include <cerrno>
#include <cinttypes>
#include <cstdio>
#include <cstring>
#include <ctime>

#include <fcntl.h>
#include <unistd.h>

namespace tapir
{
    namespace
    {
        // The tar member name for a path is its basename-relative form (drop a leading '/').
        constexpr const char *member_name(const char *path)
        {
            return (path && path[0] == '/') ? path + 1 : path;
        }
    } // namespace

    TapeVolume::TapeVolume(std::string device, int block_factor)
        : tape_(std::make_unique<Tape>(std::move(device), block_factor)),
          block_factor_(block_factor) {}

    TapeVolume::~TapeVolume() { close(); }

    TapeVolume::LoadResult TapeVolume::load(std::string &err)
    {
        std::string manifest_json;
        if (!tape_->read_latest_manifest(manifest_json))
        {
            // Distinguish "no manifest at all" from "old-format manifest without magic".
            std::string probe;
            if (tape_->read_latest_manifest_legacy(probe))
                return LoadResult::LegacyManifest;
            return LoadResult::NoManifest;
        }
        try
        {
            index_.load(manifest_json);
        }
        catch (const std::exception &ex)
        {
            err = ex.what();
            return LoadResult::ParseError;
        }
        manifest_json_ = std::move(manifest_json); // served read-only by the adapter
        return LoadResult::Ok;
    }

    void TapeVolume::start_writer()
    {
        writer_ = std::make_unique<WriterThread>(*tape_, block_factor_, mtx_, index_);
    }

    void TapeVolume::close()
    {
        {
            std::unique_lock<std::mutex> lk(mtx_);
            if (writer_)
                writer_->sync(lk);
            cache_.clear();
            writers_.clear();
        } // lk released — the writer thread must not hold mtx_ when joined
        writer_.reset(); // request_stop() + join via ~jthread
    }

    void TapeVolume::sync()
    {
        std::unique_lock<std::mutex> lk(mtx_);
        if (writer_)
            writer_->sync(lk);
    }

    bool TapeVolume::tape_full_locked() const { return writer_ && writer_->tape_full(); }

    bool TapeVolume::capacity(uint64_t &total_bytes, uint64_t &free_bytes)
    {
        return tape_->capacity(total_bytes, free_bytes); // -sg SG_IO; no session state touched
    }

    int TapeVolume::read(const char *path, char *buf, std::size_t size, off_t offset)
    {
        std::lock_guard<std::mutex> lk(mtx_);
        Node *n = index_.resolve(path);
        if (!n)
            return -ENOENT;
        if (n->is_dir)
            return -EISDIR;
        if (n->size == 0)
            return 0; // 0-size files are index-only (no tape data); every read is EOF

        int fd;
        uint64_t fsize;
        if (n->writing)
        {
            fd = n->writing->fd.get();
            fsize = n->size;
        }
        else if (n->staged)
        {
            // File closed but writer thread still in flight: serve from temp fd.
            // tar_write_file uses pread, so concurrent access is safe.
            fd = n->staged->fd.get();
            fsize = n->staged->size;
        }
        else
        {
            auto it = cache_.find(path);
            if (it == cache_.end())
            {
                Fd nf;
                uint64_t nsz;
                // Use the original tape member name for fallback name-scan (set on rename
                // when block_offset was unknown); positional reads ignore it entirely.
                const std::string tape_member = n->tape_name.empty()
                    ? std::string(member_name(path)) : n->tape_name;
                int64_t found_block = -1, found_offset = -1;
                if (!tape_->read_member(n->data_tape_file, n->block_factor, n->block_number,
                                        n->block_offset, tape_member, nf, nsz,
                                        &found_block, &found_offset))
                    return -EIO;
                // Fallback full-scan ran: update position (corrects any stale recorded value).
                if (found_block >= 0)
                {
                    if (n->block_number >= 0 &&
                        (n->block_number != found_block || n->block_offset != found_offset))
                        std::fprintf(stderr,
                                     "tapir: corrected stale block position for '%s': "
                                     "was block=%" PRId64 " offset=%" PRId64
                                     ", now block=%" PRId64 " offset=%" PRId64 "\n",
                                     path, n->block_number, n->block_offset,
                                     found_block, found_offset);
                    else
                        std::fprintf(stderr,
                                     "tapir: cached block position for '%s': "
                                     "block=%" PRId64 " offset=%" PRId64 "\n",
                                     path, found_block, found_offset);
                    n->block_number = found_block;
                    n->block_offset = found_offset;
                    index_.mark_dirty();
                }
                it = cache_.emplace(path, CacheEntry{std::move(nf), nsz}).first;
            }
            fd = it->second.fd.get();
            fsize = it->second.size;
        }

        if (static_cast<uint64_t>(offset) >= fsize)
            return 0;
        std::size_t want = size;
        if (static_cast<uint64_t>(offset) + want > fsize)
            want = static_cast<std::size_t>(fsize - static_cast<uint64_t>(offset));
        const ssize_t r = pread(fd, buf, want, offset);
        return r < 0 ? -errno : static_cast<int>(r);
    }

    int TapeVolume::create(const char *path, mode_t mode, uint64_t &out_handle)
    {
        std::lock_guard<std::mutex> lk(mtx_);
        if (tape_full_locked())
            return -ENOSPC; // tape sealed at Early Warning — no new data accepted
        if (index_.resolve(path))
            return -EEXIST;
        Node *n = index_.create_file(path);
        if (!n)
            return -ENOENT;
        n->mtime = std::time(nullptr);
        n->mode = mode;
        auto h = std::make_unique<WriteHandle>();
        h->path = path;
        h->node = n;
        h->fd = make_temp_fd();
        if (!h->fd.valid())
            return -EIO;
        n->writing = h.get();
        const uint64_t id = next_h_++;
        writers_.emplace(id, std::move(h));
        out_handle = id;
        return 0;
    }

    int TapeVolume::write(uint64_t handle, const char *buf, std::size_t size, off_t off)
    {
        std::lock_guard<std::mutex> lk(mtx_);
        auto it = writers_.find(handle);
        if (it == writers_.end())
            return -EBADF;
        WriteHandle *h = it->second.get();
        if (tape_full_locked())
            return -ENOSPC; // tape sealed at Early Warning — stop accepting data now
        if (static_cast<uint64_t>(off) != h->pos)
            return -EINVAL; // sequential only
        const ssize_t w = pwrite(h->fd.get(), buf, size, off);
        if (w < 0)
            return -errno;
        h->sha.update(buf, static_cast<std::size_t>(w));
        h->pos += static_cast<uint64_t>(w);
        if (h->node)
            h->node->size = h->pos;
        return static_cast<int>(w);
    }

    // On release, hand the temp fd to the WriterThread for async tape write.
    // n->staged keeps the fd alive for read() while the write is in progress.
    int TapeVolume::release(uint64_t handle)
    {
        std::lock_guard<std::mutex> lk(mtx_);
        auto it = writers_.find(handle);
        if (it == writers_.end())
            return 0;
        WriteHandle *h = it->second.get();
        if (h->node)
        {
            h->node->sha256 = h->sha.hex();
            h->node->size   = h->pos;
            h->node->mtime  = std::time(nullptr);
            h->node->writing = nullptr;

            if (h->pos == 0)
            {
                // 0-size files carry no tape data: index only, no member written.
                // data_tape_file = -1 marks "no data on tape" (the Node default 0
                // would falsely attribute the file to tape file 0); read() returns
                // EOF for these and tfsck skips them.
                h->node->data_tape_file = -1;
                index_.mark_dirty();
            }
            else if (tape_full_locked())
            {
                // Tape sealed at Early Warning: this fully-written file cannot reach
                // tape. Drop it from the index so the manifest never claims untaped
                // data, and log loudly. The application already saw close() succeed —
                // POSIX offers no way to report a deferred write failure here. The
                // staged temp fd is freed with the WriteHandle below. (h->node is
                // dangling after this unlink; do not touch it again.)
                std::fprintf(stderr, "tapir: tape full — '%s' was not written to tape\n",
                             h->path.c_str());
                index_.unlink_file(h->path);
            }
            else
            {
                auto st = std::make_shared<Staged>();
                st->size  = h->pos;
                st->mtime = h->node->mtime;
                st->fd    = std::move(h->fd);
                h->node->staged = st;

                const time_t snap_mtime = h->node->mtime; // snapshot before any utimens race
                const std::string member{member_name(h->path.c_str())};
                if (writer_)
                    writer_->enqueue_file(h->node, std::move(st), member, h->path, snap_mtime);
                index_.mark_dirty();
            }
        }
        writers_.erase(it);
        return 0;
    }

    int TapeVolume::unlink(const char *path)
    {
        std::lock_guard<std::mutex> lk(mtx_);
        cache_.erase(path);
        return index_.unlink_file(path) ? 0 : -ENOENT;
    }

    int TapeVolume::rename(const char *from, const char *to)
    {
        std::lock_guard<std::mutex> lk(mtx_);
        // Evict cache for the old path and any children (directory rename).
        const std::string from_str(from);
        const std::string prefix = from_str + "/";
        for (auto it = cache_.begin(); it != cache_.end();)
            it = (it->first == from_str || it->first.starts_with(prefix))
                     ? cache_.erase(it) : std::next(it);
        cache_.erase(to);
        const int rc = index_.rename_node(from, to);
        return rc ? -rc : 0;
    }

} // namespace tapir
