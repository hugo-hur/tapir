// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

// tapir.cpp — FUSE3 mount of a tar tape archive.
//
// Serves a read/write filesystem backed by a tape drive. Metadata lives in an
// in-RAM Index loaded from the latest on-tape manifest at mount time. Reads are
// cached locally after the first tape stream. Writes go through a background
// WriterThread (see writer.hpp): on file close the data is written to tape
// asynchronously; a manifest is written at the first fsync or unmount. Deletes
// are index-only; existing tape data is never rewritten.

#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <fuse.h>

#include "index.hpp"
#include "tape.hpp"
#include "tar_io.hpp"
#include "security.hpp"
#include "writer.hpp"

#include <cerrno>
#include <cinttypes>
#include <clocale>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include <fcntl.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>

static_assert(FUSE_USE_VERSION >= 30, "tapir requires the libfuse 3 API");

using namespace tapir;

namespace tapir
{
    struct WriteHandle
    {
        std::string path;
        Node *node = nullptr; // non-owning: lives in the Index tree
        Fd fd;                // staging temp file (anonymous)
        uint64_t pos = 0;     // next expected (sequential) write offset
        security::Sha256 sha;
    };
} // namespace tapir

namespace
{

    struct CacheEntry
    {
        Fd fd;
        uint64_t size = 0;
    };

    struct State
    {
        std::unique_ptr<Tape> tape;
        int block_factor = 512;
        Index index;
        time_t mtime = 0;
        uid_t uid = 0;
        gid_t gid = 0;

        std::mutex mtx;
        std::map<std::string, CacheEntry> cache;
        std::map<uint64_t, std::unique_ptr<WriteHandle>> writers;
        uint64_t next_h = 1;
        std::string manifest_json; // the loaded manifest, served at /.tapir/manifest.json

        std::unique_ptr<WriterThread> writer;
    };

    State *g = nullptr;

    // ── helpers ───────────────────────────────────────────────────────────────────

    constexpr const char *member_name(const char *path)
    {
        return (path && path[0] == '/') ? path + 1 : path;
    }

    void fill_stat(const Node *n, struct stat *st)
    {
        std::memset(st, 0, sizeof(*st));
        st->st_uid = g->uid;
        st->st_gid = g->gid;
        st->st_atime = st->st_ctime = g->mtime;
        if (n->is_dir)
        {
            st->st_mtime = g->mtime;
            st->st_mode = S_IFDIR | kDirMode;
            st->st_nlink = 2;
        }
        else
        {
            st->st_mtime = n->mtime ? n->mtime : g->mtime;
            const mode_t sealed = n->mode ? (n->mode & ~0222u) : kFileMode;
            st->st_mode = S_IFREG | (n->writing ? kNewFileMode : sealed);
            st->st_nlink = 1;
            st->st_size = static_cast<off_t>(n->size);
            st->st_blocks = static_cast<blkcnt_t>((n->size + 511) / 512);
        }
    }

    // ── hidden .tapir/ control directory ────────────────────────────────────────
    // /.tapir is hidden (never listed by the root readdir, because it is not a node
    // in the index) but is reachable by name: it currently exposes the loaded
    // manifest as /.tapir/manifest.json (read-only). The future generation-snapshot
    // view lives under here too (/.tapir/gen-N/…), so all of it is served virtually
    // and every mutation below it is refused.
    constexpr const char *kTapirDir      = "/.tapir";
    constexpr const char *kManifestPath  = "/.tapir/manifest.json";

    // True for "/.tapir" and anything under "/.tapir/".
    static bool under_tapir(const char *path)
    {
        return std::strcmp(path, kTapirDir) == 0 ||
               std::strncmp(path, "/.tapir/", 8) == 0;
    }

    void fill_virtual_dir(struct stat *st)
    {
        std::memset(st, 0, sizeof(*st));
        st->st_uid = g->uid;
        st->st_gid = g->gid;
        st->st_atime = st->st_ctime = st->st_mtime = g->mtime;
        st->st_mode = S_IFDIR | 0555; // r-x: traversable, never writable
        st->st_nlink = 2;
    }

    void fill_virtual_file(struct stat *st, std::size_t size)
    {
        std::memset(st, 0, sizeof(*st));
        st->st_uid = g->uid;
        st->st_gid = g->gid;
        st->st_atime = st->st_ctime = st->st_mtime = g->mtime;
        st->st_mode = S_IFREG | 0444; // read-only
        st->st_nlink = 1;
        st->st_size = static_cast<off_t>(size);
        st->st_blocks = static_cast<blkcnt_t>((size + 511) / 512);
    }

    // Flush the index to tape. Temporarily releases `lk` while the writer thread
    // works; reacquires before return. No-op if the index is not dirty or writer
    // not yet initialised.
    static void sync_locked(std::unique_lock<std::mutex> &lk)
    {
        if (g->writer)
            g->writer->sync(lk);
    }

    // ── FUSE ops ──────────────────────────────────────────────────────────────────

    void *t_init(struct fuse_conn_info *, struct fuse_config *cfg)
    {
        cfg->kernel_cache = 1;
        cfg->entry_timeout = 1;
        cfg->attr_timeout = 1;
        cfg->negative_timeout = 0;
        // WriterThread must be created here, after fuse_main() has daemonised
        // (fork + setsid). fork() only preserves the calling thread in the child;
        // a jthread started before the fork has no live OS counterpart in the
        // daemon and its task queue is never drained — any sync blocks forever.
        g->writer = std::make_unique<WriterThread>(*g->tape, g->block_factor, g->mtx, g->index);
        return nullptr;
    }

    void t_destroy(void *)
    {
        if (!g)
            return;
        {
            std::unique_lock<std::mutex> lk(g->mtx);
            sync_locked(lk);
            g->cache.clear();
            g->writers.clear();
        } // lk released here — writer thread must not hold g->mtx when joined
        g->writer.reset(); // request_stop() + join via ~jthread
    }

    int t_getattr(const char *path, struct stat *st, struct fuse_file_info *)
    {
        std::lock_guard<std::mutex> lk(g->mtx);
        if (std::strcmp(path, kTapirDir) == 0) { fill_virtual_dir(st); return 0; }
        if (std::strcmp(path, kManifestPath) == 0) { fill_virtual_file(st, g->manifest_json.size()); return 0; }
        const Node *n = g->index.resolve(path);
        if (!n)
            return -ENOENT;
        fill_stat(n, st);
        return 0;
    }

    int t_readdir(const char *path, void *buf, fuse_fill_dir_t filler,
                  off_t, struct fuse_file_info *, enum fuse_readdir_flags)
    {
        std::lock_guard<std::mutex> lk(g->mtx);
        if (std::strcmp(path, kTapirDir) == 0) // hidden control dir: list the manifest
        {
            filler(buf, ".", nullptr, 0, static_cast<fuse_fill_dir_flags>(0));
            filler(buf, "..", nullptr, 0, static_cast<fuse_fill_dir_flags>(0));
            struct stat st;
            fill_virtual_file(&st, g->manifest_json.size());
            filler(buf, "manifest.json", &st, 0, FUSE_FILL_DIR_PLUS);
            return 0;
        }
        const Node *n = g->index.resolve(path);
        if (!n)
            return -ENOENT;
        if (!n->is_dir)
            return -ENOTDIR;
        filler(buf, ".", nullptr, 0, static_cast<fuse_fill_dir_flags>(0));
        filler(buf, "..", nullptr, 0, static_cast<fuse_fill_dir_flags>(0));
        for (const auto &[name, child] : n->children)
        {
            struct stat st;
            fill_stat(child.get(), &st);
            filler(buf, name.c_str(), &st, 0, FUSE_FILL_DIR_PLUS);
        }
        return 0;
    }

    int t_open(const char *path, struct fuse_file_info *fi)
    {
        std::lock_guard<std::mutex> lk(g->mtx);
        if (std::strcmp(path, kManifestPath) == 0)
        {
            if ((fi->flags & O_ACCMODE) != O_RDONLY)
                return -EPERM; // read-only virtual file
            fi->fh = 0;
            return 0;
        }
        if (std::strcmp(path, kTapirDir) == 0)
            return -EISDIR;
        const Node *n = g->index.resolve(path);
        if (!n)
            return -ENOENT;
        if (n->is_dir)
            return -EISDIR;
        if ((fi->flags & O_ACCMODE) != O_RDONLY)
            return -EPERM; // sealed: read-or-delete only
        fi->fh = 0;
        return 0;
    }

    int t_create(const char *path, mode_t mode, struct fuse_file_info *fi)
    {
        std::lock_guard<std::mutex> lk(g->mtx);
        if (under_tapir(path))
            return -EPERM; // the .tapir control dir is read-only
        if (g->writer && g->writer->tape_full())
            return -ENOSPC; // tape sealed at Early Warning — no new data accepted
        if (g->index.resolve(path))
            return -EEXIST;
        Node *n = g->index.create_file(path);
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
        const uint64_t id = g->next_h++;
        g->writers.emplace(id, std::move(h));
        fi->fh = id;
        return 0;
    }

    int t_write(const char *, const char *buf, size_t size, off_t off,
                struct fuse_file_info *fi)
    {
        std::lock_guard<std::mutex> lk(g->mtx);
        auto it = g->writers.find(fi->fh);
        if (it == g->writers.end())
            return -EBADF;
        WriteHandle *h = it->second.get();
        if (g->writer && g->writer->tape_full())
            return -ENOSPC; // tape sealed at Early Warning — stop accepting data now
        if (static_cast<uint64_t>(off) != h->pos)
            return -EINVAL; // sequential only
        const ssize_t w = pwrite(h->fd.get(), buf, size, off);
        if (w < 0)
            return -errno;
        h->sha.update(buf, static_cast<size_t>(w));
        h->pos += static_cast<uint64_t>(w);
        if (h->node)
            h->node->size = h->pos;
        return static_cast<int>(w);
    }

    int t_truncate(const char *path, off_t size, struct fuse_file_info *)
    {
        std::lock_guard<std::mutex> lk(g->mtx);
        if (under_tapir(path))
            return -EPERM;
        Node *n = g->index.resolve(path);
        if (!n)
            return -ENOENT;
        if (n->is_dir)
            return -EISDIR;
        if (n->writing && size == 0 && n->writing->pos == 0)
            return 0;
        if (n->writing && static_cast<uint64_t>(size) == n->writing->pos)
            return 0;
        return -EPERM;
    }

    int t_read(const char *path, char *buf, size_t size, off_t offset,
               struct fuse_file_info *)
    {
        std::lock_guard<std::mutex> lk(g->mtx);
        if (std::strcmp(path, kManifestPath) == 0) // serve the loaded manifest verbatim
        {
            const std::string &m = g->manifest_json;
            if (offset < 0 || static_cast<std::size_t>(offset) >= m.size())
                return 0;
            const std::size_t n = std::min(size, m.size() - static_cast<std::size_t>(offset));
            std::memcpy(buf, m.data() + offset, n);
            return static_cast<int>(n);
        }
        Node *n = g->index.resolve(path);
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
            auto it = g->cache.find(path);
            if (it == g->cache.end())
            {
                Fd nf;
                uint64_t nsz;
                // Use the original tape member name for fallback name-scan (set on rename
                // when block_offset was unknown); positional reads ignore it entirely.
                const std::string &tape_member = n->tape_name.empty()
                    ? std::string(member_name(path)) : n->tape_name;
                int64_t found_block = -1, found_offset = -1;
                if (!g->tape->read_member(n->data_tape_file, n->block_factor, n->block_number,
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
                    g->index.mark_dirty();
                }
                it = g->cache.emplace(path, CacheEntry{std::move(nf), nsz}).first;
            }
            fd = it->second.fd.get();
            fsize = it->second.size;
        }

        if (static_cast<uint64_t>(offset) >= fsize)
            return 0;
        size_t want = size;
        if (static_cast<uint64_t>(offset) + want > fsize)
            want = static_cast<size_t>(fsize - static_cast<uint64_t>(offset));
        const ssize_t r = pread(fd, buf, want, offset);
        return r < 0 ? -errno : static_cast<int>(r);
    }

    // On file close, hand the temp fd to the WriterThread for async tape write.
    // n->staged keeps the fd alive for t_read while the write is in progress.
    int t_release(const char *, struct fuse_file_info *fi)
    {
        std::lock_guard<std::mutex> lk(g->mtx);
        auto it = g->writers.find(fi->fh);
        if (it == g->writers.end())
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
                // would falsely attribute the file to tape file 0); t_read returns
                // EOF for these and tfsck skips them.
                h->node->data_tape_file = -1;
                g->index.mark_dirty();
            }
            else if (g->writer && g->writer->tape_full())
            {
                // Tape sealed at Early Warning: this fully-written file cannot reach
                // tape. Drop it from the index so the manifest never claims untaped
                // data, and log loudly. The application already saw close() succeed —
                // POSIX offers no way to report a deferred write failure here. The
                // staged temp fd is freed with the WriteHandle below. (h->node is
                // dangling after this unlink; do not touch it again.)
                std::fprintf(stderr, "tapir: tape full — '%s' was not written to tape\n",
                             h->path.c_str());
                g->index.unlink_file(h->path);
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
                if (g->writer)
                    g->writer->enqueue_file(h->node, std::move(st), member, h->path, snap_mtime);
                g->index.mark_dirty();
            }
        }
        g->writers.erase(it);
        return 0;
    }

    int t_rename(const char *from, const char *to, unsigned int flags)
    {
        if (flags) return -EINVAL; // RENAME_EXCHANGE and friends not supported
        std::lock_guard<std::mutex> lk(g->mtx);
        if (under_tapir(from) || under_tapir(to))
            return -EPERM;
        // Evict cache for the old path and any children (directory rename).
        const std::string from_str(from);
        const std::string prefix = from_str + "/";
        for (auto it = g->cache.begin(); it != g->cache.end(); )
            it = (it->first == from_str || it->first.starts_with(prefix))
                 ? g->cache.erase(it) : std::next(it);
        g->cache.erase(to);
        const int rc = g->index.rename_node(from, to);
        return rc ? -rc : 0;
    }

    int t_unlink(const char *path)
    {
        std::lock_guard<std::mutex> lk(g->mtx);
        if (under_tapir(path))
            return -EPERM;
        g->cache.erase(path);
        return g->index.unlink_file(path) ? 0 : -ENOENT;
    }

    int t_mkdir(const char *path, mode_t)
    {
        std::lock_guard<std::mutex> lk(g->mtx);
        if (under_tapir(path))
            return -EPERM;
        if (g->index.resolve(path))
            return -EEXIST;
        return g->index.make_dir(path) ? 0 : -ENOENT;
    }

    int t_rmdir(const char *path)
    {
        std::lock_guard<std::mutex> lk(g->mtx);
        if (under_tapir(path))
            return -EPERM;
        const Node *n = g->index.resolve(path);
        if (!n)
            return -ENOENT;
        if (!n->is_dir)
            return -ENOTDIR;
        if (!n->children.empty())
            return -ENOTEMPTY;
        return g->index.remove_dir(path) ? 0 : -ENOTEMPTY;
    }

    // chmod on staged/writing files updates the stored mode (carried into the tar header).
    // Sealed on-tape files are immutable — reject with EPERM.
    static int t_chmod(const char *path, mode_t mode, struct fuse_file_info *)
    {
        std::lock_guard<std::mutex> lk(g->mtx);
        if (under_tapir(path))
            return -EPERM;
        Node *n = g->index.resolve(path);
        if (!n)
            return -ENOENT;
        if (n->is_dir)
            return -EPERM;
        if (!n->staged && !n->writing)
            return -EPERM;
        n->mode = mode;
        return 0;
    }

    // mv(1) and touch(1) call utimensat(). Staged/writing nodes apply the new
    // mtime to Node + Staged; sealed on-tape files are immutable.
    static int t_utimens(const char *path, const struct timespec tv[2],
                         struct fuse_file_info *)
    {
        std::lock_guard<std::mutex> lk(g->mtx);
        if (under_tapir(path))
            return -EPERM;
        Node *n = g->index.resolve(path);
        if (!n)
            return -ENOENT;
        if (!n->is_dir && !n->staged && !n->writing)
            return -EPERM;
        if (tv)
        {
            const time_t t = (tv[1].tv_nsec == UTIME_NOW)  ? std::time(nullptr)
                           : (tv[1].tv_nsec == UTIME_OMIT) ? n->mtime
                           : tv[1].tv_sec;
            n->mtime = t;
            if (n->staged)
                n->staged->mtime = t;
        }
        return 0;
    }

    static int t_fsync(const char *, int, struct fuse_file_info *)
    {
        std::unique_lock<std::mutex> lk(g->mtx);
        sync_locked(lk);
        return 0;
    }

    // df/statvfs: used bytes + file count come from the index; total/free come from the
    // drive's capacity log page. If the drive can't report capacity (no page 0x31, no
    // tape), degrade to used-as-total with zero free rather than failing the call.
    static int t_statfs(const char *, struct statvfs *st)
    {
        std::lock_guard<std::mutex> lk(g->mtx);
        constexpr uint64_t unit = 1u << 20; // 1 MiB blocks (the capacity page's unit)
        st->f_bsize = unit;
        st->f_frsize = unit;
        st->f_namemax = 255;

        uint64_t used = 0, files = 0;
        for (const auto &f : g->index.flat()) { used += f.size; ++files; }
        st->f_files = files;
        st->f_ffree = 0; // append-only: no free-inode notion

        uint64_t total = 0, freeb = 0;
        if (g->tape && g->tape->capacity(total, freeb))
        {
            st->f_blocks = total / unit;
            st->f_bfree = st->f_bavail = freeb / unit;
        }
        else
        {
            st->f_blocks = (used + unit - 1) / unit; // round up to whole blocks
            st->f_bfree = st->f_bavail = 0;
        }
        return 0;
    }

    const struct fuse_operations tapir_ops = {
        .getattr  = t_getattr,
        .mkdir    = t_mkdir,
        .unlink   = t_unlink,
        .rmdir    = t_rmdir,
        .rename   = t_rename,
        .chmod    = t_chmod,
        .truncate = t_truncate,
        .open     = t_open,
        .read     = t_read,
        .write    = t_write,
        .statfs   = t_statfs,
        .release  = t_release,
        .fsync    = t_fsync,
        .readdir  = t_readdir,
        .fsyncdir = t_fsync,
        .init     = t_init,
        .destroy  = t_destroy,
        .create   = t_create,
        .utimens  = t_utimens,
    };

} // namespace

int main(int argc, char **argv)
{
    std::setlocale(LC_ALL, "");

    std::string device;
    int bf = 512;
    std::vector<char *> fargs;
    fargs.push_back(argv[0]);
    for (int i = 1; i < argc; ++i)
    {
        const std::string a = argv[i];
        if ((a == "-b" || a == "--block-factor") && i + 1 < argc)
        {
            bf = std::atoi(argv[++i]);
            continue;
        }
        if (device.empty() && !a.empty() && a[0] != '-')
        {
            device = a;
            continue;
        }
        fargs.push_back(argv[i]);
    }
    if (device.empty() || fargs.size() < 2)
    {
        std::fprintf(stderr,
                     "tapir " PACKAGE_VERSION " -- read/append/delete FUSE mount of a tar tape archive\n"
                     "usage: %s <tape-device> <mountpoint> [-b N] [fuse options]\n",
                     argv[0]);
        return 2;
    }
    if (device.rfind("/dev/", 0) != 0)
    {
        std::fprintf(stderr, "tapir: expected a tape device (...-nst), got %s\n", device.c_str());
        return 2;
    }

    static State st;
    st.block_factor = bf;
    st.tape = std::make_unique<Tape>(device, bf);
    st.uid  = geteuid();
    st.gid  = getegid();
    st.mtime = time(nullptr);

    std::string manifest_json;
    std::fprintf(stderr, "tapir: searching for manifest at end of tape %s...\n", device.c_str());
    if (!st.tape->read_latest_manifest(manifest_json))
    {
        // Probe with legacy (filename-only) reader to distinguish "no manifest at
        // all" from "old-format manifest without PAX magic".
        std::string probe;
        if (st.tape->read_latest_manifest_legacy(probe))
            std::fprintf(stderr,
                         "tapir: ERROR: tape %s has an old-format manifest (manifest.json without\n"
                         "       the tapir PAX magic header). Run 'tfsck --upgrade-manifest %s'\n"
                         "       to rewrite it with the required magic, then retry.\n",
                         device.c_str(), device.c_str());
        else
            std::fprintf(stderr, "tapir: could not read a manifest from %s\n", device.c_str());
        return 1;
    }
    try
    {
        st.index.load(manifest_json);
    }
    catch (const std::exception &ex)
    {
        std::fprintf(stderr, "tapir: %s\n", ex.what());
        return 1;
    }
    st.manifest_json = std::move(manifest_json); // served read-only at /.tapir/manifest.json

    g = &st; // WriterThread is created in t_init after fuse_main() daemonises

    const auto flat = st.index.flat();
    int slow_reads = 0; // files lacking a full (block + within-block offset) location
    for (const auto &f : flat)
        if (f.block_number < 0 || f.block_offset < 0)
            ++slow_reads;

    std::fprintf(stderr, "tapir: mounted %s -- volume %s, generation %llu, %zu file(s)\n",
                 device.c_str(),
                 st.index.volume_uuid().c_str(),
                 static_cast<unsigned long long>(st.index.latest_generation()),
                 flat.size());
    if (slow_reads > 0)
        std::fprintf(stderr,
                     "tapir: NOTE: %d file(s) lack a within-block offset — reads of them use a\n"
                     "       slower full-file scan (results are correct, just not seeked). Run:\n"
                     "           tfsck %s -m %d\n"
                     "       to record exact offsets and enable fast per-member reads.\n",
                     slow_reads, device.c_str(), bf);
    return fuse_main(static_cast<int>(fargs.size()), fargs.data(), &tapir_ops, nullptr);
}
