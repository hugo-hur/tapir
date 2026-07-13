// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

#include "writer_task.hpp"
#include "writer.hpp" // WriterThread must be complete: the broker accessors touch its privates
#include "index.hpp"
#include "tape.hpp"
#include "tar_io.hpp"

#include <archive.h>

#include <cinttypes>
#include <cstdio>

namespace tapir
{

    // ── WriterTask broker ───────────────────────────────────────────────────────
    // These are the only functions that touch WriterThread's private state; every
    // task subclass reaches the writer through them. WriterThread is complete here
    // (writer.hpp is included), so the accessors compile.
    Tape       &WriterTask::tape(WriterThread &w)         { return w.tape_; }
    Index      &WriterTask::index(WriterThread &w)        { return w.index_; }
    std::mutex &WriterTask::state_mtx(WriterThread &w)    { return w.state_mtx_; }
    int         WriterTask::block_factor(WriterThread &w) { return w.block_factor_; }
    auto       &WriterTask::open_write(WriterThread &w)   { return w.open_write_; }
    bool       &WriterTask::full_flag(WriterThread &w)    { return w.full_; }

    // Open a fresh data tape file at EOD if none is currently in progress. The one
    // step that must construct the private OpenWrite, so it lives in the friended
    // base rather than in a subclass.
    bool WriterTask::ensure_open(WriterThread &w)
    {
        if (w.open_write_)
            return true; // already open — in-flight members keep using it
        {
            std::lock_guard<std::mutex> gl(w.state_mtx_);
            if (w.full_)
                return false; // sealed at Early Warning: never open a NEW data file
        }
        ArchiveWritePtr ar;
        Fd fd;
        int tape_file = -1;
        {
            auto io = w.tape_.io_lock(); // drive-active: EOD locate + open
            if (!w.tape_.open_write_at_eod(w.block_factor_, ar, fd, tape_file))
                return false;
        }
        w.open_write_.emplace(WriterThread::OpenWrite{std::move(fd), std::move(ar), tape_file});
        return true;
    }

    // ── concrete tasks (implementation detail; internal linkage) ────────────────
    namespace
    {
        // Append one staged file as a member to the current data tape file.
        class WriteMemberTask : public WriterTask
        {
        public:
            WriteMemberTask(Node *node, std::shared_ptr<Staged> data,
                            std::string member, std::string full_path, time_t mtime)
                : node_(node), data_(std::move(data)),
                  path_(std::move(member)), full_path_(std::move(full_path)), mtime_(mtime) {}
            void run(WriterThread &w) override;

        private:
            Node                   *node_;
            std::shared_ptr<Staged> data_;
            std::string             path_;      // tar member name
            std::string             full_path_; // index path, for drop-on-full
            time_t                  mtime_;
        };

        // Close the open data tape file, write the manifest, and signal completion
        // through the future handed back by get_future().
        class SyncTask : public WriterTask
        {
        public:
            std::future<void> get_future() { return done_.get_future(); }
            void run(WriterThread &w) override;

        private:
            std::promise<void> done_;
        };

        void WriteMemberTask::run(WriterThread &w)
        {
            // Already sealed (an earlier member hit Early Warning, or a write failed):
            // this member cannot be written — drop it rather than misrepresent it.
            {
                std::lock_guard<std::mutex> gl(state_mtx(w));
                if (full_flag(w)) {
                    std::fprintf(stderr,
                        "tapir: writer: tape full — '%s' not written to tape; dropping from index\n",
                        full_path_.c_str());
                    node_->staged.reset();
                    index(w).unlink_file(full_path_);
                    return;
                }
            }

            // Open a new tape file if none is currently in progress.
            if (!ensure_open(w)) {
                std::lock_guard<std::mutex> gl(state_mtx(w));
                std::fprintf(stderr, "tapir: writer: FAILED to open tape for writing '%s'\n",
                             path_.c_str());
                node_->staged.reset();
                return;
            }
            auto &ow = open_write(w);

            const int64_t bsize = static_cast<int64_t>(block_factor(w)) * 512;
            OutFile of{path_, data_->fd.get(), data_->size, mtime_, node_->mode};
            int64_t blk = -1, off = -1;
            bool ok;
            {
                // Hold the drive-I/O lock for the stream so a concurrent statfs
                // capacity query cannot interleave a LOG SENSE into it (backhitch);
                // released before state_mtx below (io -> state ordering, no nesting).
                auto io = tape(w).io_lock();
                ok = tar_write_file(ow->ar.get(), of, bsize, blk, off);
            }

            std::lock_guard<std::mutex> gl(state_mtx(w));
            if (ok) {
                node_->data_tape_file = ow->tape_file;
                node_->block_factor   = block_factor(w);
                node_->block_number   = blk;
                node_->block_offset   = off;
                // Keep node->staged alive — it serves read-after-write until sync()
                // closes this tape file, the point at which the member becomes
                // re-readable from tape. Mark it flushed so sync() may release it.
                node_->staged_flushed = true;
                std::fprintf(stderr,
                             "tapir: writer: wrote '%s' -> tape file %d block %" PRId64 " offset %" PRId64 "\n",
                             path_.c_str(), ow->tape_file, blk, off);
                // Seal if this write crossed Early Warning — queried on the OPEN write fd
                // (the st node is single-open, so a second fd would fail). No further
                // members are written; worker_loop's maybe_seal() flushes the manifest.
                if (!full_flag(w) && tape(w).at_early_warning(ow->fd.get())) {
                    full_flag(w) = true;
                    std::fprintf(stderr, "tapir: writer: '%s' crossed Early Warning — sealing tape\n",
                                 path_.c_str());
                }
            } else {
                // Write failed — most likely true end-of-media. Seal, then drop the node
                // so the manifest never claims a file whose data is not on tape.
                full_flag(w) = true;
                std::fprintf(stderr,
                             "tapir: writer: FAILED to write '%s' — tape full; dropping from index\n",
                             full_path_.c_str());
                node_->staged.reset();
                index(w).unlink_file(full_path_);
            }
        }

        void SyncTask::run(WriterThread &w)
        {
            // Drive-active from the tape-file close through the manifest write: hold
            // the drive-I/O lock across both so a statfs capacity query cannot
            // interleave. This is the one io -> state nesting (the manifest callback
            // below takes state_mtx while io is held) — the ordering io_lock()
            // documents; nothing acquires them in the reverse order.
            auto io = tape(w).io_lock();

            // Close the open tape file before writing the manifest. All prior
            // WriteMemberTask runs have already completed (queue is FIFO).
            // archive_write_close writes end-of-archive blocks; resetting open_write_
            // destroys ar (archive_write_free, idempotent) then fd (filemark written).
            if (auto &ow = open_write(w)) {
                const int tf = ow->tape_file;
                archive_write_close(ow->ar.get());
                ow.reset(); // ar freed (no-op), then fd closed → filemark
                tape(w).note_write_done(tf);
                std::fprintf(stderr, "tapir: writer: closed tape file %d\n", tf);
            }

            // write_manifest_at_eod finds the tape file the manifest will occupy and
            // hands it to this callback, so serialize() can record the manifest's own
            // location in the generation directory. The callback runs on this (writer)
            // thread before the tape write, holding state_mtx only for the serialise.
            uint64_t snap_version = 0;
            int out_mtf = 0;
            const bool ok = tape(w).write_manifest_at_eod(
                [&](int manifest_pos) {
                    std::lock_guard<std::mutex> gl(state_mtx(w));
                    // The tape file is now closed and re-readable, so drop the staged
                    // temp copies of the files it holds. This also lets serialize()
                    // group them under their real data_tape_file instead of treating
                    // them as new staged files. Files released *during* this sync are
                    // not yet flushed and keep their staged copy for the next sync.
                    index(w).release_flushed_staged();
                    std::string m = index(w).serialize(0, block_factor(w), manifest_pos);
                    // Snapshot the index version that produced this manifest. serialize()
                    // does not advance it, so any FUSE mutation landing during the
                    // (unlocked) tape write below will push version() past this value.
                    snap_version = index(w).version();
                    return m;
                },
                out_mtf);
            if (ok)
            {
                std::lock_guard<std::mutex> gl(state_mtx(w));
                // Only mark clean if nothing mutated the index while the manifest was
                // written WITHOUT the lock. If a create/unlink/write raced this sync, the
                // change is not in the manifest just written; clearing dirty here would
                // drop it from tape and suppress the next sync. Leave it dirty instead.
                if (index(w).version() == snap_version)
                    index(w).mark_clean();
                else
                    std::fprintf(stderr,
                                 "tapir: writer: index changed during manifest write "
                                 "(v%llu -> v%llu) — staying dirty for next sync\n",
                                 static_cast<unsigned long long>(snap_version),
                                 static_cast<unsigned long long>(index(w).version()));
                std::fprintf(stderr, "tapir: writer: manifest written at tape file %d\n", out_mtf);
            }
            else
            {
                std::fprintf(stderr, "tapir: writer: FAILED to write manifest to tape\n");
            }
            done_.set_value();
        }
    } // anonymous namespace

    // ── factories ───────────────────────────────────────────────────────────────
    std::unique_ptr<WriterTask> make_write_member_task(Node *node, std::shared_ptr<Staged> data,
                                                       std::string member, std::string full_path,
                                                       time_t mtime)
    {
        return std::make_unique<WriteMemberTask>(node, std::move(data), std::move(member),
                                                 std::move(full_path), mtime);
    }

    std::unique_ptr<WriterTask> make_sync_task(std::future<void> &out_future)
    {
        auto task = std::make_unique<SyncTask>();
        out_future = task->get_future();
        return task;
    }

} // namespace tapir
