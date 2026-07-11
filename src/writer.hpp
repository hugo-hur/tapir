// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

// writer.hpp — background tape-write thread for tapir.
//
// All tape I/O (data files + manifest) is serialised on a single std::jthread
// so the FUSE dispatch thread never blocks on tape I/O. The public interface
// is intentionally minimal: callers enqueue a file write or request a sync.
//
// Work is queued as WriterTask objects (see writer_task.hpp): WriterTask is the
// SOLE friend of WriterThread and brokers access to the private state below to its
// subclasses, so new task kinds are added by subclassing it in writer_task.cpp —
// no extra friend declaration and no direct field access.

#pragma once

#include "raii.hpp"
#include "writer_task.hpp" // WriterTask (queue element type) + task factories

#include <archive.h>

#include <condition_variable>
#include <deque>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <ctime>

namespace tapir
{

// Forward declarations — callers include the full headers; writer.hpp stays lightweight.
class  Tape;
class  Index;
struct Node;
struct Staged;

class WriterThread
{
    friend class WriterTask; // sole friend; brokers state access to all task subclasses
public:
    WriterThread(Tape &tape, int block_factor, std::mutex &state_mtx, Index &index);
    ~WriterThread() = default; // ~jthread() handles request_stop() + join()

    WriterThread(const WriterThread &) = delete;
    WriterThread &operator=(const WriterThread &) = delete;

    // Enqueue one file for async write to tape. `data` is a shared_ptr to the
    // temp-file Staged struct, kept alive for t_read while the write is in flight.
    // `member` is the tar member name; `full_path` is the file's index path, used to
    // drop the node from the index if the tape is full and the write cannot happen.
    void enqueue_file(Node *node, std::shared_ptr<Staged> data,
                      std::string member, std::string full_path, time_t mtime);

    // Flush the index manifest to tape. Temporarily releases `lk` (which guards
    // the Index) while waiting for the writer thread, then reacquires before
    // returning. No-op if the index is not dirty.
    void sync(std::unique_lock<std::mutex> &lk);

    // True once the tape has hit Early Warning and been sealed: no more data may be
    // written. The FUSE ops consult this to fail new writes with -ENOSPC synchronously,
    // closing the gap where an async write would otherwise report success then silently
    // fail. Must be called with state_mtx held — the FUSE ops already hold g->mtx, which
    // IS state_mtx — so this is a plain read of a flag that is only mutated under it.
    bool tape_full() const { return full_; }

private:
    Tape   &tape_;
    int     block_factor_;
    std::mutex &state_mtx_;
    Index  &index_;

    std::mutex               queue_mtx_;
    std::condition_variable_any queue_cv_;
    std::deque<std::unique_ptr<WriterTask>> queue_;
    std::jthread             thread_;

    // All files written between two sync() calls accumulate into one tape file.
    // The archive is opened on the first enqueue_file after a sync and kept open
    // until sync closes it. Field order matters for destruction: ar is destroyed
    // before fd so archive_write_free (end-of-archive blocks) runs before the fd
    // close that causes the st driver to write the filemark.
    struct OpenWrite {
        Fd              fd;                  // must outlive ar (filemark written on fd close)
        ArchiveWritePtr ar;                  // freed first → writes end-of-archive blocks
        int             tape_file   = -1;
    };
    std::optional<OpenWrite> open_write_;

    // Tape-full state (guarded by state_mtx_). full_ is set by a WriteMemberTask on
    // Early Warning (or a failed/too-big member write); sealed_ ensures the final
    // manifest-flush SyncTask is enqueued exactly once. See maybe_seal().
    bool full_   = false;
    bool sealed_ = false;

    enum class WaitResult { HasWork, Stopping };

    void push(std::unique_ptr<WriterTask> task);
    void worker_loop(std::stop_token st);
    WaitResult wait_for_work(std::unique_lock<std::mutex> &lk, std::stop_token st);
    // After a task runs: if the tape just went full and has not been sealed yet,
    // enqueue one final SyncTask so the manifest lands at EOD (FIFO — after any
    // already-queued member writes). No-op unless full_ && !sealed_.
    void maybe_seal();
};

} // namespace tapir
