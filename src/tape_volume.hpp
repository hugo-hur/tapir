// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

// tape_volume.hpp — a mountable tape *session*: the FUSE-free orchestration of
// open → index load → read/write/sync → close over one Tape + Index + WriterThread.
//
// tapir.cpp (the FUSE mount) is a thin adapter over this, and mktapir/tfsck or any
// external program can drive a tape the same way with no FUSE mount. Every write
// funnels through here — the single layer the future encryption seam hooks into
// (see the encryption note in tape.hpp): one funnel, one place to add crypto.
//
// Thread-safety: the read/write/sync "verb" methods lock the session mutex
// internally; read-only metadata (getattr/readdir/statfs) and the pure-index
// mutations the adapter keeps run under locked(). capacity() takes no session lock
// (it is an independent SG_IO query on the -sg node) and never blocks on the drive —
// Tape serves the last-known value while the writer streams (see Tape::io_lock).
// Callers must NOT call a verb method from inside a locked() callback (the mutex is
// not recursive).

#ifndef TAPIR_TAPE_VOLUME_HPP
#define TAPIR_TAPE_VOLUME_HPP

#include "index.hpp"
#include "raii.hpp"
#include "security.hpp"

#include <cstddef>
#include <cstdint>
#include <ctime>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <sys/types.h> // mode_t, off_t

namespace tapir
{
    class Tape;
    class WriterThread;

    // Per-open-file write state: a staging temp file the caller fills sequentially,
    // then handed to the WriterThread on release(). (Was FUSE-side; now the session's.)
    struct WriteHandle
    {
        std::string path;
        Node *node = nullptr; // non-owning: lives in the Index tree
        Fd fd;                // staging temp file (anonymous)
        uint64_t pos = 0;     // next expected (sequential) write offset
        security::Sha256 sha;
    };

    class TapeVolume
    {
    public:
        TapeVolume(std::string device, int block_factor);
        ~TapeVolume();
        TapeVolume(const TapeVolume &) = delete;
        TapeVolume &operator=(const TapeVolume &) = delete;

        enum class LoadResult { Ok, NoManifest, LegacyManifest, ParseError };
        // Read the latest on-tape manifest into the index. Call BEFORE start_writer()
        // (and, for a forking FUSE mount, before the fork). On ParseError, `err` holds
        // the message.
        LoadResult load(std::string &err);

        // Create the background WriterThread. A FUSE mount MUST call this AFTER
        // fuse_main() daemonises — a jthread cannot survive the fork; a plain library
        // consumer calls it right after a successful load().
        void start_writer();

        // Flush the manifest + join the writer. Idempotent; also run by the dtor.
        void close();

        // ── read/write funnel (each locks the session mutex internally) ──
        // Extract `path` into buf at offset; returns bytes read or -errno. 0-size and
        // in-flight (writing/staged) files are served without touching tape.
        int read(const char *path, char *buf, std::size_t size, off_t off);
        // Begin a new file; on success out_handle identifies it for write()/release().
        int create(const char *path, mode_t mode, uint64_t &out_handle);
        int write(uint64_t handle, const char *buf, std::size_t size, off_t off);
        int release(uint64_t handle);   // finalize + hand to the writer (or drop)
        void sync();                    // flush the index manifest to tape

        int unlink(const char *path);              // index-only delete + cache evict
        int rename(const char *from, const char *to);

        // Drive capacity (SG_IO on the -sg node). No session lock — independent query.
        // Never blocks on the drive: while the writer is streaming, Tape serves the
        // last-known value instead of interleaving a LOG SENSE into the stream.
        bool capacity(uint64_t &total_bytes, uint64_t &free_bytes);

        const std::string &manifest_json() const { return manifest_json_; } // set once at load()

        // Run fn(Index&) under the session lock — for the read-only metadata ops and
        // the pure-index mutations the adapter keeps (chmod/utimens/truncate/…).
        template <class Fn>
        auto locked(Fn &&fn)
        {
            std::lock_guard<std::mutex> lk(mtx_);
            return fn(index_); // return type deduced from the body (index_ in scope here)
        }

    private:
        struct CacheEntry { Fd fd; uint64_t size = 0; };
        bool tape_full_locked() const; // caller holds mtx_

        std::unique_ptr<Tape> tape_;
        int block_factor_;
        Index index_;
        std::string manifest_json_;

        std::mutex mtx_;
        std::map<std::string, CacheEntry> cache_;
        std::map<uint64_t, std::unique_ptr<WriteHandle>> writers_;
        uint64_t next_h_ = 1;
        std::unique_ptr<WriterThread> writer_;
    };

} // namespace tapir

#endif // TAPIR_TAPE_VOLUME_HPP
