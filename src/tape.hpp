// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

// tape.hpp — tape positioning + tape-file tar I/O on the no-rewind device.
//
// Uses the Linux st-driver ioctls for positioning and libarchive (block-aligned)
// for reading/writing whole tape files. Mirrors ltfs_to_tar.py's tape layout: a
// data archive at tape file N, then the cumulative manifest tar at the following
// file. Part of libtapir.
//
// WORM cartridges: all writes go through append(), which positions to EOD
// (MTEOM) before opening the device for writing — existing data is never
// overwritten. WORM drives enforce this at the hardware level anyway, so
// tapir never attempts anything a WORM drive would reject. Reads and backward
// positioning (manifest lookup, import scanning) are unrestricted on all WORM
// drives.
//
// Tar format compatibility: reads use archive_read_support_format_all, so all
// tar variants (V7, ustar, GNU, pax/POSIX.1-2001, star) are accepted — a tape
// written by any standard tool imports cleanly.

#ifndef TAPIR_TAPE_HPP
#define TAPIR_TAPE_HPP

#include "raii.hpp"
#include "tar_io.hpp"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

struct mtget; // <sys/mtio.h> — forward-declared to keep it out of this header

namespace tapir
{
    // ── finding the newest index ──────────────────────────────────────────────────
    //
    // The newest index is normally the last tape file. A run that stopped half way
    // can leave other tape files after it: an unfinished data file, or nothing at
    // all before a filemark. Deciding from the last tape file alone would then
    // take the tape for one without an index, and a plain append would start a
    // fresh index on it, on an encrypted tape too. So the search walks back over
    // tape files that certainly hold no index, and stops at the first one that
    // might: one that cannot be read is never stepped over.

    // First line of every data file of an encrypted tape. Must match kHeaderMagic
    // in tape_format.hpp plus its separating space (checked there).
    inline constexpr std::string_view kEncryptedDataMagic = "tapir-session-v2 ";

    // What the start of a tape file shows, as far as the search is concerned.
    enum class TapeFileKind
    {
        Empty,          // a filemark straight away
        Manifest,       // first member manifest.json with the tapir magic: an index
        LegacyManifest, // manifest.json without the magic: an index of tapir 1.x, or a stray file
        EncryptedData,  // a data file of an encrypted tape
        OtherData,      // an archive whose first member is something else
        Unreadable,     // a read error, or nothing recognisable: may be a damaged index
    };

    // Classifies the first bytes of a tape file (at least its first block). Pure,
    // so it can be tested without a drive. Manifest here only means the first
    // header says so; whether the whole index reads is checked separately.
    TapeFileKind classify_tape_file_start(std::string_view head);

    struct ManifestSearch
    {
        enum class Result
        {
            Found,     // `manifest` is the newest index, read from `tape_file`
            NoIndex,   // no tape file holds an index: an empty tape, or data only
            Blocked,   // `tape_file` may be an index but cannot be used; nothing is safe to assume
            TapeError, // the tape could not be positioned, or its length not learnt
        };
        Result result = Result::TapeError;
        int tape_files = 0;                               // tape files on the tape
        int tape_file = -1;                               // Found and Blocked: which one
        TapeFileKind blocking_kind = TapeFileKind::Unreadable; // Blocked: why
        std::vector<int> passed_over;                     // newer tape files with no index, newest first
        bool encrypted_data_seen = false;                 // one of those is an encrypted tape's data file
        std::string manifest;
    };

    // The walk itself, from the last of `tape_files` tape files back to the first.
    // `probe` reports what a tape file is and, for Manifest, fills in the whole
    // index; it reports Unreadable for an index that does not read whole. Pure
    // apart from what `probe` does, so it can be tested without a drive.
    ManifestSearch search_manifest_backwards(
        int tape_files, const std::function<TapeFileKind(int tape_file, std::string &manifest)> &probe);

    // TODO: add hardware encryption possibility (possibly stenc as a library if it has one)
    // and openssl fallback for AES256-GCM (the same algorithm as the LTO hardware uses), also encrypting the index.
    // In software fallback mode allow only hex or base64 256 bit keys, no weak passphrases (never via argv; keyfile/env).
    // AES-GCM is an authenticated scheme and instantly tells if output is not ok, so key correctness need not be
    // checked separately to avoid emitting corrupted data.
    // The key-derivation (KDF) and per-frame nonce design lives in security.cpp (tapir::security).
    //
    // Also add check to configure.ac that the AES256-GCM features are available in the used openssl library.
    // Also add flag to configure to disable these encryption features.
    class Tape
    {
    public:
        // `device` is the no-rewind node (…-nst); `manifest_block_factor` is the
        // blocking factor (×512) used for the manifest tape files (the -b option).
        // The peer -sg node — used for SG_IO commands the st node blocks unprivileged
        // (capacity) — is derived from `device`; empty for raw /dev/nstN (SG_IO degrades).
        Tape(std::string device, int manifest_block_factor)
            : dev_(std::move(device)), mbf_(manifest_block_factor),
              sg_dev_(derive_sg_device(dev_)) {}

        // When set, every tape operation (rewind, fsf/bsf, eod, opens, reads) is
        // logged to stderr — useful for the admin tools (mktapir) and debugging.
        void set_verbose(bool v) { verbose_ = v; }

        // Positioning
        bool rewind();
        bool eod();
        bool fsf(int n);
        bool bsf(int n);
        int file_number();       // current tape file number (mt status), or -1 on error
        int64_t block_number();  // current absolute block address (mt_blkno), or -1 on error

        // TODO: auto-eject flag. Add Tape::eject() = ctl(MTOFFL, 1) (st driver: rewind +
        // unload) and an opt-in flag that ejects the cartridge ONLY after a SUCCESSFUL
        // operation — tapir mount (`-o eject`, in t_destroy after the writer has drained
        // and the final sync succeeded), mktapir (`--eject`, after init/append/import
        // return 0), and tfsck (`--eject`, after verify returns 0). Leave the tape loaded
        // on any failure so it can be diagnosed. MTOFFL is a plain MTIOCTOP ioctl, so it
        // works unprivileged (no CAP_SYS_RAWIO, unlike the SG_IO capacity path) and is
        // WORM-safe. Best shared as one helper all three tools call on success.

        // How to move the tape from file `current` (-1 = position unknown) to file
        // `target`, expressed as: [rewind] then bsf(bsf) then fsf(fsf). Pure (no I/O)
        // so it can be unit-tested. Invariant: it never emits a bsf that would cross
        // beginning-of-tape — seeking to file 0 rewinds instead of bsf-ing past BOT
        // (the bug that broke mktapir import), and bsf is always <= current.
        struct TapeSeek { bool rewind = false; int bsf = 0; int fsf = 0; };
        static TapeSeek plan_seek(int current, int target);

        // End-of-data survey in one pass: returns the number of tape files (or -1
        // on error) and sets `full` if the tape is at end-of-tape — i.e. there is
        // no room to append an index (e.g. a tar that spans onto another tape).
        int survey(bool &full);

        // True if the drive is at the LTO Early Warning / end-of-tape mark (MTIOCGET
        // GMT_EOT) — i.e. the last write crossed into the reserved trailer headroom.
        // Queried on `fd`, which MUST be the caller's already-open write fd: the st
        // driver allows only one open of the -nst node at a time, so the writer cannot
        // open a second fd mid-batch to check. Checked after each member write to seal
        // the tape. Returns false on any query error.
        bool at_early_warning(int fd);

        // NON-BLOCKING: total and remaining capacity of the loaded cartridge, in BYTES,
        // from the drive's SCSI Tape Capacity log page (0x31) via LOG SENSE over SG_IO
        // on the peer -sg node — the st (-nst) node rejects SG_IO without CAP_SYS_RAWIO,
        // so an unprivileged mount must use -sg (derived in the ctor). Never blocks and
        // never interleaves the query into an active write stream: if io_mtx_ is held
        // (the writer is streaming), the last-known value is served instead, and a
        // one-shot background refresh is kicked (see capacity_blocking) so the cache
        // catches up as soon as the drive frees, without this or any later caller
        // having to wait or poll for it. Returns false only before the first successful
        // query ever — no -sg peer, or the drive/tape lacks the page; callers degrade
        // gracefully.
        bool capacity(uint64_t &total_bytes, uint64_t &free_bytes);

        // BLOCKING: waits for io_mtx_ (up to the duration of an in-progress member
        // write), queries fresh, updates the shared cache, and returns that fresh
        // value. This is the function capacity()'s background refresh runs; exposed
        // here too for a caller that wants a guaranteed-current reading and can afford
        // to wait — a synchronous tool (mktapir/tfsck) or a future explicit "capacity"
        // command. Do NOT call from a FUSE dispatch thread: statfs must stay
        // non-blocking, so t_statfs uses capacity(), never this.
        bool capacity_blocking(uint64_t &total_bytes, uint64_t &free_bytes);

        // Held by the background writer around every drive-active write section
        // (EOD locate + open, member stream, close/manifest) so capacity() never
        // interleaves a LOG SENSE into an active stream — the drive would have to
        // pause and reposition (backhitch). Lock order: io_mtx_ may be held while
        // acquiring the writer's state mutex (SyncTask does), NEVER the reverse —
        // in particular do not wrap read_member in io_lock(): reads run under the
        // session mutex (ABBA deadlock with SyncTask) and don't need it anyway, as
        // the st node is single-open, so reads are already excluded from an open
        // write; only the -sg passthrough can sneak in, which is what this stops.
        std::unique_lock<std::mutex> io_lock() { return std::unique_lock<std::mutex>(io_mtx_); }

        // Read manifest.json from the latest manifest (the last tape file). Requires
        // the tapir PAX magic xattr — rejects tape files that carry manifest.json
        // without it (old-format indexes and unrelated tars). Fast: only the first
        // member is inspected.
        bool read_latest_manifest(std::string &out);

        // Like read_latest_manifest but accepts old-format manifests that lack the
        // magic xattr (filename match only). Used by tfsck --upgrade-manifest and the
        // tapir mount-time warning probe — not for normal operation.
        bool read_latest_manifest_legacy(std::string &out);

        // Read manifest.json from a specific tape file (for generation enumeration
        // and rollback). Returns false if the tape file is not a tapir manifest.
        bool read_manifest_at(int tape_file, std::string &out);

        // Read tape file `tape_file` from its first block: positions there, opens
        // the drive for reading and hands the descriptor to `read`, whose every
        // read() returns one tape block (0 at the filemark). Afterwards the tape is
        // at the start of the next tape file, however far `read` got. False if the
        // tape could not be positioned or opened, or `read` returned false.
        bool read_tape_file(int tape_file, const std::function<bool(int fd)> &read);

        // The newest index on the tape (see ManifestSearch). Reads the last tape
        // file first, as read_latest_manifest does; only if that is not a readable
        // index does it walk back. Everything that is about to add to a tape uses
        // this, so that an unfinished run cannot make a tape look new.
        ManifestSearch find_latest_manifest();

        // Extract one member from the data archive at `tape_file`. When both
        // `block_num` and `block_offset` are >= 0, seeks straight to the member's
        // block and skips the within-block header offset (fast path); otherwise, or
        // if that fast read fails, falls back to scanning the tape file from its
        // start. `block_offset` is the header's byte offset within `block_num`.
        // out_block/out_offset, if non-null, are populated when the fallback full-scan
        // path is used and the header position can be read — caller can cache it.
        bool read_member(int tape_file, int block_factor, int64_t block_num, int64_t block_offset,
                         const std::string &member, Fd &out_fd, uint64_t &out_size,
                         int64_t *out_block = nullptr, int64_t *out_offset = nullptr);

        // Stream every member of the data archive at `tape_file`, reporting each
        // member's header position as a (block, offset) pair within the tape file
        // (see tar_for_each_member_with_blocks). on_header fires immediately on header
        // read; cb fires after the member's data is hashed. Used by tfsck to fill
        // tape_block / tape_block_offset for archives indexed without them (imports,
        // or pre-offset manifests).
        bool scan_archive_with_blocks(
            int tape_file, int block_factor,
            const std::function<void(const std::string &name, int64_t block, int64_t offset,
                                     const std::string &sha256, uint64_t size,
                                     time_t mtime, mode_t mode)> &cb,
            const std::function<void(const std::string &name, int64_t block,
                                     bool is_tapir_index)> &on_header = {});

        // Like scan_archive_with_blocks, but auto-detects the data archive's physical
        // block size (reported via `detected_block_bytes`) by reading with an oversized
        // buffer — a single pass that scans, reports each member's (block, offset)
        // position, and discovers the block factor. Allows mktapir import to record
        // block offsets in the same pass as the SHA scan.
        bool scan_archive_detect_with_blocks(
            int tape_file, int &detected_block_bytes,
            const std::function<void(const std::string &name, int64_t block, int64_t offset,
                                     const std::string &sha256, uint64_t size,
                                     time_t mtime, mode_t mode)> &cb,
            const std::function<void(const std::string &name, int64_t block,
                                     bool is_tapir_index)> &on_header = {});

        // Append a new data archive at EOD (written by `write_data`, or skipped if it
        // is empty/null), then write the manifest as the next tape file.
        // `make_manifest(data_tape_file)` produces the manifest JSON, so the new
        // archive's records can reference the tape file it landed on.
        // `out_data_tape_file` receives that tape file number.
        bool append(int block_factor,
                    const std::function<bool(struct archive *)> &write_data,
                    const std::function<std::string(int data_tape_file)> &make_manifest,
                    int &out_data_tape_file);

        // Like append(), for a data tape file whose blocks the caller writes itself
        // instead of letting libarchive write a tar straight to the drive — an
        // encrypted data file. `write_data(fd, data_tape_file)` gets the drive's
        // write descriptor, positioned at end of data; every write() it makes must be
        // exactly one tape block. When it returns, the descriptor is closed, which
        // writes the filemark. Then `make_manifest(data_tape_file)` supplies the
        // manifest, written as the next tape file. Pass a null `write_data` to write
        // only a manifest; it then lands at `data_tape_file` itself.
        // If `write_data` returns false nothing more is written: the tape is left with
        // an unfinished data file and no manifest for it.
        bool append_blocks(const std::function<bool(int fd, int data_tape_file)> &write_data,
                           const std::function<std::string(int data_tape_file)> &make_manifest,
                           int &out_data_tape_file);

        // Primitives used by the background writer thread (tapir). The writer
        // accumulates files into one open tape file between syncs; on sync it
        // closes the tape file and appends a manifest as the next tape file.

        // Open a new tape file at EOD for streaming multi-member writes.
        // The caller receives an open ArchiveWritePtr (write to it with
        // tar_write_file) and the write Fd (needed for mt_blkno queries).
        // Call note_write_done() + close the Fd after archive_write_close().
        bool open_write_at_eod(int block_factor,
                               ArchiveWritePtr &out_ar, Fd &out_fd,
                               int &out_tape_file);

        // Update current_file_ tracking after the caller closes a write Fd.
        void note_write_done(int tape_file);

        // Write a manifest tar at EOD. `make_manifest` receives the tape file the
        // manifest will occupy (so the manifest can record its own location) and
        // returns the manifest JSON; the same value is reported via `out_tape_file`.
        bool write_manifest_at_eod(const std::function<std::string(int manifest_tape_file)> &make_manifest,
                                   int &out_tape_file);

        // Rewind to start of tape, then write an optional data archive as tape file 0
        // (skipped if write_data is null) followed by the manifest as the next tape
        // file. `out_data_tape_file` receives 0. Used by mktapir --force to logically
        // reformat a tape and by one-step create to lay data down from BOT; the
        // manifest-only case (write_data null) is the old reformat behaviour. On WORM
        // tapes the drive rejects this if any data already exists.
        bool create_from_start(int block_factor,
                               const std::function<bool(struct archive *)> &write_data,
                               const std::function<std::string(int data_tape_file)> &make_manifest,
                               int &out_data_tape_file);

    private:
        bool position_latest_manifest();
        // After reading part of `tape_file`: a read that stopped inside it leaves
        // the tape there, so step to the start of the next file (plan_seek assumes
        // the start of a file). If the read reached the filemark, nothing moves.
        void leave_tape_file(int tape_file);
        // The probe of find_latest_manifest: reads the start of one tape file.
        TapeFileKind probe_tape_file(int tape_file, std::string &manifest);
        bool position_data(int tape_file);
        // FSF to tape_file, then MTFSR by block_within_file (0 = no FSR).
        // block_within_file is the physical-block offset of the member's tar header
        // within the tape file, as recorded in Node::block_number at write time.
        bool seek_to(int tape_file, int64_t block_within_file);
        bool fsr(int64_t n); // MTFSR within the current tape file
        bool mt_status(struct mtget &g); // open dev_, MTIOCGET into g; false on error
        // Map the -nst by-id path to its -sg peer (…-nst → …-sg); empty if not derivable.
        static std::string derive_sg_device(const std::string &nst);
        // The raw LOG SENSE page-0x31 query on the -sg node (the pre-cache body of
        // capacity()/capacity_blocking()). Callers must hold io_mtx_ — either because
        // they own it outright (capacity_blocking) or because a try-lock just
        // succeeded (capacity()'s inline-refresh branch).
        bool query_capacity(uint64_t &total_bytes, uint64_t &free_bytes);
        void store_capacity(uint64_t total_bytes, uint64_t free_bytes); // cap_mtx_ internally
        bool load_capacity(uint64_t &total_bytes, uint64_t &free_bytes); // cap_mtx_ internally
        // Fire-and-forget: if no background refresh is already in flight, spawns one
        // (a jthread running capacity_blocking()) so the cache catches up once the
        // drive frees, without capacity()'s caller waiting. No-op if one is already
        // running — that one will pick up a current value; callers just keep serving
        // the cache until it lands. Only called from capacity()'s try-lock-failed path.
        void kick_background_refresh();
        bool write_tape_file(int block_factor, const std::function<bool(struct archive *)> &writer);
        // Write an optional data archive (skipped if null) at the CURRENT tape position
        // as `data_tape_file`, then the manifest as the next tape file. Shared body of
        // append() (positioned at EOD) and create_from_start() (positioned at BOT).
        bool write_data_and_manifest(int block_factor,
                                     const std::function<bool(struct archive *)> &write_data,
                                     const std::function<std::string(int)> &make_manifest,
                                     int data_tape_file);
        bool ctl(short op, int count); // st driver MTIOCTOP wrapper (<sys/mtio.h>)

        std::string dev_;
        int mbf_;
        std::string sg_dev_; // peer -sg node for SG_IO (st node blocks it unprivileged); empty if none
        bool verbose_ = false;
        int current_file_ = -1; // tracked tape file number; -1 = unknown (avoids rewind when possible)

        // Drive-active guard + last-known capacity cache (see io_lock()/capacity()).
        // io_mtx_ is held for the duration of a streaming write; capacity() only
        // try-locks it, serving the cache when the drive is busy. cap_mtx_ guards the
        // cached values themselves (statfs may be called from several FUSE threads).
        std::mutex io_mtx_;
        std::mutex cap_mtx_;
        uint64_t cap_total_ = 0, cap_free_ = 0; // last successful query, in bytes
        bool cap_valid_ = false;

        // Background refresh kicked by capacity() when it finds the drive busy (see
        // kick_background_refresh). At most one runs at a time — refreshing_ gates
        // spawning a second; a later capacity() call that also finds the drive busy
        // just no-ops here and keeps serving the cache. Declared LAST: members are
        // destroyed in reverse declaration order, so ~Tape joins this thread (jthread's
        // destructor is request_stop() + join()) before any member the thread's lambda
        // touches (io_mtx_, cap_mtx_, cap_total_/cap_free_/cap_valid_, sg_dev_, …) is
        // torn down — Tape is never destroyed while the thread still touches it.
        std::atomic<bool> refreshing_{false};
        std::jthread refresh_thread_;
    };

    // Parse a SCSI "Tape Capacity" log page (0x31) into the main-partition MAXIMUM and
    // REMAINING capacities, in MiB (the page's native unit; Tape::capacity scales to
    // bytes). Pure and free-standing so it is unit-testable without a drive — see
    // test_capacity_page. Returns false if `buf` is not a valid page 0x31 or is missing
    // either the maximum (param 0x0003) or remaining (param 0x0001) capacity parameter.
    bool parse_capacity_page(const std::byte *buf, std::size_t len,
                             uint64_t &max_mib, uint64_t &remaining_mib);

} // namespace tapir

#endif // TAPIR_TAPE_HPP
