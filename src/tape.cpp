// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

#include "tape.hpp"

#include <archive.h>
#include <archive_entry.h>

#include <cstdio>
#include <vector>

#include <algorithm>
#include <cinttypes>
#include <cstring>
#include <fcntl.h>
#include <scsi/sg.h>
#include <sys/ioctl.h>
#include <sys/mtio.h>
#include <unistd.h>

namespace tapir
{

    // All positioning goes through the Linux st driver's ioctl interface
    // (<sys/mtio.h>) — the same calls the `mt` tool wraps. No subprocess, no
    // dependency on the mt binary, and the file number comes straight from MTIOCGET.
    bool Tape::ctl(short op, int count)
    {
        Fd fd(::open(dev_.c_str(), O_RDONLY)); // opening the no-rewind node does not reposition
        if (!fd.valid())
            return false;
        struct mtop mt{op, count};
        return ioctl(fd.get(), MTIOCTOP, &mt) == 0;
    }

    bool Tape::rewind()
    {
        if (verbose_)
            std::fprintf(stderr, "  tape: rewind to start of tape\n");
        if (!ctl(MTREW, 1)) return false;
        current_file_ = 0;
        return true;
    }
    bool Tape::eod()
    {
        if (verbose_)
            std::fprintf(stderr, "  tape: space to end-of-data\n");
        if (!ctl(MTEOM, 1)) return false;
        current_file_ = -1; // exact position unknown until file_number() is called
        return true;
    }
    bool Tape::fsf(int n)
    {
        if (verbose_)
            std::fprintf(stderr, "  tape: forward over %d file mark(s)\n", n);
        if (!ctl(MTFSF, n)) { current_file_ = -1; return false; } // re-sync via rewind next time
        if (current_file_ >= 0) current_file_ += n;
        return true;
    }
    bool Tape::bsf(int n)
    {
        if (verbose_)
            std::fprintf(stderr, "  tape: back over %d file mark(s)\n", n);
        if (!ctl(MTBSF, n)) { current_file_ = -1; return false; } // re-sync via rewind next time
        if (current_file_ >= 0) current_file_ -= n;
        return true;
    }

    int Tape::file_number()
    {
        Fd fd(::open(dev_.c_str(), O_RDONLY));
        if (!fd.valid())
            return -1;
        struct mtget g{};
        if (ioctl(fd.get(), MTIOCGET, &g) != 0)
            return -1;
        const int f = g.mt_fileno >= 0 ? static_cast<int>(g.mt_fileno) : 0;
        if (verbose_)
            std::fprintf(stderr, "  tape: now at file %d\n", f);
        current_file_ = f; // update cached position
        return f;
    }

    int64_t Tape::block_number()
    {
        // MTIOCGET.mt_blkno is relative (within the current tape file) and is
        // reset to 0 after each file mark — useless for absolute positioning.
        // MTIOCPOS forces a SCSI READ POSITION command which returns the true
        // absolute Logical Object Identifier (LOID) needed by MTSEEK / Locate(16).
        // On drives that do not support READ POSITION (e.g. older LTO-1 hardware),
        // the ioctl fails and we return -1; callers fall back to rewind+fsf.
        Fd fd(::open(dev_.c_str(), O_RDONLY));
        if (!fd.valid())
            return -1;
        struct mtpos pos{};
        if (ioctl(fd.get(), MTIOCPOS, &pos) != 0)
            return -1;
        const int64_t b = static_cast<int64_t>(pos.mt_blkno);
        if (verbose_)
            std::fprintf(stderr, "  tape: absolute block %" PRId64 "\n", b);
        return b;
    }

    // ── positioning ───────────────────────────────────────────────────────────────
    // Pure: decide how to move from `current` (-1 = unknown) to `target`.
    // Never bsf's past beginning-of-tape — seeking to file 0 (or from an unknown
    // position) rewinds; backward seeks to file K>0 bsf over (current-K+1) <= current
    // filemarks then step forward one. Unit-tested in test_seek_plan.cpp.
    Tape::TapeSeek Tape::plan_seek(int current, int target)
    {
        TapeSeek p;
        if (current >= 0 && current == target)
            return p;                 // already there: no ops
        if (current < 0)              // unknown position: full rewind + forward
        {
            p.rewind = true;
            p.fsf = target;
            return p;
        }
        if (target > current)         // ahead: forward-space, no rewind
        {
            p.fsf = target - current;
            return p;
        }
        if (target == 0)              // behind, to BOT: rewind (never bsf past BOT)
        {
            p.rewind = true;
            return p;
        }
        p.bsf = current - target + 1; // behind: back over the filemarks ...
        p.fsf = 1;                    // ... then step forward onto the target file
        return p;
    }

    bool Tape::position_data(int tape_file)
    {
        const TapeSeek p = plan_seek(current_file_, tape_file);
        if (verbose_)
            std::fprintf(stderr, "tape: reach file %d from %d via%s%s%s\n", tape_file, current_file_,
                         p.rewind ? " rewind" : "",
                         p.bsf ? (p.rewind ? " + bsf" : " bsf") : "",
                         p.fsf ? " + fsf" : (p.rewind || p.bsf ? "" : " (no-op)"));
        if (p.rewind && !rewind())
            return false;
        if (p.bsf > 0 && !bsf(p.bsf))
            return false;
        if (p.fsf > 0 && !fsf(p.fsf))
            return false;
        return true;
    }

    bool Tape::fsr(int64_t n)
    {
        if (verbose_)
            std::fprintf(stderr, "  tape: fsr %" PRId64 " record(s) within tape file\n", n);
        return ctl(MTFSR, static_cast<int>(n));
    }

    bool Tape::seek_to(int tape_file, int64_t block_within_file)
    {
        if (!position_data(tape_file))
            return false;
        if (block_within_file > 0)
        {
            if (verbose_)
                std::fprintf(stderr, "tape: fsr %" PRId64 " to member within tape file %d\n",
                             block_within_file, tape_file);
            if (!fsr(block_within_file))
                return false;
        }
        return true;
    }

    // Latest manifest is the last tape file. From EOD, the manifest sits one file
    // back: cross 2 filemarks back, then forward 1 to land on its first block.
    bool Tape::position_latest_manifest()
    {
        if (!eod())
            return false;
        const int n = file_number();
        if (n <= 0)
            return false;
        const int target = n - 1;
        if (target == 0)
            return rewind();
        return bsf(2) && fsf(1);
    }

    bool Tape::mt_status(struct mtget &g)
    {
        Fd fd(::open(dev_.c_str(), O_RDONLY));
        if (!fd.valid())
            return false;
        return ioctl(fd.get(), MTIOCGET, &g) == 0;
    }

    int Tape::survey(bool &full)
    {
        full = false;
        if (!eod()) // one fast locate to end-of-data
            return -1;
        struct mtget g{};
        if (!mt_status(g))
            return -1;
        full = GMT_EOT(g.mt_gstat) != 0; // at physical end of tape → no room for an index
        const int count = g.mt_fileno >= 0 ? static_cast<int>(g.mt_fileno) : 0;
        if (verbose_)
            std::fprintf(stderr, "  tape: end-of-data — %d file(s) on tape%s\n",
                         count, full ? ", tape is FULL" : "");
        return count;
    }

    bool Tape::at_early_warning(int fd)
    {
        struct mtget g{};
        if (ioctl(fd, MTIOCGET, &g) != 0) // query on the caller's open write fd
            return false;
        return GMT_EOT(g.mt_gstat) != 0;
    }

    // ── capacity (SCSI Tape Capacity log page 0x31) ─────────────────────────────────
    bool parse_capacity_page(const std::byte *buf, std::size_t len,
                             uint64_t &max_mib, uint64_t &remaining_mib)
    {
        const auto *b = reinterpret_cast<const unsigned char *>(buf);
        if (len < 4 || (b[0] & 0x3f) != 0x31) // page-code (low 6 bits) must be 0x31
            return false;
        const std::size_t page_len = (static_cast<std::size_t>(b[2]) << 8) | b[3];
        const std::size_t end = std::min(len, page_len + 4);
        bool have_max = false, have_rem = false;
        for (std::size_t i = 4; i + 4 <= end;)
        {
            const uint16_t code = (static_cast<uint16_t>(b[i]) << 8) | b[i + 1];
            const std::size_t plen = b[i + 3]; // parameter value length
            const std::size_t vstart = i + 4;
            if (vstart + plen > end)
                break;
            uint64_t val = 0; // parameter value is big-endian
            for (std::size_t k = 0; k < plen; ++k)
                val = (val << 8) | b[vstart + k];
            if (code == 0x0001) { remaining_mib = val; have_rem = true; }
            else if (code == 0x0003) { max_mib = val; have_max = true; }
            i = vstart + plen;
        }
        return have_max && have_rem;
    }

    // Map the -nst by-id path to its -sg peer. The two by-id nodes name the same drive
    // and differ only by suffix (…-nst / …-sg), so a suffix swap is exact. A raw
    // /dev/nstN has no string peer → empty (capacity() then degrades gracefully).
    std::string Tape::derive_sg_device(const std::string &nst)
    {
        const std::string suffix = "-nst";
        if (nst.size() >= suffix.size() &&
            nst.compare(nst.size() - suffix.size(), suffix.size(), suffix) == 0)
            return nst.substr(0, nst.size() - suffix.size()) + "-sg";
        return {};
    }

    // Issued on the peer -sg node, NOT the -nst node: the st driver requires
    // CAP_SYS_RAWIO for SG_IO passthrough (EPERM for an unprivileged tape-group mount),
    // whereas the sg driver's command filter allows LOG SENSE (a read-safe command)
    // with only read access. Hardware-confirmed: SG_IO on -nst is EPERM here, on -sg it
    // works. Verified with `sg_logs --page=0x31` on the -sg node.
    bool Tape::query_capacity(uint64_t &total_bytes, uint64_t &free_bytes)
    {
        if (sg_dev_.empty())
            return false; // no -sg peer (e.g. a raw /dev/nstN device path)
        Fd fd(::open(sg_dev_.c_str(), O_RDONLY));
        if (!fd.valid())
            return false;

        unsigned char cdb[10] = {0};
        cdb[0] = 0x4D;        // LOG SENSE
        cdb[2] = 0x40 | 0x31; // PC = 01b (current cumulative) in bits 7-6, page 0x31 in 5-0
        unsigned char data[256] = {0};
        cdb[7] = sizeof(data) >> 8; // allocation length (big-endian)
        cdb[8] = sizeof(data) & 0xff;

        unsigned char sense[32] = {0};
        sg_io_hdr_t io{};
        io.interface_id = 'S';
        io.dxfer_direction = SG_DXFER_FROM_DEV;
        io.cmd_len = sizeof(cdb);
        io.mx_sb_len = sizeof(sense);
        io.dxfer_len = sizeof(data);
        io.dxferp = data;
        io.cmdp = cdb;
        io.sbp = sense;
        io.timeout = 20000; // ms

        if (ioctl(fd.get(), SG_IO, &io) < 0)
            return false;
        if ((io.info & SG_INFO_OK_MASK) != SG_INFO_OK)
            return false; // check condition / transport error
        const std::size_t got = sizeof(data) - io.resid;

        uint64_t max_mib = 0, rem_mib = 0;
        if (!parse_capacity_page(reinterpret_cast<const std::byte *>(data), got, max_mib, rem_mib))
            return false;
        total_bytes = max_mib << 20; // page reports MiB
        free_bytes = rem_mib << 20;
        if (verbose_)
            std::fprintf(stderr, "  tape: capacity %" PRIu64 " MiB total, %" PRIu64 " MiB free\n",
                         max_mib, rem_mib);
        return true;
    }

    void Tape::store_capacity(uint64_t total_bytes, uint64_t free_bytes)
    {
        std::lock_guard<std::mutex> lk(cap_mtx_);
        cap_total_ = total_bytes;
        cap_free_ = free_bytes;
        cap_valid_ = true;
    }

    bool Tape::load_capacity(uint64_t &total_bytes, uint64_t &free_bytes)
    {
        std::lock_guard<std::mutex> lk(cap_mtx_);
        if (!cap_valid_)
            return false; // never had a value (no -sg peer, or no page 0x31)
        total_bytes = cap_total_;
        free_bytes = cap_free_;
        return true;
    }

    // BLOCKING: wait for the drive (up to one member's worth of streaming), query
    // fresh, and update the cache. Shared by capacity()'s background refresh and any
    // caller willing to wait — see the header comment for who that should be.
    bool Tape::capacity_blocking(uint64_t &total_bytes, uint64_t &free_bytes)
    {
        {
            std::unique_lock<std::mutex> io(io_mtx_); // blocks until the writer releases it
            uint64_t t = 0, f = 0;
            if (query_capacity(t, f))
                store_capacity(t, f);
        }
        return load_capacity(total_bytes, free_bytes);
    }

    // Spawns a single jthread running capacity_blocking(), unless one is already in
    // flight (refreshing_ gates that). The kicking capacity() call does not wait on
    // it — it already returned the cached value before this runs.
    void Tape::kick_background_refresh()
    {
        bool expected = false;
        if (!refreshing_.compare_exchange_strong(expected, true))
            return; // a refresh is already in flight; it will land a fresh value soon
        // Reassigning a joinable jthread requests-stop then joins the previous one
        // first (jthread::operator=) — by construction that previous thread had
        // already cleared refreshing_ and returned, so this join is immediate, not a
        // second wait on the drive.
        refresh_thread_ = std::jthread([this](std::stop_token)
        {
            uint64_t t = 0, f = 0;
            if (capacity_blocking(t, f))
                std::fprintf(stderr, "tapir: background capacity refresh: %" PRIu64 " MiB free\n",
                             f >> 20);
            refreshing_.store(false);
        });
    }

    // NON-BLOCKING: refresh-if-idle, else serve last-known + kick a background
    // refresh. The SG_IO query must never interleave into an active write stream (the
    // drive would backhitch), so it only runs inline when io_mtx_ — held by the writer
    // around every drive-active section — is free. When busy, this returns instantly
    // with the value from before the stream started, and schedules a one-shot refresh
    // (capacity_blocking, on its own thread) so the cache catches up as soon as the
    // drive frees rather than waiting for some later capacity() call to happen to land
    // at an idle moment.
    bool Tape::capacity(uint64_t &total_bytes, uint64_t &free_bytes)
    {
        {
            std::unique_lock<std::mutex> io(io_mtx_, std::try_to_lock);
            if (io.owns_lock()) // drive idle → safe to query inline
            {
                uint64_t t = 0, f = 0;
                if (query_capacity(t, f))
                    store_capacity(t, f);
            }
            else
            {
                kick_background_refresh(); // drive busy → catch up off this thread
            }
        }
        return load_capacity(total_bytes, free_bytes);
    }

    // ── reads ─────────────────────────────────────────────────────────────────────
    static ArchiveReadPtr open_read(const std::string &dev, int bsize, Fd &fd_holder)
    {
        Fd fd(::open(dev.c_str(), O_RDONLY));
        if (!fd.valid())
            return nullptr;
        ArchiveReadPtr a(archive_read_new());
        archive_read_support_filter_all(a.get());  // gzip/xz/zstd/etc.
        archive_read_support_format_all(a.get()); // V7/ustar/GNU/pax/star — all tar variants
        if (archive_read_open_fd(a.get(), fd.get(), static_cast<size_t>(bsize)) != ARCHIVE_OK)
            return nullptr;
        fd_holder = std::move(fd); // fd must outlive the archive
        return a;
    }

    // Read manifest.json from the tape's current position. When require_magic is true
    // (normal operation) the entry must also carry the tapir PAX magic xattr; when
    // false (legacy/upgrade path) filename match alone is sufficient.
    static bool read_manifest_body(const std::string &dev, int mbf, std::string &out,
                                   bool require_magic)
    {
        Fd fd;
        ArchiveReadPtr a = open_read(dev, mbf * 512, fd);
        if (!a)
            return false;
        struct archive_entry *e;
        if (archive_read_next_header(a.get(), &e) != ARCHIVE_OK)
            return false;
        const char *p = archive_entry_pathname_utf8(e);
        if (!p)
            p = archive_entry_pathname(e);
        if (!p || std::string(p) != "manifest.json")
            return false;
        if (require_magic && !tar_entry_has_tapir_magic(e))
            return false;
        out.clear();
        const void *b;
        size_t n;
        la_int64_t off;
        int r;
        while ((r = archive_read_data_block(a.get(), &b, &n, &off)) == ARCHIVE_OK)
            out.append(static_cast<const char *>(b), n);
        return r == ARCHIVE_EOF;
    }

    bool Tape::read_latest_manifest(std::string &out)
    {
        if (!position_latest_manifest())
            return false;
        const bool ok = read_manifest_body(dev_, mbf_, out, true);
        // Query actual post-read position from the driver. The st driver crosses the
        // filemark on fd close, so we land at the start of the next tape file; that
        // value lets position_data stream forward without rewinding.
        file_number();
        return ok;
    }

    bool Tape::read_latest_manifest_legacy(std::string &out)
    {
        if (!position_latest_manifest())
            return false;
        const bool ok = read_manifest_body(dev_, mbf_, out, false);
        file_number();
        return ok;
    }

    bool Tape::read_tape_file(int tape_file, const std::function<bool(int fd)> &read)
    {
        if (!position_data(tape_file))
            return false;
        bool ok = false;
        {
            Fd fd(::open(dev_.c_str(), O_RDONLY));
            if (!fd.valid())
                return false;
            ok = read(fd.get());
        }
        // A read that stopped inside the tape file leaves the tape there; step to
        // the start of the next one, as plan_seek assumes the start of a file.
        if (file_number() == tape_file && !fsf(1))
            current_file_ = -1;
        return ok;
    }

    bool Tape::read_manifest_at(int tape_file, std::string &out)
    {
        if (!position_data(tape_file))
            return false;
        const bool ok = read_manifest_body(dev_, mbf_, out, false); // no magic req — admin op
        file_number(); // capture post-read position (see read_latest_manifest)
        return ok;
    }

    // ── finding the newest index ──────────────────────────────────────────────────

    TapeFileKind classify_tape_file_start(std::string_view head)
    {
        if (head.empty())
            return TapeFileKind::Empty;
        if (head.starts_with(kEncryptedDataMagic))
            return TapeFileKind::EncryptedData;
        ArchiveReadPtr a(archive_read_new());
        archive_read_support_filter_all(a.get());
        archive_read_support_format_all(a.get());
        if (archive_read_open_memory(a.get(), head.data(), head.size()) != ARCHIVE_OK)
            return TapeFileKind::Unreadable;
        struct archive_entry *e = nullptr;
        if (archive_read_next_header(a.get(), &e) != ARCHIVE_OK)
            return TapeFileKind::Unreadable;
        const char *p = archive_entry_pathname_utf8(e);
        if (!p)
            p = archive_entry_pathname(e);
        if (!p || std::string_view(p) != "manifest.json")
            return TapeFileKind::OtherData;
        return tar_entry_has_tapir_magic(e) ? TapeFileKind::Manifest : TapeFileKind::LegacyManifest;
    }

    ManifestSearch search_manifest_backwards(
        int tape_files, const std::function<TapeFileKind(int tape_file, std::string &manifest)> &probe)
    {
        ManifestSearch s;
        s.tape_files = tape_files;
        for (int f = tape_files - 1; f >= 0; --f)
        {
            std::string manifest;
            const TapeFileKind kind = probe(f, manifest);
            switch (kind)
            {
            case TapeFileKind::Manifest:
                s.result = ManifestSearch::Result::Found;
                s.tape_file = f;
                s.manifest = std::move(manifest);
                return s;
            case TapeFileKind::EncryptedData:
                s.encrypted_data_seen = true;
                [[fallthrough]];
            case TapeFileKind::Empty:
            case TapeFileKind::OtherData:
                s.passed_over.push_back(f); // certainly not an index: look further back
                break;
            case TapeFileKind::LegacyManifest:
            case TapeFileKind::Unreadable:
                // Possibly an index. Stepping over it could load an older one and
                // so drop what this one holds; starting fresh could hide it all.
                s.result = ManifestSearch::Result::Blocked;
                s.tape_file = f;
                s.blocking_kind = kind;
                return s;
            }
        }
        s.result = ManifestSearch::Result::NoIndex;
        return s;
    }

    TapeFileKind Tape::probe_tape_file(int tape_file, std::string &manifest)
    {
        // Enough of the file to read its first header, even behind a pax header
        // and a small block size.
        constexpr std::size_t kProbeBytes = 64 * 1024;
        if (!position_data(tape_file))
            return TapeFileKind::Unreadable;
        std::string head;
        bool read_error = false;
        bool at_filemark = false;
        {
            Fd fd(::open(dev_.c_str(), O_RDONLY));
            if (!fd.valid())
                return TapeFileKind::Unreadable;
            std::vector<char> buf(1u << 22); // 4 MiB: larger than any expected tape block
            while (head.size() < kProbeBytes)
            {
                const ssize_t n = ::read(fd.get(), buf.data(), buf.size());
                if (n < 0)
                {
                    read_error = true;
                    break;
                }
                if (n == 0)
                {
                    at_filemark = true;
                    break;
                }
                head.append(buf.data(), static_cast<std::size_t>(n));
            }
        }
        // Learn where the reads left the tape. If still inside this tape file, step
        // to the start of the next one: plan_seek assumes the start of a file.
        if (file_number() == tape_file && !at_filemark && !fsf(1))
            current_file_ = -1;
        if (read_error && head.empty())
            return TapeFileKind::Unreadable;

        const TapeFileKind kind = classify_tape_file_start(head);
        if (verbose_)
            std::fprintf(stderr, "  tape: file %d starts as %d\n", tape_file, static_cast<int>(kind));
        if (kind != TapeFileKind::Manifest)
            return kind;
        // The first header says index; it counts as one only if it reads whole.
        if (!read_manifest_at(tape_file, manifest))
            return TapeFileKind::Unreadable;
        return TapeFileKind::Manifest;
    }

    ManifestSearch Tape::find_latest_manifest()
    {
        ManifestSearch s;
        if (!eod())
            return s;
        const int n = file_number();
        if (n < 0)
            return s;
        s.tape_files = n;
        if (n == 0)
        {
            s.result = ManifestSearch::Result::NoIndex;
            return s;
        }
        // The usual case costs no more than before: the last tape file is the index.
        if (read_latest_manifest(s.manifest))
        {
            s.result = ManifestSearch::Result::Found;
            s.tape_file = n - 1;
            return s;
        }
        s.manifest.clear();
        if (verbose_)
            std::fprintf(stderr, "  tape: the last tape file is not a readable index; looking further back\n");
        return search_manifest_backwards(n, [this](int f, std::string &out) { return probe_tape_file(f, out); });
    }

    bool Tape::read_member(int tape_file, int block_factor, int64_t block_num, int64_t block_offset,
                           const std::string &member, Fd &out_fd, uint64_t &out_size,
                           int64_t *out_block, int64_t *out_offset)
    {
        const int bsize = block_factor * 512;

        // Fast path: position to the member's block, read that block in full, and
        // hand libarchive the bytes from the header offset onward (the bytes in
        // front belong to the previous member that shares this block).
        if (block_num >= 0 && block_offset >= 0)
        {
            if (seek_to(tape_file, block_num))
            {
                Fd fd(::open(dev_.c_str(), O_RDONLY));
                if (fd.valid())
                {
                    ArchiveReadPtr a = tar_open_at_block_offset(fd.get(), bsize, block_offset);
                    if (a && tar_extract(a.get(), nullptr, out_fd, out_size))
                    {
                        current_file_ = -1; // mid-file after extract
                        return true;
                    }
                }
            }
            current_file_ = -1; // fast read failed — reposition cleanly for the fallback
            std::fprintf(stderr,
                         "tapir: positional read failed for '%s' "
                         "(tape_file=%d block=%" PRId64 " offset=%" PRId64 ") — "
                         "falling back to full scan\n",
                         member.c_str(), tape_file, block_num, block_offset);
        }

        // Fallback: scan the whole tape file from its start. Correct for any member,
        // and for archives whose per-member offset was never recorded.
        if (!position_data(tape_file))
            return false;
        Fd fd;
        ArchiveReadPtr a = open_read(dev_, bsize, fd);
        if (!a)
            return false;
        la_int64_t found_pos = -1;
        const bool ok = tar_extract(a.get(), &member, out_fd, out_size, &found_pos);
        if (ok && found_pos >= 0 && out_block && out_offset)
        {
            *out_block  = found_pos / bsize;
            *out_offset = found_pos % bsize;
        }
        current_file_ = -1;
        return ok;
    }

    bool Tape::scan_archive_with_blocks(int tape_file, int block_factor,
                                        const std::function<void(const std::string &, int64_t, int64_t,
                                                                 const std::string &, uint64_t,
                                                                 time_t, mode_t)> &cb,
                                        const std::function<void(const std::string &, int64_t, bool)> &on_header)
    {
        if (!position_data(tape_file))
            return false;
        Fd fd;
        ArchiveReadPtr a = open_read(dev_, block_factor * 512, fd);
        if (!a)
            return false;
        const bool ok = tar_for_each_member_with_blocks(
            a.get(), static_cast<int64_t>(block_factor) * 512, cb, on_header);
        // The scan leaves the tape at end-of-data. Invalidate the tracked position so
        // the next read_member(file, 0) actually repositions to the file's start: a
        // stale current_file_ == that file would make plan_seek a no-op and start the
        // read at the trailing filemark (forcing the slow fallback). Same invalidation
        // read_member and scan_archive_detect_with_blocks already use post-read.
        current_file_ = -1;
        return ok;
    }

    bool Tape::scan_archive_detect_with_blocks(
        int tape_file, int &detected,
        const std::function<void(const std::string &, int64_t, int64_t,
                                 const std::string &, uint64_t, time_t, mode_t)> &cb,
        const std::function<void(const std::string &, int64_t, bool)> &on_header)
    {
        detected = 0;

        // Pass 1: read one physical block to learn its size.
        if (!position_data(tape_file))
            return false;
        {
            Fd fd(::open(dev_.c_str(), O_RDONLY));
            if (!fd.valid())
                return false;
            std::vector<char> buf(1u << 22); // 4 MiB: larger than any expected tape block
            const ssize_t n = ::read(fd.get(), buf.data(), buf.size());
            if (n <= 0)
            {
                if (verbose_)
                    std::fprintf(stderr, "  tape: file %d is empty or unreadable\n", tape_file);
                return false;
            }
            detected = static_cast<int>(n);
        }
        // Raw read left us mid-file; invalidate so position_data does a proper reposition.
        current_file_ = -1;
        if (verbose_)
            std::fprintf(stderr, "  tape: file %d physical block size = %d bytes\n", tape_file, detected);

        // Pass 2: rewind and scan with block position reporting using the proven block size.
        if (!position_data(tape_file))
            return false;
        Fd fd;
        ArchiveReadPtr a = open_read(dev_, detected, fd);
        if (!a)
        {
            if (verbose_)
                std::fprintf(stderr, "  tape: file %d: could not open for reading\n", tape_file);
            return false;
        }
        const bool ok = tar_for_each_member_with_blocks(
            a.get(), static_cast<int64_t>(detected), cb, on_header);
        if (!ok && verbose_)
            std::fprintf(stderr, "  tape: file %d: libarchive: %s\n",
                         tape_file, archive_error_string(a.get()));
        file_number(); // capture post-read position
        return ok;
    }

    // ── writes ────────────────────────────────────────────────────────────────────
    bool Tape::write_tape_file(int block_factor, const std::function<bool(struct archive *)> &writer)
    {
        const int bsize = block_factor * 512;
        Fd fd(::open(dev_.c_str(), O_WRONLY));
        if (!fd.valid())
            return false;
        ArchiveWritePtr a(archive_write_new());
        archive_write_set_format_pax_restricted(a.get());
        archive_write_set_bytes_per_block(a.get(), bsize);
        archive_write_set_bytes_in_last_block(a.get(), bsize); // pad final block (tape needs full blocks)
        if (archive_write_open_fd(a.get(), fd.get()) != ARCHIVE_OK)
            return false;
        if (!writer(a.get()))
            return false;
        return archive_write_close(a.get()) == ARCHIVE_OK; // fd closes after → st writes a filemark
    }

    bool Tape::write_data_and_manifest(int block_factor,
                                       const std::function<bool(struct archive *)> &write_data,
                                       const std::function<std::string(int)> &make_manifest,
                                       int data_tape_file)
    {
        if (write_data)
        { // data first (skipped if null)…
            if (!write_tape_file(block_factor, write_data))
                return false;
        }
        const std::string manifest = make_manifest(data_tape_file);
        return write_tape_file(mbf_, // …then the index
                               [&](struct archive *a)
                               { return tar_write_member(a, "manifest.json", manifest); });
    }

    bool Tape::append(int block_factor, const std::function<bool(struct archive *)> &write_data,
                      const std::function<std::string(int)> &make_manifest, int &out_dtf)
    {
        if (!eod())
            return false;
        const int dtf = file_number();
        if (dtf < 0)
            return false;
        out_dtf = dtf;
        return write_data_and_manifest(block_factor, write_data, make_manifest, dtf);
    }

    bool Tape::append_blocks(const std::function<bool(int fd, int data_tape_file)> &write_data,
                             const std::function<std::string(int data_tape_file)> &make_manifest,
                             int &out_dtf)
    {
        if (!eod())
            return false;
        const int dtf = file_number();
        if (dtf < 0)
            return false;
        out_dtf = dtf;
        if (write_data)
        {
            Fd fd(::open(dev_.c_str(), O_WRONLY));
            if (!fd.valid())
                return false;
            const bool ok = write_data(fd.get(), dtf);
            fd.reset(); // closing the write descriptor makes the st driver write the filemark
            current_file_ = -1; // the drive is past the new file; let the next call ask it
            if (!ok)
                return false;
        }
        const std::string manifest = make_manifest(dtf);
        return write_tape_file(mbf_, [&](struct archive *a)
                               { return tar_write_member(a, "manifest.json", manifest); });
    }

    bool Tape::open_write_at_eod(int block_factor,
                                ArchiveWritePtr &out_ar, Fd &out_fd, int &out_tape_file)
    {
        if (!eod())
            return false;
        out_tape_file = file_number(); // also updates current_file_
        if (out_tape_file < 0)
            return false;

        const int bsize = block_factor * 512;
        Fd fd(::open(dev_.c_str(), O_WRONLY));
        if (!fd.valid())
            return false;

        ArchiveWritePtr a(archive_write_new());
        archive_write_set_format_pax_restricted(a.get());
        archive_write_set_bytes_per_block(a.get(), bsize);
        archive_write_set_bytes_in_last_block(a.get(), bsize);
        if (archive_write_open_fd(a.get(), fd.get()) != ARCHIVE_OK)
            return false;

        if (verbose_)
            std::fprintf(stderr, "  tape: opened tape file %d for streaming writes\n", out_tape_file);

        out_ar = std::move(a);
        out_fd = std::move(fd);
        return true;
    }

    void Tape::note_write_done(int tape_file)
    {
        current_file_ = tape_file + 1;
    }

    bool Tape::write_manifest_at_eod(const std::function<std::string(int)> &make_manifest, int &out_tape_file)
    {
        if (!eod())
            return false;
        out_tape_file = file_number(); // also updates current_file_
        if (out_tape_file < 0)
            return false;
        // The manifest's tape file is now known; let the caller build it with that
        // position embedded (so it can record its own location in the directory).
        const std::string manifest_json = make_manifest(out_tape_file);
        if (!write_tape_file(mbf_,
                             [&manifest_json](struct archive *a)
                             { return tar_write_member(a, "manifest.json", manifest_json); }))
            return false;
        current_file_ = out_tape_file + 1;
        return true;
    }

    bool Tape::create_from_start(int block_factor,
                                 const std::function<bool(struct archive *)> &write_data,
                                 const std::function<std::string(int)> &make_manifest, int &out_dtf)
    {
        if (!rewind())
            return false;
        out_dtf = 0; // data (if any) lands at BOT == tape file 0
        return write_data_and_manifest(block_factor, write_data, make_manifest, 0);
    }

} // namespace tapir
