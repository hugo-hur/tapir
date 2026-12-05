// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

#include "tar_io.hpp"
#include "security.hpp"

#include <config.h>
#include <archive.h>
#include <archive_entry.h>

#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <string_view>
#include <cstdio>
#include <cstdint>
#include <vector>

#include <fcntl.h>
#include <unistd.h>

namespace tapir
{

    // Split a byte position into (block_index, within-block offset) given a physical
    // block size. Returns {-1, -1} when either input is non-positive / invalid.
    static inline void split_block_pos(la_int64_t pos, int64_t bsize,
                                       int64_t &out_block, int64_t &out_offset)
    {
        if (bsize > 0 && pos >= 0) { out_block = pos / bsize; out_offset = pos % bsize; }
        else                       { out_block = -1;           out_offset = -1; }
    }

    // True if `s` is well-formed UTF-8 (no overlong forms, surrogates or code
    // points above U+10FFFF).
    bool is_utf8(std::string_view s)
    {
        std::size_t i = 0;
        while (i < s.size())
        {
            const unsigned char c = static_cast<unsigned char>(s[i]);
            std::size_t n = 0;
            std::uint32_t cp = 0, min = 0;
            if (c < 0x80) { ++i; continue; }
            else if ((c & 0xe0) == 0xc0) { n = 1; cp = c & 0x1f; min = 0x80; }
            else if ((c & 0xf0) == 0xe0) { n = 2; cp = c & 0x0f; min = 0x800; }
            else if ((c & 0xf8) == 0xf0) { n = 3; cp = c & 0x07; min = 0x10000; }
            else
                return false;
            if (s.size() - i <= n) // not enough continuation bytes
                return false;
            for (std::size_t k = 1; k <= n; ++k)
            {
                const unsigned char d = static_cast<unsigned char>(s[i + k]);
                if ((d & 0xc0) != 0x80)
                    return false;
                cp = (cp << 6) | (d & 0x3f);
            }
            if (cp < min || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff))
                return false;
            i += n + 1;
        }
        return true;
    }

    // Give `e` its member name and write its header.
    //
    // The name is set as plain bytes, not with archive_entry_set_pathname_utf8.
    // Under a locale that is not UTF-8 (C or POSIX, as under cron, systemd or
    // env -i) libarchive cannot turn a name it holds only as UTF-8 into the
    // locale's character set; the pax writer then has no name at all and
    // crashes (strlen(NULL) in add_pax_attr). Set as bytes, a UTF-8 locale
    // writes exactly what it wrote before, and any other locale writes the same
    // bytes behind a "hdrcharset=BINARY" record and returns ARCHIVE_WARN; the
    // header is written all the same. Readers take the name as UTF-8 if they
    // can and as bytes if not (epath), so both read back as the same name.
    //
    // A name that is not UTF-8 is refused: indexes and file lists are JSON,
    // which holds only UTF-8.
    static bool write_named_header(struct archive *out, struct archive_entry *e, const std::string &name)
    {
        if (!is_utf8(name))
        {
            std::fprintf(stderr, "error: '%s': the file name is not UTF-8; tapir keeps names as UTF-8\n",
                         name.c_str());
            return false;
        }
        archive_entry_copy_pathname(e, name.c_str());
        const int r = archive_write_header(out, e);
        return r == ARCHIVE_OK || r == ARCHIVE_WARN;
    }

    // Read the next header. ARCHIVE_WARN counts as read: libarchive returns it
    // under a locale that is not UTF-8 for a name it cannot convert, and still
    // gives the name as bytes (epath). Stopping there would drop the member and
    // everything after it.
    static int next_header(struct archive *a, struct archive_entry **e)
    {
        const int r = archive_read_next_header(a, e);
        return r == ARCHIVE_WARN ? ARCHIVE_OK : r;
    }

    // Match on the UTF-8 member name (locale-independent), tolerating a leading "./".
    static const char *epath(struct archive_entry *e)
    {
        const char *p = archive_entry_pathname_utf8(e);
        return p ? p : archive_entry_pathname(e);
    }
    static bool match(const char *p, const std::string &name)
    {
        if (!p)
            return false;
        if (name == p)
            return true;
        return p[0] == '.' && p[1] == '/' && name == (p + 2);
    }

    // ── offset-correcting reader ────────────────────────────────────────────────
    // A tape read returns one whole physical block, so libarchive cannot be started
    // mid-block by a short read. tar_open_at_block_offset reads the block that holds
    // a member's header in full, then feeds libarchive the bytes from the header
    // onward (skipping the leading `block_offset` bytes — the tail of the previous
    // member that shares the block) and continues reading whole blocks from the fd.
    namespace
    {
        struct BlockOffsetSource
        {
            int fd;                       // borrowed read fd, positioned at the block start
            std::vector<std::byte> block; // one physical block, reused for each read
            std::size_t skip = 0;         // header offset within the first block
            std::size_t first_len = 0;
            bool first = true;
        };

        la_ssize_t bo_read(struct archive *, void *cd, const void **buf)
        {
            auto *s = static_cast<BlockOffsetSource *>(cd);
            if (s->first) // serve the first block from `skip` onward (the header)
            {
                s->first = false;
                *buf = s->block.data() + s->skip;
                return static_cast<la_ssize_t>(s->first_len - s->skip);
            }
            const la_ssize_t n = ::read(s->fd, s->block.data(), s->block.size());
            if (n < 0)
                return -1;
            *buf = s->block.data();
            return n;
        }

        int bo_close(struct archive *, void *cd)
        {
            delete static_cast<BlockOffsetSource *>(cd);
            return ARCHIVE_OK;
        }
    } // namespace

    ArchiveReadPtr tar_open_at_block_offset(int fd, int bsize, int64_t block_offset)
    {
        if (fd < 0 || bsize <= 0 || block_offset < 0 || block_offset >= bsize)
            return nullptr;

        auto *s = new BlockOffsetSource;
        s->fd = fd;
        s->block.resize(static_cast<std::size_t>(bsize));
        s->skip = static_cast<std::size_t>(block_offset);

        const la_ssize_t n = ::read(fd, s->block.data(), s->block.size());
        if (n <= block_offset) // header offset beyond the bytes actually present
        {
            delete s;
            return nullptr;
        }
        s->first_len = static_cast<std::size_t>(n);

        ArchiveReadPtr a(archive_read_new());
        archive_read_support_filter_all(a.get());
        archive_read_support_format_all(a.get());
        // On failure, archive_read_free (via the ArchiveReadPtr deleter) invokes
        // bo_close, freeing `s` — so there is no leak on the error path either.
        if (archive_read_open2(a.get(), s, nullptr, bo_read, nullptr, bo_close) != ARCHIVE_OK)
            return nullptr;
        return a;
    }

    bool tar_read_member(struct archive *a, const std::string &member, std::string &out)
    {
        struct archive_entry *e;
        while (next_header(a, &e) == ARCHIVE_OK)
        {
            if (match(epath(e), member))
            {
                out.clear();
                const void *b;
                size_t n;
                la_int64_t off;
                int r;
                while ((r = archive_read_data_block(a, &b, &n, &off)) == ARCHIVE_OK)
                    out.append(static_cast<const char *>(b), n);
                return r == ARCHIVE_EOF;
            }
            archive_read_data_skip(a);
        }
        return false;
    }

    bool tar_extract(struct archive *a, const std::string *member,
                     Fd &out_fd, uint64_t &out_size,
                     la_int64_t *out_header_pos)
    {
        struct archive_entry *e;
        while (next_header(a, &e) == ARCHIVE_OK)
        {
            if (member && !match(epath(e), *member))
            {
                archive_read_data_skip(a);
                continue;
            }
            if (out_header_pos)
                *out_header_pos = archive_read_header_position(a);
            Fd fd = make_temp_fd();
            if (!fd.valid())
                return false;
            const void *b;
            size_t n;
            la_int64_t off;
            int r;
            while ((r = archive_read_data_block(a, &b, &n, &off)) == ARCHIVE_OK)
                if (pwrite(fd.get(), b, n, static_cast<off_t>(off)) != static_cast<ssize_t>(n))
                    return false;
            if (r != ARCHIVE_EOF)
                return false;
            const la_int64_t sz = archive_entry_size(e);
            out_size = sz >= 0 ? static_cast<uint64_t>(sz) : 0;
            out_fd = std::move(fd);
            return true;
        }
        return false;
    }

    bool tar_write_file(struct archive *a, const OutFile &f,
                        int64_t bsize, int64_t &out_block, int64_t &out_offset)
    {
        ArchiveEntryPtr e(archive_entry_new());
        archive_entry_set_size(e.get(), static_cast<la_int64_t>(f.size));
        archive_entry_set_filetype(e.get(), AE_IFREG);
        archive_entry_set_perm(e.get(), f.mode ? f.mode : kFileMode);
        archive_entry_set_mtime(e.get(), f.mtime ? f.mtime : std::time(nullptr), 0);
        if (!write_named_header(a, e.get(), f.name))
            return false;
#ifdef HAVE_ARCHIVE_WRITE_HEADER_POSITION
        const la_int64_t pos = archive_write_header_position(a);
        split_block_pos(pos, bsize, out_block, out_offset);
#else
        (void)bsize;
        out_block = out_offset = -1;
#endif
        std::vector<std::byte> buf(kReadBlock);
        off_t off = 0;
        uint64_t remaining = f.size;
        while (remaining > 0)
        {
            const size_t want = remaining < buf.size() ? static_cast<size_t>(remaining) : buf.size();
            const ssize_t got = pread(f.fd, static_cast<void *>(buf.data()), want, off);
            if (got <= 0)
                return false;
            if (archive_write_data(a, buf.data(), static_cast<size_t>(got)) < 0)
                return false;
            off += got;
            remaining -= static_cast<uint64_t>(got);
        }
        return true;
    }

    bool tar_write_member(struct archive *a, const std::string &member, const std::string &data)
    {
        ArchiveEntryPtr e(archive_entry_new());
        archive_entry_set_pathname(e.get(), member.c_str());
        archive_entry_set_size(e.get(), static_cast<la_int64_t>(data.size()));
        archive_entry_set_filetype(e.get(), AE_IFREG);
        archive_entry_set_perm(e.get(), kFileMode);
        archive_entry_xattr_add_entry(e.get(), kTapirMagicXattrName,
                                      kTapirMagicXattrValue,
                                      std::strlen(kTapirMagicXattrValue));
        if (archive_write_header(a, e.get()) != ARCHIVE_OK)
            return false;
        if (!data.empty() && archive_write_data(a, data.data(), data.size()) < 0)
            return false;
        return true;
    }

    bool tar_entry_has_tapir_magic(struct archive_entry *e)
    {
        archive_entry_xattr_reset(e);
        const char *xname;
        const void *xval;
        size_t xsz;
        while (archive_entry_xattr_next(e, &xname, &xval, &xsz) == ARCHIVE_OK)
        {
            if (std::strcmp(xname, kTapirMagicXattrName) == 0 &&
                xsz == std::strlen(kTapirMagicXattrValue) &&
                std::memcmp(xval, kTapirMagicXattrValue, xsz) == 0)
                return true;
        }
        return false;
    }

    static std::string normalize(const char *p)
    {
        std::string s = p ? p : "";
        while (s.rfind("./", 0) == 0)
            s.erase(0, 2); // strip leading "./"
        while (!s.empty() && s[0] == '/')
            s.erase(0, 1); // strip leading "/"
        return s;
    }

    // Drain the current member's remaining data blocks from `in`. When `out` is
    // non-null each block is also copied to it; every block is fed to `sha` and its
    // length added to `total` (callers needing only the copy can ignore both —
    // header-only entries have no data, so sha/total simply stay empty). Returns
    // true on a clean end-of-member, false on a read or write error.
    static bool drain_member(struct archive *in, struct archive *out,
                             security::Sha256 &sha, uint64_t &total)
    {
        const void *b;
        size_t n;
        la_int64_t off;
        int r;
        while ((r = archive_read_data_block(in, &b, &n, &off)) == ARCHIVE_OK)
        {
            if (out && archive_write_data(out, b, n) < 0)
                return false;
            sha.update(b, n);
            total += n;
        }
        return r == ARCHIVE_EOF;
    }

    bool tar_copy_members_with_blocks(
        struct archive *in, struct archive *out, int64_t bsize,
        const std::function<void(const std::string &, int64_t, int64_t,
                                 const std::string &, uint64_t, time_t, mode_t)> &cb)
    {
        struct archive_entry *e;
        int r;
        while ((r = next_header(in, &e)) == ARCHIVE_OK)
        {
            const std::string name = normalize(epath(e));
            const time_t entry_mtime = archive_entry_mtime(e);
            const mode_t entry_mode = archive_entry_perm(e);
            if (!write_named_header(out, e, name)) // normalise the on-tape name too
                return false;
            // Byte offset of this header in the write stream, captured immediately after
            // archive_write_header(). archive_write_header_position() is the tapir fork's
            // addition; without it (stock libarchive) block/offset stay -1.
            int64_t block = -1, offset = -1;
#ifdef HAVE_ARCHIVE_WRITE_HEADER_POSITION
            split_block_pos(archive_write_header_position(out), bsize, block, offset);
#else
            (void)bsize;
#endif
            const bool is_file = archive_entry_filetype(e) == AE_IFREG && archive_entry_hardlink(e) == nullptr;
            security::Sha256 sha;
            uint64_t total = 0;
            if (!drain_member(in, out, sha, total))
                return false;
            if (is_file)
                cb(name, block, offset, sha.hex(), total, entry_mtime, entry_mode);
        }
        return r == ARCHIVE_EOF;
    }

    bool tar_for_each_member_with_blocks(
        struct archive *a, int64_t bsize,
        const std::function<void(const std::string &, int64_t, int64_t, const std::string &,
                                 uint64_t, time_t, mode_t)> &cb,
        const std::function<void(const std::string &, int64_t, bool)> &on_header)
    {
        struct archive_entry *e;
        int r;
        while ((r = next_header(a, &e)) == ARCHIVE_OK)
        {
            if (archive_entry_filetype(e) != AE_IFREG)
            {
                archive_read_data_skip(a);
                continue;
            }
            // Byte offset of this member's header within the tape file, split into
            // the physical block it lands in and the offset inside that block.
            const la_int64_t pos = archive_read_header_position(a);
            int64_t block = -1, offset = -1;
            split_block_pos(pos, bsize, block, offset);

            const std::string name = normalize(epath(e));
            const time_t entry_mtime = archive_entry_mtime(e);
            const mode_t entry_mode = archive_entry_perm(e);
            const bool is_tapir_index = (name == "manifest.json") && tar_entry_has_tapir_magic(e);
            if (on_header)
                on_header(name, block, is_tapir_index);
            security::Sha256 sha;
            uint64_t total = 0;
            if (!drain_member(a, nullptr, sha, total))
                return false;
            cb(name, block, offset, sha.hex(), total, entry_mtime, entry_mode);
        }
        return r == ARCHIVE_EOF;
    }

    std::string tar_member_name(const std::string &path) { return normalize(path.c_str()); }

    bool tar_create_from_paths_with_blocks(
        const std::vector<std::string> &paths,
        struct archive *out, int64_t bsize,
        const std::function<void(const std::string &, int64_t, int64_t,
                                 const std::string &, uint64_t, time_t, mode_t)> &cb)
    {
        ArchiveReadPtr disk(archive_read_disk_new());
        if (!disk)
            return false;
        archive_read_disk_set_standard_lookup(disk.get());

        std::vector<std::byte> buf(kReadBlock);

        for (const auto &srcpath : paths)
        {
            ArchiveEntryPtr e(archive_entry_new());
            if (!e)
                return false;
            archive_entry_copy_sourcepath(e.get(), srcpath.c_str());
            // Set pathname before disk-entry fill so archive_entry_pathname()
            // is non-NULL; archive_read_disk_entry_from_file only fills stat
            // fields (size, mtime, mode etc.) and does not touch pathname.
            archive_entry_copy_pathname(e.get(), srcpath.c_str());
            if (archive_read_disk_entry_from_file(disk.get(), e.get(), -1, nullptr) != ARCHIVE_OK)
            {
                std::fprintf(stderr, "warning: %s: %s\n",
                             srcpath.c_str(), archive_error_string(disk.get()));
                continue;
            }

            const std::string name = normalize(archive_entry_pathname(e.get()));
            const time_t mtime = archive_entry_mtime(e.get());
            const mode_t mode  = archive_entry_perm(e.get());

            if (!write_named_header(out, e.get(), name))
                return false;

#ifdef HAVE_ARCHIVE_WRITE_HEADER_POSITION
            const la_int64_t pos = archive_write_header_position(out);
            int64_t block = -1, offset = -1;
            split_block_pos(pos, bsize, block, offset);
#else
            (void)bsize;
            int64_t block = -1, offset = -1;
#endif

            if (archive_entry_filetype(e.get()) != AE_IFREG ||
                archive_entry_hardlink(e.get()) != nullptr)
                continue;

            Fd fd(::open(srcpath.c_str(), O_RDONLY));
            if (!fd.valid())
            {
                std::fprintf(stderr, "warning: cannot open %s: %s\n",
                             srcpath.c_str(), std::strerror(errno));
                continue;
            }

            security::Sha256 sha;
            uint64_t total = 0;
            ssize_t n;
            while ((n = ::read(fd.get(),
                               static_cast<void *>(buf.data()), buf.size())) > 0)
            {
                if (archive_write_data(out, buf.data(), static_cast<size_t>(n)) < 0)
                    return false;
                sha.update(buf.data(), static_cast<size_t>(n));
                total += static_cast<uint64_t>(n);
            }
            if (n < 0)
                return false;

            cb(name, block, offset, sha.hex(), total, mtime, mode);
        }
        return true;
    }

} // namespace tapir
