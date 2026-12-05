// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

// test_tar_io.cpp — DEVICE-FREE unit tests for tar_io helpers that previously had
// only hardware coverage (phase 4 of the tape suite). Builds small tars in temp
// files and exercises:
//   - the tapir PAX magic round-trip (tar_write_member adds it, tar_entry_has_
//     tapir_magic detects it) — the basis of index detection;
//   - is_tapir_index = (member is "manifest.json" AND carries the magic), incl.
//     the negative: a magic-less manifest.json is NOT a tapir index;
//   - tar_read_member content round-trip;
//   - member-name normalisation (leading "./" and "/" stripped on read);
//   - non-ASCII names written and read under the C locale and a UTF-8 one (the
//     pax writer used to crash under C), and names that are not UTF-8 refused.
//
// Always runs (no TAPIR_TEST_DEVICE needed). Run via: make check

#include "test_tape_common.hpp"   // check(), gen(), make_src(), Fd, finish()

#include <archive_entry.h>

#include <clocale>
#include <cstring>
#include <functional>
#include <string_view>
#include <sys/stat.h>

// Fresh temp path (the file is created empty; the archive writer overwrites it).
static std::string mktemp_path()
{
    char tmpl[] = "/tmp/tapir-tario-XXXXXX";
    int fd = mkstemp(tmpl);
    if (fd >= 0) ::close(fd);
    return std::string(tmpl);
}

// Build a pax tar at `path` via a writer callback; returns true on success.
static bool build(const std::string &path, const std::function<bool(struct archive *)> &w)
{
    struct archive *a = archive_write_new();
    archive_write_set_format_pax_restricted(a);
    bool ok = (archive_write_open_filename(a, path.c_str()) == ARCHIVE_OK) && w(a);
    archive_write_close(a);
    archive_write_free(a);
    return ok;
}

static struct archive *open_read_file(const std::string &path)
{
    struct archive *a = archive_read_new();
    archive_read_support_filter_all(a);
    archive_read_support_format_all(a);
    if (archive_read_open_filename(a, path.c_str(), 65536) != ARCHIVE_OK) { archive_read_free(a); return nullptr; }
    return a;
}

static std::vector<std::string> names_in(const std::string &path)
{
    std::vector<std::string> names;
    struct archive *a = open_read_file(path);
    if (!a)
        return names;
    tar_for_each_member_with_blocks(
        a, 512,
        [&](const std::string &n, int64_t, int64_t, const std::string &, uint64_t, time_t, mode_t) {
            names.push_back(n);
        },
        {});
    archive_read_free(a);
    return names;
}

// Under `locale`, write the names with each of the three tar writers and return
// the three archives. The names must come back the same under any locale.
static std::vector<std::string> write_names(const char *locale, const std::vector<std::string> &names,
                                            const std::string &dir)
{
    std::setlocale(LC_ALL, locale);
    std::vector<std::string> out;
    // tar_write_file (tapir's writer)
    const std::string a = mktemp_path();
    {
        std::vector<Fd> srcs;
        const bool ok = build(a, [&](struct archive *ar) {
            for (const std::string &n : names)
            {
                srcs.push_back(make_src(gen(5, 9)));
                int64_t b, o;
                if (!tar_write_file(ar, OutFile{n, srcs.back().get(), 5, 0, 0}, 512, b, o))
                    return false;
            }
            return true;
        });
        check(ok, (std::string("tar_write_file, non-ASCII names, locale ") + locale).c_str());
    }
    out.push_back(a);
    // tar_copy_members_with_blocks (append from a tar)
    const std::string b = mktemp_path();
    {
        struct archive *in = open_read_file(a);
        const bool ok = in && build(b, [&](struct archive *ar) {
            return tar_copy_members_with_blocks(in, ar, 512, [](auto &&...) {});
        });
        if (in)
            archive_read_free(in);
        check(ok, (std::string("tar_copy_members_with_blocks, non-ASCII names, locale ") + locale).c_str());
    }
    out.push_back(b);
    // tar_create_from_paths_with_blocks (append from files)
    const std::string c = mktemp_path();
    {
        std::vector<std::string> paths;
        for (const std::string &n : names)
            paths.push_back(dir + "/" + n);
        const bool ok = build(c, [&](struct archive *ar) {
            return tar_create_from_paths_with_blocks(paths, ar, 512, [](auto &&...) {});
        });
        check(ok, (std::string("tar_create_from_paths_with_blocks, non-ASCII names, locale ") + locale).c_str());
    }
    out.push_back(c);
    return out;
}

int main()
{
    std::printf("=== test_tar_io (no device) ===\n");
    const std::vector<std::byte> body = gen(1234, 7);

    // Archive A: manifest.json written via tar_write_member (gets the magic xattr)
    // + a plain data member written via tar_write_file (no magic).
    const std::string pathA = mktemp_path();
    {
        Fd src = make_src(body);
        bool ok = build(pathA, [&](struct archive *a) {
            if (!tar_write_member(a, "manifest.json", "{\"tapir\":1}")) return false;
            OutFile of{"data.bin", src.get(), body.size(), 0, 0};
            int64_t blk, off;
            return tar_write_file(a, of, 512, blk, off);
        });
        check(ok, "build archive A (magic manifest + plain data)");
    }

    // (1) tar_entry_has_tapir_magic on each raw header.
    {
        struct archive *a = open_read_file(pathA);
        check(a != nullptr, "open archive A");
        struct archive_entry *e;
        int seen = 0;
        bool man_magic = false, data_magic = true;
        while (a && archive_read_next_header(a, &e) == ARCHIVE_OK) {
            const char *p = archive_entry_pathname(e);
            const std::string n = p ? p : "";
            if (n == "manifest.json") { man_magic = tar_entry_has_tapir_magic(e); ++seen; }
            else if (n == "data.bin") { data_magic = tar_entry_has_tapir_magic(e); ++seen; }
            archive_read_data_skip(a);
        }
        if (a) archive_read_free(a);
        check(seen == 2, "saw both members of A");
        check(man_magic, "manifest.json carries the tapir magic xattr");
        check(!data_magic, "data.bin has no tapir magic");
    }

    // (2) is_tapir_index via tar_for_each_member_with_blocks (name AND magic).
    {
        struct archive *a = open_read_file(pathA);
        bool man_idx = false, data_idx = true;
        tar_for_each_member_with_blocks(
            a, 512,
            [&](const std::string &, int64_t, int64_t, const std::string &, uint64_t, time_t, mode_t) {},
            [&](const std::string &name, int64_t, bool is_idx) {
                if (name == "manifest.json") man_idx = is_idx;
                else if (name == "data.bin") data_idx = is_idx;
            });
        if (a) archive_read_free(a);
        check(man_idx, "for_each: manifest.json flagged is_tapir_index");
        check(!data_idx, "for_each: data.bin not flagged is_tapir_index");
    }

    // (3) a manifest.json WITHOUT magic must NOT be treated as a tapir index.
    {
        const std::string pathB = mktemp_path();
        Fd src = make_src(body);
        bool ok = build(pathB, [&](struct archive *a) {
            OutFile of{"manifest.json", src.get(), body.size(), 0, 0};
            int64_t blk, off;
            return tar_write_file(a, of, 512, blk, off); // plain write, no magic
        });
        check(ok, "build archive B (magic-less manifest.json)");
        struct archive *a = open_read_file(pathB);
        bool idx = true;
        tar_for_each_member_with_blocks(
            a, 512,
            [&](const std::string &, int64_t, int64_t, const std::string &, uint64_t, time_t, mode_t) {},
            [&](const std::string &name, int64_t, bool is_idx) { if (name == "manifest.json") idx = is_idx; });
        if (a) archive_read_free(a);
        check(!idx, "magic-less manifest.json is NOT a tapir index");
        ::unlink(pathB.c_str());
    }

    // (4) tar_read_member round-trips the member's bytes.
    {
        const std::string pathC = mktemp_path();
        const std::string payload = "hello tapir manifest payload \x01\x02\x03 end";
        check(build(pathC, [&](struct archive *a) { return tar_write_member(a, "manifest.json", payload); }),
              "build archive C");
        struct archive *a = open_read_file(pathC);
        std::string out;
        bool got = a && tar_read_member(a, "manifest.json", out);
        if (a) archive_read_free(a);
        check(got && out == payload, "tar_read_member round-trips content");
        ::unlink(pathC.c_str());
    }

    // (5) name normalisation: reported names have no leading "./" or "/".
    {
        const std::string pathD = mktemp_path();
        Fd s1 = make_src(gen(10, 1)), s2 = make_src(gen(10, 2)),
           s3 = make_src(gen(10, 3)), s4 = make_src(gen(10, 4));
        bool ok = build(pathD, [&](struct archive *a) {
            int64_t b, o;
            return tar_write_file(a, OutFile{"./foo",   s1.get(), 10, 0, 0}, 512, b, o)
                && tar_write_file(a, OutFile{"/qux",    s2.get(), 10, 0, 0}, 512, b, o)
                && tar_write_file(a, OutFile{"sub/bar", s3.get(), 10, 0, 0}, 512, b, o)
                && tar_write_file(a, OutFile{"baz",     s4.get(), 10, 0, 0}, 512, b, o);
        });
        check(ok, "build archive D (prefixed names)");
        struct archive *a = open_read_file(pathD);
        std::vector<std::string> names;
        tar_for_each_member_with_blocks(
            a, 512,
            [&](const std::string &n, int64_t, int64_t, const std::string &, uint64_t, time_t, mode_t) {
                names.push_back(n);
            },
            {});
        if (a) archive_read_free(a);
        bool has_foo = false, has_qux = false, has_bar = false, has_baz = false, dirty = false;
        for (const auto &n : names) {
            if (n == "foo") has_foo = true;
            if (n == "qux") has_qux = true;
            if (n == "sub/bar") has_bar = true;
            if (n == "baz") has_baz = true;
            if (n.rfind("./", 0) == 0 || (!n.empty() && n[0] == '/')) dirty = true;
        }
        check(has_foo, "normalize: './foo' -> 'foo'");
        check(has_qux, "normalize: '/qux' -> 'qux'");
        check(has_bar, "normalize: internal slash 'sub/bar' kept");
        check(has_baz, "normalize: 'baz' unchanged");
        check(!dirty, "no reported name retains a leading './' or '/'");
        ::unlink(pathD.c_str());
    }

    // (6) non-ASCII names, under the C locale (as under cron, systemd or env -i)
    //     and a UTF-8 one. The pax writer crashed under C when the name was set
    //     as UTF-8 only; the names must come back byte for byte under either.
    {
        char dtmpl[] = "/tmp/tapir-tario-dir-XXXXXX";
        const std::string dir = ::mkdtemp(dtmpl) ? dtmpl : "/tmp";
        ::mkdir((dir + "/d\xc3\xbcr").c_str(), 0700);
        const std::vector<std::string> names = {
            "space name \xc3\xa4.txt", "d\xc3\xbcr/\xe2\x82\xac \xf0\x9f\x93\xbc.bin",
            "d\xc3\xbcr/" + std::string(60, 'n') + "\xc3\xb6" + std::string(60, 'n') + ".txt"};
        for (const std::string &n : names)
        {
            Fd f(::open((dir + "/" + n).c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600));
            check(f.get() >= 0 && ::write(f.get(), "abcde", 5) == 5, "make a file with a non-ASCII name");
        }
        std::vector<std::string> on_disk; // what tar_create_from_paths_with_blocks names them
        for (const std::string &n : names)
            on_disk.push_back(dir.substr(1) + "/" + n);

        for (const char *writer_locale : {"C", "C.UTF-8"})
        {
            const std::vector<std::string> tars = write_names(writer_locale, names, dir);
            for (const char *reader_locale : {"C", "C.UTF-8"})
            {
                std::setlocale(LC_ALL, reader_locale);
                const std::string where = std::string(" (written under ") + writer_locale + ", read under " +
                                          reader_locale + ")";
                check(names_in(tars[0]) == names, ("tar_write_file names read back" + where).c_str());
                check(names_in(tars[1]) == names, ("tar_copy_members_with_blocks names read back" + where).c_str());
                check(names_in(tars[2]) == on_disk,
                      ("tar_create_from_paths_with_blocks names read back" + where).c_str());
            }
            for (const std::string &t : tars)
                ::unlink(t.c_str());
        }

        // A name that is not UTF-8 is refused (indexes and file lists are JSON),
        // under either locale, and nothing crashes.
        for (const char *locale : {"C", "C.UTF-8"})
        {
            std::setlocale(LC_ALL, locale);
            const std::string t = mktemp_path();
            Fd src = make_src(gen(5, 3));
            const bool ok = build(t, [&](struct archive *ar) {
                int64_t b, o;
                return tar_write_file(ar, OutFile{"latin1 \xe4.txt", src.get(), 5, 0, 0}, 512, b, o);
            });
            check(!ok, (std::string("a name that is not UTF-8 is refused, locale ") + locale).c_str());
            ::unlink(t.c_str());
        }
        std::setlocale(LC_ALL, "C");

        check(is_utf8("") && is_utf8("plain") && is_utf8("\xc3\xa4\xe2\x82\xac\xf0\x9f\x93\xbc"),
              "is_utf8 accepts ASCII and 2-, 3-, 4-byte sequences");
        check(!is_utf8("\xe4") && !is_utf8("\xc3") && !is_utf8("\xe2\x82") && !is_utf8("\xc0\xaf") &&
                  !is_utf8("\xed\xa0\x80") && !is_utf8("\xf4\x90\x80\x80") && !is_utf8("\xff"),
              "is_utf8 refuses Latin-1, cut, overlong, surrogate and too-large sequences");

        for (const std::string &n : names)
            ::unlink((dir + "/" + n).c_str());
        ::rmdir((dir + "/d\xc3\xbcr").c_str());
        ::rmdir(dir.c_str());
    }

    ::unlink(pathA.c_str());
    return finish();
}
