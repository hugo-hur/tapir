// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

// test_find_index.cpp — how tapir finds a tape's newest index (tape.hpp):
// classify_tape_file_start on real archive bytes, and the backward walk
// search_manifest_backwards on made-up tapes.
//
// The case it is there for: an encrypted append that stops half way leaves a
// data file after the newest index. Judging the tape by its last tape file alone
// made it look like a tape without an index, and a plain append then started a
// fresh, unencrypted index on it. Always runs (no hardware).

#include "tape.hpp"
#include "tar_io.hpp"
#include "test_tape_common.hpp" // check(), gen(), make_src(), finish()

#include <archive.h>

#include <cstdio>
#include <fstream>
#include <functional>
#include <iterator>
#include <map>
#include <string>
#include <vector>

using namespace tapir;

// The bytes of a pax tar made by `w`, as a tape file would hold them.
static std::string tar_bytes(const std::function<bool(struct archive *)> &w)
{
    char tmpl[] = "/tmp/tapir-findidx-XXXXXX";
    const int fd = mkstemp(tmpl);
    if (fd >= 0)
        ::close(fd);
    struct archive *a = archive_write_new();
    archive_write_set_format_pax_restricted(a);
    archive_write_set_bytes_per_block(a, 512 * 20);
    const bool ok = archive_write_open_filename(a, tmpl) == ARCHIVE_OK && w(a);
    archive_write_close(a);
    archive_write_free(a);
    std::ifstream in(tmpl, std::ios::binary);
    std::string bytes((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    ::unlink(tmpl);
    return ok ? bytes : std::string();
}

// A made-up tape: the kind of each tape file, and the index text of the manifests.
struct FakeTape
{
    std::vector<TapeFileKind> files;
    std::vector<int> probed;
    ManifestSearch search()
    {
        probed.clear();
        return search_manifest_backwards(static_cast<int>(files.size()), [this](int f, std::string &m) {
            probed.push_back(f);
            if (files[static_cast<std::size_t>(f)] == TapeFileKind::Manifest)
                m = "index " + std::to_string(f);
            return files[static_cast<std::size_t>(f)];
        });
    }
};

int main()
{
    std::printf("=== test_find_index (no device) ===\n");
    using K = TapeFileKind;
    using R = ManifestSearch::Result;

    // ── what the start of a tape file is ─────────────────────────────────────────
    const std::vector<std::byte> body = gen(70000, 3);
    const std::string index = tar_bytes([](struct archive *a) {
        return tar_write_member(a, "manifest.json", "{\"format_version\":3}");
    });
    const std::string data = tar_bytes([&](struct archive *a) {
        Fd src = make_src(body);
        OutFile of{"photos/a.jpg", src.get(), body.size(), 0, 0};
        int64_t blk, off;
        return tar_write_file(a, of, 512 * 20, blk, off);
    });
    // A manifest.json written by any other tool: no tapir mark.
    const std::string legacy = tar_bytes([&](struct archive *a) {
        Fd src = make_src(body);
        OutFile of{"manifest.json", src.get(), 100, 0, 0};
        int64_t blk, off;
        return tar_write_file(a, of, 512 * 20, blk, off);
    });
    check(!index.empty() && !data.empty() && !legacy.empty(), "test archives built");

    check(classify_tape_file_start("") == K::Empty, "nothing before the filemark: empty");
    check(classify_tape_file_start(index) == K::Manifest, "a tapir index");
    check(classify_tape_file_start(index.substr(0, 512 * 20)) == K::Manifest, "an index from its first block alone");
    check(classify_tape_file_start(data) == K::OtherData, "a data archive");
    check(classify_tape_file_start(data.substr(0, 65536)) == K::OtherData, "a data archive from its first 64 KiB");
    check(classify_tape_file_start(legacy) == K::LegacyManifest, "manifest.json without the tapir mark");
    // An encrypted tape's data file: the header line, then frames that are no archive.
    std::string session = std::string(kEncryptedDataMagic) + "1234\n{\"format\":\"tapir-session-v2\"}";
    session.resize(512 * 20, '\0');
    check(classify_tape_file_start(session) == K::EncryptedData, "an encrypted tape's data file");
    check(classify_tape_file_start("tapir-session-v2\n") == K::Unreadable, "the magic needs its space");
    check(classify_tape_file_start(std::string(512 * 20, '\x5a')) == K::Unreadable, "bytes that are no archive");
    check(classify_tape_file_start(std::string(512 * 20, '\0')) != K::Manifest, "zeros are not an index");
    check(classify_tape_file_start(index.substr(0, 300)) == K::Unreadable, "a cut-off first header");

    // ── the walk back ────────────────────────────────────────────────────────────
    {
        FakeTape t{{K::Manifest, K::OtherData, K::Manifest}, {}};
        const ManifestSearch s = t.search();
        check(s.result == R::Found && s.tape_file == 2 && s.manifest == "index 2", "the last file is the index");
        check(s.passed_over.empty() && t.probed == std::vector<int>{2}, "nothing else read");
    }
    {
        // The case of the finding: an encrypted append stopped after its data file.
        FakeTape t{{K::Manifest, K::EncryptedData, K::Manifest, K::EncryptedData}, {}};
        const ManifestSearch s = t.search();
        check(s.result == R::Found && s.tape_file == 2, "an unfinished encrypted data file is stepped over");
        check(s.passed_over == std::vector<int>{3} && s.encrypted_data_seen, "and reported");
    }
    {
        FakeTape t{{K::Manifest, K::OtherData, K::Manifest, K::OtherData, K::Empty}, {}};
        const ManifestSearch s = t.search();
        check(s.result == R::Found && s.tape_file == 2, "a plain data file and an empty file are stepped over");
        check((s.passed_over == std::vector<int>{4, 3}) && !s.encrypted_data_seen, "newest first");
    }
    {
        // A cut-off index at the end: never stepped over, never taken for no index.
        FakeTape t{{K::Manifest, K::EncryptedData, K::Manifest, K::EncryptedData, K::Unreadable}, {}};
        const ManifestSearch s = t.search();
        check(s.result == R::Blocked && s.tape_file == 4 && s.blocking_kind == K::Unreadable,
              "an unreadable file stops the search");
        check(t.probed == std::vector<int>{4}, "at once");
    }
    {
        FakeTape t{{K::Manifest, K::OtherData, K::Unreadable, K::OtherData}, {}};
        const ManifestSearch s = t.search();
        check(s.result == R::Blocked && s.tape_file == 2, "also when it is not the last file");
        check(s.passed_over == std::vector<int>{3}, "with what was stepped over before it");
    }
    {
        FakeTape t{{K::OtherData, K::LegacyManifest, K::OtherData}, {}};
        const ManifestSearch s = t.search();
        check(s.result == R::Blocked && s.blocking_kind == K::LegacyManifest, "an old-format index stops it");
    }
    {
        FakeTape t{{K::OtherData, K::OtherData, K::Empty}, {}};
        const ManifestSearch s = t.search();
        check(s.result == R::NoIndex && !s.encrypted_data_seen, "data only: no index anywhere");
        check((t.probed == std::vector<int>{2, 1, 0}), "every file was looked at");
    }
    {
        // Encrypted data with no index at all: callers must refuse a plain index.
        FakeTape t{{K::EncryptedData, K::OtherData}, {}};
        const ManifestSearch s = t.search();
        check(s.result == R::NoIndex && s.encrypted_data_seen, "encrypted data without an index is reported");
    }
    {
        FakeTape t{{}, {}};
        const ManifestSearch s = t.search();
        check(s.result == R::NoIndex && s.tape_files == 0 && t.probed.empty(), "an empty tape");
    }
    {
        // Index at tape file 0, everything after it unfinished.
        FakeTape t{{K::Manifest, K::EncryptedData, K::Empty, K::EncryptedData}, {}};
        const ManifestSearch s = t.search();
        check(s.result == R::Found && s.tape_file == 0 && s.passed_over.size() == 3, "back to tape file 0");
    }

    return finish();
}
