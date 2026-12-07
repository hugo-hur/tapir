// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

// test_encrypted_append.cpp — whole append runs on an encrypted "tape" that is a
// directory of ordinary files, one per tape file. Three runs as three separate
// writers would make them (a list of files, an existing tar, a replacement),
// each reading only what the run before left behind; then everything is read
// back the way a restore does it, with one opening card. Also the refusals: a
// name that exists, a foreign or finished tape, an exhausted card, a write
// error. No tape drive and no card reader needed.
// Run via: make check

#include "card.hpp"
#include "test_sim_card.hpp"
#include "crypto.hpp"
#include "encrypted_append.hpp"
#include "index.hpp"
#include "raii.hpp"
#include "session_entries.hpp"
#include "tape_format.hpp"
#include "tape_keys.hpp"
#include "tape_manifest.hpp"
#include "tape_stream.hpp"
#include "tar_io.hpp"

#include <archive.h>
#include <archive_entry.h>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using namespace tapir;
using namespace tapir::security;
using tapir::security::testing::SimIssuerCard;
using tapir::security::testing::CertifyIssuer;

static int g_pass = 0, g_fail = 0;

#define CHECK(expr)                                                              \
    do {                                                                         \
        if (expr) { ++g_pass; }                                                  \
        else { ++g_fail;                                                         \
               std::fprintf(stderr, "FAIL: %s  (%s:%d)\n",                      \
                            #expr, __FILE__, __LINE__); }                        \
    } while (0)

// The expression must throw an AppendError whose message contains `needle`.
#define CHECK_REFUSED(expr, needle)                                              \
    do {                                                                         \
        std::string what_;                                                       \
        bool refused_ = false;                                                   \
        try { (void)(expr); }                                                    \
        catch (const AppendError &e_) { refused_ = true; what_ = e_.what(); }    \
        catch (const std::exception &e_) { what_ = e_.what(); }                  \
        if (refused_ && what_.find(needle) != std::string::npos) { ++g_pass; }   \
        else { ++g_fail;                                                         \
               std::fprintf(stderr, "FAIL (expected refusal '%s', got '%s'): %s  (%s:%d)\n", \
                            needle, what_.c_str(), #expr, __FILE__, __LINE__); } \
    } while (0)

// ── helpers ───────────────────────────────────────────────────────────────────

static constexpr std::string_view kAdminPin = "admin-4711";
static constexpr std::string_view kClientPin = "client-0815";
static constexpr std::uint32_t kBlockFactor = 20; // 10 KiB tape blocks keep the test small

static std::string hex_of(std::span<const std::byte> bytes)
{
    static constexpr char digits[] = "0123456789abcdef";
    std::string out;
    for (const std::byte b : bytes)
    {
        out += digits[std::to_integer<unsigned>(b) >> 4];
        out += digits[std::to_integer<unsigned>(b) & 0xf];
    }
    return out;
}

static std::string sha256_hex(std::string_view content) { return hex_of(Sha256Of(AsBytes(content))); }

static std::string patterned(std::size_t n, unsigned seed)
{
    std::string s(n, '\0');
    for (std::size_t i = 0; i < n; ++i)
        s[i] = static_cast<char>('a' + (i * 7 + seed + (i >> 9)) % 26);
    return s;
}

static void write_file(const std::string &path, std::string_view content)
{
    std::filesystem::create_directories(std::filesystem::path(path).parent_path().empty()
                                            ? std::filesystem::path(".")
                                            : std::filesystem::path(path).parent_path());
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(content.data(), static_cast<std::streamsize>(content.size()));
}

static std::vector<std::byte> read_file(const std::string &path)
{
    std::ifstream in(path, std::ios::binary);
    const std::string s((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    const auto b = AsBytes(s);
    return std::vector<std::byte>(b.begin(), b.end());
}

// A tar file on disk with the given members, as someone might hand it to mktapir.
static void make_tar(const std::string &tar_path, const std::vector<std::pair<std::string, std::string>> &members)
{
    ArchiveWritePtr a(archive_write_new());
    archive_write_set_format_pax_restricted(a.get());
    archive_write_open_filename(a.get(), tar_path.c_str());
    for (const auto &[name, content] : members)
    {
        ArchiveEntryPtr e(archive_entry_new());
        archive_entry_set_pathname(e.get(), name.c_str());
        archive_entry_set_size(e.get(), static_cast<la_int64_t>(content.size()));
        archive_entry_set_filetype(e.get(), AE_IFREG);
        archive_entry_set_perm(e.get(), 0640);
        archive_entry_set_mtime(e.get(), 1700000000, 0);
        archive_write_header(a.get(), e.get());
        archive_write_data(a.get(), content.data(), content.size());
    }
    archive_write_close(a.get());
}

// name → content of every regular member of a tar held in memory.
static std::map<std::string, std::string> untar(std::span<const std::byte> tar)
{
    std::map<std::string, std::string> out;
    ArchiveReadPtr a(archive_read_new());
    archive_read_support_format_all(a.get());
    if (archive_read_open_memory(a.get(), tar.data(), tar.size()) != ARCHIVE_OK)
        return out;
    struct archive_entry *e = nullptr;
    while (archive_read_next_header(a.get(), &e) == ARCHIVE_OK)
    {
        if (archive_entry_filetype(e) != AE_IFREG)
            continue;
        std::string content(static_cast<std::size_t>(archive_entry_size(e)), '\0');
        if (!content.empty())
            archive_read_data(a.get(), content.data(), content.size());
        out[archive_entry_pathname(e)] = std::move(content);
    }
    return out;
}

// One run with a list of files: what `mktapir append <dev> -T list` will do.
static std::string run_with_files(const std::string &manifest_json, IssuerCard &card,
                                  const std::vector<std::string> &paths, const std::string &tape_file,
                                  std::uint32_t data_tape_file, std::int64_t now, bool check_names = true)
{
    EncryptedAppend run(manifest_json, card);
    if (check_names)
        run.CheckNames(paths);
    run.Begin(data_tape_file, kBlockFactor);
    Fd fd(::open(tape_file.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600));
    const bool ok = run.WriteDataFile(fd.get(), [&](struct archive *out) {
        return tar_create_from_paths_with_blocks(
            paths, out, run.stream_block_bytes(),
            [&](const std::string &name, int64_t block, int64_t offset, const std::string &sha, uint64_t size,
                time_t mtime, mode_t mode) { run.AddMember(name, block, offset, sha, size, mtime, mode); });
    });
    if (!ok)
        throw std::runtime_error("WriteDataFile failed");
    return run.Finish(data_tape_file + 1, now);
}

// What a restore learns from one data file and its group.
struct ReadBack
{
    bool ok = false;
    std::uint64_t header_blocks = 0;
    std::vector<std::byte> tar; // the decrypted tar stream, padding included
    std::optional<SessionEntries> entries;
};

static ReadBack read_back(const std::string &tape_file, const EncryptedManifest &manifest, std::size_t group_index,
                          const HybridSecretKey &tape_secret)
{
    ReadBack out;
    const SessionGroup &group = manifest.groups[group_index];
    const std::vector<std::byte> raw = read_file(tape_file);
    const std::size_t B = BlockBytes(group.statement.block_factor);
    if (raw.empty() || raw.size() % B != 0 || raw.size() / B != group.statement.block_count)
        return out;

    // The header blocks: self-describing, and they must belong to this tape and session.
    const auto length = HeaderLength(std::span(raw).first(B));
    if (!length)
        return out;
    out.header_blocks = (*length + B - 1) / B;
    const auto header = DecodeHeader(std::span(raw).first(out.header_blocks * B));
    if (!header || VerifyHeader(*header) != HeaderStatus::Ok)
        return out;
    if (GenesisHash(header->genesis) != GenesisHash(manifest.genesis) || header->session.C != group.C ||
        header->session.E != group.E || header->session.generation != group.statement.generation ||
        header->data_tape_file != group.statement.data_tape_file)
        return out;

    const SessionReadKeys keys =
        OpenSession(tape_secret, manifest.genesis.keys.tape_pub, manifest.genesis.uuid, SessionRecordOf(group));
    EncryptedFileReader reader(manifest.genesis.uuid, group.statement.generation, group.statement.block_factor,
                               out.header_blocks, keys.data_key.span());
    std::vector<std::byte> frame(reader.frame_bytes());
    for (std::size_t off = 0; off < raw.size(); off += B)
    {
        const auto step = reader.Feed(std::span(raw).subspan(off, B), frame);
        if (step == EncryptedFileReader::Step::Damaged || step == EncryptedFileReader::Step::AfterEnd)
            return out;
        if (step != EncryptedFileReader::Step::Header)
            out.tar.insert(out.tar.end(), frame.begin(), frame.end());
    }
    if (!reader.complete() || reader.Root() != group.statement.root)
        return out;

    const auto list = OpenEntries(keys.index_key.span(), manifest.genesis.uuid, group.statement.generation,
                                  group.entries_ct);
    if (!list)
        return out;
    out.entries = EntriesFromBytes(*list);
    out.ok = out.entries.has_value();
    return out;
}

// True if the tar header at the position the list records carries this member name.
static bool header_is_at(const ReadBack &rb, const ListedFile &file, std::size_t frame_bytes)
{
    if (file.file.tape_block < static_cast<std::int64_t>(rb.header_blocks) || file.file.tape_block_offset < 0)
        return false;
    const std::size_t at = (static_cast<std::size_t>(file.file.tape_block) - rb.header_blocks) * frame_bytes +
                           static_cast<std::size_t>(file.file.tape_block_offset);
    if (at + 512 > rb.tar.size())
        return false;
    const char *name = reinterpret_cast<const char *>(rb.tar.data() + at); // ustar: name is the first field
    return std::string(name, strnlen(name, 100)) == file.file.path;
}

// ── tests ─────────────────────────────────────────────────────────────────────

static void test_session_entries()
{
    std::puts("-- file list: ordered operations, replayed into a listing");
    SessionEntries s1;
    s1.ops.push_back(EntryOp{EntryOp::Kind::File, FileEntry{"a", 3, 100, 0644, "aa", 13, 0}, {}, {}});
    s1.ops.push_back(EntryOp{EntryOp::Kind::File, FileEntry{"d/b", 5, 200, 0, "", -1, -1}, {}, {}});
    s1.ops.push_back(EntryOp{EntryOp::Kind::File, FileEntry{"d/e/c", 7, 300, 0600, "cc", 14, 512}, {}, {}});
    const auto bytes = EntriesToBytes(s1);
    CHECK(EntriesFromBytes(bytes) == std::optional(s1));

    SessionEntries s2;
    s2.ops.push_back(EntryOp{EntryOp::Kind::Rename, {}, "d", "moved"});
    s2.ops.push_back(EntryOp{EntryOp::Kind::Delete, {}, "a", {}});
    s2.ops.push_back(EntryOp{EntryOp::Kind::File, FileEntry{"a", 9, 400, 0644, "a2", 20, 0}, {}, {}});
    s2.ops.push_back(EntryOp{EntryOp::Kind::Delete, {}, "moved/e", {}}); // a directory: everything under it
    CHECK(EntriesFromBytes(EntriesToBytes(s2)) == std::optional(s2));

    Statement st1, st2;
    st1.generation = 1;
    st1.data_tape_file = 1;
    st1.block_factor = 20;
    st2.generation = 2;
    st2.data_tape_file = 3;
    st2.block_factor = 256;

    Listing listing;
    ApplyEntries(listing, s1, st1);
    CHECK(listing.size() == 3 && listing.at("d/b").data_tape_file == 1 && listing.at("a").file.sha256 == "aa");
    ApplyEntries(listing, s2, st2);
    CHECK(listing.size() == 2);
    CHECK(listing.contains("a") && listing.at("a").file.size == 9 && listing.at("a").generation == 2 &&
          listing.at("a").block_factor == 256);
    // The renamed file keeps where it is on tape, and remembers the name its tar header has.
    CHECK(listing.contains("moved/b") && listing.at("moved/b").data_tape_file == 1 &&
          listing.at("moved/b").tape_member == "d/b" && listing.at("moved/b").file.path == "moved/b");
    CHECK(!listing.contains("d/b") && !listing.contains("moved/e/c"));
    // "d" must not catch "dx": a path is under a directory only at a component boundary.
    Listing other;
    SessionEntries s3;
    s3.ops.push_back(EntryOp{EntryOp::Kind::File, FileEntry{"dx", 1, 1, 0, "", -1, -1}, {}, {}});
    s3.ops.push_back(EntryOp{EntryOp::Kind::Delete, {}, "d", {}});
    ApplyEntries(other, s3, st1);
    CHECK(other.contains("dx"));

    // The listing is keyed by name form (NFC): a later file under another spelling of the
    // same name replaces the earlier one, and keeps the bytes it was written under.
    const std::string nfc = "caf\xc3\xa9", nfd = "cafe\xcc\x81";
    Listing spelled;
    SessionEntries t1, t2, t3;
    t1.ops.push_back(EntryOp{EntryOp::Kind::File, FileEntry{nfd, 1, 1, 0, "", -1, -1}, {}, {}});
    t1.ops.push_back(EntryOp{EntryOp::Kind::File, FileEntry{nfd + "/x", 2, 1, 0, "", -1, -1}, {}, {}});
    ApplyEntries(spelled, t1, st1);
    CHECK(spelled.size() == 2 && spelled.contains(nfc) && spelled.at(nfc).file.path == nfd);
    t2.ops.push_back(EntryOp{EntryOp::Kind::File, FileEntry{nfc, 3, 1, 0, "", -1, -1}, {}, {}});
    ApplyEntries(spelled, t2, st2);
    CHECK(spelled.size() == 2 && spelled.at(nfc).file.path == nfc && spelled.at(nfc).file.size == 3 &&
          spelled.at(nfc).generation == 2);
    // Delete and rename match by name form too; a rename keeps the rest of each path as written.
    t3.ops.push_back(EntryOp{EntryOp::Kind::Rename, {}, nfc, "renamed"});
    t3.ops.push_back(EntryOp{EntryOp::Kind::Rename, {}, "renamed", "caf\xc3\xa9s"});
    ApplyEntries(spelled, t3, st2);
    CHECK(spelled.size() == 2 && spelled.contains("caf\xc3\xa9s") && spelled.contains("caf\xc3\xa9s/x"));
    CHECK(spelled.at("caf\xc3\xa9s/x").file.path == "caf\xc3\xa9s/x" && spelled.at("caf\xc3\xa9s/x").tape_member == nfd + "/x");
    SessionEntries t4;
    t4.ops.push_back(EntryOp{EntryOp::Kind::Rename, {}, "cafe\xcc\x81s", "caf\xc3\xa9s"}); // a respelling only
    t4.ops.push_back(EntryOp{EntryOp::Kind::Delete, {}, "cafe\xcc\x81s/x"});
    ApplyEntries(spelled, t4, st2);
    CHECK(spelled.size() == 1 && spelled.contains("caf\xc3\xa9s") && spelled.at("caf\xc3\xa9s").file.path == "caf\xc3\xa9s");

    const auto text = [](std::string_view s) {
        const auto b = AsBytes(s);
        return std::vector<std::byte>(b.begin(), b.end());
    };
    CHECK(!EntriesFromBytes(text("garbage")));
    CHECK(!EntriesFromBytes(text(R"({"version":2,"ops":[]})")));
    CHECK(!EntriesFromBytes(text(R"({"version":1,"ops":[{"op":"chmod","path":"a"}]})"))); // unknown operation
    CHECK(!EntriesFromBytes(text(R"({"version":1,"ops":[{"op":"delete","path":"/a"}]})")));
    CHECK(!EntriesFromBytes(text(R"({"version":1,"ops":[{"op":"delete","path":"a/../b"}]})")));
    // A NUL would end the name where the C library sees it ("..\0x" opens ".."); other control characters are refused too.
    CHECK(!EntriesFromBytes(text(R"({"version":1,"ops":[{"op":"rename","path":"a","to":"..\u0000x/b"}]})")));
    CHECK(!EntriesFromBytes(text(R"({"version":1,"ops":[{"op":"rename","path":"a\u0000","to":"b"}]})")));
    CHECK(!EntriesFromBytes(text(R"({"version":1,"ops":[{"op":"delete","path":"a\nb"}]})")));
    CHECK(!EntriesFromBytes(text(R"({"version":1,"ops":[{"op":"file","path":"a\u007f","size":1,"mtime":0}]})")));
    CHECK(EntriesFromBytes(text(R"({"version":1,"ops":[{"op":"delete","path":"\u00e4 b"}]})"))); // UTF-8 and spaces are fine
    CHECK(!UsablePath(std::string("..\0x", 4)) && !UsablePath("a\tb") && UsablePath("a b/c"));
    CHECK(!EntriesFromBytes(text(R"({"version":1,"ops":[{"op":"file","path":"a","size":-1,"mtime":0}]})")));
    CHECK(EntriesFromBytes(text(R"({"version":1,"ops":[]})")) == std::optional(SessionEntries{}));
}

static void test_runs()
{
    // The client's cards and the provider's issuer card.
    std::vector<SoftOpeningCard> cards;
    cards.reserve(2);
    cards.emplace_back(kClientPin, 8);
    cards.emplace_back(kClientPin, 8);
    const std::vector<OpeningKey> key_list{cards[0].PublicKey(), cards[1].PublicKey()};
    SimIssuerCard issuer(kAdminPin, 32);
    issuer.Login(kAdminPin);
    issuer.GenerateKeys();
    issuer.LoadKeyList(key_list);
    CertifyIssuer(issuer, kAdminPin);
    issuer.Logout();

    // Tape start: the manifest with no sessions is "tape file 0".
    const std::string json0 = StartEncryptedTape(issuer);
    {
        const auto start = ManifestFromJson(json0);
        CHECK(start && start->groups.empty() && VerifyManifest(*start).status == ManifestStatus::Ok);
        CHECK(start && start->genesis.keys.wraps.size() == 2 && issuer.Ledger().size() == 1);
    }
    const std::size_t B = BlockBytes(kBlockFactor), P = FramePlainBytes(kBlockFactor);

    // ·· run 1: a list of files ··
    std::puts("-- run 1: a list of files");
    const std::string alpha = "alpha, the first file\n";
    const std::string beta = patterned(2 * P + 3000, 1); // spans three frames
    const std::string gamma;                             // an empty file
    write_file("alpha.txt", alpha);
    write_file("dir/beta.bin", beta);
    write_file("dir/sub/gamma", gamma);
    const std::vector<std::string> paths1{"alpha.txt", "dir/beta.bin", "./dir/sub/gamma"};

    const std::uint32_t supply_before = issuer.Remaining();
    const std::string json1 = run_with_files(json0, issuer, paths1, "tapefile.1", 1, 1796212800);
    CHECK(issuer.Remaining() == supply_before - 2); // one run costs two card signatures: start and statement

    const auto m1 = ManifestFromJson(json1);
    CHECK(m1 && VerifyManifest(*m1).status == ManifestStatus::Ok);
    if (!m1)
        return;
    CHECK(m1->groups.size() == 1 && m1->groups[0].statement.generation == 1);
    CHECK(m1->groups[0].statement.data_tape_file == 1 && m1->groups[0].manifest_tape_file == 2);
    CHECK(m1->groups[0].statement.claimed_time == 1796212800);
    CHECK(m1->groups[0].name_tags.size() == 5 && m1->groups[0].deleted_tags.empty()); // 3 files + dir + dir/sub
    CHECK(std::filesystem::file_size("tapefile.1") == m1->groups[0].statement.block_count * B);
    // The plain Index reader refuses the result by name.
    {
        Index index;
        bool unsupported = false;
        try { index.load(json1); }
        catch (const UnsupportedManifest &) { unsupported = true; }
        CHECK(unsupported);
    }

    // ·· what a later run refuses, before it spends a signature ··
    std::puts("-- names that are already on the tape are refused before a signature is spent");
    {
        EncryptedAppend run(json1, issuer);
        const std::uint32_t before = issuer.Remaining();
        CHECK_REFUSED(run.CheckNames({"alpha.txt"}), "already exists");
        CHECK_REFUSED(run.CheckNames({"/alpha.txt"}), "already exists");   // the same member name
        CHECK_REFUSED(run.CheckNames({"new", "dir/sub/gamma"}), "already exists");
        CHECK_REFUSED(run.CheckNames({"dir"}), "is a directory");
        CHECK_REFUSED(run.CheckNames({"dir/sub"}), "is a directory");
        CHECK_REFUSED(run.CheckNames({"alpha.txt/inside"}), "is a file on the tape");
        CHECK_REFUSED(run.CheckNames({"new", "./new"}), "more than once");
        // One text written two ways is one name (NFC), in a list as on the tape.
        CHECK_REFUSED(run.CheckNames({"caf\xc3\xa9", "cafe\xcc\x81"}), "same name, written two ways");
        CHECK_REFUSED(run.CheckNames({"dir/sub/\xe2\x84\xaa", "dir/sub/K"}), "same name, written two ways");
        CHECK_REFUSED(run.CheckNames({"cafe\xcc\x81", "caf\xc3\xa9/x"}), "both as a file and as a directory");
        CHECK_REFUSED(run.CheckNames({"new", "new/inside"}), "both as a file and as a directory");
        CHECK_REFUSED(run.CheckNames({"./"}), "not a usable file name");
        run.CheckNames({"new", "dir/new", "dir/sub/deeper/new", "alpha.txt2", "dirx"}); // all fine
        CHECK(issuer.Remaining() == before);
        CHECK(run.sessions_on_tape() == 1);
    }

    // ·· run 2: an existing tar ··
    std::puts("-- run 2: an existing tar file");
    const std::string delta = patterned(P - 100, 2);
    const std::string epsilon = "epsilon\n";
    make_tar("input.tar", {{"./delta.dat", delta}, {"dir/epsilon", epsilon}});
    std::string json2;
    {
        EncryptedAppend run(json1, issuer);
        run.CheckNames({"delta.dat", "dir/epsilon"});
        run.Begin(3, kBlockFactor);
        CHECK(run.generation() == 2);
        ArchiveReadPtr in(archive_read_new());
        archive_read_support_filter_all(in.get());
        archive_read_support_format_all(in.get());
        CHECK(archive_read_open_filename(in.get(), "input.tar", 1 << 16) == ARCHIVE_OK);
        Fd fd(::open("tapefile.3", O_WRONLY | O_CREAT | O_TRUNC, 0600));
        CHECK(run.WriteDataFile(fd.get(), [&](struct archive *out) {
            return tar_copy_members_with_blocks(
                in.get(), out, run.stream_block_bytes(),
                [&](const std::string &name, int64_t block, int64_t offset, const std::string &sha, uint64_t size,
                    time_t mtime, mode_t mode) { run.AddMember(name, block, offset, sha, size, mtime, mode); });
        }));
        CHECK(run.members() == 2);
        json2 = run.Finish(4, 1796299200);
        CHECK(run.sessions_on_tape() == 2);
    }
    const auto m2 = ManifestFromJson(json2);
    CHECK(m2 && VerifyManifest(*m2).status == ManifestStatus::Ok && m2->groups.size() == 2);
    if (!m2)
        return;
    // The first session went through untouched; "dir" existed already, so only two new tags.
    CHECK(m2->groups[0].entries_ct == m1->groups[0].entries_ct && m2->groups[0].statement == m1->groups[0].statement);
    CHECK(m2->groups[1].name_tags.size() == 2 && LiveTags(*m2).size() == 7);

    // ·· run 3: no name check, so an existing name is replaced ··
    std::puts("-- run 3: without the name check, the new file replaces the old one");
    const std::string alpha2 = "alpha, rewritten and longer than before\n";
    write_file("alpha.txt", alpha2);
    const std::string json3 =
        run_with_files(json2, issuer, {"alpha.txt"}, "tapefile.5", 5, 1796385600, /*check_names=*/false);
    const auto m3 = ManifestFromJson(json3);
    CHECK(m3 && VerifyManifest(*m3).status == ManifestStatus::Ok && m3->groups.size() == 3);
    if (!m3)
        return;
    CHECK(m3->groups[2].name_tags.size() == 1 && m3->groups[2].deleted_tags == m3->groups[2].name_tags);
    CHECK(LiveTags(*m3) == LiveTags(*m2)); // the same names exist as before

    // ·· restore: one opening card, then everything in software ··
    std::puts("-- restore: every data file decrypts to its tar stream, positions and hashes fit");
    cards[1].Login(kClientPin);
    UnwrapResult opened = UnwrapTapeKey(cards[1], m3->genesis.keys);
    cards[1].Logout();
    CHECK(opened.status == UnwrapStatus::Ok);
    if (!opened.tape_secret)
        return;

    const ReadBack rb1 = read_back("tapefile.1", *m3, 0, *opened.tape_secret);
    const ReadBack rb2 = read_back("tapefile.3", *m3, 1, *opened.tape_secret);
    const ReadBack rb3 = read_back("tapefile.5", *m3, 2, *opened.tape_secret);
    CHECK(rb1.ok && rb2.ok && rb3.ok);
    if (!rb1.ok || !rb2.ok || !rb3.ok)
        return;
    std::printf("   data file 1: %llu blocks, %llu of them header\n",
                static_cast<unsigned long long>(m3->groups[0].statement.block_count),
                static_cast<unsigned long long>(rb1.header_blocks));

    // The tar streams hold exactly what went in.
    {
        const auto files1 = untar(rb1.tar);
        CHECK(files1.size() == 3 && files1.at("alpha.txt") == alpha && files1.at("dir/beta.bin") == beta &&
              files1.at("dir/sub/gamma").empty());
        const auto files2 = untar(rb2.tar);
        CHECK(files2.size() == 2 && files2.at("delta.dat") == delta && files2.at("dir/epsilon") == epsilon);
        const auto files3 = untar(rb3.tar);
        CHECK(files3.size() == 1 && files3.at("alpha.txt") == alpha2);
    }

    // Replaying the three file lists gives the archive as it is now.
    Listing listing;
    ApplyEntries(listing, *rb1.entries, m3->groups[0].statement);
    ApplyEntries(listing, *rb2.entries, m3->groups[1].statement);
    {
        Listing after_two = listing;
        CHECK(after_two.size() == 5 && after_two.at("alpha.txt").generation == 1 &&
              after_two.at("alpha.txt").file.size == alpha.size());
    }
    ApplyEntries(listing, *rb3.entries, m3->groups[2].statement);
    CHECK(listing.size() == 5);
    CHECK(listing.at("alpha.txt").generation == 3 && listing.at("alpha.txt").data_tape_file == 5 &&
          listing.at("alpha.txt").file.size == alpha2.size() &&
          listing.at("alpha.txt").file.sha256 == sha256_hex(alpha2));
    CHECK(listing.at("dir/beta.bin").generation == 1 && listing.at("dir/beta.bin").data_tape_file == 1 &&
          listing.at("dir/beta.bin").file.size == beta.size() &&
          listing.at("dir/beta.bin").file.sha256 == sha256_hex(beta));
    CHECK(listing.at("dir/sub/gamma").file.size == 0);
    CHECK(listing.at("delta.dat").generation == 2 && listing.at("delta.dat").data_tape_file == 3 &&
          listing.at("delta.dat").file.sha256 == sha256_hex(delta) && listing.at("delta.dat").file.perm == 0640 &&
          listing.at("delta.dat").file.mtime == 1700000000);
    CHECK(listing.at("dir/epsilon").file.sha256 == sha256_hex(epsilon));
    CHECK(listing.at("dir/beta.bin").block_factor == kBlockFactor);

    // Each recorded position leads straight to that member's tar header.
    CHECK(header_is_at(rb1, listing.at("dir/beta.bin"), P));
    CHECK(header_is_at(rb1, listing.at("dir/sub/gamma"), P));
    CHECK(header_is_at(rb2, listing.at("delta.dat"), P));
    CHECK(header_is_at(rb2, listing.at("dir/epsilon"), P));
    CHECK(header_is_at(rb3, listing.at("alpha.txt"), P));
    // beta spans three frames, so gamma's header lies at least two blocks after beta's.
    CHECK(listing.at("dir/sub/gamma").file.tape_block >= listing.at("dir/beta.bin").file.tape_block + 2);

    // ·· damage and misuse ··
    std::puts("-- a data file cut short or mixed up is noticed");
    {
        const std::vector<std::byte> raw = read_file("tapefile.1");
        // Without its last block the file is incomplete: no frame marked as the last.
        write_file("cut", std::string_view(reinterpret_cast<const char *>(raw.data()), raw.size() - B));
        EncryptedManifest shorter = *m3;
        shorter.groups[0].statement.block_count -= 1;
        CHECK(!read_back("cut", shorter, 0, *opened.tape_secret).ok);
        // Session 2's data file presented as session 1's.
        CHECK(!read_back("tapefile.3", *m3, 0, *opened.tape_secret).ok);
        // One flipped bit in a frame.
        std::vector<std::byte> bent = raw;
        bent[(rb1.header_blocks + 1) * B + 77] ^= std::byte{0x01};
        write_file("bent", std::string_view(reinterpret_cast<const char *>(bent.data()), bent.size()));
        CHECK(!read_back("bent", *m3, 0, *opened.tape_secret).ok);
        // One flipped bit in the header's zero padding: no frame notices, the root does.
        bent = raw;
        bent[rb1.header_blocks * B - 1] ^= std::byte{0x01};
        write_file("bent", std::string_view(reinterpret_cast<const char *>(bent.data()), bent.size()));
        CHECK(!read_back("bent", *m3, 0, *opened.tape_secret).ok);
        CHECK(read_back("tapefile.1", *m3, 0, *opened.tape_secret).ok); // the real one still reads
    }

    std::puts("-- runs that cannot start");
    {
        CHECK_REFUSED(EncryptedAppend("garbage", issuer), "not that of an encrypted tape");
        CHECK_REFUSED(EncryptedAppend(R"({"format_version":2,"archives":[]})", issuer),
                      "not that of an encrypted tape");
        CHECK_REFUSED(EncryptedAppend(json3.substr(0, json3.size() / 2), issuer), "not that of an encrypted tape");
        CHECK_REFUSED(EncryptedAppend(R"({"format_version":3})", issuer), "damaged");

        // A manifest that was changed after it was written.
        EncryptedManifest forged = *m3;
        forged.groups[1].name_tags.pop_back(); // hide a file from the writer's view
        CHECK_REFUSED(EncryptedAppend(ManifestToJson(forged), issuer), "name tags");
        forged = *m3;
        forged.groups[0].statement.block_count += 1;
        CHECK_REFUSED(EncryptedAppend(ManifestToJson(forged), issuer), "does not continue");
        // An older manifest is honest in itself; the card's own session count is what catches it.
        // (The card certifies generation 4 next, whatever the writer shows it.)

        // Another provider's card.
        SimIssuerCard other(kAdminPin, 4);
        other.Login(kAdminPin);
        other.GenerateKeys();
        other.LoadKeyList(key_list);
        CertifyIssuer(other, kAdminPin);
        other.Logout();
        CHECK_REFUSED(EncryptedAppend(json3, other), "another issuer card");
        SimIssuerCard blank(kAdminPin, 4);
        CHECK_REFUSED(EncryptedAppend(json3, blank), "cannot be used");

        // A card whose last signature is held back for closing its tape: the run
        // stops at Begin, the tape is untouched.
        SimIssuerCard small(kAdminPin, 2);
        small.Login(kAdminPin);
        small.GenerateKeys();
        small.LoadKeyList(key_list);
        CertifyIssuer(small, kAdminPin);
        small.Logout();
        const std::string small_start = StartEncryptedTape(small); // one spent, one kept for the closing
        CHECK(small.Remaining() == 1 && small.HeldBack() == 1);
        EncryptedAppend run(small_start, small);
        run.CheckNames({"anything"}); // still possible: costs nothing
        CHECK_REFUSED(run.Begin(1, kBlockFactor), "refused to start a session");

        // A drive that will not take the data.
        EncryptedAppend unwritable(json3, issuer);
        unwritable.Begin(7, kBlockFactor);
        Fd read_only(::open("tapefile.1", O_RDONLY));
        CHECK(!unwritable.WriteDataFile(read_only.get(), [](struct archive *) { return true; }));
    }

    // ·· starting a tape that cannot be started ··
    {
        SimIssuerCard blank(kAdminPin, 4);
        CHECK_REFUSED(StartEncryptedTape(blank), "cannot start a tape");
        // A key list with a card of a kind this build cannot wrap to: no tape, no signature.
        SimIssuerCard mixed(kAdminPin, 4);
        mixed.Login(kAdminPin);
        mixed.GenerateKeys();
        std::vector<OpeningKey> list = key_list;
        list.push_back(OpeningKey{"MLKEM768-P256", std::vector<std::byte>(1184), std::vector<std::byte>(65)});
        mixed.LoadKeyList(list);
        CertifyIssuer(mixed, kAdminPin);
        mixed.Logout();
        CHECK_REFUSED(StartEncryptedTape(mixed), "cannot wrap to");
        CHECK(mixed.Remaining() == 4 && mixed.Ledger().empty());
        // A card with one signature: the tape could be started but never closed, so it is not started.
        SimIssuerCard last(kAdminPin, 1);
        last.Login(kAdminPin);
        last.GenerateKeys();
        last.LoadKeyList(key_list);
        CertifyIssuer(last, kAdminPin);
        last.Logout();
        CHECK_REFUSED(StartEncryptedTape(last), "too few signatures left to start a tape");
        CHECK(last.Remaining() == 1 && last.Ledger().empty());
    }

    // ·· a run that stops halfway, and a manifest that never reached the tape ··
    std::puts("-- a stopped run and a lost manifest: the next run carries on");
    {
        SimIssuerCard card2(kAdminPin, 16);
        card2.Login(kAdminPin);
        card2.GenerateKeys();
        card2.LoadKeyList(key_list);
        CertifyIssuer(card2, kAdminPin);
        card2.Logout();
        const std::string t0 = StartEncryptedTape(card2);
        const std::string t1 = run_with_files(t0, card2, {"alpha.txt"}, "other.1", 1, 1796212800);

        // A run gets its start signature and dies before the statement.
        {
            EncryptedAppend stopped(t1, card2);
            stopped.Begin(3, kBlockFactor);
            CHECK(stopped.generation() == 2);
        }
        CHECK(card2.Ledger()[0].session_open);
        // The next run carries on from the same manifest, under a later number.
        const std::string t2 = run_with_files(t1, card2, {"alpha.txt"}, "other.3", 3, 1796299200, /*check_names=*/false);
        const auto m2b = ManifestFromJson(t2);
        CHECK(m2b && VerifyManifest(*m2b).status == ManifestStatus::Ok && m2b->groups.size() == 2);
        CHECK(m2b && m2b->groups[1].statement.generation == 3);

        // That run's manifest is lost before it reaches the tape, so the tape still
        // ends where t1 ended. The run is repeated from there: one step back.
        const std::string t3 = run_with_files(t1, card2, {"alpha.txt"}, "other.3", 3, 1796385600, /*check_names=*/false);
        const auto m3b = ManifestFromJson(t3);
        CHECK(m3b && VerifyManifest(*m3b).status == ManifestStatus::Ok && m3b->groups.size() == 2);
        CHECK(m3b && m3b->groups[1].statement.generation == 4);
        // The lost manifest is worthless from then on, and nothing goes back two steps.
        CHECK_REFUSED(run_with_files(t2, card2, {"alpha.txt"}, "other.5", 5, 1796385600, false),
                      "refused to start a session");
        CHECK_REFUSED(run_with_files(t0, card2, {"alpha.txt"}, "other.5", 5, 1796385600, false),
                      "refused to start a session");
        // Closing the tape follows the same rule.
        const std::uint32_t before = card2.Remaining();
        CHECK_REFUSED(FinishEncryptedTape(t0, card2), "refused to finish");
        CHECK_REFUSED(FinishEncryptedTape(t2, card2), "refused to finish");
        CHECK(card2.Remaining() == before);
        const auto closed = ManifestFromJson(FinishEncryptedTape(t3, card2));
        CHECK(closed && closed->final_signature && VerifyManifest(*closed).status == ManifestStatus::Ok);
    }

    // ·· finish: nothing more can be added ··
    {
        const std::uint32_t before = issuer.Remaining();
        const std::string final_json = FinishEncryptedTape(json3, issuer);
        CHECK(issuer.Remaining() == before - 1);
        const auto finished = ManifestFromJson(final_json);
        CHECK(finished && finished->final_signature && VerifyManifest(*finished).status == ManifestStatus::Ok);
        CHECK(finished && finished->groups.size() == 3);
        CHECK_REFUSED(EncryptedAppend(final_json, issuer), "has been finished");
        CHECK_REFUSED(FinishEncryptedTape(final_json, issuer), "has been finished");
        // The card itself refuses too, whatever manifest it is shown.
        CHECK_REFUSED(FinishEncryptedTape(json3, issuer), "refused to finish");
        CHECK_REFUSED(EncryptedAppend(json3, issuer).Begin(9, kBlockFactor), "refused to start a session");
        CHECK(issuer.Remaining() == before - 1);
    }
}

int main()
{
    tapir::security::testing::RequireCardSim("test_encrypted_append");
    std::puts("== append runs on an encrypted tape (files standing in for the tape) ==");

    // Work in a fresh directory with short relative paths, so member names are short too.
    char dir_template[] = "/tmp/tapir-test-append-XXXXXX";
    const char *dir = ::mkdtemp(dir_template);
    if (!dir || ::chdir(dir) != 0)
    {
        std::perror("temporary directory");
        return 1;
    }

    test_session_entries();
    test_runs();

    if (::chdir("/") == 0)
        std::filesystem::remove_all(dir);
    std::printf("\n%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
