// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

// test_encrypted_restore.cpp — restoring files from an encrypted "tape" that is a
// directory of ordinary files, one per tape file. The writer card is the real
// issuer applet in the card simulator; the client's opening cards are software
// cards. Three append runs write the tape, then EncryptedRestore reads it back
// with one opening card, and every refusal is tried: untrusted, revoked or
// uncertified writer cards, a history that does not verify, the wrong opening
// card, a damaged, cut, lengthened or swapped data file, a block re-encrypted
// by someone holding the data key, a file that exists already, and a symbolic
// link in the destination.
// Run via: make check

#include "card.hpp"
#include "crypto.hpp"
#include "encrypted_append.hpp"
#include "encrypted_restore.hpp"
#include "raii.hpp"
#include "session_entries.hpp"
#include "tape_format.hpp"
#include "tape_keys.hpp"
#include "tape_manifest.hpp"
#include "tape_stream.hpp"
#include "tar_io.hpp"
#include "test_sim_card.hpp"
#include "trust.hpp"

#include <archive.h>
#include <archive_entry.h>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

using namespace tapir;
using namespace tapir::security;
using tapir::security::testing::CertifyIssuer;
using tapir::security::testing::SimIssuerCard;
using tapir::security::testing::TestMaster;
namespace fs = std::filesystem;

static int g_pass = 0, g_fail = 0;

#define CHECK(expr)                                                              \
    do {                                                                         \
        if (expr) { ++g_pass; }                                                  \
        else { ++g_fail;                                                         \
               std::fprintf(stderr, "FAIL: %s  (%s:%d)\n",                      \
                            #expr, __FILE__, __LINE__); }                        \
    } while (0)

// The expression must throw a RestoreError whose message contains `needle`.
#define CHECK_REFUSED(expr, needle)                                              \
    do {                                                                         \
        std::string what_;                                                       \
        bool refused_ = false;                                                   \
        try { (void)(expr); }                                                    \
        catch (const RestoreError &e_) { refused_ = true; what_ = e_.what(); }   \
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

static std::string patterned(std::size_t n, unsigned seed)
{
    std::string s(n, '\0');
    for (std::size_t i = 0; i < n; ++i)
        s[i] = static_cast<char>('a' + (i * 7 + seed + (i >> 9)) % 26);
    return s;
}

static void write_file(const std::string &path, std::string_view content)
{
    const fs::path parent = fs::path(path).parent_path();
    if (!parent.empty())
        fs::create_directories(parent);
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(content.data(), static_cast<std::streamsize>(content.size()));
}

static std::string read_text(const std::string &path)
{
    std::ifstream in(path, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

static std::vector<std::byte> read_bytes(const std::string &path)
{
    const std::string s = read_text(path);
    const auto b = AsBytes(s);
    return std::vector<std::byte>(b.begin(), b.end());
}

static void write_bytes(const std::string &path, std::span<const std::byte> bytes)
{
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(reinterpret_cast<const char *>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
}

static std::string tape_file(std::uint32_t n) { return "tapefile." + std::to_string(n); }

// One append run with a list of files, as `mktapir append` makes it. A member
// named in `no_sha` is listed without its SHA-256, as an older writer might.
static std::string run_with_files(const std::string &manifest_json, IssuerCard &card,
                                  const std::vector<std::string> &paths, std::uint32_t data_tape_file,
                                  std::int64_t now, bool check_names = true, const std::string &no_sha = "")
{
    EncryptedAppend run(manifest_json, card);
    if (check_names)
        run.CheckNames(paths);
    run.Begin(data_tape_file, kBlockFactor);
    Fd fd(::open(tape_file(data_tape_file).c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600));
    const bool ok = run.WriteDataFile(fd.get(), [&](struct archive *out) {
        return tar_create_from_paths_with_blocks(
            paths, out, run.stream_block_bytes(),
            [&](const std::string &name, int64_t block, int64_t offset, const std::string &sha, uint64_t size,
                time_t mtime, mode_t mode) {
                run.AddMember(name, block, offset, name == no_sha ? std::string() : sha, size, mtime, mode);
            });
    });
    if (!ok)
        throw std::runtime_error("WriteDataFile failed");
    return run.Finish(data_tape_file + 1, now);
}

// One run from an existing tar file.
static std::string run_with_tar(const std::string &manifest_json, IssuerCard &card, const std::string &tar_path,
                                std::uint32_t data_tape_file, std::int64_t now)
{
    EncryptedAppend run(manifest_json, card);
    run.Begin(data_tape_file, kBlockFactor);
    ArchiveReadPtr in(archive_read_new());
    archive_read_support_format_all(in.get());
    if (archive_read_open_filename(in.get(), tar_path.c_str(), 1 << 16) != ARCHIVE_OK)
        throw std::runtime_error("cannot open the input tar");
    Fd fd(::open(tape_file(data_tape_file).c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600));
    const bool ok = run.WriteDataFile(fd.get(), [&](struct archive *out) {
        return tar_copy_members_with_blocks(
            in.get(), out, run.stream_block_bytes(),
            [&](const std::string &name, int64_t block, int64_t offset, const std::string &sha, uint64_t size,
                time_t mtime, mode_t mode) { run.AddMember(name, block, offset, sha, size, mtime, mode); });
    });
    if (!ok)
        throw std::runtime_error("WriteDataFile failed");
    return run.Finish(data_tape_file + 1, now);
}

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

// Blocks a restore reads and opens together (RestoreOptions::batch_blocks); 0 for the default.
static std::size_t g_batch = 0;

// Run every plan against the tape files (or the files `source` names instead).
struct Outcome
{
    std::size_t restored = 0;
    std::vector<std::string> problems;
    bool all_verified = true;
    std::vector<std::string> restored_paths;

    bool mentions(std::string_view needle) const
    {
        for (const std::string &p : problems)
            if (p.find(needle) != std::string::npos)
                return true;
        return false;
    }
};

static Outcome restore(const EncryptedRestore &r, const std::vector<std::string> &select, const std::string &dest,
                       bool overwrite = false,
                       const std::function<std::string(std::uint32_t)> &source = tape_file)
{
    Outcome out;
    fs::create_directories(dest);
    RestoreOptions options;
    options.destination = dest;
    options.overwrite = overwrite;
    options.batch_blocks = g_batch;
    options.on_restored = [&](const ListedFile &f) { out.restored_paths.push_back(f.file.path); };
    for (const RestorePlan &plan : r.Plan(select))
    {
        Fd fd(::open(source(plan.data_tape_file).c_str(), O_RDONLY));
        const RestoreReport report = r.RestoreDataFile(plan, fd.get(), options);
        out.restored += report.restored;
        out.problems.insert(out.problems.end(), report.problems.begin(), report.problems.end());
        out.all_verified = out.all_verified && report.data_file_verified;
    }
    return out;
}

// No temporary file of a restore may be left anywhere under `dir`.
static bool no_leftovers(const std::string &dir)
{
    for (const auto &entry : fs::recursive_directory_iterator(dir))
        if (entry.path().filename().string().starts_with(".tapir-restore-"))
            return false;
    return true;
}

static std::size_t regular_files(const std::string &dir)
{
    std::size_t n = 0;
    for (const auto &entry : fs::recursive_directory_iterator(dir))
        n += entry.is_regular_file() ? 1 : 0;
    return n;
}

static Hash fp_of(const IssuerPublicKey &key) { return IssuerFingerprint(key); }

// ── the tape ──────────────────────────────────────────────────────────────────

struct Tape
{
    std::string json; // the newest manifest
    std::string alpha2, beta, gamma, long_name, long_content, nosha, delta, epsilon;
};

static void test_restore()
{
    // The client's cards: two in the key list, and one stranger.
    std::vector<SoftOpeningCard> cards;
    cards.reserve(3);
    for (int i = 0; i < 3; ++i)
        cards.emplace_back(kClientPin, 50);
    for (SoftOpeningCard &c : cards)
        c.Login(kClientPin);
    const std::vector<OpeningKey> key_list{cards[0].PublicKey(), cards[1].PublicKey()};

    SimIssuerCard issuer(kAdminPin, 32);
    issuer.Login(kAdminPin);
    issuer.GenerateKeys();
    issuer.LoadKeyList(key_list);
    CertifyIssuer(issuer, kAdminPin);
    issuer.Logout();
    const Hash writer_fp = fp_of(issuer.PublicKey());
    const Hash master_fp = fp_of(TestMaster().PublicKey());

    // ·· write: three sessions, tape files 1, 3 and 5 hold their data ··
    const std::size_t P = FramePlainBytes(kBlockFactor);
    Tape t;
    t.beta = patterned(2 * P + 3000, 1); // spans three frames
    t.long_name = "long/" + std::string(120, 'n') + ".txt"; // needs a pax header
    t.long_content = "a file with a long name\n";
    t.nosha = "listed without a checksum\n";
    write_file("alpha.txt", "alpha, the first file\n");
    write_file("dir/beta.bin", t.beta);
    write_file("dir/sub/gamma", "");
    write_file(t.long_name, t.long_content);
    write_file("nosha.txt", t.nosha);
    ::chmod("alpha.txt", 0600);

    const std::string json0 = StartEncryptedTape(issuer);
    const std::string json1 = run_with_files(json0, issuer,
                                             {"alpha.txt", "dir/beta.bin", "dir/sub/gamma", t.long_name, "nosha.txt"},
                                             1, 1796212800, true, "nosha.txt");
    t.delta = patterned(P - 100, 2);
    t.epsilon = "epsilon\n";
    make_tar("input.tar", {{"./delta.dat", t.delta}, {"dir/epsilon", t.epsilon}});
    const std::string json2 = run_with_tar(json1, issuer, "input.tar", 3, 1796299200);
    t.alpha2 = "alpha, rewritten and longer than before\n";
    write_file("alpha.txt", t.alpha2);
    ::chmod("alpha.txt", 0640);
    t.json = run_with_files(json2, issuer, {"alpha.txt"}, 5, 1796385600, /*check_names=*/false);

    TrustPolicy trusted;
    trusted.masters = {master_fp};

    // ·· trust, decided before any card is asked ··
    std::puts("-- trust: decided from the tape and the trust file alone, before the card");
    {
        CHECK_REFUSED(EncryptedRestore(t.json, TrustPolicy{}), "no master card and no writer card");
        TrustPolicy other;
        other.masters = {Hash{std::byte{0x11}}};
        CHECK_REFUSED(EncryptedRestore(t.json, other), "master card that is not trusted");
        TrustPolicy revoked = trusted;
        revoked.revoked = {writer_fp};
        CHECK_REFUSED(EncryptedRestore(t.json, revoked), "revoked");
        TrustPolicy direct;
        direct.writers = {writer_fp};
        EncryptedRestore ok_direct(t.json, direct); // a certified card may also be listed by name
        CHECK(ok_direct.manifest().groups.size() == 3);

        // A changed statement: the history no longer verifies.
        auto m = ManifestFromJson(t.json);
        m->groups[0].statement.claimed_time += 1;
        CHECK_REFUSED(EncryptedRestore(ManifestToJson(*m), trusted), "history does not verify");
        CHECK_REFUSED(EncryptedRestore("{\"format_version\":2}", trusted), "not that of an encrypted tape");
    }

    // ·· the opening card ··
    std::puts("-- unlock: one unwrap of a card in the key list; strangers and missing PINs refused");
    EncryptedRestore r(t.json, trusted);
    {
        EncryptedRestore stranger(t.json, trusted);
        CHECK_REFUSED(stranger.Unlock(cards[2]), "not written for this opening card");
        cards[1].Logout();
        CHECK_REFUSED(stranger.Unlock(cards[1]), "opening card refused");
        cards[1].Login(kClientPin);
        CHECK(!stranger.unlocked());
    }
    const std::uint32_t unwraps = cards[0].UnwrapsRemaining();
    r.Unlock(cards[0]);
    CHECK(r.unlocked() && cards[0].UnwrapsRemaining() == unwraps - 1);

    const Listing &listing = r.listing();
    CHECK(listing.size() == 7);
    CHECK(listing.contains("alpha.txt") && listing.at("alpha.txt").generation == 3 &&
          listing.at("alpha.txt").data_tape_file == 5 && listing.at("alpha.txt").file.size == t.alpha2.size());
    CHECK(listing.contains("delta.dat") && listing.at("delta.dat").data_tape_file == 3);
    CHECK(listing.contains(t.long_name) && listing.contains("nosha.txt") &&
          listing.at("nosha.txt").file.sha256.empty());

    // ·· everything ··
    std::puts("-- restore everything: contents, modes and times as written");
    {
        const auto plans = r.Plan({});
        CHECK(plans.size() == 3 && plans[0].data_tape_file == 1 && plans[1].data_tape_file == 3 &&
              plans[2].data_tape_file == 5);
        CHECK(plans.size() == 3 && plans[0].files.size() == 4 && plans[1].files.size() == 2 &&
              plans[2].files.size() == 1);

        const Outcome o = restore(r, {}, "out_all");
        CHECK(o.all_verified && o.problems.empty() && o.restored == 7);
        for (const std::string &p : o.problems)
            std::fprintf(stderr, "   problem: %s\n", p.c_str());
        CHECK(read_text("out_all/alpha.txt") == t.alpha2);
        CHECK(read_text("out_all/dir/beta.bin") == t.beta);
        CHECK(fs::exists("out_all/dir/sub/gamma") && fs::file_size("out_all/dir/sub/gamma") == 0);
        CHECK(read_text("out_all/" + t.long_name) == t.long_content);
        CHECK(read_text("out_all/nosha.txt") == t.nosha); // held back, then put in place once the file verified
        CHECK(read_text("out_all/delta.dat") == t.delta);
        CHECK(read_text("out_all/dir/epsilon") == t.epsilon);
        CHECK(regular_files("out_all") == 7 && no_leftovers("out_all"));

        struct stat st{};
        CHECK(::stat("out_all/alpha.txt", &st) == 0 && (st.st_mode & 0777) == 0640 &&
              st.st_mtime == listing.at("alpha.txt").file.mtime);
        CHECK(::stat("out_all/delta.dat", &st) == 0 && (st.st_mode & 0777) == 0640 && st.st_mtime == 1700000000);
    }

    std::puts("-- restore everything a few blocks at a time: the same files");
    for (const std::size_t batch : {1, 2, 3})
    {
        g_batch = batch;
        const std::string dest = "out_batch" + std::to_string(batch);
        const Outcome o = restore(r, {}, dest);
        CHECK(o.all_verified && o.problems.empty() && o.restored == 7);
        CHECK(read_text(dest + "/dir/beta.bin") == t.beta && read_text(dest + "/" + t.long_name) == t.long_content);
        CHECK(read_text(dest + "/nosha.txt") == t.nosha && read_text(dest + "/dir/epsilon") == t.epsilon);
        CHECK(regular_files(dest) == 7 && no_leftovers(dest));
    }
    g_batch = 0;

    // ·· a part ··
    std::puts("-- restore a part: a directory takes what is under it, nothing else is read");
    {
        const auto plans = r.Plan({"dir"});
        CHECK(plans.size() == 2 && plans[0].files.size() == 2 && plans[1].files.size() == 1);
        const Outcome o = restore(r, {"dir"}, "out_dir");
        CHECK(o.all_verified && o.problems.empty() && o.restored == 3);
        CHECK(regular_files("out_dir") == 3 && read_text("out_dir/dir/epsilon") == t.epsilon);
        CHECK(r.Plan({"./dir/sub/"}).size() == 1 && r.Plan({"./dir/sub/"})[0].files.size() == 1);
        CHECK(r.Plan({"/alpha.txt"}).size() == 1);
        CHECK_REFUSED(r.Plan({"nothere"}), "is not on the tape");
        CHECK_REFUSED(r.Plan({"di"}), "is not on the tape"); // "di" is not a directory of "dir/…"
        CHECK_REFUSED(r.Plan({"dir", "alpha"}), "'alpha' is not on the tape");
    }

    // ·· the destination ··
    std::puts("-- a file that exists is left alone unless overwriting; a symbolic link on the way is refused");
    {
        write_file("out_all/alpha.txt", "a local edit\n");
        Outcome o = restore(r, {"alpha.txt"}, "out_all");
        CHECK(o.restored == 0 && o.mentions("exists in the destination"));
        CHECK(read_text("out_all/alpha.txt") == "a local edit\n" && no_leftovers("out_all"));
        o = restore(r, {"alpha.txt"}, "out_all", /*overwrite=*/true);
        CHECK(o.restored == 1 && o.problems.empty() && read_text("out_all/alpha.txt") == t.alpha2);

        fs::create_directories("outside");
        fs::create_directories("out_link");
        fs::create_directory_symlink("../outside", "out_link/dir");
        o = restore(r, {"dir"}, "out_link");
        CHECK(o.restored == 0 && o.mentions("symbolic link"));
        CHECK(fs::is_empty("outside"));
    }

    // ·· damaged data files ··
    const std::size_t B = BlockBytes(kBlockFactor);
    const std::vector<std::byte> file1 = read_bytes(tape_file(1));
    const auto header_length = HeaderLength(std::span(file1).first(B));
    CHECK(header_length.has_value());
    const std::size_t h = header_length ? (*header_length + B - 1) / B : 1;

    // Each with the default batch, and a few blocks at a time so a damaged,
    // missing or extra block also falls on a batch's edge.
    for (const std::size_t batch : {0, 1, 2, 3})
    {
    g_batch = batch;
    const auto out = [&](const char *name) { return "out_" + std::string(name) + std::to_string(batch); };
    std::puts("-- a damaged block: files before it are restored, the rest are not");
    {
        std::vector<std::byte> damaged = file1;
        damaged[(h + 1) * B + 100] ^= std::byte{0x01}; // the second frame: inside dir/beta.bin
        write_bytes("damaged.1", damaged);
        const Outcome o = restore(r, {}, out("damaged"), false, [&](std::uint32_t n) {
            return n == 1 ? std::string("damaged.1") : tape_file(n);
        });
        CHECK(!o.all_verified && o.mentions("does not decrypt"));
        CHECK(fs::exists(out("damaged") + "/alpha.txt") && fs::exists(out("damaged") + "/delta.dat")); // other data files
        CHECK(!fs::exists(out("damaged") + "/dir/beta.bin") && !fs::exists(out("damaged") + "/nosha.txt"));
        CHECK(o.mentions("dir/beta.bin: not restored") && o.mentions("broke off before it"));
        CHECK(no_leftovers(out("damaged")));
    }

    std::puts("-- a cut data file and a lengthened one do not verify; a file without checksum is held back");
    {
        write_bytes("cut.1", std::span(file1).first(file1.size() - B));
        Outcome o = restore(r, {"dir", "nosha.txt"}, out("cut"), false, [&](std::uint32_t n) {
            return n == 1 ? std::string("cut.1") : tape_file(n);
        });
        CHECK(!o.all_verified && o.mentions("ends before its last block"));
        CHECK(!fs::exists(out("cut") + "/nosha.txt") && no_leftovers(out("cut")));

        std::vector<std::byte> longer = file1;
        longer.insert(longer.end(), file1.end() - static_cast<std::ptrdiff_t>(B), file1.end());
        write_bytes("longer.1", longer);
        o = restore(r, {"dir", "nosha.txt"}, out("longer"), false, [&](std::uint32_t n) {
            return n == 1 ? std::string("longer.1") : tape_file(n);
        });
        CHECK(!o.all_verified && o.mentions("goes on after its last block"));
        CHECK(fs::exists(out("longer") + "/dir/beta.bin")); // its checksum matched the signed list
        CHECK(!fs::exists(out("longer") + "/nosha.txt") && o.mentions("nosha.txt: not restored: the file list has no checksum"));
    }
    }
    g_batch = 0;

    std::puts("-- a data file from another session is refused at its header");
    {
        const Outcome o = restore(r, {"alpha.txt"}, "out_swapped", false, [&](std::uint32_t) { return tape_file(3); });
        CHECK(o.restored == 0 && o.mentions("is not that of session 3"));
        CHECK(regular_files("out_swapped") == 0);
    }

    std::puts("-- a block re-encrypted with the data key: the checksum and the signed root catch it");
    {
        // Whoever holds the session's data key (the writer did) can make a frame
        // that decrypts. It still cannot match the signed file list or tree root.
        const auto m = ManifestFromJson(t.json);
        const UnwrapResult opened = UnwrapTapeKey(cards[1], m->genesis.keys);
        const SessionReadKeys keys = OpenSession(*opened.tape_secret, m->genesis.keys.tape_pub, m->genesis.uuid,
                                                 SessionRecordOf(m->groups[0]));
        std::vector<std::byte> forged = file1;
        std::vector<std::byte> plain(P);
        const std::span<std::byte> block = std::span(forged).subspan(h * B, B);
        CHECK(OpenFrame(keys.data_key.span(), m->genesis.uuid, 1, h, false, block, plain));
        plain[512] ^= std::byte{0x01}; // the first byte of alpha.txt's old contents
        SealFrame(keys.data_key.span(), m->genesis.uuid, 1, h, false, plain, block);
        write_bytes("forged.1", forged);

        // The old alpha.txt is no longer listed, so restore dir/beta.bin and
        // look at the root; then check the old alpha through the file list.
        Outcome o = restore(r, {"dir", "nosha.txt"}, "out_forged", false, [&](std::uint32_t n) {
            return n == 1 ? std::string("forged.1") : tape_file(n);
        });
        CHECK(!o.all_verified && o.mentions("not the ones its signed statement covers"));
        CHECK(fs::exists("out_forged/dir/beta.bin") && !fs::exists("out_forged/nosha.txt"));

        // A plan for the replaced alpha.txt of session 1, as an older manifest lists it.
        EncryptedRestore older(json1, trusted);
        older.Unlock(cards[1]);
        o = restore(older, {"alpha.txt"}, "out_forged_alpha", false, [&](std::uint32_t) { return std::string("forged.1"); });
        CHECK(o.restored == 0 && o.mentions("contents do not match the signed file list"));
        CHECK(!fs::exists("out_forged_alpha/alpha.txt") && no_leftovers("out_forged_alpha"));
    }

    std::puts("-- frames added with the data key after the signed end: reading stops at the statement's count");
    {
        // The signed last frame re-sealed as an ordinary one, two more after it:
        // the reader may read one block past the statement, then stops.
        const auto m = ManifestFromJson(t.json);
        const UnwrapResult opened = UnwrapTapeKey(cards[1], m->genesis.keys);
        const SessionReadKeys keys = OpenSession(*opened.tape_secret, m->genesis.keys.tape_pub, m->genesis.uuid,
                                                 SessionRecordOf(m->groups[0]));
        const std::size_t n = file1.size() / B;
        std::vector<std::byte> extended = file1;
        std::vector<std::byte> plain(P);
        const std::span<std::byte> last = std::span(extended).subspan((n - 1) * B, B);
        CHECK(OpenFrame(keys.data_key.span(), m->genesis.uuid, 1, n - 1, true, last, plain));
        SealFrame(keys.data_key.span(), m->genesis.uuid, 1, n - 1, false, plain, last);
        std::fill(plain.begin(), plain.end(), std::byte{0});
        std::vector<std::byte> extra(B);
        SealFrame(keys.data_key.span(), m->genesis.uuid, 1, n, false, plain, extra);
        extended.insert(extended.end(), extra.begin(), extra.end());
        SealFrame(keys.data_key.span(), m->genesis.uuid, 1, n + 1, true, plain, extra);
        extended.insert(extended.end(), extra.begin(), extra.end());
        write_bytes("extended.1", extended);
        for (const std::size_t batch : {0, 1, 2, 3})
        {
            g_batch = batch;
            const Outcome o = restore(r, {"dir"}, "out_extended" + std::to_string(batch), false,
                                      [&](std::uint32_t k) { return k == 1 ? std::string("extended.1") : tape_file(k); });
            CHECK(!o.all_verified && o.mentions("more blocks than its statement says"));
        }
        g_batch = 0;
    }

    std::puts("-- an older manifest still restores its own state (a restore cannot tell it is not the newest)");
    {
        EncryptedRestore older(json2, trusted);
        older.Unlock(cards[1]);
        const Outcome o = restore(older, {"alpha.txt"}, "out_older");
        CHECK(o.restored == 1 && read_text("out_older/alpha.txt") == "alpha, the first file\n");
    }

    std::puts("-- a finished tape restores as before");
    {
        const std::string final_json = FinishEncryptedTape(t.json, issuer);
        EncryptedRestore finished(final_json, trusted);
        CHECK(finished.manifest().final_signature.has_value());
        finished.Unlock(cards[0]);
        CHECK(finished.listing() == listing);
    }
}

static void test_direct_trust()
{
    std::puts("-- a writer card without a master: trusted by name only");
    SoftOpeningCard card(kClientPin, 10);
    card.Login(kClientPin);
    SimIssuerCard issuer(kAdminPin, 32);
    issuer.Login(kAdminPin);
    issuer.GenerateKeys();
    const std::vector<OpeningKey> keys{card.PublicKey()};
    issuer.LoadKeyList(keys);
    issuer.Logout();

    write_file("direct.txt", "written by a card no master certified\n");
    const std::string json0 = StartEncryptedTape(issuer, Certification::DirectTrust);
    const std::string json1 = run_with_files(json0, issuer, {"direct.txt"}, 11, 1796212800);

    TrustPolicy masters_only;
    masters_only.masters = {fp_of(TestMaster().PublicKey())};
    CHECK_REFUSED(EncryptedRestore(json1, masters_only), "no certificate and is not trusted directly");

    TrustPolicy direct;
    direct.writers = {fp_of(issuer.PublicKey())};
    EncryptedRestore r(json1, direct);
    r.Unlock(card);
    const Outcome o = restore(r, {}, "out_direct");
    CHECK(o.all_verified && o.restored == 1 && read_text("out_direct/direct.txt") == "written by a card no master certified\n");
}

// A writer host that holds the writer card signs a session whose file list
// renames a file it wrote honestly to `to`. The card signs the statement, not
// the list, so the history verifies; the list itself must be refused.
static std::string hostile_rename(IssuerCard &issuer, const std::string &json1, const std::string &from,
                                  const std::string &to, std::uint32_t data_tape_file)
{
    const EncryptedManifest m1 = *ManifestFromJson(json1);
    WriteSession s = BeginWriteSession(issuer, m1.genesis, StatementHash(m1.groups.back().statement), data_tape_file,
                                       kBlockFactor);
    DataFileSummary summary;
    {
        Fd fd(::open(tape_file(data_tape_file).c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600));
        const int raw = fd.get();
        EncryptedFileWriter w(MakeHeader(m1.genesis, s), s, [raw](std::span<const std::byte> b) {
            return ::write(raw, b.data(), b.size()) == static_cast<ssize_t>(b.size());
        });
        w.Finish(summary);
    }
    SessionEntries entries;
    EntryOp op;
    op.kind = EntryOp::Kind::Rename;
    op.path = from;
    op.to = to;
    entries.ops.push_back(op);
    Statement st;
    st.data_tape_file = data_tape_file;
    st.block_factor = kBlockFactor;
    st.block_count = summary.block_count;
    st.root = summary.root;
    st.genesis_hash = GenesisHash(m1.genesis);
    st.claimed_time = 1796299200;
    SessionGroup g = MakeGroup(s, st, data_tape_file + 1, {}, {}, EntriesToBytes(entries));
    CardSignature sig = EndWriteSession(issuer, s, StatementBodyHash(g.statement));
    return ManifestToJson(AppendSession(m1, s, std::move(g), std::move(sig)));
}

static void test_hostile_names()
{
    std::puts("-- a file list with a NUL or control character in a name");
    SoftOpeningCard card(kClientPin, 20);
    card.Login(kClientPin);
    SimIssuerCard issuer(kAdminPin, 32);
    issuer.Login(kAdminPin);
    issuer.GenerateKeys();
    const std::vector<OpeningKey> keys{card.PublicKey()};
    issuer.LoadKeyList(keys);
    issuer.Logout();
    TrustPolicy direct;
    direct.writers = {fp_of(issuer.PublicKey())};

    const std::string json0 = StartEncryptedTape(issuer, Certification::DirectTrust);

    // The honest writer refuses such a name before anything is written.
    {
        EncryptedAppend run(json0, issuer);
        bool refused = false;
        try { run.CheckNames({std::string("bad\nname.txt")}); }
        catch (const AppendError &) { refused = true; }
        CHECK(refused);
    }

    write_file("payload.txt", "echo owned\n");
    const std::string json1 = run_with_files(json0, issuer, {"payload.txt"}, 21, 1796212800);

    // "..\0x" is not "..", but the C library sees "..": out of the destination.
    const std::vector<std::string> names = {std::string("..\0x/..\0y/pwned.txt", 20),
                                            std::string("a\0/b.txt", 8), "line\nbreak.txt", "del\x7f.txt"};
    std::uint32_t tf = 23;
    for (const std::string &to : names)
    {
        const std::string json2 = hostile_rename(issuer, json1, "payload.txt", to, tf);
        tf += 2;
        EncryptedRestore r(json2, direct); // the history and the trust verify
        // Unlock must refuse; if it did not, the restore is what would escape.
        CHECK_REFUSED((r.Unlock(card), restore(r, {}, "hostile/a/b")), "not one this build can read");
    }
    CHECK(!fs::exists("pwned.txt") && !fs::exists("hostile/pwned.txt") && !fs::exists("hostile/a/pwned.txt"));
}

// The kernel's part: whatever a name holds, OpenBeneath does not leave the directory.
static void test_open_beneath()
{
    std::puts("-- OpenBeneath: the kernel keeps every open inside the destination");
    fs::create_directories("jail/inside");
    fs::create_directories("outside");
    fs::create_symlink("../outside", "jail/link");
    fs::create_symlink(fs::absolute("outside"), "jail/abs");
    Fd jail(::open("jail", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    CHECK(jail.valid());

    const auto opens = [&](const std::string &name) {
        Fd fd(OpenBeneath(jail.get(), name, O_RDONLY | O_DIRECTORY));
        return fd.valid();
    };
    const auto refused = [&](const std::string &name, int want) {
        errno = 0;
        Fd fd(OpenBeneath(jail.get(), name, O_RDONLY | O_DIRECTORY));
        return !fd.valid() && errno == want;
    };
    CHECK(opens("inside"));
    CHECK(opens("inside/..")); // ".." that stays beneath is allowed
    CHECK(refused("..", EXDEV));
    CHECK(refused("../outside", EXDEV));
    CHECK(refused("inside/../../outside", EXDEV));
    CHECK(refused(fs::absolute("outside").string(), EXDEV));
    CHECK(refused("link", ELOOP));
    CHECK(refused("abs", ELOOP));
    CHECK(refused(std::string("..\0x", 4), EINVAL)); // c_str() would make it ".."

    // Creating a file: the same.
    {
        Fd f(OpenBeneath(jail.get(), "../escaped.txt", O_WRONLY | O_CREAT | O_EXCL, 0600));
        Fd g(OpenBeneath(jail.get(), "link/escaped.txt", O_WRONLY | O_CREAT | O_EXCL, 0600));
        Fd h(OpenBeneath(jail.get(), "inside/ok.txt", O_WRONLY | O_CREAT | O_EXCL, 0600));
        CHECK(!f.valid() && !g.valid() && h.valid());
    }
    CHECK(!fs::exists("escaped.txt") && !fs::exists("outside/escaped.txt") && fs::exists("jail/inside/ok.txt"));
}

int main()
{
    tapir::security::testing::RequireCardSim("test_encrypted_restore");

    // Work in a directory of our own, so tests running side by side do not meet.
    char templ[] = "restore-test.XXXXXX";
    if (!::mkdtemp(templ) || ::chdir(templ) != 0)
    {
        std::perror("test_encrypted_restore: work directory");
        return 1;
    }
    try
    {
        test_restore();
        test_direct_trust();
        test_hostile_names();
        test_open_beneath();
    }
    catch (const std::exception &e)
    {
        ++g_fail;
        std::fprintf(stderr, "FAIL: exception: %s\n", e.what());
    }
    if (::chdir("..") == 0)
        fs::remove_all(templ);

    std::printf("test_encrypted_restore: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
