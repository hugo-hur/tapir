// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

// test_tape_manifest.cpp — the manifest of an encrypted tape (tape_manifest.hpp):
// name tags, encrypted file lists, the session log, its public check and its
// JSON form. Builds the manifests of a small tape in memory with the issuer
// applet in the card simulator and software opening cards, as successive runs
// of a writer would, and reads them back the way a
// restore does. No tape and no card reader needed.
// Run via: make check

#include "card.hpp"
#include "test_sim_card.hpp"
#include "crypto.hpp"
#include "index.hpp"
#include "name_form.hpp"
#include "tape_format.hpp"
#include "tape_keys.hpp"
#include "tape_manifest.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <optional>
#include <set>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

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

#define CHECK_THROWS(expr)                                                       \
    do {                                                                         \
        try { (void)(expr);                                                      \
              ++g_fail;                                                          \
              std::fprintf(stderr, "FAIL (no throw): %s  (%s:%d)\n",            \
                           #expr, __FILE__, __LINE__); }                         \
        catch (const std::exception &) { ++g_pass; }                            \
    } while (0)

// ── helpers ───────────────────────────────────────────────────────────────────

static constexpr std::string_view kAdminPin = "admin-4711";
static constexpr std::string_view kClientPin = "client-0815";

static Hash hash_of(std::string_view s) { return Sha256Of(AsBytes(s)); }

static std::vector<std::byte> text_bytes(std::string_view s)
{
    const auto b = AsBytes(s);
    return std::vector<std::byte>(b.begin(), b.end());
}

static std::string bytes_text(std::span<const std::byte> b)
{
    std::string s(b.size(), '\0');
    std::transform(b.begin(), b.end(), s.begin(), [](std::byte x) { return static_cast<char>(x); });
    return s;
}

// What the writer knows about its data file when the session closes. The data
// file itself is the business of test_tape_format; here the values are stand-ins.
static Statement data_file_facts(const TapeGenesis &genesis, std::uint32_t data_tape_file, std::int64_t when)
{
    Statement s;
    s.data_tape_file = data_tape_file;
    s.block_factor = 256;
    s.block_count = 1000 + data_tape_file;
    s.root = hash_of("root of data file " + std::to_string(data_tape_file));
    s.genesis_hash = GenesisHash(genesis);
    s.claimed_time = when;
    return s;
}

// ── tests without cards ───────────────────────────────────────────────────────

static void test_name_tags()
{
    std::puts("-- name tags: keyed one-way fingerprints of paths");
    SecureBytes<kKeySize> key, other_key;
    RandomBytes(key.span());
    RandomBytes(other_key.span());

    const NameTag file = MakeNameTag(key.span(), NameKind::File, "/photos/2026/img_0001.raw");
    CHECK(file == MakeNameTag(key.span(), NameKind::File, "/photos/2026/img_0001.raw"));
    CHECK(file != MakeNameTag(key.span(), NameKind::Directory, "/photos/2026/img_0001.raw"));
    CHECK(file != MakeNameTag(key.span(), NameKind::File, "/photos/2026/img_0002.raw"));
    CHECK(file != MakeNameTag(other_key.span(), NameKind::File, "/photos/2026/img_0001.raw"));
    // A file "x" in "/a/b" and a file "b/x" in "/a" are the same path; a directory "/a" and a file "/a" are not.
    CHECK(MakeNameTag(key.span(), NameKind::File, "/a") != MakeNameTag(key.span(), NameKind::Directory, "/a"));
    // Names are tagged as text, in NFC form: a precomposed é (U+00E9) and e + combining acute
    // (U+0065 U+0301) are one name, and so are U+212A KELVIN SIGN and "K" (a singleton in NFC).
    CHECK(MakeNameTag(key.span(), NameKind::File, "/caf\xc3\xa9") ==
          MakeNameTag(key.span(), NameKind::File, "/cafe\xcc\x81"));
    CHECK(MakeNameTag(key.span(), NameKind::File, "/\xe2\x84\xaa") == MakeNameTag(key.span(), NameKind::File, "/K"));
    // NFC, not NFKC: a ligature and the letters it stands for stay two names.
    CHECK(MakeNameTag(key.span(), NameKind::File, "/\xef\xac\x81") != MakeNameTag(key.span(), NameKind::File, "/fi"));
    // Not UTF-8 (Latin-1 é): tagged byte for byte, and not the same name as the text "café".
    CHECK(MakeNameTag(key.span(), NameKind::File, "/caf\xe9") == MakeNameTag(key.span(), NameKind::File, "/caf\xe9"));
    CHECK(MakeNameTag(key.span(), NameKind::File, "/caf\xe9") !=
          MakeNameTag(key.span(), NameKind::File, "/caf\xc3\xa9"));
    {
        // tag = HMAC-SHA-256(K_name, type ‖ NFC(path)): the decomposed name is hashed composed.
        const Hash nfc_mac = HmacSha256(key.span(), AsBytes(std::string_view("f/caf\xc3\xa9")));
        const NameTag nfd = MakeNameTag(key.span(), NameKind::File, "/cafe\xcc\x81");
        CHECK(std::equal(nfd.begin(), nfd.end(), nfc_mac.begin()));
    }

    // tag = HMAC-SHA-256(K_name, type ‖ path), first 16 bytes
    const std::string message = "f/photos/2026/img_0001.raw";
    const Hash mac = HmacSha256(key.span(), AsBytes(message));
    CHECK(std::equal(file.begin(), file.end(), mac.begin()));

    std::puts("-- tags hash: order does not matter, membership does");
    const NameTag a = MakeNameTag(key.span(), NameKind::File, "/a");
    const NameTag b = MakeNameTag(key.span(), NameKind::File, "/b");
    const NameTag c = MakeNameTag(key.span(), NameKind::Directory, "/c");
    const std::vector<NameTag> none;
    const Hash h = TagsHash(std::vector{a, b}, std::vector{c});
    CHECK(h == TagsHash(std::vector{b, a}, std::vector{c}));
    CHECK(h != TagsHash(std::vector{a, b}, none));
    CHECK(h != TagsHash(std::vector{a}, std::vector{b, c})); // a tag moved from "added" to "deleted"
    CHECK(h != TagsHash(std::vector{a, b, c}, none));
    CHECK(h != TagsHash(std::vector{c}, std::vector{a, b}));
    CHECK(TagsHash(none, none) == TagsHash(none, none));
    CHECK(TagsHash(std::vector{a}, none) != TagsHash(none, std::vector{a}));
}

static void test_name_form()
{
    std::puts("-- name form: NFC for UTF-8, bytes as they are otherwise");
    CHECK(NameForm("plain/ascii.txt") == "plain/ascii.txt");
    CHECK(NameForm("cafe\xcc\x81") == "caf\xc3\xa9");                  // composed
    CHECK(NameForm("caf\xc3\xa9") == "caf\xc3\xa9");                    // already NFC
    CHECK(NameForm("\xe2\x84\xaa") == "K");                             // KELVIN SIGN
    CHECK(NameForm("\xef\xac\x81") == "\xef\xac\x81");                 // ligature fi: NFKC only
    CHECK(NameForm("a\xcc\xa3\xcc\x87") == NameForm("a\xcc\x87\xcc\xa3")); // marks put in canonical order
    CHECK(NameForm("\xea\xb0\x80") == NameForm("\xe1\x84\x80\xe1\x85\xa1")); // Hangul GA, jamo composed
    // NFC never joins across "/": a path's form is its components' forms.
    CHECK(NameForm("e/\xcc\x81") == "e/\xcc\x81");
    CHECK(NameForm("cafe\xcc\x81/cafe\xcc\x81") == "caf\xc3\xa9/caf\xc3\xa9");
    // Not UTF-8: left as it is.
    CHECK(NameForm("caf\xe9") == "caf\xe9");
    CHECK(NameForm(std::string_view("a\0b", 3)) == std::string_view("a\0b", 3));

    CHECK(IsValidUtf8(""));
    CHECK(IsValidUtf8("\x7f\xc2\x80\xdf\xbf\xe0\xa0\x80\xef\xbf\xbf\xf0\x90\x80\x80\xf4\x8f\xbf\xbf"));
    CHECK(!IsValidUtf8("\x80"));             // a lone continuation byte
    CHECK(!IsValidUtf8("\xc0\xaf"));         // overlong "/"
    CHECK(!IsValidUtf8("\xe0\x80\xaf"));     // overlong "/", three bytes
    CHECK(!IsValidUtf8("\xed\xa0\x80"));     // a surrogate
    CHECK(!IsValidUtf8("\xf4\x90\x80\x80")); // above U+10FFFF
    CHECK(!IsValidUtf8("\xc3"));             // truncated
    CHECK(!IsValidUtf8("\xe2\x84"));         // truncated
    CHECK(!IsValidUtf8("\xc3\x28"));         // not a continuation
}

static void test_entries()
{
    std::puts("-- file list: sealed for one tape and session, random nonce");
    SecureBytes<kKeySize> key, other_key;
    RandomBytes(key.span());
    RandomBytes(other_key.span());
    TapeUuid uuid;
    RandomBytes(uuid);

    const std::vector<std::byte> list = text_bytes(R"({"files":[{"path":"/a","size":3}]})");
    const std::vector<std::byte> sealed = SealEntries(key.span(), uuid, 4, list);
    CHECK(sealed.size() == list.size() + kGcmNonceSize + kGcmTagSize);
    CHECK(OpenEntries(key.span(), uuid, 4, sealed) == std::optional(list));
    // Sealing the same list again gives other bytes: the nonce is fresh every time.
    const std::vector<std::byte> again = SealEntries(key.span(), uuid, 4, list);
    CHECK(again != sealed && OpenEntries(key.span(), uuid, 4, again) == std::optional(list));

    CHECK(!OpenEntries(other_key.span(), uuid, 4, sealed));
    CHECK(!OpenEntries(key.span(), uuid, 5, sealed)); // another session
    TapeUuid other_uuid = uuid;
    other_uuid[0] ^= std::byte{0x01};
    CHECK(!OpenEntries(key.span(), other_uuid, 4, sealed)); // another tape
    for (const std::size_t at : {std::size_t{0}, kGcmNonceSize + 2, sealed.size() - 1}) // nonce, data, tag
    {
        std::vector<std::byte> bad = sealed;
        bad[at] ^= std::byte{0x01};
        CHECK(!OpenEntries(key.span(), uuid, 4, bad));
    }
    CHECK(!OpenEntries(key.span(), uuid, 4, std::span(sealed).first(sealed.size() - 1)));
    CHECK(!OpenEntries(key.span(), uuid, 4, std::span(sealed).first(10)));

    // A session that only deletes has an empty list; that still seals and opens.
    const std::vector<std::byte> empty_sealed = SealEntries(key.span(), uuid, 4, {});
    const auto empty_opened = OpenEntries(key.span(), uuid, 4, empty_sealed);
    CHECK(empty_sealed.size() == kGcmNonceSize + kGcmTagSize && empty_opened && empty_opened->empty());
}

// ── the manifests of a small tape ─────────────────────────────────────────────

static void test_tape()
{
    std::vector<SoftOpeningCard> cards;
    cards.reserve(2);
    cards.emplace_back(kClientPin, 8);
    cards.emplace_back(kClientPin, 8);
    const std::vector<OpeningKey> key_list{cards[0].PublicKey(), cards[1].PublicKey()};
    SimIssuerCard issuer(kAdminPin, 16);
    issuer.Login(kAdminPin);
    issuer.GenerateKeys();
    issuer.LoadKeyList(key_list);
    CertifyIssuer(issuer, kAdminPin);
    issuer.Logout();

    // ·· tape start: a manifest with no sessions ··
    std::puts("-- manifest: tape start, then one group per session");
    EncryptedManifest m0;
    m0.genesis = StartTape(issuer);
    const TapeUuid &uuid = m0.genesis.uuid;
    CHECK(VerifyManifest(m0).status == ManifestStatus::Ok);
    CHECK(LiveTags(m0).empty());
    const std::string json0 = ManifestToJson(m0);
    {
        const auto back = ManifestFromJson(json0);
        CHECK(back && back->groups.empty() && VerifyManifest(*back).status == ManifestStatus::Ok);
        CHECK(back && ManifestToJson(*back) == json0);
    }

    // ·· run 1: adds /a, /dir and /dir/b ··
    const std::string list1 = R"({"files":["/a","/dir/b"],"dirs":["/dir"]})";
    WriteSession s1 = BeginWriteSession(issuer, m0.genesis, GenesisHash(m0.genesis), 1, 256);
    const NameTag tag_a = MakeNameTag(s1.name_key.span(), NameKind::File, "/a");
    const NameTag tag_dir = MakeNameTag(s1.name_key.span(), NameKind::Directory, "/dir");
    const NameTag tag_b = MakeNameTag(s1.name_key.span(), NameKind::File, "/dir/b");
    SessionGroup g1 = MakeGroup(s1, data_file_facts(m0.genesis, 1, 1796212800), 2, {tag_b, tag_a, tag_dir, tag_a}, {},
                                text_bytes(list1));
    CHECK(g1.name_tags.size() == 3 && std::is_sorted(g1.name_tags.begin(), g1.name_tags.end())); // sorted, no doubles
    CHECK(g1.statement.uuid == uuid && g1.statement.generation == 1 && g1.statement.prev == s1.record.prev);
    CHECK(g1.statement.entries_hash == Sha256Of(g1.entries_ct));
    CHECK(g1.statement.encapsulation_hash == EncapsulationHash(s1.record));
    CHECK(g1.statement.data_tape_file == 1 && g1.statement.block_factor == 256); // from the session
    CheckAppend(m0, s1, g1); // before the card is asked to sign
    const EncryptedManifest m1 = AppendSession(m0, s1, g1, EndWriteSession(issuer, s1, StatementBodyHash(g1.statement)));
    CHECK(VerifyManifest(m1).status == ManifestStatus::Ok);
    CHECK(static_cast<bool>(VerifyManifest(m1)));
    CHECK(LiveTags(m1) == (std::set<NameTag>{tag_a, tag_dir, tag_b}));

    // ·· run 2, a new process: knows only what is on tape ··
    std::puts("-- manifest: a later run appends without reading earlier sessions");
    const std::string json1 = ManifestToJson(m1);
    const std::optional<EncryptedManifest> read1 = ManifestFromJson(json1);
    CHECK(read1.has_value());
    if (!read1)
        return;
    CHECK(ManifestToJson(*read1) == json1);
    CHECK(VerifyManifest(*read1).status == ManifestStatus::Ok);

    // It deletes /a, replaces /dir/b (delete and create in one session) and adds /c.
    const std::string list2 = R"({"files":["/dir/b","/c"],"deleted":["/a"]})";
    WriteSession s2 =
        BeginWriteSession(issuer, read1->genesis, StatementHash(read1->groups.back().statement), 3, 256);
    // The card hands out the same name key for every session of a tape, so the
    // new run computes the same tags and can tell what already exists.
    CHECK(MakeNameTag(s2.name_key.span(), NameKind::File, "/a") == tag_a);
    CHECK(LiveTags(*read1).contains(MakeNameTag(s2.name_key.span(), NameKind::File, "/dir/b")));
    CHECK(!LiveTags(*read1).contains(MakeNameTag(s2.name_key.span(), NameKind::File, "/c")));
    CHECK(!LiveTags(*read1).contains(MakeNameTag(s2.name_key.span(), NameKind::File, "/dir"))); // it is a directory
    const NameTag tag_c = MakeNameTag(s2.name_key.span(), NameKind::File, "/c");
    SessionGroup g2 = MakeGroup(s2, data_file_facts(read1->genesis, 3, 1796299200), 4, {tag_b, tag_c}, {tag_a, tag_b},
                                text_bytes(list2));
    const CardSignature sig2 = EndWriteSession(issuer, s2, StatementBodyHash(g2.statement));
    const EncryptedManifest m2 = AppendSession(*read1, s2, g2, sig2);
    CHECK(VerifyManifest(m2).status == ManifestStatus::Ok);
    CHECK(m2.groups.size() == 2);
    // The first session's group went through untouched.
    CHECK(m2.groups[0].entries_ct == m1.groups[0].entries_ct && m2.groups[0].statement == m1.groups[0].statement);
    CHECK(LiveTags(m2) == (std::set<NameTag>{tag_dir, tag_b, tag_c}));

    // A session can only be appended where it belongs.
    CHECK_THROWS(AppendSession(m0, s2, g2, sig2)); // it continues from session 1, not from the tape start
    CHECK_THROWS(AppendSession(m2, s2, g2, sig2)); // nor from itself
    CHECK_THROWS(AppendSession(*read1, s1, g2, sig2)); // a group made by another session
    CHECK_THROWS(CheckAppend(m0, s2, g2)); // the same answers before a signature is spent
    CHECK_THROWS(CheckAppend(*read1, s1, g2));
    {
        SessionGroup wrong = g2;
        wrong.statement.uuid[0] ^= std::byte{0x01};
        CHECK_THROWS(AppendSession(*read1, s2, wrong, sig2));
    }

    // ·· what a verifier catches ··
    std::puts("-- manifest: tampering is located");
    {
        EncryptedManifest t = m2;
        t.groups[0].entries_ct[20] ^= std::byte{0x01};
        CHECK(VerifyManifest(t).status == ManifestStatus::BadEntriesHash && VerifyManifest(t).group == 0);
        t = m2;
        t.groups[1].entries_ct.pop_back();
        CHECK(VerifyManifest(t).status == ManifestStatus::BadEntriesHash && VerifyManifest(t).group == 1);
        t = m2;
        t.groups[0].name_tags.pop_back(); // a file hidden from the writer's view
        CHECK(VerifyManifest(t).status == ManifestStatus::BadTagsHash && VerifyManifest(t).group == 0);
        t = m2;
        t.groups[1].deleted_tags.clear(); // a deletion undone
        CHECK(VerifyManifest(t).status == ManifestStatus::BadTagsHash && VerifyManifest(t).group == 1);
        t = m2;
        t.groups[1].name_tags.push_back(tag_a);
        CHECK(VerifyManifest(t).status == ManifestStatus::BadTagsHash);
        t = m2;
        t.groups[0].C[3] ^= std::byte{0x01}; // the file list could no longer be opened
        CHECK(VerifyManifest(t).status == ManifestStatus::BadEncapsulation && VerifyManifest(t).group == 0);

        // Statements: an old one changed, or the hashes changed along with the contents.
        t = m2;
        t.groups[0].statement.block_count += 1;
        CHECK(VerifyManifest(t).status == ManifestStatus::BadChain &&
              VerifyManifest(t).chain.status == ChainStatus::BrokenLink && VerifyManifest(t).group == 1);
        t = m2;
        t.groups[0].entries_ct = SealEntries(s1.index_key.span(), uuid, 1, text_bytes("{}"));
        t.groups[0].statement.entries_hash = Sha256Of(t.groups[0].entries_ct); // a consistent forgery of group 0
        CHECK(VerifyManifest(t).status == ManifestStatus::BadChain &&
              VerifyManifest(t).chain.status == ChainStatus::BrokenLink);
        t = m2;
        t.groups[1].statement.claimed_time += 3600;
        CHECK(VerifyManifest(t).chain.status == ChainStatus::BadStatementSignature);
        // The newest session cut off, keeping the newer signature, and the other way round.
        t = m2;
        t.groups.pop_back();
        // The signature left behind is on statement 2 and does not fit statement 1.
        CHECK(VerifyManifest(t).status == ManifestStatus::BadChain &&
              VerifyManifest(t).chain.status == ChainStatus::BadStatementSignature);
        t = m2;
        t.newest_signature = m1.newest_signature;
        CHECK(VerifyManifest(t).chain.status == ChainStatus::BadStatementSignature);
        // The session's start signature is not a signature on its statement.
        t = m2;
        t.newest_signature = s2.record.start_signature;
        CHECK(VerifyManifest(t).chain.status == ChainStatus::BadStatementSignature);
        // Every group carries its session's start signature, and it is checked.
        CHECK(m2.groups[0].start_signature == s1.record.start_signature &&
              m2.groups[1].start_signature == s2.record.start_signature);
        CHECK(SessionRecordOf(m2.groups[1]).start_signature == s2.record.start_signature);
        t = m2;
        std::swap(t.groups[0].start_signature, t.groups[1].start_signature);
        CHECK(VerifyManifest(t).status == ManifestStatus::BadChain &&
              VerifyManifest(t).chain.status == ChainStatus::BadStartSignature && VerifyManifest(t).group == 0);
        t = m2;
        t.groups[1].start_signature = m2.newest_signature;
        CHECK(VerifyManifest(t).chain.status == ChainStatus::BadStartSignature && VerifyManifest(t).group == 1);
        // An honest older manifest still verifies on its own: that is what a rollback shows.
        CHECK(VerifyManifest(m1).status == ManifestStatus::Ok);
    }

    // ·· finish ··
    EncryptedManifest finished = m2;
    finished.final_signature = issuer.Finish(uuid, StatementHash(m2.groups.back().statement));
    CHECK(VerifyManifest(finished).status == ManifestStatus::Ok);
    CHECK_THROWS(AppendSession(finished, s2, g2, sig2));
    {
        EncryptedManifest t = m1;
        t.final_signature = finished.final_signature; // the closing signature moved to an earlier state
        CHECK(VerifyManifest(t).chain.status == ChainStatus::BadFinal);
    }

    // ·· JSON ··
    std::puts("-- manifest: JSON form");
    const std::string json2 = ManifestToJson(finished);
    {
        const auto back = ManifestFromJson(json2);
        CHECK(back && ManifestToJson(*back) == json2);
        CHECK(back && back->final_signature == finished.final_signature && back->groups.size() == 2);
        CHECK(back && VerifyManifest(*back).status == ManifestStatus::Ok);
        CHECK(back && back->groups[1].manifest_tape_file == 4 && back->groups[1].statement.claimed_time == 1796299200);
        CHECK(back && LiveTags(*back) == LiveTags(finished));

        CHECK(LooksLikeEncryptedManifest(json2));
        CHECK(LooksLikeEncryptedManifest(R"({"format_version":3})")); // announced, though not well-formed
        CHECK(!LooksLikeEncryptedManifest(R"({"format_version":2,"archives":[]})"));
        CHECK(!LooksLikeEncryptedManifest("[]") && !LooksLikeEncryptedManifest("garbage"));

        CHECK(!ManifestFromJson("garbage"));
        CHECK(!ManifestFromJson("{}"));
        CHECK(!ManifestFromJson(R"({"format_version":3})"));
        CHECK(!ManifestFromJson(R"({"format_version":2,"archives":[]})"));
        CHECK(!ManifestFromJson(json2.substr(0, json2.size() - 20)));

        // The UUID that unencrypted tools read must be the one the card signed.
        std::string moved = json0;
        const std::string uuid_text = UuidToString(uuid);
        std::string other_text = uuid_text;
        other_text[0] = (other_text[0] == '0') ? '1' : '0';
        // Keys are written in sorted order, so "genesis" comes before the outer
        // "volume_uuid": the LAST occurrence of the UUID is the outer one.
        const auto outer = moved.rfind(uuid_text);
        CHECK(outer != std::string::npos && outer > moved.find("\"groups\""));
        moved.replace(outer, uuid_text.size(), other_text);
        CHECK(!ManifestFromJson(moved));

        // A group without its start signature is not part of a manifest.
        std::string no_start = json1;
        const auto start_at = no_start.find("\"start_signature\"");
        CHECK(start_at != std::string::npos);
        no_start.replace(start_at, 17, "\"start_signaturE\"");
        CHECK(!ManifestFromJson(no_start));
        CHECK(back && back->groups[0].start_signature == finished.groups[0].start_signature);

        // Groups without the signature on the newest statement are not a manifest.
        std::string no_newest = json1;
        const auto key_at = no_newest.find("\"newest_signature\"");
        CHECK(key_at != std::string::npos);
        no_newest.replace(key_at, 18, "\"newest_signaturE\"");
        CHECK(!ManifestFromJson(no_newest));

        // A character changed anywhere in the text never yields a manifest that verifies.
        std::size_t accepted = 0;
        for (std::size_t i = 7; i < json2.size(); i += 4099)
        {
            std::string bad = json2;
            bad[i] = static_cast<char>(bad[i] ^ 0x02);
            const auto parsed = ManifestFromJson(bad);
            if (parsed && VerifyManifest(*parsed).status == ManifestStatus::Ok)
                ++accepted;
        }
        CHECK(accepted == 0);
    }

    // The plain Index reader names the problem instead of misreading the file.
    {
        tapir::Index index;
        std::string what;
        try { index.load(json2); }
        catch (const std::exception &e) { what = e.what(); }
        CHECK(what.find("encrypted tape") != std::string::npos);
    }

    // ·· restore ··
    std::puts("-- restore: one opening card opens every session's file list");
    const auto tape = ManifestFromJson(json2);
    if (!tape)
        return;
    cards[0].Login(kClientPin);
    UnwrapResult opened = UnwrapTapeKey(cards[0], tape->genesis.keys);
    cards[0].Logout();
    CHECK(opened.status == UnwrapStatus::Ok);
    if (!opened.tape_secret)
        return;
    const std::array<std::string, 2> expected{list1, list2};
    for (std::size_t i = 0; i < tape->groups.size(); ++i)
    {
        const SessionGroup &g = tape->groups[i];
        const SessionReadKeys keys =
            OpenSession(*opened.tape_secret, tape->genesis.keys.tape_pub, tape->genesis.uuid, SessionRecordOf(g));
        const auto list = OpenEntries(keys.index_key.span(), tape->genesis.uuid, g.statement.generation, g.entries_ct);
        CHECK(list && bytes_text(*list) == expected[i]);
        // One session's key does not open another session's list.
        const SessionGroup &other = tape->groups[1 - i];
        CHECK(!OpenEntries(keys.index_key.span(), tape->genesis.uuid, other.statement.generation, other.entries_ct));
    }
    // The writer's own keys for a session are the ones the restore derives.
    {
        const SessionReadKeys keys =
            OpenSession(*opened.tape_secret, tape->genesis.keys.tape_pub, tape->genesis.uuid,
                        SessionRecordOf(tape->groups[1]));
        CHECK(ConstantTimeEqual(keys.index_key.span(), s2.index_key.span()));
        CHECK(ConstantTimeEqual(keys.data_key.span(), s2.data_key.span()));
    }
}

int main()
{
    tapir::security::testing::RequireCardSim("test_tape_manifest");
    std::puts("== manifest of an encrypted tape ==");
    test_name_form();
    test_name_tags();
    test_entries();
    test_tape();
    std::printf("\n%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
