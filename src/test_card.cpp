// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

// test_card.cpp — the card interfaces (card.hpp) and the tape-key layer
// (tape_keys.hpp): the rules a card enforces, tape start, write sessions, public
// verification and restore. The issuer card is tapir's issuer applet in the card
// simulator (test_sim_card.hpp), the opening cards are software ones. No tape and
// no card reader needed; without the simulator the test skips.
// Run via: make check

#include "byte_writer.hpp"
#include "card.hpp"
#include "lms.hpp"
#include "test_sim_card.hpp"
#include "crypto.hpp"
#include "tape_format.hpp"
#include "tape_keys.hpp"
#include "trust.hpp"

#include <openssl/core_names.h>
#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <optional>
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

// The expression must throw a CardError with exactly this status.
#define CHECK_CARD_ERROR(expr, want)                                             \
    do {                                                                         \
        std::optional<CardStatus> got_;                                          \
        bool other_ = false;                                                     \
        try { (void)(expr); }                                                    \
        catch (const CardError &e_) { got_ = e_.status(); }                      \
        catch (const std::exception &) { other_ = true; }                        \
        if (!other_ && got_ && *got_ == (want)) { ++g_pass; }                    \
        else { ++g_fail;                                                         \
               std::fprintf(stderr, "FAIL (expected CardError %s): %s  (%s:%d)\n", \
                            #want, #expr, __FILE__, __LINE__); }                 \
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

static bool same_key(const SecureBytes<kKeySize> &a, const SecureBytes<kKeySize> &b)
{
    return ConstantTimeEqual(a.span(), b.span());
}

// An issuer card as the provider would hand it to the writer: keys generated,
// the client's key list loaded, logged out again.
static constexpr std::uint32_t kBf = 128; // blocking factor of the test sessions

static SimIssuerCard make_issuer(std::span<const OpeningKey> key_list, std::uint32_t supply)
{
    SimIssuerCard card(kAdminPin, supply);
    card.Login(kAdminPin);
    card.GenerateKeys();
    card.LoadKeyList(key_list);
    CertifyIssuer(card, kAdminPin);
    card.Logout();
    return card;
}

// ── tests ─────────────────────────────────────────────────────────────────────

static void test_signed_message_layout()
{
    std::puts("-- signed messages: label, zero byte, fixed-size fields");
    TapeUuid uuid;
    uuid.fill(std::byte{0xa1});
    Hash h1, h2;
    h1.fill(std::byte{0xb2});
    h2.fill(std::byte{0xc3});

    const auto genesis = GenesisMessage(uuid, h1, h2);
    const std::string_view label = "tapir/v2/genesis";
    CHECK(genesis.size() == label.size() + 1 + 16 + 32 + 32);
    CHECK(std::equal(label.begin(), label.end(), genesis.begin(),
                     [](char c, std::byte b) { return static_cast<std::byte>(c) == b; }));
    CHECK(genesis[label.size()] == std::byte{0});
    CHECK(genesis[label.size() + 1] == std::byte{0xa1});
    CHECK(genesis[label.size() + 1 + 16] == std::byte{0xb2});
    CHECK(genesis.back() == std::byte{0xc3});

    // The session number is 8 bytes, big-endian, right after the UUID.
    const auto start = SessionStartMessage(uuid, 0x0102030405060708ull, h1, h2);
    const std::size_t at = std::string_view("tapir/v2/session-start").size() + 1 + 16;
    CHECK(start.size() == at + 8 + 32 + 32);
    CHECK(start[at] == std::byte{0x01} && start[at + 7] == std::byte{0x08});
    CHECK(start[at + 8] == std::byte{0xb2} && start.back() == std::byte{0xc3}); // prev, then the fields hash
    const auto statement = StatementMessage(uuid, 0x0102030405060708ull, h1);
    CHECK(statement.size() == std::string_view("tapir/v2/statement").size() + 1 + 16 + 8 + 32);
    // Every field of a session's start changes the fields hash.
    const Hash fields = SessionFieldsHash(1, 128, h1, h2);
    CHECK(fields != SessionFieldsHash(2, 128, h1, h2) && fields != SessionFieldsHash(1, 129, h1, h2));
    CHECK(fields != SessionFieldsHash(1, 128, h2, h2) && fields != SessionFieldsHash(1, 128, h1, h1));
    CHECK(fields != SessionFieldsHash(128, 1, h1, h2));

    CHECK(FinalMessage(uuid, h1).size() == std::string_view("tapir/v2/final").size() + 1 + 16 + 32);
    CHECK(GenesisMessage(uuid, h1, h2) != GenesisMessage(uuid, h2, h1));
}

static void test_pin_rules()
{
    std::puts("-- PIN: needed for administration, blocks after three wrong tries");
    SimIssuerCard card(kAdminPin, 4);
    CHECK_CARD_ERROR(card.GenerateKeys(), CardStatus::PinRequired);
    CHECK_CARD_ERROR(card.Login("wrong"), CardStatus::WrongPin);
    CHECK_CARD_ERROR(card.GenerateKeys(), CardStatus::PinRequired);
    card.Login(kAdminPin); // a correct PIN restores the tries
    CHECK_CARD_ERROR(card.Login("wrong"), CardStatus::WrongPin); // and a wrong one logs out again
    CHECK_CARD_ERROR(card.GenerateKeys(), CardStatus::PinRequired);
    CHECK_CARD_ERROR(card.Login("wrong"), CardStatus::WrongPin);
    CHECK_CARD_ERROR(card.Login("wrong"), CardStatus::PinBlocked);
    CHECK_CARD_ERROR(card.Login(kAdminPin), CardStatus::PinBlocked); // even the right PIN, now

    CHECK_THROWS(SimIssuerCard("", 4));
    CHECK_THROWS(SoftOpeningCard("", 4));
}

static void test_issuer_lifecycle(std::span<const OpeningKey> key_list)
{
    std::puts("-- issuer card: blank card, key generation, key list");
    SimIssuerCard card(kAdminPin, 8);
    const Hash any = hash_of("tape keys");

    // A blank card answers nothing useful and spends nothing.
    CHECK_CARD_ERROR(card.PublicKey(), CardStatus::NotInitialised);
    CHECK_CARD_ERROR(card.NewTape(any), CardStatus::NotInitialised);
    CHECK_CARD_ERROR(StartTape(card), CardStatus::NotInitialised);
    CHECK(card.Remaining() == 8);
    CHECK(card.KeyList().empty());

    card.Login(kAdminPin);
    const IssuerPublicKey pub = card.GenerateKeys();
    CHECK(pub.scheme == CardSignatureScheme::LmsSha256 && pub.key.size() == kLmsPublicKeySize);
    CHECK(card.PublicKey() == pub);
    CHECK_CARD_ERROR(card.GenerateKeys(), CardStatus::AlreadyInitialised);

    // Keys but no key list: still no tape.
    CHECK_CARD_ERROR(card.NewTape(any), CardStatus::NoKeyList);
    CHECK_CARD_ERROR(StartTape(card), CardStatus::NoKeyList);
    CHECK_CARD_ERROR(card.LoadKeyList({}), CardStatus::InvalidArgument);
    card.Logout();
    CHECK_CARD_ERROR(card.LoadKeyList(key_list), CardStatus::PinRequired);
    card.Login(kAdminPin);
    card.LoadKeyList(key_list);
    // Once: the list cannot be replaced, shortened or even loaded again as it is.
    CHECK_CARD_ERROR(card.LoadKeyList(key_list), CardStatus::AlreadyInitialised);
    CHECK_CARD_ERROR(card.LoadKeyList(key_list.first(1)), CardStatus::AlreadyInitialised);
    CHECK_CARD_ERROR(card.LoadKeyList({}), CardStatus::AlreadyInitialised);
    card.Logout();
    CHECK(card.KeyList().size() == key_list.size());
    CHECK(KeyListHash(card.KeyList()) == KeyListHash(key_list));
    CHECK(card.Remaining() == 8); // nothing above used a signature
    CHECK(card.Ledger().empty());

    // The fingerprint is what gets published: stable for a key, different per card.
    CHECK(IssuerFingerprint(pub) == IssuerFingerprint(card.PublicKey()));
    IssuerPublicKey other = pub;
    other.key[0] ^= std::byte{0x01};
    CHECK(IssuerFingerprint(other) != IssuerFingerprint(pub));

    // Tapes on an unknown UUID.
    TapeUuid unknown{};
    CHECK_CARD_ERROR(card.BeginSession(unknown, any, any), CardStatus::UnknownTape);
    CHECK_CARD_ERROR(card.Finish(unknown, any), CardStatus::UnknownTape);
    CHECK(card.Remaining() == 8);
}

static void test_key_wraps(std::span<const OpeningKey> key_list)
{
    std::puts("-- tape keys: one wrap per card, bound to the tape");
    CHECK_THROWS(CreateTapeKeys({}));

    const TapeKeys a = CreateTapeKeys(key_list);
    const TapeKeys b = CreateTapeKeys(key_list);
    CHECK(a.wraps.size() == key_list.size());
    for (std::size_t i = 0; i < key_list.size(); ++i)
        CHECK(a.wraps[i].recipient == OpeningKeyHash(key_list[i]) && a.wraps[i].suite == kSuiteMlKem1024P384);
    CHECK(a.tape_pub.p384 != b.tape_pub.p384); // every tape gets its own key pair
    CHECK(a.wraps[0] != b.wraps[0]);
    CHECK(a.wraps[0].sealed != a.wraps[1].sealed);

    // The hash the card signs covers every part.
    const Hash h = TapeKeysHash(a);
    CHECK(h == TapeKeysHash(a) && h != TapeKeysHash(b));
    TapeKeys t = a;
    t.wraps[1].sealed[3] ^= std::byte{0x01};
    CHECK(TapeKeysHash(t) != h);
    t = a;
    t.wraps[0].C[100] ^= std::byte{0x01};
    CHECK(TapeKeysHash(t) != h);
    t = a;
    t.wraps[2].E[50] ^= std::byte{0x01};
    CHECK(TapeKeysHash(t) != h);
    t = a;
    t.wraps[0].recipient[0] ^= std::byte{0x01};
    CHECK(TapeKeysHash(t) != h);
    t = a;
    t.tape_pub.mlkem[9] ^= std::byte{0x01};
    CHECK(TapeKeysHash(t) != h);
    t = a;
    t.wraps.pop_back();
    CHECK(TapeKeysHash(t) != h);
    t = a;
    std::swap(t.wraps[0], t.wraps[1]);
    CHECK(TapeKeysHash(t) != h);

    // A key list entry that is not a valid key is refused when wrapping.
    std::vector<OpeningKey> bad(key_list.begin(), key_list.end());
    bad[1].trad[40] ^= std::byte{0x01}; // no longer a point on the curve
    CHECK_THROWS(CreateTapeKeys(bad));

    // The tag is looked at before the bytes. A key for a pairing this build does
    // not wrap to stops the tape start; it is never left out silently.
    std::puts("-- suites: a key list entry of an unknown pairing is refused, not skipped");
    bad.assign(key_list.begin(), key_list.end());
    bad[2].suite = "MLKEM768-P256";
    bad[2].mlkem.resize(1184);
    bad[2].trad.resize(65);
    CHECK_THROWS(CreateTapeKeys(bad));
    bad.assign(key_list.begin(), key_list.end());
    bad[0].suite = "MLKEM768-P256"; // our bytes under another name
    CHECK_THROWS(CreateTapeKeys(bad));
    bad.assign(key_list.begin(), key_list.end());
    bad[0].trad.pop_back(); // the right name, the wrong size
    CHECK_THROWS(CreateTapeKeys(bad));

    // The tag is part of what names a card and of what the issuer card signs.
    OpeningKey renamed = key_list[0];
    renamed.suite = "MLKEM1024-P521";
    CHECK(OpeningKeyHash(renamed) != OpeningKeyHash(key_list[0]));
    CHECK(!SupportedOpeningKey(renamed).has_value() && SupportedOpeningKey(key_list[0]).has_value());
    std::vector<OpeningKey> relabelled(key_list.begin(), key_list.end());
    relabelled[1].suite = "MLKEM1024-P521";
    CHECK(KeyListHash(relabelled) != KeyListHash(key_list));
    // Lengths are hashed, so bytes cannot move between the two parts of a key.
    OpeningKey shifted = key_list[0];
    shifted.mlkem.push_back(shifted.trad.front());
    shifted.trad.erase(shifted.trad.begin());
    CHECK(OpeningKeyHash(shifted) != OpeningKeyHash(key_list[0]));
    t = a;
    t.wraps[1].suite = "MLKEM1024-P521";
    CHECK(TapeKeysHash(t) != h);
    t = a;
    t.wraps[0].C.push_back(t.wraps[0].E.front());
    t.wraps[0].E.erase(t.wraps[0].E.begin());
    CHECK(TapeKeysHash(t) != h);

    CHECK(ValidSuiteName("MLKEM1024-P384") && ValidSuiteName("x"));
    CHECK(!ValidSuiteName("") && !ValidSuiteName("has space") && !ValidSuiteName(std::string(65, 'a')) &&
          !ValidSuiteName(std::string_view("a\0b", 3)));
}

// The whole life of one tape: start, two sessions, finish, public verification,
// restore with each card. Returns nothing; everything is checked inside.
static void test_tape_life(std::vector<SoftOpeningCard> &cards, std::span<const OpeningKey> key_list)
{
    std::puts("-- one tape: start, two sessions, finish");
    SimIssuerCard issuer = make_issuer(key_list, 16);
    const IssuerPublicKey issuer_key = issuer.PublicKey();

    // ·· tape start ··
    const TapeGenesis genesis = StartTape(issuer);
    CHECK(VerifyGenesis(genesis));
    CHECK(genesis.issuer == issuer_key);
    CHECK(genesis.key_list_hash == KeyListHash(key_list));
    CHECK(genesis.signature.number == 0);
    CHECK(issuer.Remaining() == 15);
    CHECK((genesis.uuid[6] & std::byte{0xf0}) == std::byte{0x40}); // a version-4 UUID
    CHECK((genesis.uuid[8] & std::byte{0xc0}) == std::byte{0x80});

    // Anything changed in the record breaks the signature.
    {
        TapeGenesis g = genesis;
        g.uuid[0] ^= std::byte{0x01};
        CHECK(!VerifyGenesis(g));
        g = genesis;
        g.key_list_hash[0] ^= std::byte{0x01};
        CHECK(!VerifyGenesis(g));
        g = genesis;
        g.keys.wraps[1].sealed[0] ^= std::byte{0x01};
        CHECK(!VerifyGenesis(g));
        g = genesis;
        g.keys.tape_pub.p384[10] ^= std::byte{0x01};
        CHECK(!VerifyGenesis(g));
        g = genesis;
        g.signature.number += 1; // the running number is part of what is signed
        CHECK(!VerifyGenesis(g));
        g = genesis;
        g.signature.bytes[1000] ^= std::byte{0x01};
        CHECK(!VerifyGenesis(g));
        g = genesis;
        g.issuer.scheme = static_cast<CardSignatureScheme>(0x7f); // a scheme this build does not know
        CHECK(!VerifyGenesis(g));
    }

    // ·· session 1 ··
    std::puts("-- sessions: the card signs the start and the statement; the writer holds no signing key");
    const Hash prev1 = GenesisHash(genesis);
    WriteSession s1 = BeginWriteSession(issuer, genesis, prev1, 1, kBf);
    CHECK(s1.record.generation == 1);
    CHECK(s1.record.prev == prev1);
    CHECK(s1.record.start_signature.number == 1);
    CHECK(s1.data_tape_file == 1 && s1.block_factor == kBf);
    CHECK(issuer.Remaining() == 14);
    CHECK(VerifySessionStart(genesis, s1.record, 1, kBf));
    CHECK(!same_key(s1.data_key, s1.index_key));
    CHECK(!same_key(s1.data_key, s1.name_key));
    {
        const auto ledger = issuer.Ledger();
        CHECK(ledger[0].sessions == 1 && ledger[0].session_open && ledger[0].newest == prev1);
    }
    CHECK_THROWS(BeginWriteSession(issuer, genesis, prev1, 1, 0)); // no blocking factor: nothing is asked of the card
    CHECK(issuer.Remaining() == 14);

    // The writer encrypts a block.
    const auto block = AsBytes("one tape block of file data");
    const std::array<std::byte, kGcmNonceSize> nonce{};
    std::vector<std::byte> sealed_block(block.size() + kGcmTagSize);
    AesGcmSeal(s1.data_key.span(), nonce, {}, block, sealed_block);

    // The start signature ties the session to this tape, number, predecessor,
    // tape file, blocking factor and encapsulation.
    {
        TapeGenesis other = genesis;
        other.uuid[15] ^= std::byte{0x01};
        CHECK(!VerifySessionStart(other, s1.record, 1, kBf));
        other = genesis;
        other.key_list_hash[0] ^= std::byte{0x01}; // another tape start under the same UUID
        CHECK(!VerifySessionStart(other, s1.record, 1, kBf));
        CHECK(!VerifySessionStart(genesis, s1.record, 2, kBf));     // another tape file
        CHECK(!VerifySessionStart(genesis, s1.record, 1, kBf + 1)); // another blocking factor
        SessionRecord r = s1.record;
        r.generation = 2;
        CHECK(!VerifySessionStart(genesis, r, 1, kBf));
        r = s1.record;
        r.prev[0] ^= std::byte{0x01};
        CHECK(!VerifySessionStart(genesis, r, 1, kBf));
        r = s1.record;
        r.C[0] ^= std::byte{0x01}; // another encapsulation, so other keys
        CHECK(!VerifySessionStart(genesis, r, 1, kBf));
        r = s1.record;
        r.E[1] ^= std::byte{0x01};
        CHECK(!VerifySessionStart(genesis, r, 1, kBf));
        r = s1.record;
        r.start_signature.number = 0; // the genesis signature's number
        CHECK(!VerifySessionStart(genesis, r, 1, kBf));
        // The genesis signature is not a start signature.
        r = s1.record;
        r.start_signature = genesis.signature;
        CHECK(!VerifySessionStart(genesis, r, 1, kBf));
    }

    // The card signs the statement at the end, once, and only for the open session.
    // The writer hands over the hash of what the session wrote; the card links it
    // to the session's number and predecessor itself.
    const Hash body1 = hash_of("statement of session 1");
    const Hash statement1 = StatementHashOf(genesis.uuid, 1, prev1, body1);
    CHECK_CARD_ERROR(issuer.EndSession(genesis.uuid, 2, body1), CardStatus::NoOpenSession);
    CHECK_CARD_ERROR(issuer.EndSession(genesis.uuid, 0, body1), CardStatus::NoOpenSession);
    CHECK(issuer.Remaining() == 14);
    const CardSignature statement_sig = EndWriteSession(issuer, s1, body1);
    CHECK(statement_sig.number == 2 && issuer.Remaining() == 13);
    CHECK(VerifyStatementSignature(issuer_key, genesis.uuid, 1, statement1, statement_sig));
    CHECK(!VerifyStatementSignature(issuer_key, genesis.uuid, 1, body1, statement_sig)); // the card signed the link
    CHECK(!VerifyStatementSignature(issuer_key, genesis.uuid, 1, hash_of("another statement"), statement_sig));
    CHECK(!VerifyStatementSignature(issuer_key, genesis.uuid, 2, statement1, statement_sig));
    // A start signature cannot pass as a statement signature, nor the other way round.
    CHECK(!VerifyStatementSignature(issuer_key, genesis.uuid, 1, statement1, s1.record.start_signature));
    {
        SessionRecord r = s1.record;
        r.start_signature = statement_sig;
        CHECK(!VerifySessionStart(genesis, r, 1, kBf));
    }
    CHECK_CARD_ERROR(issuer.EndSession(genesis.uuid, 1, body1), CardStatus::NoOpenSession);
    CHECK_CARD_ERROR(EndWriteSession(issuer, s1, body1), CardStatus::NoOpenSession);
    CHECK(issuer.Remaining() == 13);
    {
        const auto ledger = issuer.Ledger();
        CHECK(ledger[0].sessions == 1 && !ledger[0].session_open && ledger[0].newest == statement1);
    }

    // ·· session 2 ··
    // The card knows the tape's newest statement and starts nothing that does not continue from it.
    CHECK_CARD_ERROR(BeginWriteSession(issuer, genesis, hash_of("made up"), 2, kBf), CardStatus::WrongPrevious);
    CHECK(issuer.Remaining() == 13 && issuer.Ledger()[0].sessions == 1); // a refusal costs nothing
    WriteSession s2 = BeginWriteSession(issuer, genesis, statement1, 2, kBf);
    CHECK(s2.record.generation == 2);
    CHECK(s2.record.start_signature.number == 3);
    CHECK(VerifySessionStart(genesis, s2.record, 2, kBf));
    CHECK(s2.record.C != s1.record.C);
    CHECK(!same_key(s2.data_key, s1.data_key));
    CHECK(!same_key(s2.index_key, s1.index_key));
    CHECK(same_key(s2.name_key, s1.name_key)); // name tags must match across a tape's sessions
    // The same key is available without a session, and costs no signature.
    {
        const std::uint32_t before = issuer.Remaining();
        CHECK(same_key(issuer.NameKey(genesis.uuid), s1.name_key));
        CHECK(issuer.Remaining() == before);
        TapeUuid stranger = genesis.uuid;
        stranger[0] ^= std::byte{0x01};
        CHECK_CARD_ERROR(issuer.NameKey(stranger), CardStatus::UnknownTape);
    }
    // Session 1's start signature is not session 2's.
    {
        SessionRecord r = s2.record;
        r.start_signature = s1.record.start_signature;
        CHECK(!VerifySessionStart(genesis, r, 2, kBf));
    }

    // ·· a run that stops before its statement ··
    std::puts("-- sessions: an abandoned run, and one step back when a manifest never reached the tape");
    // Session 2 never ends. The next run continues from the same statement under a new number.
    WriteSession s3 = BeginWriteSession(issuer, genesis, statement1, 2, kBf);
    CHECK(s3.record.generation == 3 && s3.record.start_signature.number == 4);
    CHECK_CARD_ERROR(EndWriteSession(issuer, s2, hash_of("too late")), CardStatus::NoOpenSession);
    const Hash statement3 = StatementHashOf(genesis.uuid, 3, statement1, hash_of("statement of session 3"));
    CHECK(EndWriteSession(issuer, s3, hash_of("statement of session 3")).number == 5);

    // Session 3's statement was signed but its manifest was lost: the tape still
    // ends at statement 1. The card allows that one step back, once.
    WriteSession s4 = BeginWriteSession(issuer, genesis, statement1, 2, kBf);
    CHECK(s4.record.generation == 4 && s4.record.start_signature.number == 6);
    CHECK(issuer.Ledger()[0].newest == statement1 && issuer.Ledger()[0].session_open);
    // Having gone back, the card has forgotten statement 3, and it never goes back two steps.
    CHECK_CARD_ERROR(BeginWriteSession(issuer, genesis, statement3, 2, kBf), CardStatus::WrongPrevious);
    CHECK_CARD_ERROR(BeginWriteSession(issuer, genesis, prev1, 2, kBf), CardStatus::WrongPrevious);
    const Hash body4 = hash_of("statement of session 4");
    const Hash statement4 = StatementHashOf(genesis.uuid, 4, statement1, body4);
    CHECK(EndWriteSession(issuer, s4, body4).number == 7);
    {
        const auto ledger = issuer.Ledger();
        CHECK(ledger.size() == 1 && ledger[0].uuid == genesis.uuid && ledger[0].sessions == 4 &&
              !ledger[0].finished && !ledger[0].session_open && ledger[0].newest == statement4);
    }

    // ·· finish ··
    CHECK_CARD_ERROR(issuer.Finish(genesis.uuid, hash_of("not the newest")), CardStatus::WrongPrevious);
    CHECK(issuer.Remaining() == 8 && !issuer.Ledger()[0].finished);
    const CardSignature final_sig = issuer.Finish(genesis.uuid, statement4);
    CHECK(final_sig.number == 8);
    CHECK(issuer.Remaining() == 7);
    CHECK(VerifyFinal(issuer_key, genesis.uuid, statement4, final_sig));
    CHECK(!VerifyFinal(issuer_key, genesis.uuid, statement1, final_sig));
    CHECK(!VerifyFinal(issuer_key, genesis.uuid, statement4, statement_sig));
    CHECK_CARD_ERROR(issuer.BeginSession(genesis.uuid, statement4, hash_of("k")), CardStatus::TapeFinished);
    CHECK_CARD_ERROR(BeginWriteSession(issuer, genesis, statement4, 3, kBf), CardStatus::TapeFinished);
    CHECK_CARD_ERROR(issuer.EndSession(genesis.uuid, 4, body4), CardStatus::TapeFinished);
    CHECK_CARD_ERROR(issuer.Finish(genesis.uuid, statement4), CardStatus::TapeFinished);
    CHECK(issuer.Remaining() == 7); // refusals cost nothing
    CHECK(issuer.Ledger()[0].finished && issuer.Ledger()[0].sessions == 4);

    // ·· a second tape on the same card ··
    std::puts("-- a second tape: its own UUID, key pair and name key; the key list cannot be replaced");
    SoftOpeningCard late_card(kClientPin, 4);
    const std::vector<OpeningKey> new_list{key_list[0], late_card.PublicKey()};
    issuer.Login(kAdminPin);
    CHECK_CARD_ERROR(issuer.LoadKeyList(new_list), CardStatus::AlreadyInitialised);
    issuer.Logout();
    CHECK(KeyListHash(issuer.KeyList()) == KeyListHash(key_list));
    const TapeGenesis genesis2 = StartTape(issuer);
    CHECK(VerifyGenesis(genesis2));
    CHECK(genesis2.uuid != genesis.uuid);
    CHECK(genesis2.keys.wraps.size() == key_list.size());
    CHECK(genesis2.key_list_hash == genesis.key_list_hash); // the same clients as the first tape
    CHECK(HybridPublicHash(genesis2.keys.tape_pub) != HybridPublicHash(genesis.keys.tape_pub));
    CHECK(genesis2.signature.number == 9);
    // The first tape's newest statement means nothing on the second.
    CHECK_CARD_ERROR(BeginWriteSession(issuer, genesis2, statement4, 1, kBf), CardStatus::WrongPrevious);
    WriteSession t2s1 = BeginWriteSession(issuer, genesis2, GenesisHash(genesis2), 1, kBf);
    CHECK(t2s1.record.generation == 1); // sessions are numbered per tape
    CHECK(!same_key(t2s1.name_key, s1.name_key));
    // A session of tape 2 does not verify as a session of tape 1.
    CHECK(VerifySessionStart(genesis2, t2s1.record, 1, kBf));
    CHECK(!VerifySessionStart(genesis, t2s1.record, 1, kBf));
    CHECK(issuer.Ledger().size() == 2 && issuer.Ledger()[1].uuid == genesis2.uuid);

    // A changed set of opening cards means another issuer card, with its own key.
    SimIssuerCard issuer_b = make_issuer(new_list, 4);
    const TapeGenesis genesis3 = StartTape(issuer_b);
    CHECK(VerifyGenesis(genesis3));
    CHECK(VerifyGenesis(genesis)); // the old tape is untouched by the new card
    CHECK(genesis3.keys.wraps.size() == 2);
    CHECK(genesis3.key_list_hash == KeyListHash(new_list) && genesis3.key_list_hash != genesis.key_list_hash);
    CHECK(genesis3.issuer != issuer_key && genesis3.signature.number == 0); // its own key, its own numbering
    WriteSession t3s1 = BeginWriteSession(issuer_b, genesis3, GenesisHash(genesis3), 1, kBf);
    CHECK(VerifySessionStart(genesis3, t3s1.record, 1, kBf));
    {
        TapeGenesis under_other_card = genesis3;
        under_other_card.issuer = issuer_key;
        CHECK(!VerifySessionStart(under_other_card, t3s1.record, 1, kBf));
    }

    // ·· restore ··
    std::puts("-- restore: any one opening card and its PIN open the tape");
    for (std::size_t i = 0; i < cards.size(); ++i)
    {
        SoftOpeningCard &card = cards[i];
        const std::uint32_t before = card.UnwrapsRemaining();
        CHECK_CARD_ERROR(UnwrapTapeKey(card, genesis.keys), CardStatus::PinRequired);
        CHECK(card.UnwrapsRemaining() == before);

        card.Login(kClientPin);
        UnwrapResult opened = UnwrapTapeKey(card, genesis.keys);
        card.Logout();
        CHECK(opened.status == UnwrapStatus::Ok && opened.tape_secret.has_value());
        CHECK(card.UnwrapsRemaining() == before - 1);
        if (!opened.tape_secret)
            continue;

        // The keys of both sessions come out exactly as the writer had them.
        const SessionReadKeys k1 = OpenSession(*opened.tape_secret, genesis.keys.tape_pub, genesis.uuid, s1.record);
        const SessionReadKeys k2 = OpenSession(*opened.tape_secret, genesis.keys.tape_pub, genesis.uuid, s2.record);
        CHECK(same_key(k1.data_key, s1.data_key) && same_key(k1.index_key, s1.index_key));
        CHECK(same_key(k2.data_key, s2.data_key) && same_key(k2.index_key, s2.index_key));

        std::vector<std::byte> plain(block.size());
        CHECK(AesGcmOpen(k1.data_key.span(), nonce, {}, sealed_block, plain) &&
              std::equal(plain.begin(), plain.end(), block.begin(), block.end()));
        // Session 2's key does not open session 1's block.
        CHECK(!AesGcmOpen(k2.data_key.span(), nonce, {}, sealed_block, plain));

        // A session record read against the wrong tape or number gives other keys.
        TapeUuid other_uuid = genesis.uuid;
        other_uuid[0] ^= std::byte{0x01};
        CHECK(!same_key(OpenSession(*opened.tape_secret, genesis.keys.tape_pub, other_uuid, s1.record).data_key,
                        s1.data_key));
        SessionRecord renumbered = s1.record;
        renumbered.generation = 2;
        CHECK(!same_key(OpenSession(*opened.tape_secret, genesis.keys.tape_pub, genesis.uuid, renumbered).data_key,
                        s1.data_key));
    }

    // Tape 3 was started by the card with the other list: card 0 and the late card open it, card 1 does not.
    cards[0].Login(kClientPin);
    CHECK(UnwrapTapeKey(cards[0], genesis3.keys).status == UnwrapStatus::Ok);
    cards[0].Logout();
    late_card.Login(kClientPin);
    {
        UnwrapResult opened = UnwrapTapeKey(late_card, genesis3.keys);
        CHECK(opened.status == UnwrapStatus::Ok);
        if (opened.tape_secret)
            CHECK(same_key(OpenSession(*opened.tape_secret, genesis3.keys.tape_pub, genesis3.uuid, t3s1.record).data_key,
                           t3s1.data_key));
        // A card added later cannot open a tape started before it was in the list.
        const std::uint32_t before = late_card.UnwrapsRemaining();
        UnwrapResult old_tape = UnwrapTapeKey(late_card, genesis.keys);
        CHECK(old_tape.status == UnwrapStatus::NotARecipient && !old_tape.tape_secret);
        CHECK(late_card.UnwrapsRemaining() == before); // and asking cost the card nothing
    }
    late_card.Logout();
    cards[1].Login(kClientPin);
    CHECK(UnwrapTapeKey(cards[1], genesis3.keys).status == UnwrapStatus::NotARecipient);

    // ·· damaged wraps (card 1 is still logged in) ··
    std::puts("-- restore: damaged wraps are reported, never opened to a wrong key");
    {
        SoftOpeningCard &card = cards[1];
        TapeKeys damaged = genesis.keys;
        damaged.wraps[1].sealed[7] ^= std::byte{0x01};
        CHECK(UnwrapTapeKey(card, damaged).status == UnwrapStatus::Damaged);

        damaged = genesis.keys;
        damaged.wraps[1].C[700] ^= std::byte{0x01}; // ML-KEM answers with an unrelated secret
        CHECK(UnwrapTapeKey(card, damaged).status == UnwrapStatus::Damaged);

        damaged = genesis.keys;
        damaged.tape_pub = genesis2.keys.tape_pub; // wraps moved under another tape's public key
        CHECK(UnwrapTapeKey(card, damaged).status == UnwrapStatus::Damaged);

        // A wrap made for card 0, relabelled as card 1's.
        damaged = genesis.keys;
        damaged.wraps[1] = genesis.keys.wraps[0];
        damaged.wraps[1].recipient = genesis.keys.wraps[1].recipient;
        CHECK(UnwrapTapeKey(card, damaged).status == UnwrapStatus::Damaged);

        // A P-384 part that is not a point on the curve: the card refuses it, and
        // that happens before it spends an ML-KEM decapsulation.
        damaged = genesis.keys;
        damaged.wraps[1].E[60] ^= std::byte{0x01};
        const std::uint32_t before = card.UnwrapsRemaining();
        CHECK(UnwrapTapeKey(card, damaged).status == UnwrapStatus::Damaged);
        CHECK(card.UnwrapsRemaining() == before);

        // The undamaged tape still opens afterwards.
        CHECK(UnwrapTapeKey(card, genesis.keys).status == UnwrapStatus::Ok);
        card.Logout();
    }
}

// An opening card of a kind this build has no code for: it only says what it is.
// Any operation on it would be a bug in the caller, so each one is counted.
class ForeignOpeningCard final : public OpeningCard
{
public:
    OpeningKey key{"MLKEM768-P256", std::vector<std::byte>(1184, std::byte{0x11}),
                   std::vector<std::byte>(65, std::byte{0x04})};
    int operations = 0;

    OpeningKey PublicKey() override { return key; }
    std::uint32_t UnwrapsRemaining() override { return 1; }
    void Login(std::string_view) override { ++operations; }
    void Logout() override {}
    SecureBytes<kP384SharedSize> P384Agree(std::span<const std::byte, kP384PublicSize>) override
    {
        ++operations;
        throw CardError(CardStatus::InvalidArgument, "foreign card: no P-384 key");
    }
    SecureBytes<kMlKemSharedSize> MlKemDecaps(std::span<const std::byte, kMlKemCiphertextSize>) override
    {
        ++operations;
        throw CardError(CardStatus::InvalidArgument, "foreign card: no ML-KEM-1024 key");
    }
};

static void test_foreign_wraps(std::vector<SoftOpeningCard> &cards, std::span<const OpeningKey> key_list)
{
    std::puts("-- suites: a tape may carry a wrap for a pairing this build does not know");
    SimIssuerCard issuer = make_issuer(key_list, 8);
    ForeignOpeningCard foreign_card;

    // A tape as a later writer might start it: our three cards, and between them
    // one card of another kind, with other sizes.
    TapeGenesis genesis;
    genesis.issuer = issuer.PublicKey();
    genesis.key_list_hash = KeyListHash(key_list);
    genesis.keys = CreateTapeKeys(key_list);
    KeyWrap foreign;
    foreign.suite = foreign_card.key.suite;
    foreign.recipient = OpeningKeyHash(foreign_card.key);
    foreign.C.assign(1088, std::byte{0x5c});
    foreign.E.assign(65, std::byte{0x04});
    foreign.sealed.assign(96, std::byte{0x7e});
    genesis.keys.wraps.insert(genesis.keys.wraps.begin() + 1, foreign);
    const IssuerCard::NewTapeResult started = issuer.NewTape(TapeKeysHash(genesis.keys));
    genesis.uuid = started.uuid;
    genesis.signature = started.genesis_signature;
    genesis.certificate = *IssuerCertificateFromBytes(issuer.Certificate());

    // The tape-start signature covers the foreign wrap: it is hashed without being understood.
    CHECK(VerifyGenesis(genesis));
    // And it survives the trip through JSON byte for byte.
    const std::string json = GenesisToJson(genesis);
    const auto back = GenesisFromJson(json);
    CHECK(back && back->keys.wraps == genesis.keys.wraps && VerifyGenesis(*back));
    CHECK(back && back->keys.wraps[1].suite == "MLKEM768-P256" && back->keys.wraps[1].C.size() == 1088);

    // Our cards open their own wraps as before; the foreign wrap is not in their way.
    for (std::size_t i = 0; i < cards.size(); ++i)
    {
        cards[i].Login(kClientPin);
        CHECK(UnwrapTapeKey(cards[i], genesis.keys).status == UnwrapStatus::Ok);
        cards[i].Logout();
    }

    // A card of the other kind is told plainly, and is not asked to do anything.
    {
        const UnwrapResult r = UnwrapTapeKey(foreign_card, genesis.keys);
        CHECK(r.status == UnwrapStatus::UnsupportedSuite && !r.tape_secret);
        CHECK(foreign_card.operations == 0);
        ForeignOpeningCard stranger;
        stranger.key.mlkem[0] ^= std::byte{0x01};
        CHECK(UnwrapTapeKey(stranger, genesis.keys).status == UnwrapStatus::NotARecipient);
    }

    // A tag cannot be changed after the fact: the signature is over the tags too.
    {
        TapeGenesis g = genesis;
        g.keys.wraps[1].suite = "MLKEM768-P384"; // the foreign wrap renamed
        CHECK(!VerifyGenesis(g));
        g = genesis;
        g.keys.wraps[0].suite = "MLKEM768-P256"; // one of ours renamed
        CHECK(!VerifyGenesis(g));

        // A wrap for our card under another tag, or with parts of the wrong size,
        // is damage. The card is not asked to work on it.
        cards[0].Login(kClientPin);
        const std::uint32_t before = cards[0].UnwrapsRemaining();
        CHECK(UnwrapTapeKey(cards[0], g.keys).status == UnwrapStatus::Damaged);
        g = genesis;
        g.keys.wraps[0].C.pop_back();
        CHECK(UnwrapTapeKey(cards[0], g.keys).status == UnwrapStatus::Damaged);
        g = genesis;
        g.keys.wraps[0].E.push_back(std::byte{0});
        CHECK(UnwrapTapeKey(cards[0], g.keys).status == UnwrapStatus::Damaged);
        g = genesis;
        g.keys.wraps[0].sealed.clear();
        CHECK(UnwrapTapeKey(cards[0], g.keys).status == UnwrapStatus::Damaged);
        CHECK(cards[0].UnwrapsRemaining() == before);
        cards[0].Logout();
    }

    // In JSON a wrap must have a usable tag.
    {
        std::string bad = json;
        const auto at = bad.find("MLKEM768-P256");
        CHECK(at != std::string::npos);
        bad.replace(at, 13, "MLKEM768 P256");
        CHECK(!GenesisFromJson(bad));
        bad = json;
        bad.replace(bad.find("\"suite\""), 7, "\"suitE\"");
        CHECK(!GenesisFromJson(bad));
    }

    // The issuer card stores a key list as it is, whatever the suites, but not nonsense.
    std::puts("-- suites: the issuer card stores any well-formed list; the writer decides what it can wrap to");
    {
        std::vector<OpeningKey> mixed(key_list.begin(), key_list.end());
        mixed.push_back(foreign_card.key);
        // A list is loaded once, so this needs a card of its own.
        SimIssuerCard picky(kAdminPin, 4);
        picky.Login(kAdminPin);
        picky.GenerateKeys();
        std::vector<OpeningKey> nonsense = mixed;
        nonsense[0].suite = "has space";
        CHECK_CARD_ERROR(picky.LoadKeyList(nonsense), CardStatus::InvalidArgument);
        nonsense = mixed;
        nonsense[3].trad.clear();
        CHECK_CARD_ERROR(picky.LoadKeyList(nonsense), CardStatus::InvalidArgument);
        CHECK(picky.KeyList().empty()); // a refused list changes nothing, and uses up nothing
        picky.LoadKeyList(mixed);
        CertifyIssuer(picky, kAdminPin);
        CHECK(picky.KeyList() == mixed);
        picky.Logout();

        // This writer cannot wrap to the fourth card, so it starts no tape at all,
        // and the card's signature supply is untouched.
        CHECK_THROWS(StartTape(picky));
        CHECK(picky.Remaining() == 4 && picky.Ledger().empty());
    }
}

static void test_issuer_supply(std::span<const OpeningKey> key_list)
{
    std::puts("-- issuer card: signatures are held back, so what was started can always be ended");
    const Hash any = hash_of("x");
    SimIssuerCard issuer = make_issuer(key_list, 4);
    CHECK(issuer.Remaining() == 4 && issuer.HeldBack() == 0);
    const TapeGenesis genesis = StartTape(issuer);
    const Hash start = GenesisHash(genesis);
    CHECK(issuer.Remaining() == 3 && issuer.HeldBack() == 1); // one is kept for closing this tape
    WriteSession s1 = BeginWriteSession(issuer, genesis, start, 1, kBf);
    CHECK(s1.record.generation == 1);
    CHECK(issuer.Remaining() == 2 && issuer.HeldBack() == 2); // and one for this session's statement

    // Both signatures that are left are spoken for. The open session cannot be
    // pushed aside by one that could never be ended, and no tape is started.
    CHECK_CARD_ERROR(issuer.BeginSession(genesis.uuid, start, any), CardStatus::SupplyExhausted);
    CHECK_CARD_ERROR(BeginWriteSession(issuer, genesis, start, 1, kBf), CardStatus::SupplyExhausted);
    CHECK_CARD_ERROR(issuer.NewTape(any), CardStatus::SupplyExhausted);
    CHECK_CARD_ERROR(StartTape(issuer), CardStatus::SupplyExhausted);
    CHECK(issuer.Remaining() == 2 && issuer.Ledger().size() == 1 && issuer.Ledger()[0].session_open &&
          issuer.Ledger()[0].sessions == 1);
    const CardSignature statement_sig = EndWriteSession(issuer, s1, any);
    const Hash statement1 = StatementHashOf(genesis.uuid, 1, start, any);
    CHECK(issuer.Remaining() == 1 && issuer.HeldBack() == 1);

    // The last signature belongs to the closing. Nothing else gets it.
    CHECK_CARD_ERROR(issuer.BeginSession(genesis.uuid, statement1, any), CardStatus::SupplyExhausted);
    CHECK_CARD_ERROR(issuer.NewTape(any), CardStatus::SupplyExhausted);
    CHECK_CARD_ERROR(StartTape(issuer), CardStatus::SupplyExhausted);
    {
        // No session was counted, no tape appeared and the tape was not closed by the failed calls.
        const auto ledger = issuer.Ledger();
        CHECK(ledger.size() == 1 && ledger[0].sessions == 1 && !ledger[0].finished &&
              ledger[0].newest == statement1);
        CHECK(issuer.Remaining() == 1 && issuer.HeldBack() == 1);
    }
    const CardSignature final_sig = issuer.Finish(genesis.uuid, statement1);
    CHECK(VerifyFinal(issuer.PublicKey(), genesis.uuid, statement1, final_sig));
    CHECK(issuer.Remaining() == 0 && issuer.HeldBack() == 0 && issuer.Ledger()[0].finished);
    CHECK_CARD_ERROR(issuer.NewTape(any), CardStatus::SupplyExhausted);

    // A tape that could never be closed is not started: one signature is not enough for one.
    {
        SimIssuerCard one = make_issuer(key_list, 1);
        CHECK_CARD_ERROR(StartTape(one), CardStatus::SupplyExhausted);
        CHECK(one.Remaining() == 1 && one.HeldBack() == 0 && one.Ledger().empty());
        // Two start a tape and close it, with no session in between.
        SimIssuerCard two = make_issuer(key_list, 2);
        const TapeGenesis empty_tape = StartTape(two);
        CHECK(two.Remaining() == 1 && two.HeldBack() == 1);
        CHECK_CARD_ERROR(BeginWriteSession(two, empty_tape, GenesisHash(empty_tape), 1, kBf),
                         CardStatus::SupplyExhausted);
        CHECK(VerifyFinal(two.PublicKey(), empty_tape.uuid, GenesisHash(empty_tape),
                          two.Finish(empty_tape.uuid, GenesisHash(empty_tape))));
        CHECK(two.Remaining() == 0 && two.HeldBack() == 0);
    }

    // Two open tapes on one card. What is held back counts every open tape and
    // every open session, whichever tape asks.
    {
        SimIssuerCard card = make_issuer(key_list, 8);
        const TapeGenesis a = StartTape(card);
        const TapeGenesis b = StartTape(card);
        CHECK(card.Remaining() == 6 && card.HeldBack() == 2);
        WriteSession a1 = BeginWriteSession(card, a, GenesisHash(a), 1, kBf);
        CHECK(card.Remaining() == 5 && card.HeldBack() == 3);
        WriteSession b1 = BeginWriteSession(card, b, GenesisHash(b), 1, kBf);
        CHECK(card.Remaining() == 4 && card.HeldBack() == 4);
        // Everything left is spoken for: a's statement and closing, b's statement and closing.
        CHECK_CARD_ERROR(StartTape(card), CardStatus::SupplyExhausted);
        CHECK_CARD_ERROR(BeginWriteSession(card, a, GenesisHash(a), 1, kBf), CardStatus::SupplyExhausted);
        CHECK(card.Ledger()[0].session_open && card.Ledger()[0].sessions == 1); // a's session was not abandoned
        EndWriteSession(card, a1, hash_of("statement of a1"));
        EndWriteSession(card, b1, hash_of("statement of b1"));
        const Hash a_statement = StatementHashOf(a.uuid, 1, GenesisHash(a), hash_of("statement of a1"));
        const Hash b_statement = StatementHashOf(b.uuid, 1, GenesisHash(b), hash_of("statement of b1"));
        CHECK(card.Remaining() == 2 && card.HeldBack() == 2);
        CHECK_CARD_ERROR(BeginWriteSession(card, a, a_statement, 2, kBf), CardStatus::SupplyExhausted);
        CHECK_CARD_ERROR(BeginWriteSession(card, b, b_statement, 2, kBf), CardStatus::SupplyExhausted);
        card.Finish(a.uuid, a_statement);
        card.Finish(b.uuid, b_statement);
        CHECK(card.Remaining() == 0 && card.HeldBack() == 0);
        CHECK(card.Ledger()[0].finished && card.Ledger()[1].finished);
    }

    // A session that replaces an abandoned one takes over the signature held back
    // for it, and closing a tape with an open session gives both back.
    {
        SimIssuerCard card = make_issuer(key_list, 5);
        const TapeGenesis tape = StartTape(card);
        WriteSession stopped = BeginWriteSession(card, tape, GenesisHash(tape), 1, kBf);
        CHECK(card.Remaining() == 3 && card.HeldBack() == 2);
        WriteSession next = BeginWriteSession(card, tape, GenesisHash(tape), 1, kBf); // costs one, holds back no more
        CHECK(next.record.generation == 2 && card.Remaining() == 2 && card.HeldBack() == 2);
        CHECK_CARD_ERROR(EndWriteSession(card, stopped, any), CardStatus::NoOpenSession);
        CHECK(card.Remaining() == 2);
        card.Finish(tape.uuid, GenesisHash(tape)); // session 2 is abandoned with it
        CHECK(card.Remaining() == 1 && card.HeldBack() == 0);
    }

    // What the first card signed still verifies, and another card's key does not accept it.
    CHECK(VerifyGenesis(genesis));
    CHECK(VerifySessionStart(genesis, s1.record, 1, kBf));
    CHECK(VerifyStatementSignature(issuer.PublicKey(), genesis.uuid, 1, statement1, statement_sig));
    SimIssuerCard stranger = make_issuer(key_list, 1);
    TapeGenesis forged = genesis;
    forged.issuer = stranger.PublicKey();
    CHECK(!VerifyGenesis(forged));
    CHECK(!VerifySessionStart(forged, s1.record, 1, kBf));
    CHECK(!VerifyStatementSignature(stranger.PublicKey(), genesis.uuid, 1, statement1, statement_sig));
}

// Found by the security review of 2026-12-03: the card used to sign, and adopt
// as the tape's newest, any hash the writer handed it at the end of a session.
// A writer could so make it forget the newest statements (and keep appending to
// a rolled-back tape), or sign a statement that skips sessions. Now the card
// builds each link itself, from its own record of the session.
static void test_statement_links(std::span<const OpeningKey> key_list)
{
    std::puts("-- statements: the card links them itself; no old hash becomes the newest");
    SimIssuerCard issuer = make_issuer(key_list, 32);
    const TapeGenesis genesis = StartTape(issuer);
    const TapeUuid &uuid = genesis.uuid;
    const Hash start = GenesisHash(genesis);

    // Sessions 1 to 3, as an honest writer makes them.
    std::vector<Hash> statement{start}; // statement[g]: the hash the card holds after session g
    for (std::uint64_t g = 1; g <= 3; ++g)
    {
        WriteSession s = BeginWriteSession(issuer, genesis, statement.back(), static_cast<std::uint32_t>(g), kBf);
        const Hash body = hash_of("session " + std::to_string(g));
        EndWriteSession(issuer, s, body);
        statement.push_back(StatementHashOf(uuid, g, statement.back(), body));
    }
    CHECK(issuer.Ledger()[0].newest == statement[3]);

    // Rollback: a writer ends session 4 with the hash of statement 1 as its body,
    // hoping the card then holds statement 1 as the tape's newest.
    {
        WriteSession s4 = BeginWriteSession(issuer, genesis, statement[3], 4, kBf);
        const CardSignature sig = EndWriteSession(issuer, s4, statement[1]);
        const Hash what_card_holds = StatementHashOf(uuid, 4, statement[3], statement[1]);
        CHECK(issuer.Ledger()[0].newest == what_card_holds && what_card_holds != statement[1]);
        // The signature is on the linked hash, not on statement 1.
        CHECK(!VerifyStatementSignature(issuer.PublicKey(), uuid, 4, statement[1], sig));
        CHECK(VerifyStatementSignature(issuer.PublicKey(), uuid, 4, what_card_holds, sig));
        // So no later session can start two or more steps back.
        CHECK_CARD_ERROR(BeginWriteSession(issuer, genesis, statement[1], 5, kBf), CardStatus::WrongPrevious);
        CHECK_CARD_ERROR(BeginWriteSession(issuer, genesis, statement[2], 5, kBf), CardStatus::WrongPrevious);
        CHECK_CARD_ERROR(BeginWriteSession(issuer, genesis, start, 5, kBf), CardStatus::WrongPrevious);
        CHECK_CARD_ERROR(issuer.Finish(uuid, statement[1]), CardStatus::WrongPrevious);
        statement.push_back(what_card_holds);
    }

    // Skipping sessions: a writer asks for the signature of a statement whose prev
    // is statement 1, made in a session the card started from statement 4.
    {
        WriteSession s5 = BeginWriteSession(issuer, genesis, statement[4], 5, kBf);
        const Hash body = hash_of("session 5, claiming to follow session 1");
        const Hash claimed = StatementHashOf(uuid, 5, statement[1], body);
        const CardSignature sig = issuer.EndSession(uuid, s5.record.generation, body);
        CHECK(!VerifyStatementSignature(issuer.PublicKey(), uuid, 5, claimed, sig));
        CHECK(VerifyStatementSignature(issuer.PublicKey(), uuid, 5, StatementHashOf(uuid, 5, statement[4], body),
                                       sig));
    }

    // A writer whose own idea of the session's prev differs from the card's
    // notices at once: EndWriteSession checks the signature against its own link.
    {
        WriteSession s6 = BeginWriteSession(issuer, genesis, issuer.Ledger()[0].newest, 6, kBf);
        s6.record.prev = statement[1];
        CHECK_THROWS(EndWriteSession(issuer, s6, hash_of("session 6")));
    }
}

static void test_opening_card_rules()
{
    std::puts("-- opening card: PIN gate and lifetime unwrap limit");
    SoftOpeningCard card(kClientPin, 1);
    const OpeningKey card_key = card.PublicKey(); // readable without the PIN
    CHECK(card_key.suite == kSuiteMlKem1024P384);
    const HybridPublicKey pub = SupportedOpeningKey(card_key).value();
    const HybridEncapsulation enc = HybridEncaps(pub);

    CHECK_CARD_ERROR(card.P384Agree(enc.E), CardStatus::PinRequired);
    CHECK_CARD_ERROR(card.MlKemDecaps(enc.C), CardStatus::PinRequired);
    CHECK_CARD_ERROR(card.Login("0000"), CardStatus::WrongPin);
    CHECK(card.UnwrapsRemaining() == 1);

    card.Login(kClientPin);
    // The two raw answers, combined outside the card, give the sender's secret.
    const auto ss_p384 = card.P384Agree(enc.E);
    const auto ss_mlkem = card.MlKemDecaps(enc.C);
    CHECK(same_key(HybridCombine(ss_mlkem.span(), ss_p384.span(), enc.E, pub.p384), enc.shared));
    CHECK(card.UnwrapsRemaining() == 0);

    // The limit counts ML-KEM decapsulations; the P-384 half is not limited.
    CHECK_CARD_ERROR(card.MlKemDecaps(enc.C), CardStatus::UnwrapLimitReached);
    CHECK(ConstantTimeEqual(card.P384Agree(enc.E).span(), ss_p384.span()));

    // A point that is not on the curve is refused.
    auto off_curve = enc.E;
    off_curve[70] ^= std::byte{0x01};
    CHECK_CARD_ERROR(card.P384Agree(off_curve), CardStatus::InvalidArgument);

    card.Logout();
    CHECK_CARD_ERROR(card.P384Agree(enc.E), CardStatus::PinRequired);

    // A used-up card reports the limit through the restore path as well.
    card.Login(kClientPin);
    const std::array<OpeningKey, 1> list{card_key};
    const TapeKeys keys = CreateTapeKeys(list);
    CHECK_CARD_ERROR(UnwrapTapeKey(card, keys), CardStatus::UnwrapLimitReached);
}

static std::string hex_of(std::span<const std::byte> b)
{
    static const char digits[] = "0123456789abcdef";
    std::string s;
    for (const std::byte x : b)
    {
        s.push_back(digits[std::to_integer<unsigned>(x) >> 4]);
        s.push_back(digits[std::to_integer<unsigned>(x) & 15]);
    }
    return s;
}

static void test_certificates(std::span<const OpeningKey> key_list)
{
    std::puts("-- certificates: a master card vouches for each writer card; clients trust masters");
    using tapir::security::testing::SimMasterCard;
    using tapir::security::testing::TestMaster;
    MasterCard &master_a = TestMaster();
    SimMasterCard master_b("master-b-1618", 4);
    master_b.Login("master-b-1618");
    master_b.GenerateKeys();
    CHECK(master_b.PublicKey().scheme == CardSignatureScheme::LmsSha256);
    CHECK(IssuerFingerprint(master_b.PublicKey()) != IssuerFingerprint(master_a.PublicKey()));

    // A master card certifies only after its PIN, and each certificate costs one signature.
    {
        SimMasterCard locked("master-c-1414", 4);
        locked.Login("master-c-1414");
        const IssuerPublicKey key = locked.GenerateKeys();
        locked.Logout();
        CHECK_CARD_ERROR(locked.Certify(key, Hash{}), CardStatus::PinRequired);
        CHECK(locked.Remaining() == 4);
        locked.Login("master-c-1414");
        const IssuerCertificate c = locked.Certify(key, Hash{});
        CHECK(c.signature.number == 0 && locked.Remaining() == 3 && c.master == key);
        CHECK(VerifyIssuerCertificate(c, key, Hash{}));
    }

    // The roles do not mix: a master card starts no tape, an issuer card certifies nothing.
    {
        using tapir::security::testing::SimTransport;
        auto as_master = std::make_unique<SimTransport>();
        as_master->Install(kAdminPin, 4, 1);
        ApduIssuerCard master_as_issuer(std::move(as_master));
        master_as_issuer.Login(kAdminPin);
        master_as_issuer.GenerateKeys();
        CHECK_THROWS(master_as_issuer.LoadKeyList(key_list));
        CHECK_THROWS(master_as_issuer.NewTape(Hash{}));
        auto as_issuer = std::make_unique<SimTransport>();
        as_issuer->Install(kAdminPin, 4, 0);
        ApduMasterCard issuer_as_master(std::move(as_issuer));
        issuer_as_master.Login(kAdminPin);
        const IssuerPublicKey k = issuer_as_master.GenerateKeys();
        CHECK_THROWS(issuer_as_master.Certify(k, Hash{}));
        CHECK(issuer_as_master.Remaining() == 4);
    }

    // A writer card no master vouches for starts no tape, and spends nothing.
    SimIssuerCard bare(kAdminPin, 4);
    bare.Login(kAdminPin);
    bare.GenerateKeys();
    bare.LoadKeyList(key_list);
    CHECK(bare.Certificate().empty());
    CHECK_CARD_ERROR(StartTape(bare), CardStatus::NotCertified);
    CHECK(bare.Remaining() == 4 && bare.Ledger().empty());

    // A certificate for another card, or for another key list, does not fit: refused before a signature.
    {
        SimIssuerCard wrong_card(kAdminPin, 4);
        wrong_card.Login(kAdminPin);
        wrong_card.GenerateKeys();
        wrong_card.LoadKeyList(key_list);
        const IssuerCertificate for_bare = master_a.Certify(bare.PublicKey(), KeyListHash(key_list));
        wrong_card.LoadCertificate(IssuerCertificateBytes(for_bare));
        CHECK_THROWS(StartTape(wrong_card));
        CHECK(wrong_card.Remaining() == 4);
        CHECK_CARD_ERROR(wrong_card.LoadCertificate(IssuerCertificateBytes(for_bare)), CardStatus::AlreadyInitialised);
    }
    {
        SimIssuerCard wrong_list(kAdminPin, 4);
        wrong_list.Login(kAdminPin);
        wrong_list.GenerateKeys();
        wrong_list.LoadKeyList(key_list);
        const IssuerCertificate other_list =
            master_a.Certify(wrong_list.PublicKey(), KeyListHash(key_list.first(1)));
        wrong_list.Logout();
        CHECK_CARD_ERROR(wrong_list.LoadCertificate(IssuerCertificateBytes(other_list)), CardStatus::PinRequired);
        wrong_list.Login(kAdminPin);
        wrong_list.LoadCertificate(IssuerCertificateBytes(other_list));
        CHECK_THROWS(StartTape(wrong_list));
        CHECK(wrong_list.Remaining() == 4);
    }

    // Two writer cards, each certified by one of the two masters.
    SimIssuerCard writer_a = make_issuer(key_list, 8); // certified by master A (make_issuer)
    SimIssuerCard writer_b(kAdminPin, 8);
    writer_b.Login(kAdminPin);
    writer_b.GenerateKeys();
    writer_b.LoadKeyList(key_list);
    CertifyIssuer(writer_b, kAdminPin, master_b);
    writer_b.Logout();
    const TapeGenesis tape_a = StartTape(writer_a);
    const TapeGenesis tape_b = StartTape(writer_b);
    CHECK(tape_a.certificate && tape_b.certificate && tape_a.certificate->master == master_a.PublicKey() &&
          tape_b.certificate->master == master_b.PublicKey());
    CHECK(VerifyGenesis(tape_a) && VerifyGenesis(tape_b));

    const Hash fp_a = IssuerFingerprint(master_a.PublicKey());
    const Hash fp_b = IssuerFingerprint(master_b.PublicKey());
    TrustPolicy both{{fp_a, fp_b}, {}};
    CHECK(VerifyTrust(tape_a, both) == TrustStatus::Ok);
    CHECK(VerifyTrust(tape_b, both) == TrustStatus::Ok);
    TrustPolicy only_a{{fp_a}, {}};
    CHECK(VerifyTrust(tape_a, only_a) == TrustStatus::Ok);
    CHECK(VerifyTrust(tape_b, only_a) == TrustStatus::UntrustedMaster);
    CHECK(VerifyTrust(tape_a, TrustPolicy{}) == TrustStatus::NothingTrusted);
    TrustPolicy revoked{{fp_a, fp_b}, {IssuerFingerprint(writer_a.PublicKey())}};
    CHECK(VerifyTrust(tape_a, revoked) == TrustStatus::RevokedWriter);
    CHECK(VerifyTrust(tape_b, revoked) == TrustStatus::Ok);

    // Tampering: each is caught, and by the right check.
    {
        TapeGenesis g = tape_a;
        g.certificate->signature.bytes[100] ^= std::byte{0x01};
        CHECK(VerifyTrust(g, both) == TrustStatus::BadCertificate && !VerifyGenesis(g));
        g = tape_b;
        g.certificate = tape_a.certificate; // master A's certificate is for writer A, not writer B
        CHECK(VerifyTrust(g, both) == TrustStatus::BadCertificate);
        g = tape_a;
        g.key_list_hash[0] ^= std::byte{0x01}; // another client's list
        CHECK(VerifyTrust(g, both) == TrustStatus::BadCertificate);
        g = tape_a;
        g.signature.bytes[200] ^= std::byte{0x01};
        CHECK(VerifyTrust(g, both) == TrustStatus::BadGenesis);
        g = tape_a;
        g.issuer = writer_b.PublicKey(); // writer B's key with writer A's certificate and signature
        CHECK(VerifyTrust(g, both) == TrustStatus::BadCertificate);
    }

    // The certificate travels with the tape start, through JSON, and is required there.
    {
        const auto back = GenesisFromJson(GenesisToJson(tape_b));
        CHECK(back && back->certificate == tape_b.certificate && VerifyTrust(*back, both) == TrustStatus::Ok);
        std::string json = GenesisToJson(tape_b);
        const auto at = json.find("\"issuer_cert\"");
        CHECK(at != std::string::npos);
        json.replace(at, 13, "\"issuer_cerT\"");
        // The field is optional (direct trust), so a tape stripped of its
        // certificate parses, but a client trusting only masters refuses it.
        const auto stripped = GenesisFromJson(json);
        CHECK(stripped && !stripped->certificate && VerifyTrust(*stripped, both) == TrustStatus::UntrustedWriter);
        CHECK(IssuerCertificateFromBytes(IssuerCertificateBytes(*tape_b.certificate)) == tape_b.certificate);
        auto cut = IssuerCertificateBytes(*tape_b.certificate);
        cut.pop_back();
        CHECK(!IssuerCertificateFromBytes(cut));
        CHECK(!IssuerCertificateFromBytes({}));
    }

    // The trust file.
    {
        std::string error;
        const std::string text = "# provider masters\n\nmaster " + hex_of(fp_a) + "\n  master\t" + hex_of(fp_b) +
                                 "  \r\nrevoked " + hex_of(IssuerFingerprint(writer_a.PublicKey())) + "\n";
        const auto policy = ParseTrustFile(text, error);
        CHECK(policy && policy->masters.size() == 2 && policy->revoked.size() == 1);
        CHECK(policy && VerifyTrust(tape_a, *policy) == TrustStatus::RevokedWriter &&
              VerifyTrust(tape_b, *policy) == TrustStatus::Ok);
        CHECK(!ParseTrustFile("master 1234\n", error) && error.find("line 1") != std::string::npos);
        CHECK(!ParseTrustFile("# ok\ntrusted " + hex_of(fp_a) + "\n", error) && error.find("line 2") != std::string::npos);
        CHECK(!ParseTrustFile("master " + hex_of(fp_a).substr(1) + "x\n", error));
        const auto empty = ParseTrustFile("# nothing\n", error);
        CHECK(empty && empty->masters.empty());
    }
}

// A stand-in for a PKCS#11 3.2 device with ML-DSA-87, for the test only: tapir
// itself never signs. The key is made by OpenSSL in this process.
class MlDsaTestMaster
{
public:
    MlDsaTestMaster() : key_(EVP_PKEY_Q_keygen(nullptr, nullptr, "ML-DSA-87"))
    {
        if (!key_)
            throw std::runtime_error("ML-DSA-87 key generation failed");
        std::size_t len = 0;
        EVP_PKEY_get_octet_string_param(key_, OSSL_PKEY_PARAM_PUB_KEY, nullptr, 0, &len);
        pub_.resize(len);
        EVP_PKEY_get_octet_string_param(key_, OSSL_PKEY_PARAM_PUB_KEY,
                                        reinterpret_cast<unsigned char *>(pub_.data()), len, &len);
    }
    ~MlDsaTestMaster() { EVP_PKEY_free(key_); }
    MlDsaTestMaster(const MlDsaTestMaster &) = delete;
    MlDsaTestMaster &operator=(const MlDsaTestMaster &) = delete;

    IssuerPublicKey PublicKey() const { return IssuerPublicKey{CardSignatureScheme::MlDsa87, pub_}; }

    IssuerCertificate Certify(const IssuerPublicKey &writer, const Hash &key_list_hash) const
    {
        const auto msg = IssuerCertMessage(writer, key_list_hash);
        EVP_MD_CTX *md = EVP_MD_CTX_new();
        std::vector<std::byte> sig(kMlDsa87SignatureSize);
        std::size_t len = sig.size();
        const bool ok = md && EVP_DigestSignInit_ex(md, nullptr, nullptr, nullptr, nullptr, key_, nullptr) == 1 &&
                        EVP_DigestSign(md, reinterpret_cast<unsigned char *>(sig.data()), &len,
                                       reinterpret_cast<const unsigned char *>(msg.data()), msg.size()) == 1;
        EVP_MD_CTX_free(md);
        if (!ok || len != sig.size())
            throw std::runtime_error("ML-DSA-87 signing failed");
        return IssuerCertificate{PublicKey(), CardSignature{0, std::move(sig)}};
    }

private:
    EVP_PKEY *key_;
    std::vector<std::byte> pub_;
};

// The same LMS key and signature in the one-level HSS form (lms.hpp).
static std::vector<std::byte> with_u32_prefix(std::uint32_t v, std::span<const std::byte> bytes)
{
    std::vector<std::byte> out{static_cast<std::byte>(v >> 24), static_cast<std::byte>(v >> 16),
                               static_cast<std::byte>(v >> 8), static_cast<std::byte>(v)};
    out.insert(out.end(), bytes.begin(), bytes.end());
    return out;
}

static void test_master_schemes(std::span<const OpeningKey> key_list)
{
    std::puts("-- master cards of other kinds: HSS (as PKCS#11 CKM_HSS signs) and ML-DSA-87");
    using tapir::security::testing::TestMaster;
    MasterCard &lms_master = TestMaster();

    // HSS: the simulated master's LMS key and signature with the one-level prefixes,
    // which is what an HSS device with one level gives out.
    SimIssuerCard writer_h(kAdminPin, 8);
    writer_h.Login(kAdminPin);
    writer_h.GenerateKeys();
    writer_h.LoadKeyList(key_list);
    const IssuerCertificate lms_cert = lms_master.Certify(writer_h.PublicKey(), KeyListHash(key_list));
    IssuerCertificate hss_cert;
    hss_cert.master = IssuerPublicKey{CardSignatureScheme::HssSha256, with_u32_prefix(1, lms_cert.master.key)};
    hss_cert.signature = CardSignature{lms_cert.signature.number, with_u32_prefix(0, lms_cert.signature.bytes)};
    CHECK(VerifyIssuerCertificate(hss_cert, writer_h.PublicKey(), KeyListHash(key_list)));
    writer_h.LoadCertificate(IssuerCertificateBytes(hss_cert));
    writer_h.Logout();
    const TapeGenesis tape_h = StartTape(writer_h);
    CHECK(tape_h.certificate && tape_h.certificate->master.scheme == CardSignatureScheme::HssSha256);
    const Hash fp_hss = IssuerFingerprint(hss_cert.master);
    CHECK(VerifyTrust(tape_h, TrustPolicy{{fp_hss}, {}}) == TrustStatus::Ok);
    // The same tree under its LMS fingerprint is another master: the scheme is part of what is trusted.
    CHECK(VerifyTrust(tape_h, TrustPolicy{{IssuerFingerprint(lms_master.PublicKey())}, {}}) ==
          TrustStatus::UntrustedMaster);
    {
        const auto back = GenesisFromJson(GenesisToJson(tape_h));
        CHECK(back && VerifyTrust(*back, TrustPolicy{{fp_hss}, {}}) == TrustStatus::Ok);
        TapeGenesis g = tape_h;
        g.certificate->signature.number += 1; // the number beside an HSS signature must be its own
        CHECK(VerifyTrust(g, TrustPolicy{{fp_hss}, {}}) == TrustStatus::BadCertificate);
    }

    // ML-DSA-87: a stateless master; its signatures carry no number.
    const MlDsaTestMaster mldsa;
    SimIssuerCard writer_d(kAdminPin, 8);
    writer_d.Login(kAdminPin);
    writer_d.GenerateKeys();
    writer_d.LoadKeyList(key_list);
    const IssuerCertificate dsa_cert = mldsa.Certify(writer_d.PublicKey(), KeyListHash(key_list));
    writer_d.LoadCertificate(IssuerCertificateBytes(dsa_cert));
    writer_d.Logout();
    const TapeGenesis tape_d = StartTape(writer_d);
    const Hash fp_dsa = IssuerFingerprint(mldsa.PublicKey());
    CHECK(VerifyTrust(tape_d, TrustPolicy{{fp_dsa}, {}}) == TrustStatus::Ok);
    CHECK(VerifyTrust(tape_d, TrustPolicy{{fp_hss}, {}}) == TrustStatus::UntrustedMaster);
    {
        const auto back = GenesisFromJson(GenesisToJson(tape_d));
        CHECK(back && back->certificate == tape_d.certificate &&
              VerifyTrust(*back, TrustPolicy{{fp_dsa}, {}}) == TrustStatus::Ok);
        TapeGenesis g = tape_d;
        g.certificate->signature.bytes[3000] ^= std::byte{0x01};
        CHECK(VerifyTrust(g, TrustPolicy{{fp_dsa}, {}}) == TrustStatus::BadCertificate);
        g = tape_d;
        g.certificate->signature.number = 7;
        CHECK(VerifyTrust(g, TrustPolicy{{fp_dsa}, {}}) == TrustStatus::BadCertificate);
    }

    // Masters of all three kinds trusted at once.
    const TrustPolicy all{{IssuerFingerprint(lms_master.PublicKey()), fp_hss, fp_dsa}, {}};
    CHECK(VerifyTrust(tape_h, all) == TrustStatus::Ok && VerifyTrust(tape_d, all) == TrustStatus::Ok);

    // A writer card must sign with LMS: only tapir's issuer applet keeps the
    // session rules. Its signature in HSS form, even with a fitting certificate, is refused.
    {
        TapeGenesis g = tape_h;
        g.issuer = IssuerPublicKey{CardSignatureScheme::HssSha256, with_u32_prefix(1, tape_h.issuer.key)};
        g.signature = CardSignature{tape_h.signature.number, with_u32_prefix(0, tape_h.signature.bytes)};
        g.certificate = mldsa.Certify(g.issuer, g.key_list_hash);
        CHECK(VerifyIssuerCertificate(*g.certificate, g.issuer, g.key_list_hash));
        CHECK(VerifyCardSignature(g.issuer,
                                  GenesisMessage(g.uuid, g.key_list_hash, TapeKeysHash(g.keys)), g.signature));
        CHECK(!VerifyGenesis(g));
        CHECK(VerifyTrust(g, all) == TrustStatus::BadGenesis);
    }
}

static void test_direct_trust(std::span<const OpeningKey> key_list)
{
    std::puts("-- direct trust: a single writer card, no master card; clients list the writer card itself");
    using tapir::security::testing::TestMaster;

    // A writer card with no certificate.
    SimIssuerCard lone(kAdminPin, 8);
    lone.Login(kAdminPin);
    lone.GenerateKeys();
    lone.LoadKeyList(key_list);
    lone.Logout();
    CHECK_CARD_ERROR(StartTape(lone), CardStatus::NotCertified); // the default still requires one
    CHECK(lone.Remaining() == 8);
    const TapeGenesis tape = StartTape(lone, Certification::DirectTrust);
    CHECK(!tape.certificate);
    CHECK(VerifyGenesis(tape));

    // Its tape start goes through JSON without an issuer_cert field.
    {
        const std::string json = GenesisToJson(tape);
        CHECK(json.find("issuer_cert") == std::string::npos);
        const auto back = GenesisFromJson(json);
        CHECK(back && !back->certificate && VerifyGenesis(*back));
    }

    const Hash fp_lone = IssuerFingerprint(lone.PublicKey());
    const Hash fp_master = IssuerFingerprint(TestMaster().PublicKey());
    CHECK(VerifyTrust(tape, TrustPolicy{{}, {}, {fp_lone}}) == TrustStatus::Ok);
    CHECK(VerifyTrust(tape, TrustPolicy{{fp_master}, {}, {}}) == TrustStatus::UntrustedWriter);
    CHECK(VerifyTrust(tape, TrustPolicy{}) == TrustStatus::NothingTrusted);
    CHECK(VerifyTrust(tape, TrustPolicy{{}, {fp_lone}, {fp_lone}}) == TrustStatus::RevokedWriter);
    {
        TapeGenesis g = tape;
        g.signature.bytes[200] ^= std::byte{0x01};
        CHECK(VerifyTrust(g, TrustPolicy{{}, {}, {fp_lone}}) == TrustStatus::BadGenesis);
        g = tape;
        g.key_list_hash[0] ^= std::byte{0x01}; // nothing to vouch for the list but the writer card's signature
        CHECK(VerifyTrust(g, TrustPolicy{{}, {}, {fp_lone}}) == TrustStatus::BadGenesis);
    }

    // A certified card started with DirectTrust still carries its certificate, and
    // a client may trust it through the master, directly, or both.
    SimIssuerCard certified = make_issuer(key_list, 8);
    const TapeGenesis tape_c = StartTape(certified, Certification::DirectTrust);
    CHECK(tape_c.certificate.has_value());
    const Hash fp_certified = IssuerFingerprint(certified.PublicKey());
    CHECK(VerifyTrust(tape_c, TrustPolicy{{fp_master}, {}, {}}) == TrustStatus::Ok);
    CHECK(VerifyTrust(tape_c, TrustPolicy{{}, {}, {fp_certified}}) == TrustStatus::Ok);
    CHECK(VerifyTrust(tape_c, TrustPolicy{{}, {}, {fp_lone}}) == TrustStatus::UntrustedMaster);
    // Revocation wins over both ways of trusting.
    CHECK(VerifyTrust(tape_c, TrustPolicy{{fp_master}, {fp_certified}, {fp_certified}}) == TrustStatus::RevokedWriter);
    // A broken certificate is refused even for a writer card trusted directly.
    {
        TapeGenesis g = tape_c;
        g.certificate->signature.bytes[100] ^= std::byte{0x01};
        CHECK(VerifyTrust(g, TrustPolicy{{}, {}, {fp_certified}}) == TrustStatus::BadCertificate);
        CHECK(!VerifyGenesis(g));
    }
    // Dropping the certificate from a certified tape: then only a direct listing trusts it.
    {
        TapeGenesis g = tape_c;
        g.certificate.reset();
        CHECK(VerifyTrust(g, TrustPolicy{{fp_master}, {}, {}}) == TrustStatus::UntrustedWriter);
    }

    // One client, both kinds: a master and a directly trusted writer card.
    const TrustPolicy mixed{{fp_master}, {}, {fp_lone}};
    CHECK(VerifyTrust(tape, mixed) == TrustStatus::Ok && VerifyTrust(tape_c, mixed) == TrustStatus::Ok);

    // The trust file's writer lines.
    {
        std::string error;
        const auto policy = ParseTrustFile("master " + hex_of(fp_master) + "\nwriter " + hex_of(fp_lone) + "\n", error);
        CHECK(policy && policy->masters.size() == 1 && policy->writers.size() == 1 && policy->revoked.empty());
        CHECK(policy && VerifyTrust(tape, *policy) == TrustStatus::Ok && VerifyTrust(tape_c, *policy) == TrustStatus::Ok);
        const auto only_writer = ParseTrustFile("writer " + hex_of(fp_lone) + "\n", error);
        CHECK(only_writer && VerifyTrust(tape, *only_writer) == TrustStatus::Ok);
        CHECK(!ParseTrustFile("writers " + hex_of(fp_lone) + "\n", error));
    }

    // The whole chain of a direct-trust tape verifies like any other.
    {
        const Hash prev = GenesisHash(tape);
        CHECK(lone.Remaining() == 7);
        const WriteSession s = BeginWriteSession(lone, tape, prev, 1, kBf);
        CHECK(VerifySessionStart(tape, s.record, 1, kBf));
    }
}

int main()
{
    tapir::security::testing::RequireCardSim("test_card");
    std::puts("== card interfaces and tape keys (issuer applet in the card simulator) ==");

    // The client's three opening cards. Key generation happens inside each.
    std::vector<SoftOpeningCard> cards;
    cards.reserve(3);
    for (int i = 0; i < 3; ++i)
        cards.emplace_back(kClientPin, 16);
    std::vector<OpeningKey> key_list;
    for (SoftOpeningCard &card : cards)
        key_list.push_back(card.PublicKey());
    CHECK(OpeningKeyHash(key_list[0]) != OpeningKeyHash(key_list[1]));

    test_signed_message_layout();
    test_pin_rules();
    test_issuer_lifecycle(key_list);
    test_key_wraps(key_list);
    test_foreign_wraps(cards, key_list);
    test_tape_life(cards, key_list);
    test_issuer_supply(key_list);
    test_statement_links(key_list);
    test_certificates(key_list);
    test_master_schemes(key_list);
    test_direct_trust(key_list);
    test_opening_card_rules();

    std::printf("\n%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
