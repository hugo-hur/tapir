// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

// test_card.cpp — the card interfaces (card.hpp) and the tape-key layer
// (tape_keys.hpp), driven through the software cards: the rules a card enforces,
// tape start, write sessions, public verification and restore. No tape and no
// card reader needed.
// Run via: make check

#include "byte_writer.hpp"
#include "card.hpp"
#include "crypto.hpp"
#include "tape_keys.hpp"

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
static SoftIssuerCard make_issuer(std::span<const HybridPublicKey> key_list, std::uint32_t supply)
{
    SoftIssuerCard card(kAdminPin, supply);
    card.Login(kAdminPin);
    card.GenerateKeys();
    card.LoadKeyList(key_list);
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
    const auto cert = SessionCertMessage(uuid, 0x0102030405060708ull, h1, h2);
    const std::size_t at = std::string_view("tapir/v2/session-key").size() + 1 + 16;
    CHECK(cert.size() == at + 8 + 32 + 32);
    CHECK(cert[at] == std::byte{0x01} && cert[at + 7] == std::byte{0x08});

    CHECK(FinalMessage(uuid, h1).size() == std::string_view("tapir/v2/final").size() + 1 + 16 + 32);
    CHECK(GenesisMessage(uuid, h1, h2) != GenesisMessage(uuid, h2, h1));
}

static void test_pin_rules()
{
    std::puts("-- PIN: needed for administration, blocks after three wrong tries");
    SoftIssuerCard card(kAdminPin, 4);
    CHECK_CARD_ERROR(card.GenerateKeys(), CardStatus::PinRequired);
    CHECK_CARD_ERROR(card.Login("wrong"), CardStatus::WrongPin);
    CHECK_CARD_ERROR(card.GenerateKeys(), CardStatus::PinRequired);
    card.Login(kAdminPin); // a correct PIN restores the tries
    CHECK_CARD_ERROR(card.Login("wrong"), CardStatus::WrongPin); // and a wrong one logs out again
    CHECK_CARD_ERROR(card.GenerateKeys(), CardStatus::PinRequired);
    CHECK_CARD_ERROR(card.Login("wrong"), CardStatus::WrongPin);
    CHECK_CARD_ERROR(card.Login("wrong"), CardStatus::PinBlocked);
    CHECK_CARD_ERROR(card.Login(kAdminPin), CardStatus::PinBlocked); // even the right PIN, now

    CHECK_THROWS(SoftIssuerCard("", 4));
    CHECK_THROWS(SoftOpeningCard("", 4));
}

static void test_issuer_lifecycle(std::span<const HybridPublicKey> key_list)
{
    std::puts("-- issuer card: blank card, key generation, key list");
    SoftIssuerCard card(kAdminPin, 8);
    const Hash any = hash_of("tape keys");

    // A blank card answers nothing useful and spends nothing.
    CHECK_CARD_ERROR(card.PublicKey(), CardStatus::NotInitialised);
    CHECK_CARD_ERROR(card.NewTape(any), CardStatus::NotInitialised);
    CHECK_CARD_ERROR(StartTape(card), CardStatus::NotInitialised);
    CHECK(card.Remaining() == 8);
    CHECK(card.KeyList().empty());

    card.Login(kAdminPin);
    const IssuerPublicKey pub = card.GenerateKeys();
    CHECK(pub.scheme == CardSignatureScheme::SoftSlhDsaSha2_256s && pub.key.size() == kSlhDsaPublicSize);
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

static void test_key_wraps(std::span<const HybridPublicKey> key_list)
{
    std::puts("-- tape keys: one wrap per card, bound to the tape");
    CHECK_THROWS(CreateTapeKeys({}));

    const TapeKeys a = CreateTapeKeys(key_list);
    const TapeKeys b = CreateTapeKeys(key_list);
    CHECK(a.wraps.size() == key_list.size());
    for (std::size_t i = 0; i < key_list.size(); ++i)
        CHECK(a.wraps[i].recipient == HybridPublicHash(key_list[i]));
    CHECK(a.tape_pub.p521 != b.tape_pub.p521); // every tape gets its own key pair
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
    std::vector<HybridPublicKey> bad(key_list.begin(), key_list.end());
    bad[1].p521[40] ^= std::byte{0x01}; // no longer a point on the curve
    CHECK_THROWS(CreateTapeKeys(bad));
}

// The whole life of one tape: start, two sessions, finish, public verification,
// restore with each card. Returns nothing; everything is checked inside.
static void test_tape_life(std::vector<SoftOpeningCard> &cards, std::span<const HybridPublicKey> key_list)
{
    std::puts("-- one tape: start, two sessions, finish");
    SoftIssuerCard issuer = make_issuer(key_list, 16);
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
        g.keys.tape_pub.p521[10] ^= std::byte{0x01};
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
    std::puts("-- sessions: certified by the card, signed by the session key");
    const Hash prev1 = GenesisHash(genesis);
    WriteSession s1 = BeginWriteSession(issuer, genesis.uuid, genesis.keys.tape_pub, prev1);
    CHECK(s1.record.generation == 1);
    CHECK(s1.record.prev == prev1);
    CHECK(s1.record.certificate.number == 1);
    CHECK(issuer.Remaining() == 14);
    CHECK(VerifySessionRecord(issuer_key, genesis.uuid, s1.record));
    CHECK(!same_key(s1.data_key, s1.index_key));
    CHECK(!same_key(s1.data_key, s1.name_key));

    // The writer encrypts a block and signs the header and the statement.
    const auto block = AsBytes("one tape block of file data");
    const std::array<std::byte, kGcmNonceSize> nonce{};
    std::vector<std::byte> sealed_block(block.size() + kGcmTagSize);
    AesGcmSeal(s1.data_key.span(), nonce, {}, block, sealed_block);

    const auto header = AsBytes("header block of data file 1");
    const Hash statement1 = hash_of("statement of session 1");
    const std::vector<std::byte> header_sig = SignHeader(s1, header);
    const std::vector<std::byte> statement_sig = SignStatement(s1, statement1);
    CHECK(header_sig.size() == kSlhDsaSignatureSize);
    CHECK(VerifyHeaderSignature(s1.record, header, header_sig));
    CHECK(VerifyStatementSignature(s1.record, statement1, statement_sig));
    CHECK(!VerifyHeaderSignature(s1.record, AsBytes("header block of data file 2"), header_sig));
    CHECK(!VerifyStatementSignature(s1.record, hash_of("another statement"), statement_sig));
    // A header signature cannot pass as a statement signature, even over the same bytes.
    CHECK(!VerifyHeaderSignature(s1.record, statement1, statement_sig));
    CHECK(!VerifyStatementSignature(s1.record, statement1, header_sig));

    // The certificate ties the session key to this tape, number and predecessor.
    {
        TapeUuid other_uuid = genesis.uuid;
        other_uuid[15] ^= std::byte{0x01};
        CHECK(!VerifySessionRecord(issuer_key, other_uuid, s1.record));
        SessionRecord r = s1.record;
        r.generation = 2;
        CHECK(!VerifySessionRecord(issuer_key, genesis.uuid, r));
        r = s1.record;
        r.prev[0] ^= std::byte{0x01};
        CHECK(!VerifySessionRecord(issuer_key, genesis.uuid, r));
        r = s1.record;
        r.signer_pub[0] ^= std::byte{0x01}; // someone else's session key
        CHECK(!VerifySessionRecord(issuer_key, genesis.uuid, r));
        r = s1.record;
        r.certificate.number = 0; // the genesis signature's number
        CHECK(!VerifySessionRecord(issuer_key, genesis.uuid, r));
        // The genesis signature is not a session certificate and the other way round.
        r = s1.record;
        r.certificate = genesis.signature;
        CHECK(!VerifySessionRecord(issuer_key, genesis.uuid, r));
    }

    // ·· session 2 ··
    WriteSession s2 = BeginWriteSession(issuer, genesis.uuid, genesis.keys.tape_pub, statement1);
    CHECK(s2.record.generation == 2);
    CHECK(s2.record.certificate.number == 2);
    CHECK(VerifySessionRecord(issuer_key, genesis.uuid, s2.record));
    CHECK(s2.record.signer_pub != s1.record.signer_pub); // a new signing key every session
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
    // Session 1's key did not sign for session 2.
    CHECK(!VerifyHeaderSignature(s2.record, header, header_sig));

    {
        const auto ledger = issuer.Ledger();
        CHECK(ledger.size() == 1 && ledger[0].uuid == genesis.uuid && ledger[0].sessions == 2 &&
              !ledger[0].finished);
    }

    // ·· finish ··
    const Hash statement2 = hash_of("statement of session 2");
    const CardSignature final_sig = issuer.Finish(genesis.uuid, statement2);
    CHECK(final_sig.number == 3);
    CHECK(issuer.Remaining() == 12);
    CHECK(VerifyFinal(issuer_key, genesis.uuid, statement2, final_sig));
    CHECK(!VerifyFinal(issuer_key, genesis.uuid, statement1, final_sig));
    CHECK(!VerifyFinal(issuer_key, genesis.uuid, statement2, s2.record.certificate));
    CHECK_CARD_ERROR(issuer.BeginSession(genesis.uuid, hash_of("k"), statement2), CardStatus::TapeFinished);
    CHECK_CARD_ERROR(BeginWriteSession(issuer, genesis.uuid, genesis.keys.tape_pub, statement2),
                     CardStatus::TapeFinished);
    CHECK_CARD_ERROR(issuer.Finish(genesis.uuid, statement2), CardStatus::TapeFinished);
    CHECK(issuer.Remaining() == 12); // refusals cost nothing
    CHECK(issuer.Ledger()[0].finished && issuer.Ledger()[0].sessions == 2);

    // ·· a second tape on the same card ··
    std::puts("-- a second tape: its own UUID, key pair and name key; key list replaced");
    SoftOpeningCard late_card(kClientPin, 4);
    const std::vector<HybridPublicKey> new_list{key_list[0], late_card.PublicKey()};
    issuer.Login(kAdminPin);
    issuer.LoadKeyList(new_list);
    issuer.Logout();
    const TapeGenesis genesis2 = StartTape(issuer);
    CHECK(VerifyGenesis(genesis2));
    CHECK(VerifyGenesis(genesis)); // the old tape is untouched by the new list
    CHECK(genesis2.uuid != genesis.uuid);
    CHECK(genesis2.keys.wraps.size() == 2);
    CHECK(genesis2.key_list_hash == KeyListHash(new_list) && genesis2.key_list_hash != genesis.key_list_hash);
    CHECK(genesis2.signature.number == 4);
    WriteSession t2s1 = BeginWriteSession(issuer, genesis2.uuid, genesis2.keys.tape_pub, GenesisHash(genesis2));
    CHECK(t2s1.record.generation == 1); // sessions are numbered per tape
    CHECK(!same_key(t2s1.name_key, s1.name_key));
    // A session of tape 2 does not verify as a session of tape 1.
    CHECK(!VerifySessionRecord(issuer_key, genesis.uuid, t2s1.record));
    CHECK(issuer.Ledger().size() == 2 && issuer.Ledger()[1].uuid == genesis2.uuid);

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

    // Tape 2 was started after the key list changed: card 0 and the late card open it, card 1 does not.
    cards[0].Login(kClientPin);
    CHECK(UnwrapTapeKey(cards[0], genesis2.keys).status == UnwrapStatus::Ok);
    cards[0].Logout();
    late_card.Login(kClientPin);
    {
        UnwrapResult opened = UnwrapTapeKey(late_card, genesis2.keys);
        CHECK(opened.status == UnwrapStatus::Ok);
        if (opened.tape_secret)
            CHECK(same_key(OpenSession(*opened.tape_secret, genesis2.keys.tape_pub, genesis2.uuid, t2s1.record).data_key,
                           t2s1.data_key));
        // A card added later cannot open a tape started before it was in the list.
        const std::uint32_t before = late_card.UnwrapsRemaining();
        UnwrapResult old_tape = UnwrapTapeKey(late_card, genesis.keys);
        CHECK(old_tape.status == UnwrapStatus::NotARecipient && !old_tape.tape_secret);
        CHECK(late_card.UnwrapsRemaining() == before); // and asking cost the card nothing
    }
    late_card.Logout();
    cards[1].Login(kClientPin);
    CHECK(UnwrapTapeKey(cards[1], genesis2.keys).status == UnwrapStatus::NotARecipient);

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

        // A P-521 part that is not a point on the curve: the card refuses it, and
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

static void test_issuer_supply(std::span<const HybridPublicKey> key_list)
{
    std::puts("-- issuer card: the signature supply runs out and nothing else changes");
    SoftIssuerCard issuer = make_issuer(key_list, 2);
    CHECK(issuer.Remaining() == 2);
    const TapeGenesis genesis = StartTape(issuer);
    CHECK(issuer.Remaining() == 1);
    WriteSession s1 = BeginWriteSession(issuer, genesis.uuid, genesis.keys.tape_pub, GenesisHash(genesis));
    CHECK(s1.record.generation == 1);
    CHECK(issuer.Remaining() == 0);

    const Hash any = hash_of("x");
    CHECK_CARD_ERROR(issuer.BeginSession(genesis.uuid, any, any), CardStatus::SupplyExhausted);
    CHECK_CARD_ERROR(BeginWriteSession(issuer, genesis.uuid, genesis.keys.tape_pub, any),
                     CardStatus::SupplyExhausted);
    CHECK_CARD_ERROR(issuer.Finish(genesis.uuid, any), CardStatus::SupplyExhausted);
    CHECK_CARD_ERROR(issuer.NewTape(any), CardStatus::SupplyExhausted);
    CHECK_CARD_ERROR(StartTape(issuer), CardStatus::SupplyExhausted);

    // No session was counted, no tape appeared and the tape was not closed by the failed calls.
    const auto ledger = issuer.Ledger();
    CHECK(ledger.size() == 1 && ledger[0].sessions == 1 && !ledger[0].finished);
    CHECK(issuer.Remaining() == 0);

    // What it did sign still verifies, and another card's key does not accept it.
    CHECK(VerifyGenesis(genesis));
    CHECK(VerifySessionRecord(issuer.PublicKey(), genesis.uuid, s1.record));
    SoftIssuerCard stranger = make_issuer(key_list, 1);
    CHECK(!VerifySessionRecord(stranger.PublicKey(), genesis.uuid, s1.record));
    TapeGenesis forged = genesis;
    forged.issuer = stranger.PublicKey();
    CHECK(!VerifyGenesis(forged));
}

static void test_opening_card_rules()
{
    std::puts("-- opening card: PIN gate and lifetime unwrap limit");
    SoftOpeningCard card(kClientPin, 1);
    const HybridPublicKey pub = card.PublicKey(); // readable without the PIN
    const HybridEncapsulation enc = HybridEncaps(pub);

    CHECK_CARD_ERROR(card.P521Agree(enc.E), CardStatus::PinRequired);
    CHECK_CARD_ERROR(card.MlKemDecaps(enc.C), CardStatus::PinRequired);
    CHECK_CARD_ERROR(card.Login("0000"), CardStatus::WrongPin);
    CHECK(card.UnwrapsRemaining() == 1);

    card.Login(kClientPin);
    // The two raw answers, combined outside the card, give the sender's secret.
    const auto ss_p521 = card.P521Agree(enc.E);
    const auto ss_mlkem = card.MlKemDecaps(enc.C);
    CHECK(same_key(HybridCombine(ss_mlkem.span(), ss_p521.span(), enc.E, pub.p521), enc.shared));
    CHECK(card.UnwrapsRemaining() == 0);

    // The limit counts ML-KEM decapsulations; the P-521 half is not limited.
    CHECK_CARD_ERROR(card.MlKemDecaps(enc.C), CardStatus::UnwrapLimitReached);
    CHECK(ConstantTimeEqual(card.P521Agree(enc.E).span(), ss_p521.span()));

    // A point that is not on the curve is refused.
    auto off_curve = enc.E;
    off_curve[70] ^= std::byte{0x01};
    CHECK_CARD_ERROR(card.P521Agree(off_curve), CardStatus::InvalidArgument);

    card.Logout();
    CHECK_CARD_ERROR(card.P521Agree(enc.E), CardStatus::PinRequired);

    // A used-up card reports the limit through the restore path as well.
    card.Login(kClientPin);
    const std::array<HybridPublicKey, 1> list{pub};
    const TapeKeys keys = CreateTapeKeys(list);
    CHECK_CARD_ERROR(UnwrapTapeKey(card, keys), CardStatus::UnwrapLimitReached);
}

int main()
{
    std::puts("== card interfaces and tape keys (software cards) ==");

    // The client's three opening cards. Key generation happens inside each.
    std::vector<SoftOpeningCard> cards;
    cards.reserve(3);
    for (int i = 0; i < 3; ++i)
        cards.emplace_back(kClientPin, 16);
    std::vector<HybridPublicKey> key_list;
    for (SoftOpeningCard &card : cards)
        key_list.push_back(card.PublicKey());
    CHECK(HybridPublicHash(key_list[0]) != HybridPublicHash(key_list[1]));

    test_signed_message_layout();
    test_pin_rules();
    test_issuer_lifecycle(key_list);
    test_key_wraps(key_list);
    test_tape_life(cards, key_list);
    test_issuer_supply(key_list);
    test_opening_card_rules();

    std::printf("\n%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
