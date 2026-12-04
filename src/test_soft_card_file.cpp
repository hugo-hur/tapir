// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

// test_soft_card_file.cpp — software cards kept in files (soft_card_file.hpp).
// What matters here is that a card's state survives from one program run to the
// next and never goes backwards: the signature counter, the session counters,
// the ledger, the PIN tries, the unwrap count. Each "run" below opens the card
// file afresh and lets go of it again.
// Run via: make check

#include "card.hpp"
#include "crypto.hpp"
#include "soft_card_file.hpp"
#include "tape_keys.hpp"

#include <sys/stat.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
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

#define CHECK_CARD_ERROR(expr, want)                                             \
    do {                                                                         \
        std::optional<CardStatus> got_;                                          \
        try { (void)(expr); }                                                    \
        catch (const CardError &e_) { got_ = e_.status(); }                      \
        catch (const std::exception &) {}                                        \
        if (got_ && *got_ == (want)) { ++g_pass; }                               \
        else { ++g_fail;                                                         \
               std::fprintf(stderr, "FAIL (expected CardError %s): %s  (%s:%d)\n", \
                            #want, #expr, __FILE__, __LINE__); }                 \
    } while (0)

// The expression must throw CardOpenError whose message contains `needle`.
#define CHECK_OPEN_ERROR(expr, needle)                                           \
    do {                                                                         \
        std::string what_;                                                       \
        bool refused_ = false;                                                   \
        try { (void)(expr); }                                                    \
        catch (const CardOpenError &e_) { refused_ = true; what_ = e_.what(); }  \
        catch (const std::exception &e_) { what_ = e_.what(); }                  \
        if (refused_ && what_.find(needle) != std::string::npos) { ++g_pass; }   \
        else { ++g_fail;                                                         \
               std::fprintf(stderr, "FAIL (expected open error '%s', got '%s'): %s  (%s:%d)\n", \
                            needle, what_.c_str(), #expr, __FILE__, __LINE__); } \
    } while (0)

static constexpr std::string_view kAdminPin = "admin-4711";
static constexpr std::string_view kClientPin = "client-0815";

static std::string slurp(const std::string &path)
{
    std::ifstream in(path, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

static void test_create_and_open()
{
    std::puts("-- card files: created once, private, opened by kind");
    CreateSoftOpeningCard("open-a.card", kClientPin, 3);
    CreateSoftOpeningCard("open-b.card", kClientPin, 3);
    CreateSoftIssuerCard("issuer.card", kAdminPin, 6);

    struct stat st {};
    CHECK(::stat("issuer.card", &st) == 0 && (st.st_mode & 0777) == 0600);
    CHECK(::stat("open-a.card", &st) == 0 && (st.st_mode & 0777) == 0600);
    CHECK(slurp("issuer.card").find("DEVELOPMENT ONLY") != std::string::npos);

    // An existing card is never replaced.
    const std::string before = slurp("issuer.card");
    CHECK_OPEN_ERROR(CreateSoftIssuerCard("issuer.card", kAdminPin, 6), "cannot create");
    CHECK_OPEN_ERROR(CreateSoftOpeningCard("open-a.card", kClientPin, 3), "cannot create");
    CHECK(slurp("issuer.card") == before);
    CHECK_OPEN_ERROR(CreateSoftIssuerCard("empty-pin.card", "", 6), "must not be empty");

    // A spec names the kind of card; a file is opened as what it is.
    CHECK(IsSoftCardSpec("soft:issuer.card") && !IsSoftCardSpec("issuer.card") && !IsSoftCardSpec("pcsc:0"));
    CHECK_OPEN_ERROR(OpenIssuerCard("issuer.card"), "unknown kind of card");
    CHECK_OPEN_ERROR(OpenIssuerCard("pcsc:0"), "unknown kind of card");
    CHECK_OPEN_ERROR(OpenIssuerCard("soft:"), "unknown kind of card");
    CHECK_OPEN_ERROR(OpenIssuerCard("soft:no-such.card"), "cannot read");
    CHECK(!std::filesystem::exists("no-such.card.lock")); // asking for a missing card leaves nothing behind
    CHECK_OPEN_ERROR(OpenIssuerCard("soft:open-a.card"), "not an issuer card");
    CHECK_OPEN_ERROR(OpenOpeningCard("soft:issuer.card"), "not an opening card");
    {
        std::ofstream("garbage.card") << "not a card";
        CHECK_OPEN_ERROR(OpenIssuerCard("soft:garbage.card"), "not an issuer card");
        std::string cut = before;
        cut.replace(cut.find("\"supply\""), 8, "\"supplY\"");
        std::ofstream("cut.card") << cut;
        CHECK_OPEN_ERROR(OpenIssuerCard("soft:cut.card"), "malformed");
    }

    // One program at a time.
    {
        const auto held = OpenIssuerCard("soft:issuer.card");
        CHECK_OPEN_ERROR(OpenIssuerCard("soft:issuer.card"), "in use");
    }
    CHECK(OpenIssuerCard("soft:issuer.card") != nullptr); // released with the object
}

static void test_issuer_state_survives()
{
    std::puts("-- issuer card file: counters, ledger and key list survive between runs");
    std::vector<OpeningKey> key_list;
    for (const char *spec : {"soft:open-a.card", "soft:open-b.card"})
        key_list.push_back(OpenOpeningCard(spec)->PublicKey()); // readable without the PIN

    IssuerPublicKey issuer_key;
    {
        // Run 1, the provider: load the client's key list.
        const auto card = OpenIssuerCard("soft:issuer.card");
        issuer_key = card->PublicKey();
        CHECK(card->Remaining() == 6 && card->KeyList().empty());
        CHECK_CARD_ERROR(card->LoadKeyList(key_list), CardStatus::PinRequired);
        CHECK_CARD_ERROR(card->Login("wrong"), CardStatus::WrongPin);
    }
    {
        // Run 2: the wrong try of run 1 is remembered, and so is nothing else.
        const auto card = OpenIssuerCard("soft:issuer.card");
        CHECK_CARD_ERROR(card->LoadKeyList(key_list), CardStatus::PinRequired); // a login does not carry over
        CHECK_CARD_ERROR(card->Login("wrong"), CardStatus::WrongPin);
        card->Login(kAdminPin); // the third try; a fourth wrong one would have blocked the card
        card->LoadKeyList(key_list);
    }

    TapeGenesis genesis;
    Hash tip{};
    {
        // Run 3: start a tape and write one session.
        const auto card = OpenIssuerCard("soft:issuer.card");
        CHECK(card->KeyList() == key_list && card->PublicKey() == issuer_key);
        // The list was loaded in an earlier run; no later run can load another.
        card->Login(kAdminPin);
        CHECK_CARD_ERROR(card->LoadKeyList(key_list), CardStatus::AlreadyInitialised);
        card->Logout();
        genesis = StartTape(*card);
        CHECK(card->Remaining() == 5);
        // A session is started and the run ends before its statement, as after a crash.
        const WriteSession s1 = BeginWriteSession(*card, genesis, GenesisHash(genesis), 1, 128);
        CHECK(s1.record.generation == 1 && s1.record.start_signature.number == 1);
        tip = Sha256Of(AsBytes("statement 2"));
    }
    {
        // Run 4: the card continues exactly where it stopped.
        const auto card = OpenIssuerCard("soft:issuer.card");
        CHECK(card->Remaining() == 4);
        CHECK(card->HeldBack() == 2); // the open session's statement and the tape's closing
        const auto ledger = card->Ledger();
        CHECK(ledger.size() == 1 && ledger[0].uuid == genesis.uuid && ledger[0].sessions == 1 && !ledger[0].finished);
        CHECK(ledger[0].session_open && ledger[0].newest == GenesisHash(genesis)); // the open session survived
        CHECK(VerifyGenesis(genesis)); // signed by the key the file still holds
        const SecureBytes<kKeySize> name_key = card->NameKey(genesis.uuid);
        const WriteSession s2 = BeginWriteSession(*card, genesis, GenesisHash(genesis), 1, 128);
        CHECK(s2.record.generation == 2);               // never session 1 again
        CHECK(s2.record.start_signature.number == 2);   // never signature number 1 again
        CHECK(VerifySessionStart(genesis, s2.record, 1, 128));
        CHECK(ConstantTimeEqual(s2.name_key.span(), name_key.span()));
        CHECK(card->Remaining() == 3);
        const Hash body = tip;
        const CardSignature statement_sig = EndWriteSession(*card, s2, body);
        tip = StatementHashOf(genesis.uuid, 2, GenesisHash(genesis), body); // what the card linked and holds
        CHECK(statement_sig.number == 3);
        CHECK(VerifyStatementSignature(issuer_key, genesis.uuid, 2, tip, statement_sig));
    }
    {
        // Run 5: the card remembers the statement it signed; a later run can only close the tape there.
        const auto card = OpenIssuerCard("soft:issuer.card");
        CHECK(card->Remaining() == 2 && !card->Ledger()[0].session_open && card->Ledger()[0].newest == tip);
        CHECK_CARD_ERROR(card->Finish(genesis.uuid, Sha256Of(AsBytes("something else"))), CardStatus::WrongPrevious);
        const CardSignature final_signature = card->Finish(genesis.uuid, tip);
        CHECK(final_signature.number == 4 && VerifyFinal(issuer_key, genesis.uuid, tip, final_signature));
    }
    {
        const auto card = OpenIssuerCard("soft:issuer.card");
        CHECK(card->Remaining() == 1 && card->HeldBack() == 0 && card->Ledger()[0].finished);
        CHECK_CARD_ERROR(card->BeginSession(genesis.uuid, tip, tip), CardStatus::TapeFinished);
        CHECK(card->Remaining() == 1); // a refusal costs nothing, on disk as in memory
    }
    CHECK(OpenIssuerCard("soft:issuer.card")->Remaining() == 1);

    // Restore: an opening card file opens the tape, and counts its unwraps across runs.
    std::puts("-- opening card file: unwrap count and PIN tries survive between runs");
    {
        const auto card = OpenOpeningCard("soft:open-b.card");
        CHECK(card->UnwrapsRemaining() == 3);
        CHECK_CARD_ERROR(UnwrapTapeKey(*card, genesis.keys), CardStatus::PinRequired);
        card->Login(kClientPin);
        CHECK(UnwrapTapeKey(*card, genesis.keys).status == UnwrapStatus::Ok);
    }
    {
        const auto card = OpenOpeningCard("soft:open-b.card");
        CHECK(card->UnwrapsRemaining() == 2);
        CHECK(card->PublicKey() == key_list[1]); // the same key pair as before
        CHECK_CARD_ERROR(card->Login("0000"), CardStatus::WrongPin);
        CHECK_CARD_ERROR(card->Login("0000"), CardStatus::WrongPin);
    }
    {
        const auto card = OpenOpeningCard("soft:open-b.card");
        CHECK_CARD_ERROR(card->Login("0000"), CardStatus::PinBlocked); // the third wrong try, counted across runs
    }
    {
        const auto card = OpenOpeningCard("soft:open-b.card");
        CHECK_CARD_ERROR(card->Login(kClientPin), CardStatus::PinBlocked); // and it stays blocked
        // The other card of the client still opens the tape.
        const auto other = OpenOpeningCard("soft:open-a.card");
        other->Login(kClientPin);
        CHECK(UnwrapTapeKey(*other, genesis.keys).status == UnwrapStatus::Ok);
    }
}

int main()
{
    std::puts("== software cards kept in files ==");
    char dir_template[] = "/tmp/tapir-test-cards-XXXXXX";
    const char *dir = ::mkdtemp(dir_template);
    if (!dir || ::chdir(dir) != 0)
    {
        std::perror("temporary directory");
        return 1;
    }

    test_create_and_open();
    test_issuer_state_survives();

    if (::chdir("/") == 0)
        std::filesystem::remove_all(dir);
    std::printf("\n%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
