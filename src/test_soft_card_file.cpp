// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

// test_soft_card_file.cpp — software opening cards kept in files (soft_card_file.hpp).
// What matters here is that a card's state survives from one program run to the
// next and never goes backwards: the PIN tries and the unwrap count. Each "run"
// below opens the card file afresh and lets go of it again. There are no
// software issuer cards; asking for one is refused.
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

    struct stat st {};
    CHECK(::stat("open-a.card", &st) == 0 && (st.st_mode & 0777) == 0600);
    CHECK(slurp("open-a.card").find("DEVELOPMENT ONLY") != std::string::npos);

    // An existing card is never replaced.
    const std::string before = slurp("open-a.card");
    CHECK_OPEN_ERROR(CreateSoftOpeningCard("open-a.card", kClientPin, 3), "cannot create");
    CHECK(slurp("open-a.card") == before);
    CHECK_OPEN_ERROR(CreateSoftOpeningCard("empty-pin.card", "", 3), "must not be empty");

    // A spec names the kind of card; a file is opened as what it is.
    CHECK(IsSoftCardSpec("soft:open-a.card") && !IsSoftCardSpec("open-a.card") && !IsSoftCardSpec("pcsc:0"));
    CHECK_OPEN_ERROR(OpenOpeningCard("open-a.card"), "unknown kind of card");
    CHECK_OPEN_ERROR(OpenOpeningCard("soft:"), "unknown kind of card");
    CHECK_OPEN_ERROR(OpenOpeningCard("soft:no-such.card"), "cannot read");
    CHECK(!std::filesystem::exists("no-such.card.lock")); // asking for a missing card leaves nothing behind
    {
        std::ofstream("garbage.card") << "not a card";
        CHECK_OPEN_ERROR(OpenOpeningCard("soft:garbage.card"), "not an opening card");
        std::string cut = before;
        cut.replace(cut.find("\"unwraps_left\""), 14, "\"unwraps_lefT\"");
        std::ofstream("cut.card") << cut;
        CHECK_OPEN_ERROR(OpenOpeningCard("soft:cut.card"), "malformed");
    }

    // No issuer card is a file: tapir never signs with LMS itself.
    CHECK_OPEN_ERROR(OpenIssuerCard("soft:open-a.card"), "no software issuer cards");
    CHECK_OPEN_ERROR(OpenIssuerCard("soft:issuer.card"), "no software issuer cards");
    CHECK_OPEN_ERROR(OpenIssuerCard("pcsc:0"), "unknown kind of card");

    // One program at a time.
    {
        const auto held = OpenOpeningCard("soft:open-a.card");
        CHECK_OPEN_ERROR(OpenOpeningCard("soft:open-a.card"), "in use");
    }
    CHECK(OpenOpeningCard("soft:open-a.card") != nullptr); // released with the object
}

static void test_opening_state_survives()
{
    std::puts("-- opening card file: unwrap count and PIN tries survive between runs");
    std::vector<OpeningKey> key_list;
    for (const char *spec : {"soft:open-a.card", "soft:open-b.card"})
        key_list.push_back(OpenOpeningCard(spec)->PublicKey()); // readable without the PIN
    // A tape's keys, wrapped to both cards. Making them needs no issuer card.
    const TapeKeys keys = CreateTapeKeys(key_list);
    {
        const auto card = OpenOpeningCard("soft:open-b.card");
        CHECK(card->UnwrapsRemaining() == 3);
        CHECK_CARD_ERROR(UnwrapTapeKey(*card, keys), CardStatus::PinRequired);
        card->Login(kClientPin);
        CHECK(UnwrapTapeKey(*card, keys).status == UnwrapStatus::Ok);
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
        CHECK(UnwrapTapeKey(*other, keys).status == UnwrapStatus::Ok);
        CHECK(other->UnwrapsRemaining() == 2);
    }
    CHECK(OpenOpeningCard("soft:open-a.card")->UnwrapsRemaining() == 2);
}

int main()
{
    std::puts("== software opening cards kept in files ==");
    char dir_template[] = "/tmp/tapir-test-cards-XXXXXX";
    const char *dir = ::mkdtemp(dir_template);
    if (!dir || ::chdir(dir) != 0)
    {
        std::perror("temporary directory");
        return 1;
    }

    test_create_and_open();
    test_opening_state_survives();

    if (::chdir("/") == 0)
        std::filesystem::remove_all(dir);
    std::printf("\n%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
