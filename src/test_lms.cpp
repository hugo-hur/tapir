// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

// test_lms.cpp — unit tests for checking LMS signatures (lms.hpp, RFC 8554).
//
// tapir cannot make an LMS signature, so the signatures here are fixed values
// from test_vectors_lms.hpp: every Winternitz width, heights 5, 10 and 15, and
// the top-level key of RFC 8554 Appendix F, Test Case 2. The same bytes come
// out of the issuer card's Java Card library for the cases it supports.
// Each is checked as it is, then with every kind of change that must be
// refused. Also: an LMS signature as a card signature (card.hpp).
// No tape and no card needed. Run via: make check

#include "card.hpp"
#include "crypto.hpp"
#include "lms.hpp"
#include "test_vectors_lms.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <span>
#include <stdexcept>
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

#define CHECK_THROWS(expr)                                                       \
    do {                                                                         \
        try { (void)(expr);                                                      \
              ++g_fail;                                                          \
              std::fprintf(stderr, "FAIL (no throw): %s  (%s:%d)\n",            \
                           #expr, __FILE__, __LINE__); }                         \
        catch (const std::exception &) { ++g_pass; }                            \
    } while (0)

// ── helpers ───────────────────────────────────────────────────────────────────

static std::vector<std::byte> from_hex(std::string_view h)
{
    const auto nib = [](char c) -> unsigned {
        if (c >= '0' && c <= '9') return static_cast<unsigned>(c - '0');
        if (c >= 'a' && c <= 'f') return static_cast<unsigned>(c - 'a' + 10);
        throw std::invalid_argument("bad hex in test vector");
    };
    std::vector<std::byte> out;
    out.reserve(h.size() / 2);
    for (std::size_t i = 0; i + 1 < h.size(); i += 2)
        out.push_back(std::byte((nib(h[i]) << 4) | nib(h[i + 1])));
    return out;
}

struct Case
{
    std::string_view name;
    std::vector<std::byte> pub;
    std::uint32_t number;
    std::vector<std::byte> msg;
    std::vector<std::byte> sig;
};

static std::vector<Case> all_cases()
{
    std::vector<Case> cases;
    for (const lms_vectors::Signature &v : lms_vectors::kSignatures)
        cases.push_back(Case{v.key_name, from_hex(v.public_key), v.number, from_hex(v.message),
                             from_hex(v.signature)});
    return cases;
}

static const Case &find_case(const std::vector<Case> &cases, std::string_view name)
{
    for (const Case &c : cases)
        if (c.name == name)
            return c;
    throw std::logic_error("test vector missing: " + std::string(name));
}

// ── tests ─────────────────────────────────────────────────────────────────────

static void test_parameters()
{
    std::puts("-- parameters: sizes and capacities of RFC 8554");
    CHECK(LmsHeight(LmsType::Sha256M32H5) == 5 && LmsHeight(LmsType::Sha256M32H25) == 25);
    CHECK(LmsCapacity(LmsType::Sha256M32H5) == 32);
    CHECK(LmsCapacity(LmsType::Sha256M32H10) == 1024);
    CHECK(LmsCapacity(LmsType::Sha256M32H25) == 33554432);
    // Table of section 4.1: p is 265, 133, 67, 34; a signature is 12 + 32 (p + 1) + 32 h bytes.
    CHECK(LmsSignatureSize({LmsType::Sha256M32H5, LmOtsType::Sha256N32W1}) == 12 + 32 * 266 + 160);
    CHECK(LmsSignatureSize({LmsType::Sha256M32H5, LmOtsType::Sha256N32W2}) == 12 + 32 * 134 + 160);
    CHECK(LmsSignatureSize({LmsType::Sha256M32H10, LmOtsType::Sha256N32W4}) == 2508);
    CHECK(LmsSignatureSize({LmsType::Sha256M32H5, LmOtsType::Sha256N32W8}) == 1292);
    CHECK(LmsValid({LmsType::Sha256M32H15, LmOtsType::Sha256N32W8}));
    CHECK(!LmsValid({static_cast<LmsType>(4), LmOtsType::Sha256N32W8}));
    CHECK(!LmsValid({static_cast<LmsType>(10), LmOtsType::Sha256N32W8}));
    CHECK(!LmsValid({LmsType::Sha256M32H5, static_cast<LmOtsType>(0)}));
    CHECK(!LmsValid({LmsType::Sha256M32H5, static_cast<LmOtsType>(5)}));
    CHECK_THROWS(LmsHeight(static_cast<LmsType>(4)));
    CHECK_THROWS(LmsSignatureSize({LmsType::Sha256M32H5, static_cast<LmOtsType>(9)}));
}

static void test_fixed_signatures(const std::vector<Case> &cases)
{
    std::puts("-- fixed signatures verify: every W, heights 5, 10 and 15, the key of RFC 8554 Test Case 2");
    bool w[5] = {}, h[26] = {};
    for (const Case &c : cases)
    {
        const auto params = LmsParametersOf(c.pub);
        CHECK(params.has_value());
        if (!params)
            continue;
        w[static_cast<std::uint32_t>(params->ots)] = true;
        h[LmsHeight(params->lms)] = true;
        CHECK(c.sig.size() == LmsSignatureSize(*params));
        CHECK(LmsSignatureNumber(c.sig) == c.number);
        CHECK(LmsVerify(c.pub, c.msg, c.sig));
    }
    CHECK(w[1] && w[2] && w[3] && w[4]); // the vectors do cover all four widths
    CHECK(h[5] && h[10] && h[15]);
    // The one key that comes from the RFC itself: its root is printed there.
    const Case &rfc = find_case(cases, "h10_w4_rfc_key");
    CHECK(std::ranges::equal(std::span(rfc.pub).subspan(24),
                             from_hex("32a58885cd9ba0431235466bff9651c6c92124404d45fa53cf161c28f1ad5a8e")));
}

static void test_refusals(const std::vector<Case> &cases)
{
    std::puts("-- any change to message, signature or key is refused");
    for (const Case &c : cases)
    {
        const LmsParameters params = *LmsParametersOf(c.pub);
        const unsigned height = LmsHeight(params.lms);

        // The message.
        auto msg = c.msg;
        msg.push_back(std::byte{'x'});
        CHECK(!LmsVerify(c.pub, msg, c.sig));
        if (!c.msg.empty())
        {
            msg = c.msg;
            msg.back() ^= std::byte{0x01};
            CHECK(!LmsVerify(c.pub, msg, c.sig));
            CHECK(!LmsVerify(c.pub, std::span(c.msg).first(c.msg.size() - 1), c.sig));
            CHECK(!LmsVerify(c.pub, {}, c.sig));
        }

        // One bit of the signature, in each of its parts: the number, the
        // one-time type, the randomizer, the first, a middle and the last chain
        // value, the tree type, the first and the last path element.
        const std::size_t chains = 40;
        const std::size_t tree_type = c.sig.size() - 4 - 32 * std::size_t{height};
        for (const std::size_t pos : {std::size_t{3}, std::size_t{7}, std::size_t{8}, std::size_t{39}, chains,
                                      (chains + tree_type) / 2, tree_type - 1, tree_type + 3, tree_type + 4,
                                      c.sig.size() - 1})
            for (const std::byte bit : {std::byte{0x01}, std::byte{0x80}})
            {
                auto bad = c.sig;
                bad[pos] ^= bit;
                CHECK(!LmsVerify(c.pub, c.msg, bad));
            }

        // Its length.
        CHECK(!LmsVerify(c.pub, c.msg, std::span(c.sig).first(c.sig.size() - 1)));
        CHECK(!LmsVerify(c.pub, c.msg, std::span(c.sig).first(c.sig.size() - 32)));
        auto longer = c.sig;
        longer.push_back(std::byte{0});
        CHECK(!LmsVerify(c.pub, c.msg, longer));

        // The same signature under every other number near its own, and under
        // one beyond the tree.
        for (const std::uint32_t other : {c.number ^ 1u, c.number ^ 2u, c.number ^ 16u})
        {
            auto moved = c.sig;
            moved[0] = static_cast<std::byte>(other >> 24);
            moved[1] = static_cast<std::byte>(other >> 16);
            moved[2] = static_cast<std::byte>(other >> 8);
            moved[3] = static_cast<std::byte>(other);
            CHECK(!LmsVerify(c.pub, c.msg, moved));
        }
        auto beyond = c.sig;
        beyond[0] = std::byte{0x7f};
        CHECK(!LmsVerify(c.pub, c.msg, beyond));

        // The key: one bit of the identifier and of the root, and other parameters.
        for (const std::size_t pos : {std::size_t{8}, std::size_t{23}, std::size_t{24}, std::size_t{55}})
        {
            auto key = c.pub;
            key[pos] ^= std::byte{0x01};
            CHECK(!LmsVerify(key, c.msg, c.sig));
        }
        for (const std::size_t pos : {std::size_t{3}, std::size_t{7}})
            for (const unsigned value : {0u, 1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u, 9u, 10u, 255u})
            {
                auto key = c.pub;
                if (std::to_integer<unsigned>(key[pos]) == value)
                    continue;
                key[pos] = static_cast<std::byte>(value);
                CHECK(!LmsVerify(key, c.msg, c.sig)); // must also not read outside the signature
            }
    }

    // A signature of one key under another key with the same parameters, and
    // a signature paired with another signature's message.
    const Case &a = find_case(cases, "h5_w8");
    const Case &b = find_case(cases, "h5_w8_other_key");
    CHECK(LmsParametersOf(a.pub) == LmsParametersOf(b.pub));
    CHECK(!LmsVerify(b.pub, a.msg, a.sig));
    CHECK(!LmsVerify(a.pub, b.msg, b.sig));
    for (const Case &c : cases)
        for (const Case &d : cases)
            if (c.name == d.name && c.number != d.number)
                CHECK(!LmsVerify(c.pub, d.msg, c.sig));
}

static void test_malformed(const std::vector<Case> &cases)
{
    std::puts("-- malformed keys and signatures are refused without throwing");
    const Case &c = find_case(cases, "h5_w8");
    CHECK(!LmsVerify({}, c.msg, c.sig));
    CHECK(!LmsVerify(std::span(c.pub).first(55), c.msg, c.sig));
    auto long_key = c.pub;
    long_key.push_back(std::byte{0});
    CHECK(!LmsVerify(long_key, c.msg, c.sig));
    CHECK(!LmsVerify(c.pub, c.msg, {}));
    CHECK(!LmsVerify(c.pub, c.msg, std::span(c.sig).first(3)));
    CHECK(!LmsVerify(c.pub, c.msg, std::span(c.sig).first(8)));
    CHECK(!LmsParametersOf(std::span(c.pub).first(55)));
    CHECK(!LmsParametersOf({}));
    CHECK(!LmsSignatureNumber(std::span(c.sig).first(3)));
    CHECK(!LmsSignatureNumber({}));

    // The tallest tree is a valid parameter; a signature of the right length
    // for it that is all zeros is simply wrong.
    auto tall = c.pub;
    tall[3] = std::byte{9}; // height 25
    const auto tall_params = LmsParametersOf(tall);
    CHECK(tall_params.has_value() && LmsHeight(tall_params->lms) == 25);
    CHECK(!LmsVerify(tall, c.msg, std::vector<std::byte>(LmsSignatureSize(*tall_params))));
}

static void test_card_signature(const std::vector<Case> &cases)
{
    std::puts("-- an LMS signature as an issuer card's signature (card.hpp)");
    for (const std::string_view name : {"h10_w4_rfc_key", "h5_w8"})
    {
        const Case &c = find_case(cases, name);
        const IssuerPublicKey key{CardSignatureScheme::LmsSha256, c.pub};
        const CardSignature sig{c.number, c.sig};
        CHECK(VerifyCardSignature(key, c.msg, sig));

        // The number beside the signature has to be the signature's own.
        CHECK(!VerifyCardSignature(key, c.msg, CardSignature{c.number + 1, c.sig}));
        CHECK(!VerifyCardSignature(key, c.msg, CardSignature{c.number ^ 0x100, c.sig}));
        auto msg = c.msg;
        msg.push_back(std::byte{0});
        CHECK(!VerifyCardSignature(key, msg, sig));
        CHECK(!VerifyCardSignature(key, c.msg, CardSignature{c.number, {}}));
        // The same bytes under another scheme number: 1, the retired stand-in, or an unknown one.
        CHECK(!VerifyCardSignature(IssuerPublicKey{static_cast<CardSignatureScheme>(1), c.pub}, c.msg, sig));
        CHECK(!VerifyCardSignature(IssuerPublicKey{static_cast<CardSignatureScheme>(0x7f), c.pub}, c.msg, sig));
        // The scheme is part of the fingerprint a provider publishes.
        CHECK(IssuerFingerprint(key) !=
              IssuerFingerprint(IssuerPublicKey{static_cast<CardSignatureScheme>(1), c.pub}));
    }
}

int main()
{
    std::puts("=== test_lms: checking LMS hash-based signatures (RFC 8554) ===");

    const std::vector<Case> cases = all_cases();
    CHECK(cases.size() >= 10);

    test_parameters();
    test_fixed_signatures(cases);
    test_refusals(cases);
    test_malformed(cases);
    test_card_signature(cases);

    std::printf("=== %d passed, %d failed ===\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
