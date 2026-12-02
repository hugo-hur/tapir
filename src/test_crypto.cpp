// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

// test_crypto.cpp — unit tests for the OpenSSL-backed primitives in crypto.hpp.
// Known-answer vectors where a standard publishes them (SHA-256, HMAC, AES-GCM,
// ML-KEM-1024 and the composite ML-KEM hybrid), round trips and tamper checks for
// the rest. No tape needed.
// Run via: make check

#include "crypto.hpp"
#include "security.hpp"
#include "test_vectors_composite_kem.hpp"

#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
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

#define CHECK_THROWS(expr)                                                       \
    do {                                                                         \
        try { (void)(expr);                                                      \
              ++g_fail;                                                          \
              std::fprintf(stderr, "FAIL (no throw): %s  (%s:%d)\n",            \
                           #expr, __FILE__, __LINE__); }                         \
        catch (const std::exception &) { ++g_pass; }                            \
    } while (0)

// ── helpers ───────────────────────────────────────────────────────────────────

static std::string to_hex(std::span<const std::byte> a)
{
    static constexpr char d[] = "0123456789abcdef";
    std::string s;
    s.reserve(a.size() * 2);
    for (std::byte b : a) {
        const unsigned v = std::to_integer<unsigned>(b);
        s += d[v >> 4];
        s += d[v & 0xf];
    }
    return s;
}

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

template <std::size_t N>
static std::array<std::byte, N> arr_from_hex(std::string_view h)
{
    const auto v = from_hex(h);
    if (v.size() != N) throw std::invalid_argument("test vector has the wrong length");
    std::array<std::byte, N> a;
    std::copy(v.begin(), v.end(), a.begin());
    return a;
}

static std::vector<std::byte> filled(std::size_t n, unsigned char v)
{
    return std::vector<std::byte>(n, std::byte(v));
}

static bool all_zero(std::span<const std::byte> a)
{
    return std::all_of(a.begin(), a.end(), [](std::byte b) { return b == std::byte{0}; });
}

// ── secure memory, randomness ─────────────────────────────────────────────────

static void test_secure_bytes()
{
    std::puts("-- SecureBytes: zeroed, movable, wipe helper");
    SecureBytes<32> a;
    CHECK(all_zero(a.span()));
    a.span()[0] = std::byte{0x5a};
    a.span()[31] = std::byte{0xa5};

    SecureBytes<32> b(std::move(a));
    CHECK(b.span()[0] == std::byte{0x5a} && b.span()[31] == std::byte{0xa5});
    CHECK(a.data() == nullptr); // moved-from owns nothing

    SecureBytes<32> c;
    c = std::move(b);
    CHECK(c.span()[0] == std::byte{0x5a});

    const std::array<std::byte, 4> src{std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}};
    SecureBytes<4> d{std::span<const std::byte, 4>(src)};
    CHECK(ConstantTimeEqual(d.span(), src));

    std::array<std::byte, 8> buf;
    buf.fill(std::byte{0xff});
    SecureWipe(buf);
    CHECK(all_zero(buf));
}

static void test_constant_time_equal()
{
    std::puts("-- ConstantTimeEqual");
    const auto x = filled(16, 0x11);
    auto y = x;
    CHECK(ConstantTimeEqual(x, y));
    y[15] = std::byte{0x12};
    CHECK(!ConstantTimeEqual(x, y));
    CHECK(!ConstantTimeEqual(x, std::span<const std::byte>(y).first(15)));
    CHECK(ConstantTimeEqual(std::span<const std::byte>{}, std::span<const std::byte>{}));
}

static void test_random()
{
    std::puts("-- RandomBytes / CsprngBytes");
    std::array<std::byte, 32> a{}, b{};
    RandomBytes(a);
    RandomBytes(b);
    CHECK(a != b);
    CHECK(!all_zero(a));
    RandomBytes(std::span<std::byte>{}); // empty request is a no-op
    CHECK(CsprngBytes<16>() != CsprngBytes<16>());
}

// ── SHA-256, HMAC-SHA-256 ─────────────────────────────────────────────────────

static void test_sha256()
{
    std::puts("-- Sha256Of: FIPS 180-4 vectors");
    CHECK(to_hex(Sha256Of(std::span<const std::byte>{})) ==
          "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    CHECK(to_hex(Sha256Of(AsBytes("abc"))) ==
          "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
}

static void test_hmac_rfc4231()
{
    std::puts("-- HmacSha256: RFC 4231 vectors");
    // Test case 1
    CHECK(to_hex(HmacSha256(filled(20, 0x0b), AsBytes("Hi There"))) ==
          "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
    // Test case 2: a short key
    CHECK(to_hex(HmacSha256(AsBytes("Jefe"), AsBytes("what do ya want for nothing?"))) ==
          "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    // Test case 6: a key longer than the hash block (131 bytes), hashed first by HMAC.
    // This is the case K_issue = HMAC(96-byte secret, label) style derivations rely on.
    CHECK(to_hex(HmacSha256(filled(131, 0xaa),
                            AsBytes("Test Using Larger Than Block-Size Key - Hash Key First"))) ==
          "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
}

static void test_hmac_legacy_vectors()
{
    // These three answers were pinned for the removed derive_per_tape_key
    // (HMAC-SHA256(key, uuid ‖ generation_BE)). Kept as extra known answers.
    std::puts("-- HmacSha256: vectors carried over from derive_per_tape_key");
    std::array<std::byte, 32> k1;
    for (int i = 0; i < 32; ++i) k1[i] = std::byte(i);
    std::array<std::byte, 16> u1;
    for (int i = 0; i < 16; ++i) u1[i] = std::byte(i);
    CHECK(to_hex(HmacSha256(k1, ByteConcat(u1, Uint64ToBigEndianBytes(1)))) ==
          "aca088d3035099913981fa82f51ba298e34160c223983e910cee594aecf362bf");

    std::array<std::byte, 16> u2;
    u2.fill(std::byte{0x55});
    CHECK(to_hex(HmacSha256(filled(32, 0xaa), ByteConcat(u2, Uint64ToBigEndianBytes(0)))) ==
          "7406c65e9564bd2ceed15852b94e9d927fa85f25465988b5fe0894c99c281398");

    std::array<std::byte, 16> u3;
    for (int i = 0; i < 16; ++i) u3[i] = std::byte(15 - i);
    CHECK(to_hex(HmacSha256(filled(32, 0xff), ByteConcat(u3, Uint64ToBigEndianBytes(0xDEADBEEFCAFEBABEULL)))) ==
          "dee43c6686bcb82264ec4de491ef33608451aff2595e0c6195c85055f10093e8");
}

static void test_derive_key()
{
    std::puts("-- DeriveKey: HMAC(parent, label ‖ context)");
    const auto parent = filled(32, 0x42);
    const auto ctx = filled(16, 0x07);

    // Must equal the plain HMAC over label ‖ context.
    std::vector<std::byte> msg;
    const auto label = AsBytes("tapir/v2/data");
    msg.insert(msg.end(), label.begin(), label.end());
    msg.insert(msg.end(), ctx.begin(), ctx.end());
    const auto k = DeriveKey(parent, "tapir/v2/data", ctx);
    CHECK(ConstantTimeEqual(k.span(), HmacSha256(parent, msg)));

    // Different label, different context and different parent each give a different key.
    CHECK(!ConstantTimeEqual(k.span(), DeriveKey(parent, "tapir/v2/index", ctx).span()));
    CHECK(!ConstantTimeEqual(k.span(), DeriveKey(parent, "tapir/v2/data", filled(16, 0x08)).span()));
    CHECK(!ConstantTimeEqual(k.span(), DeriveKey(filled(32, 0x43), "tapir/v2/data", ctx).span()));
    // No context is allowed.
    CHECK(ConstantTimeEqual(DeriveKey(parent, "tapir/v2/name").span(), HmacSha256(parent, AsBytes("tapir/v2/name"))));
}

// ── AES-256-GCM ───────────────────────────────────────────────────────────────

static void test_gcm_vectors()
{
    std::puts("-- AES-256-GCM: McGrew-Viega test cases 13 and 14");
    const std::array<std::byte, 32> key{};
    const std::array<std::byte, 12> nonce{};

    // Test case 13: empty plaintext, the output is the tag alone.
    std::array<std::byte, 16> t13;
    AesGcmSeal(key, nonce, {}, {}, t13);
    CHECK(to_hex(t13) == "530f8afbc74536b9a963b4f1c4cb738b");
    CHECK(AesGcmOpen(key, nonce, {}, t13, std::span<std::byte>{}));

    // Test case 14: one zero block.
    const std::array<std::byte, 16> pt{};
    std::array<std::byte, 32> sealed;
    AesGcmSeal(key, nonce, {}, pt, sealed);
    CHECK(to_hex(sealed) == "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919");
    std::array<std::byte, 16> back;
    back.fill(std::byte{0xee});
    CHECK(AesGcmOpen(key, nonce, {}, sealed, back));
    CHECK(back == pt);
}

static void test_gcm_tamper()
{
    std::puts("-- AES-256-GCM: round trip with aad, every kind of tampering is refused");
    std::array<std::byte, 32> key;
    std::array<std::byte, 12> nonce;
    RandomBytes(key);
    RandomBytes(nonce);
    const auto aad = AsBytes("tapir/v2/blk");
    const auto pt = filled(1000, 0x33);

    std::vector<std::byte> sealed(pt.size() + kGcmTagSize);
    AesGcmSeal(key, nonce, aad, pt, sealed);
    CHECK(!std::equal(pt.begin(), pt.end(), sealed.begin())); // actually encrypted

    std::vector<std::byte> out(pt.size());
    CHECK(AesGcmOpen(key, nonce, aad, sealed, out));
    CHECK(out == pt);

    const auto refused = [&](std::span<const std::byte, 32> k, std::span<const std::byte, 12> n,
                             std::span<const std::byte> a, std::span<const std::byte> s) {
        std::vector<std::byte> o(s.size() - kGcmTagSize, std::byte{0xee});
        const bool ok = AesGcmOpen(k, n, a, s, o);
        return !ok && all_zero(o); // refused AND nothing leaked into the output
    };

    auto bad = sealed;
    bad[0] ^= std::byte{0x01}; // ciphertext
    CHECK(refused(key, nonce, aad, bad));
    bad = sealed;
    bad[bad.size() - 1] ^= std::byte{0x80}; // tag
    CHECK(refused(key, nonce, aad, bad));
    CHECK(refused(key, nonce, AsBytes("tapir/v2/blX"), sealed)); // aad
    auto key2 = key;
    key2[5] ^= std::byte{0x10};
    CHECK(refused(key2, nonce, aad, sealed)); // key
    auto nonce2 = nonce;
    nonce2[11] ^= std::byte{0x01};
    CHECK(refused(key, nonce2, aad, sealed)); // nonce

    // Size contract violations are programming errors and throw.
    std::vector<std::byte> wrong(pt.size());
    CHECK_THROWS(AesGcmSeal(key, nonce, aad, pt, wrong));
    CHECK_THROWS((void)AesGcmOpen(key, nonce, aad, sealed, sealed));
    CHECK_THROWS((void)AesGcmOpen(key, nonce, aad, std::span<const std::byte>(sealed).first(8), std::span<std::byte>{}));
}

// ── P-384 ─────────────────────────────────────────────────────────────────────

static void test_p384()
{
    std::puts("-- P-384: generated pairs agree, invalid points are refused");
    const auto a = P384Generate();
    const auto b = P384Generate();
    CHECK(a.pub[0] == std::byte{0x04}); // uncompressed point
    CHECK(P384Public(a.secret.span()) == a.pub); // the secret alone reproduces the public point
    CHECK(a.pub != b.pub);
    const auto ab = P384Shared(a.secret.span(), b.pub);
    const auto ba = P384Shared(b.secret.span(), a.pub);
    CHECK(ConstantTimeEqual(ab.span(), ba.span()));
    CHECK(!all_zero(ab.span()));

    auto off_curve = b.pub;
    off_curve[kP384PublicSize - 1] ^= std::byte{0x01};
    CHECK_THROWS(P384Shared(a.secret.span(), off_curve));
    std::array<std::byte, kP384PublicSize> garbage{};
    CHECK_THROWS(P384Shared(a.secret.span(), garbage));

    // Secret scalars outside [1, order - 1] have no public key.
    const std::array<std::byte, kP384SecretSize> zero_secret{};
    CHECK_THROWS(P384Public(zero_secret));
    std::array<std::byte, kP384SecretSize> too_big;
    too_big.fill(std::byte{0xff});
    CHECK_THROWS(P384Public(too_big));
}

// ── ML-KEM-1024 ───────────────────────────────────────────────────────────────

static void test_mlkem()
{
    std::puts("-- ML-KEM-1024: seed determinism, round trip, implicit rejection");
    const auto kp = MlKemGenerate();
    CHECK(MlKemPublic(kp.seed.span()) == kp.pub); // the seed alone reproduces the key

    // A fixed seed always gives the same public key, and different seeds differ.
    const auto seed1 = filled(kMlKemSeedSize, 0x01);
    const auto seed2 = filled(kMlKemSeedSize, 0x02);
    const std::span<const std::byte, kMlKemSeedSize> s1(seed1), s2(seed2);
    CHECK(MlKemPublic(s1) == MlKemPublic(s1));
    CHECK(MlKemPublic(s1) != MlKemPublic(s2));

    const auto enc = MlKemEncaps(kp.pub);
    const auto ss = MlKemDecaps(kp.seed.span(), enc.ciphertext);
    CHECK(ConstantTimeEqual(ss.span(), enc.shared.span()));
    CHECK(!all_zero(ss.span()));

    // Encapsulation is randomised: same key, different ciphertext and secret.
    const auto enc2 = MlKemEncaps(kp.pub);
    CHECK(enc2.ciphertext != enc.ciphertext);
    CHECK(!ConstantTimeEqual(enc2.shared.span(), enc.shared.span()));

    // A damaged ciphertext does not fail; it yields an unrelated secret.
    auto bad = enc.ciphertext;
    bad[100] ^= std::byte{0x01};
    CHECK(!ConstantTimeEqual(MlKemDecaps(kp.seed.span(), bad).span(), enc.shared.span()));
    // So does the right ciphertext under the wrong key.
    CHECK(!ConstantTimeEqual(MlKemDecaps(s1, enc.ciphertext).span(), enc.shared.span()));
}

static void test_mlkem_known_answer()
{
    std::puts("-- ML-KEM-1024: IETF LAMPS test vector (seed → public key, decapsulation)");
    namespace tv = tapir::test_vectors;
    const auto seed = arr_from_hex<kMlKemSeedSize>(tv::kMlKem1024Seed);
    const auto pub = arr_from_hex<kMlKemPublicSize>(tv::kMlKem1024Public);
    const auto ct = arr_from_hex<kMlKemCiphertextSize>(tv::kMlKem1024Ciphertext);

    CHECK(MlKemPublic(seed) == pub);
    CHECK(to_hex(MlKemDecaps(seed, ct).span()) == tv::kMlKem1024Shared);
}

// ── hybrid: P-384 + ML-KEM-1024 ───────────────────────────────────────────────

static void test_hybrid_session()
{
    std::puts("-- hybrid: a session encapsulates to its tape key; either half tampered changes the key");
    const auto tape = HybridGenerate();
    const auto pub_again = HybridPublic(tape.secret);
    CHECK(pub_again.p384 == tape.pub.p384 && pub_again.mlkem == tape.pub.mlkem);

    const auto enc = HybridEncaps(tape.pub);
    const auto ss = HybridDecaps(tape.secret, tape.pub, enc.E, enc.C);
    CHECK(ConstantTimeEqual(ss.span(), enc.shared.span()));
    CHECK(!all_zero(ss.span()));

    // Two sessions to the same tape key never share a secret.
    const auto enc2 = HybridEncaps(tape.pub);
    CHECK(!ConstantTimeEqual(enc2.shared.span(), enc.shared.span()));
    CHECK(enc2.E != enc.E && enc2.C != enc.C);

    // Tamper with the ML-KEM half only.
    auto badC = enc.C;
    badC[0] ^= std::byte{0x01};
    CHECK(!ConstantTimeEqual(HybridDecaps(tape.secret, tape.pub, enc.E, badC).span(), enc.shared.span()));
    // Tamper with the P-384 half only (another valid point).
    const auto other = P384Generate();
    CHECK(!ConstantTimeEqual(HybridDecaps(tape.secret, tape.pub, other.pub, enc.C).span(), enc.shared.span()));
    // A point that is not on the curve is refused outright.
    auto off_curve = enc.E;
    off_curve[kP384PublicSize - 1] ^= std::byte{0x01};
    CHECK_THROWS(HybridDecaps(tape.secret, tape.pub, off_curve, enc.C));
    // Another tape's key cannot open it.
    const auto stranger = HybridGenerate();
    CHECK(!ConstantTimeEqual(HybridDecaps(stranger.secret, stranger.pub, enc.E, enc.C).span(), enc.shared.span()));
    // The recipient's public key is part of the transcript: the right secret with
    // the wrong public key gives a different result.
    CHECK(!ConstantTimeEqual(HybridDecaps(tape.secret, stranger.pub, enc.E, enc.C).span(), enc.shared.span()));

    // Working keys taken from the shared secret are distinct per label.
    const auto ctx = filled(40, 0x09);
    CHECK(!ConstantTimeEqual(DeriveKey(ss.span(), "tapir/v2/data", ctx).span(),
                             DeriveKey(ss.span(), "tapir/v2/index", ctx).span()));
}

static void test_hybrid_combiner()
{
    std::puts("-- hybrid combiner: SHA3-256(mlkemSS ‖ tradSS ‖ tradCT ‖ tradPK ‖ \"MLKEM1024-P384\")");
    // The combiner must be exactly the composite ML-KEM one. Rebuild its input by
    // hand, in the specified order, and hash it with OpenSSL directly.
    const auto ss_mlkem = filled(kMlKemSharedSize, 0x11);
    const auto ss_p384 = filled(kP384SharedSize, 0x22);
    const auto E = filled(kP384PublicSize, 0x33);
    const auto pk = filled(kP384PublicSize, 0x44);
    const std::span<const std::byte, kMlKemSharedSize> s1(ss_mlkem);
    const std::span<const std::byte, kP384SharedSize> s2(ss_p384);
    const std::span<const std::byte, kP384PublicSize> e(E), p(pk);

    std::vector<std::byte> input;
    const auto label = AsBytes("MLKEM1024-P384");
    for (const std::span<const std::byte> part : {std::span<const std::byte>(s1), std::span<const std::byte>(s2),
                                                  std::span<const std::byte>(e), std::span<const std::byte>(p), label})
        input.insert(input.end(), part.begin(), part.end());
    CHECK(input.size() == 32 + 48 + 97 + 97 + 14);

    std::array<std::byte, 32> expect;
    unsigned int len = 0;
    CHECK(EVP_Digest(input.data(), input.size(), reinterpret_cast<unsigned char *>(expect.data()), &len,
                     EVP_sha3_256(), nullptr) == 1 && len == 32);
    CHECK(ConstantTimeEqual(HybridCombine(s1, s2, e, p).span(), expect));

    // Every input matters: swapping the two points or changing one byte changes the result.
    CHECK(!ConstantTimeEqual(HybridCombine(s1, s2, p, e).span(), expect));
    auto ss_p384_b = ss_p384;
    ss_p384_b.back() ^= std::byte{0x01};
    CHECK(!ConstantTimeEqual(HybridCombine(s1, std::span<const std::byte, kP384SharedSize>(ss_p384_b), e, p).span(),
                             expect));

    // What a PC does with a card: the card returns the two secrets, the PC combines.
    const auto card = HybridGenerate();
    const auto enc = HybridEncaps(card.pub);
    const auto from_card_ec = P384Shared(card.secret.p384.span(), enc.E);
    const auto from_card_pq = MlKemDecaps(card.secret.mlkem_seed.span(), enc.C);
    CHECK(ConstantTimeEqual(HybridCombine(from_card_pq.span(), from_card_ec.span(), enc.E, card.pub.p384).span(),
                            enc.shared.span()));
}

static void test_hybrid_known_answer()
{
    std::puts("-- hybrid: IETF test vector for id-MLKEM1024-ECDH-P384-SHA3-256");
    namespace tv = tapir::test_vectors;
    const auto seed = arr_from_hex<kMlKemSeedSize>(tv::kCompositeMlKemSeed);
    const auto scalar = arr_from_hex<kP384SecretSize>(tv::kCompositeP384Secret);
    const HybridSecretKey secret{SecureBytes<kP384SecretSize>(std::span<const std::byte, kP384SecretSize>(scalar)),
                                 SecureBytes<kMlKemSeedSize>(std::span<const std::byte, kMlKemSeedSize>(seed))};
    const HybridPublicKey pub{arr_from_hex<kP384PublicSize>(tv::kCompositeP384Public),
                              arr_from_hex<kMlKemPublicSize>(tv::kCompositeMlKemPublic)};
    const auto E = arr_from_hex<kP384PublicSize>(tv::kCompositeP384Ciphertext);
    const auto C = arr_from_hex<kMlKemCiphertextSize>(tv::kCompositeMlKemCiphertext);

    // The vector's private key really belongs to its public key, in both halves.
    const auto derived = HybridPublic(secret);
    CHECK(derived.p384 == pub.p384);
    CHECK(derived.mlkem == pub.mlkem);

    // Decapsulation must give the published shared secret: this exercises P-384,
    // ML-KEM-1024 and the combiner (input order, encodings and label) together.
    CHECK(to_hex(HybridDecaps(secret, pub, E, C).span()) == tv::kCompositeShared);

    // And the same through the card-shaped path: two raw secrets, combined here.
    const auto ss_ec = P384Shared(secret.p384.span(), E);
    const auto ss_pq = MlKemDecaps(secret.mlkem_seed.span(), C);
    CHECK(to_hex(HybridCombine(ss_pq.span(), ss_ec.span(), E, pub.p384).span()) == tv::kCompositeShared);
}

static void test_hybrid_card_wrap()
{
    std::puts("-- hybrid: wrap a tape's secret key to two cards, unwrap with either");
    const auto card_a = HybridGenerate(); // software stand-ins for two opening cards
    const auto card_b = HybridGenerate();

    // What the writer does at tape start: wrap the tape's 112-byte secret to each card.
    const auto tape = HybridGenerate();
    std::array<std::byte, kHybridSecretSize> t_sec;
    std::copy_n(tape.secret.p384.data(), kP384SecretSize, t_sec.begin());
    std::copy_n(tape.secret.mlkem_seed.data(), kMlKemSeedSize, t_sec.begin() + kP384SecretSize);
    const std::array<std::byte, 12> nonce{}; // each wrap key is used exactly once

    const auto wrap_for = [&](const HybridPublicKey &pub) {
        auto enc = HybridEncaps(pub);
        const auto k = DeriveKey(enc.shared.span(), "tapir/v2/wrap");
        std::vector<std::byte> w(t_sec.size() + kGcmTagSize);
        AesGcmSeal(k.span(), nonce, {}, t_sec, w);
        return std::pair{std::move(enc), std::move(w)};
    };
    const auto [enc_a, w_a] = wrap_for(card_a.pub);
    const auto [enc_b, w_b] = wrap_for(card_b.pub);
    CHECK(w_a != w_b);

    // What a card does at restore.
    const auto unwrap = [&](const HybridKeyPair &card, std::span<const std::byte, kP384PublicSize> E,
                            std::span<const std::byte, kMlKemCiphertextSize> C, const std::vector<std::byte> &w,
                            std::span<std::byte> out) {
        const auto ss = HybridDecaps(card.secret, card.pub, E, C);
        const auto k = DeriveKey(ss.span(), "tapir/v2/wrap");
        return AesGcmOpen(k.span(), nonce, {}, w, out);
    };
    std::array<std::byte, kHybridSecretSize> got{};
    CHECK(unwrap(card_a, enc_a.E, enc_a.C, w_a, got) && got == t_sec);
    got.fill(std::byte{0});
    CHECK(unwrap(card_b, enc_b.E, enc_b.C, w_b, got) && got == t_sec);

    // The unwrapped secret really is the tape's key: it reproduces the tape's public key.
    HybridSecretKey restored;
    std::copy_n(got.begin(), kP384SecretSize, restored.p384.data());
    std::copy_n(got.begin() + kP384SecretSize, kMlKemSeedSize, restored.mlkem_seed.data());
    const auto restored_pub = HybridPublic(restored);
    CHECK(restored_pub.p384 == tape.pub.p384 && restored_pub.mlkem == tape.pub.mlkem);

    // A card cannot open the other card's wrap.
    CHECK(!unwrap(card_a, enc_b.E, enc_b.C, w_b, got));
    CHECK(!unwrap(card_b, enc_a.E, enc_a.C, w_a, got));

    // Tampering with either half of the encapsulation breaks the unwrap.
    auto bad_c = enc_a.C;
    bad_c[7] ^= std::byte{0x01};
    CHECK(!unwrap(card_a, enc_a.E, bad_c, w_a, got));
    CHECK(!unwrap(card_a, enc_b.E, enc_a.C, w_a, got)); // right ciphertext, someone else's point
}

// ── SLH-DSA-SHA2-256s ─────────────────────────────────────────────────────────

static void test_slh_dsa()
{
    std::puts("-- SLH-DSA-SHA2-256s: sign, verify, refuse tampering (slow: a few seconds)");
    const auto kp = SlhDsaGenerate();
    const auto msg = AsBytes("tapir/v2/statement: example");

    const auto sig = SlhDsaSign(kp.secret.span(), msg);
    CHECK(sig.size() == kSlhDsaSignatureSize);
    CHECK(SlhDsaVerify(kp.pub, msg, sig));

    CHECK(!SlhDsaVerify(kp.pub, AsBytes("tapir/v2/statement: exbmple"), sig)); // message
    auto bad = sig;
    bad[bad.size() / 2] ^= std::byte{0x01};
    CHECK(!SlhDsaVerify(kp.pub, msg, bad)); // signature
    CHECK(!SlhDsaVerify(kp.pub, msg, std::span<const std::byte>(sig).first(sig.size() - 1))); // length
    const auto other = SlhDsaGenerate();
    CHECK(!SlhDsaVerify(other.pub, msg, sig)); // key

    // An empty message is signable.
    const auto sig_empty = SlhDsaSign(kp.secret.span(), {});
    CHECK(SlhDsaVerify(kp.pub, {}, sig_empty));
    CHECK(!SlhDsaVerify(kp.pub, msg, sig_empty));
}

int main()
{
    std::puts("=== test_crypto: OpenSSL-backed primitives ===");

    test_secure_bytes();
    test_constant_time_equal();
    test_random();
    test_sha256();
    test_hmac_rfc4231();
    test_hmac_legacy_vectors();
    test_derive_key();
    test_gcm_vectors();
    test_gcm_tamper();
    test_p384();
    test_mlkem();
    test_mlkem_known_answer();
    test_hybrid_session();
    test_hybrid_combiner();
    test_hybrid_known_answer();
    test_hybrid_card_wrap();
    test_slh_dsa();

    std::printf("=== %d passed, %d failed ===\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
