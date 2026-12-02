// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

// crypto.hpp — OpenSSL-backed primitives for tapir's encrypted tape format.
//
// This is the lowest layer only: secure memory, randomness, HMAC-SHA-256,
// AES-256-GCM, the hybrid key exchange and SLH-DSA signatures. It knows
// nothing about tapes, manifests or cards. Needs OpenSSL >= 3.5 (ML-KEM, SLH-DSA);
// built only when configure enables encryption (TAPIR_ENCRYPTION).
//
// Conventions:
//   * Binary data is std::byte; spans carry their size in the type where it is fixed.
//   * Secret values live in SecureBytes<N> (OpenSSL secure heap, wiped on free).
//   * Functions throw CryptoError when OpenSSL itself fails. An authentication
//     failure (bad GCM tag, bad signature) is a normal outcome and is returned
//     as false, never thrown.

#ifndef TAPIR_CRYPTO_HPP
#define TAPIR_CRYPTO_HPP

#include <array>
#include <cstddef>
#include <initializer_list>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace tapir::security
{
    // ── sizes ────────────────────────────────────────────────────────────────────
    inline constexpr std::size_t kHashSize = 32;         // SHA-256, HMAC-SHA-256
    inline constexpr std::size_t kKeySize = 32;          // AES-256 and every derived key
    inline constexpr std::size_t kGcmNonceSize = 12;
    inline constexpr std::size_t kGcmTagSize = 16;
    inline constexpr std::size_t kP521SecretSize = 66;   // scalar, big-endian
    inline constexpr std::size_t kP521PublicSize = 133;  // uncompressed point 04 ‖ X ‖ Y
    inline constexpr std::size_t kP521SharedSize = 66;   // X coordinate
    inline constexpr std::size_t kMlKemSeedSize = 64;    // d ‖ z (FIPS 203)
    inline constexpr std::size_t kMlKemPublicSize = 1568;
    inline constexpr std::size_t kMlKemCiphertextSize = 1568;
    inline constexpr std::size_t kMlKemSharedSize = 32;
    inline constexpr std::size_t kSlhDsaSecretSize = 128; // SLH-DSA-SHA2-256s
    inline constexpr std::size_t kSlhDsaPublicSize = 64;
    inline constexpr std::size_t kSlhDsaSignatureSize = 29792;

    class CryptoError : public std::runtime_error
    {
    public:
        using std::runtime_error::runtime_error;
    };

    // ── secure memory ────────────────────────────────────────────────────────────
    namespace detail
    {
        std::byte *SecureAlloc(std::size_t n);                // zeroed; throws std::bad_alloc
        void SecureFree(std::byte *p, std::size_t n) noexcept; // wipes, then frees; nullptr is fine
    }

    // Wipe a buffer in a way the compiler cannot optimise away.
    void SecureWipe(std::span<std::byte> buf) noexcept;

    // Compare without leaking where the first difference is. Different sizes compare unequal.
    bool ConstantTimeEqual(std::span<const std::byte> a, std::span<const std::byte> b) noexcept;

    // N secret bytes on OpenSSL's secure heap: locked in memory where the system
    // allows it, never copied implicitly, wiped when destroyed. Move-only.
    template <std::size_t N>
    class SecureBytes
    {
    public:
        SecureBytes() : p_(detail::SecureAlloc(N)) {}
        explicit SecureBytes(std::span<const std::byte, N> src) : SecureBytes()
        {
            for (std::size_t i = 0; i < N; ++i)
                p_[i] = src[i];
        }
        SecureBytes(const SecureBytes &) = delete;
        SecureBytes &operator=(const SecureBytes &) = delete;
        SecureBytes(SecureBytes &&o) noexcept : p_(std::exchange(o.p_, nullptr)) {}
        SecureBytes &operator=(SecureBytes &&o) noexcept
        {
            if (this != &o)
            {
                detail::SecureFree(p_, N);
                p_ = std::exchange(o.p_, nullptr);
            }
            return *this;
        }
        ~SecureBytes() { detail::SecureFree(p_, N); }

        static constexpr std::size_t size() noexcept { return N; }
        std::byte *data() noexcept { return p_; }
        const std::byte *data() const noexcept { return p_; }
        std::span<std::byte, N> span() noexcept { return std::span<std::byte, N>(p_, N); }
        std::span<const std::byte, N> span() const noexcept { return std::span<const std::byte, N>(p_, N); }

    private:
        std::byte *p_;
    };

    // View the bytes of a string literal or string_view (labels such as "tapir/v2/data").
    inline std::span<const std::byte> AsBytes(std::string_view s) noexcept
    {
        return std::as_bytes(std::span<const char>(s.data(), s.size()));
    }

    // ── randomness, hashing, HMAC ────────────────────────────────────────────────

    // Fill from OpenSSL's CSPRNG. Throws if the generator reports failure.
    void RandomBytes(std::span<std::byte> out);

    std::array<std::byte, kHashSize> Sha256Of(std::span<const std::byte> data);

    // SHA-256 over several pieces in order, as if they were one buffer. For
    // hashing a small prefix together with a large block without copying it.
    std::array<std::byte, kHashSize> Sha256OfParts(std::initializer_list<std::span<const std::byte>> parts);

    // HMAC-SHA-256(key, msg) into `out`. Keys of any length are allowed.
    void HmacSha256(std::span<const std::byte> key, std::span<const std::byte> msg,
                    std::span<std::byte, kHashSize> out);

    // The same, returned by value — for tags that are public anyway.
    std::array<std::byte, kHashSize> HmacSha256(std::span<const std::byte> key, std::span<const std::byte> msg);

    // Derive a child key: HMAC-SHA-256(parent, label ‖ context), kept in secure memory.
    // This is the only key-derivation step tapir uses (no HKDF anywhere).
    SecureBytes<kKeySize> DeriveKey(std::span<const std::byte> parent, std::string_view label,
                                    std::span<const std::byte> context = {});

    // ── AES-256-GCM ──────────────────────────────────────────────────────────────

    // Encrypt `plaintext` into `out` as ciphertext ‖ 16-byte tag.
    // `out.size()` must be `plaintext.size() + kGcmTagSize`. `out` may not overlap `plaintext`.
    void AesGcmSeal(std::span<const std::byte, kKeySize> key, std::span<const std::byte, kGcmNonceSize> nonce,
                    std::span<const std::byte> aad, std::span<const std::byte> plaintext, std::span<std::byte> out);

    // Decrypt ciphertext ‖ tag into `out` (`sealed.size() - kGcmTagSize` bytes).
    // Returns false if the tag does not verify; `out` is wiped in that case.
    [[nodiscard]] bool AesGcmOpen(std::span<const std::byte, kKeySize> key,
                                  std::span<const std::byte, kGcmNonceSize> nonce, std::span<const std::byte> aad,
                                  std::span<const std::byte> sealed, std::span<std::byte> out);

    // ── key-exchange building blocks ─────────────────────────────────────────────

    struct P521KeyPair
    {
        SecureBytes<kP521SecretSize> secret;
        std::array<std::byte, kP521PublicSize> pub;
    };
    P521KeyPair P521Generate();
    // The public point that belongs to a secret scalar.
    std::array<std::byte, kP521PublicSize> P521Public(std::span<const std::byte, kP521SecretSize> secret);
    // Throws if `peer_pub` is not a valid point on the curve.
    SecureBytes<kP521SharedSize> P521Shared(std::span<const std::byte, kP521SecretSize> secret,
                                            std::span<const std::byte, kP521PublicSize> peer_pub);

    struct MlKemKeyPair
    {
        SecureBytes<kMlKemSeedSize> seed; // the private key is always kept as its 64-byte seed
        std::array<std::byte, kMlKemPublicSize> pub;
    };
    struct MlKemEncapsulation
    {
        std::array<std::byte, kMlKemCiphertextSize> ciphertext;
        SecureBytes<kMlKemSharedSize> shared;
    };
    MlKemKeyPair MlKemGenerate();
    std::array<std::byte, kMlKemPublicSize> MlKemPublic(std::span<const std::byte, kMlKemSeedSize> seed);
    MlKemEncapsulation MlKemEncaps(std::span<const std::byte, kMlKemPublicSize> pub);
    // ML-KEM never reports a bad ciphertext: it returns an unrelated secret instead.
    SecureBytes<kMlKemSharedSize> MlKemDecaps(std::span<const std::byte, kMlKemSeedSize> seed,
                                              std::span<const std::byte, kMlKemCiphertextSize> ciphertext);

    // ── hybrid key exchange: P-521 + ML-KEM-1024 ─────────────────────────────────
    //
    // One construction for every public-key step in tapir, taken from the IETF
    // composite ML-KEM specification (draft-ietf-lamps-pq-composite-kem-23, approved
    // and in the RFC Editor queue), algorithm id-MLKEM1024-ECDH-P521-SHA3-256.
    // The sender runs a P-521 key agreement with a fresh key pair and an
    // ML-KEM-1024 encapsulation; the two shared secrets are combined as
    //     ss = SHA3-256(mlkemSS ‖ tradSS ‖ tradCT ‖ tradPK ‖ "MLKEM1024-P521")
    // with tradSS the P-521 shared secret (66 bytes), tradCT the sender's one-time
    // P-521 public key and tradPK the recipient's P-521 public key (both
    // uncompressed points, 133 bytes). The result holds as long as either half does.
    // The caller takes working keys from `ss` with DeriveKey().
    //
    // It is used twice with the same code: a write session encapsulates to its
    // tape's public key, and a tape's secret key is wrapped by encapsulating to an
    // opening card's public key.
    //
    // The combiner deliberately runs OUTSIDE a card. A card only answers two generic
    // questions after its PIN — a P-521 agreement and an ML-KEM decapsulation — and
    // HybridCombine() is then called here on the two answers. Nothing about tapir's
    // format lives in a card, so it can change without replacing issued cards.
    // HybridSecretKey with HybridDecaps() is the software stand-in for a card.
    inline constexpr std::size_t kHybridSecretSize = kP521SecretSize + kMlKemSeedSize; // 130, as wrapped

    struct HybridPublicKey
    {
        std::array<std::byte, kP521PublicSize> p521;
        std::array<std::byte, kMlKemPublicSize> mlkem;
    };
    struct HybridSecretKey
    {
        SecureBytes<kP521SecretSize> p521;
        SecureBytes<kMlKemSeedSize> mlkem_seed;
    };
    struct HybridKeyPair
    {
        HybridSecretKey secret;
        HybridPublicKey pub;
    };
    struct HybridEncapsulation
    {
        std::array<std::byte, kP521PublicSize> E;      // tradCT: the sender's one-time P-521 public key
        std::array<std::byte, kMlKemCiphertextSize> C; // mlkemCT: the ML-KEM ciphertext
        SecureBytes<kKeySize> shared;                  // ss: the combined shared secret
    };
    HybridKeyPair HybridGenerate();
    // Recompute the public key from a secret key, e.g. to check an unwrapped tape secret.
    HybridPublicKey HybridPublic(const HybridSecretKey &secret);

    // The combiner alone: what the PC runs on the two secrets a card hands back.
    SecureBytes<kKeySize> HybridCombine(std::span<const std::byte, kMlKemSharedSize> ss_mlkem,
                                        std::span<const std::byte, kP521SharedSize> ss_p521,
                                        std::span<const std::byte, kP521PublicSize> E,
                                        std::span<const std::byte, kP521PublicSize> recipient_p521_pub);

    HybridEncapsulation HybridEncaps(const HybridPublicKey &recipient);
    // `pub` must be the recipient's own public key: its P-521 half is part of the combiner input.
    SecureBytes<kKeySize> HybridDecaps(const HybridSecretKey &secret, const HybridPublicKey &pub,
                                       std::span<const std::byte, kP521PublicSize> E,
                                       std::span<const std::byte, kMlKemCiphertextSize> C);

    // ── SLH-DSA-SHA2-256s signatures (the per-session signing key) ───────────────

    struct SlhDsaKeyPair
    {
        SecureBytes<kSlhDsaSecretSize> secret;
        std::array<std::byte, kSlhDsaPublicSize> pub;
    };
    SlhDsaKeyPair SlhDsaGenerate();
    std::vector<std::byte> SlhDsaSign(std::span<const std::byte, kSlhDsaSecretSize> secret,
                                      std::span<const std::byte> message);
    // False for a wrong signature, a wrong message or a signature of the wrong size.
    [[nodiscard]] bool SlhDsaVerify(std::span<const std::byte, kSlhDsaPublicSize> pub,
                                    std::span<const std::byte> message, std::span<const std::byte> signature);

} // namespace tapir::security

#endif // TAPIR_CRYPTO_HPP
