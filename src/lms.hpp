// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

// lms.hpp — checking LMS hash-based signatures (RFC 8554) on SHA-256, one tree.
//
// LMS is the issuer card's signature scheme. This file only verifies: making
// keys and signatures is the card's job (the Java Card library at
// github.com/hugo-hur/JavacardPQC), and tapir holds no code for it.
//
// Public keys and signatures are the plain byte strings of the RFC, so any
// RFC 8554 implementation can check a tape:
//   public key  u32(LMS type) ‖ u32(LM-OTS type) ‖ I ‖ root                 56 bytes
//   signature   u32(q) ‖ u32(LM-OTS type) ‖ C ‖ y[0..p-1] ‖ u32(LMS type) ‖ path
// q is the signature's number in the key's supply of 2^height signatures.
//
// Every SHA-256 parameter set of the RFC is accepted. Needs only SHA-256 from
// OpenSSL.
//
// HSS (section 6) puts trees in levels: each level signs the public key of the
// one below, the lowest signs the message. Its forms, also the RFC's:
//   public key  u32(L) ‖ the top tree's LMS public key                        60 bytes
//   signature   u32(L - 1) ‖ { LMS signature ‖ next LMS public key } × (L - 1) ‖ LMS signature
// With L = 1 that is an LMS key and signature with four bytes in front. PKCS#11
// devices sign HSS (CKM_HSS), so a master card may be one (card.hpp).

#ifndef TAPIR_LMS_HPP
#define TAPIR_LMS_HPP

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

namespace tapir::security
{
    // Typecodes of RFC 8554, sections 5.1 and 4.1.
    enum class LmsType : std::uint32_t
    {
        Sha256M32H5 = 5,
        Sha256M32H10 = 6,
        Sha256M32H15 = 7,
        Sha256M32H20 = 8,
        Sha256M32H25 = 9,
    };
    enum class LmOtsType : std::uint32_t
    {
        Sha256N32W1 = 1,
        Sha256N32W2 = 2,
        Sha256N32W4 = 3,
        Sha256N32W8 = 4,
    };

    struct LmsParameters
    {
        LmsType lms{};
        LmOtsType ots{};
        friend bool operator==(const LmsParameters &, const LmsParameters &) = default;
    };

    inline constexpr std::size_t kLmsPublicKeySize = 56;

    // False for typecodes that are not in the two lists above.
    [[nodiscard]] bool LmsValid(LmsParameters params) noexcept;
    // The three below need valid parameters; they throw std::invalid_argument otherwise.
    unsigned LmsHeight(LmsType type);
    std::uint64_t LmsCapacity(LmsType type);            // signatures per key: 2^height
    std::size_t LmsSignatureSize(LmsParameters params); // 2508 for height 10 with W4

    // The parameters a public key names; nothing if it is not a well-formed LMS public key.
    std::optional<LmsParameters> LmsParametersOf(std::span<const std::byte> public_key) noexcept;
    // The number q a signature carries; nothing if it is too short to have one.
    std::optional<std::uint32_t> LmsSignatureNumber(std::span<const std::byte> signature) noexcept;

    // RFC 8554 Algorithm 6. False for a wrong signature, message or key, and for
    // anything malformed. Never throws for bad input; CryptoError only if
    // OpenSSL has no SHA-256.
    [[nodiscard]] bool LmsVerify(std::span<const std::byte> public_key, std::span<const std::byte> message,
                                 std::span<const std::byte> signature);

    inline constexpr std::size_t kHssPublicKeySize = 4 + kLmsPublicKeySize;

    // RFC 8554 Algorithm 8, for 1 to 8 levels. False for anything wrong or malformed.
    [[nodiscard]] bool HssVerify(std::span<const std::byte> public_key, std::span<const std::byte> message,
                                 std::span<const std::byte> signature);
    // The signature's leaf position across all levels (q of each level, highest
    // first, as digits of the heights below); nothing if malformed or over 32 bits.
    std::optional<std::uint32_t> HssSignatureNumber(std::span<const std::byte> public_key,
                                                    std::span<const std::byte> signature) noexcept;

} // namespace tapir::security

#endif // TAPIR_LMS_HPP
