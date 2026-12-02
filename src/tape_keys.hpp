// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

// tape_keys.hpp — the key handling of an encrypted tape, on top of the cards.
//
// This layer turns the card commands of card.hpp into the three things a tape
// needs. It still knows nothing about tar or the manifest: it produces and
// checks the records those will store.
//
//   1. Tape start (StartTape). The writer makes the tape's own hybrid key pair,
//      wraps the secret half to every opening card in the client's key list,
//      checks the wraps, forgets the secret, and has the issuer card sign the
//      result. From then on the writer can encrypt to this tape but never
//      decrypt it.
//
//   2. A write session (BeginWriteSession). The writer makes a signing key for
//      this session only, has the issuer card certify it, and encapsulates to
//      the tape's public key to get the session's data and index keys. The
//      session key signs the header block and the closing statement and is
//      wiped with the session.
//
//   3. Restore (UnwrapTapeKey, OpenSession). One opening card and its PIN open
//      the tape's secret key; software then derives each session's keys.
//
// Everything a verifier needs is public: VerifyGenesis, VerifySessionRecord,
// VerifyHeaderSignature, VerifyStatementSignature and VerifyFinal take only
// records from the tape. The verifier decides separately whether it trusts the
// issuer key, by looking up IssuerFingerprint() in the provider's published list.

#ifndef TAPIR_TAPE_KEYS_HPP
#define TAPIR_TAPE_KEYS_HPP

#include "card.hpp"
#include "crypto.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace tapir::security
{
    // ── tape start ───────────────────────────────────────────────────────────────

    // The tape's secret key (P-384 scalar ‖ ML-KEM seed) encrypted for one opening
    // card. `suite` says which pairing that card uses, and with it how long C and
    // E are; a reader that does not know a suite leaves that wrap alone but still
    // carries and hashes it, because the tape-start signature covers every wrap.
    struct KeyWrap
    {
        std::string suite;             // the pairing of the card this wrap is for (see OpeningKey)
        Hash recipient{};              // OpeningKeyHash of that card
        std::vector<std::byte> C;      // hybrid encapsulation to the card: the ML-KEM part
        std::vector<std::byte> E;      //   and the traditional part
        std::vector<std::byte> sealed; // AES-256-GCM(k, tape secret)
        friend bool operator==(const KeyWrap &, const KeyWrap &) = default;
    };

    struct TapeKeys
    {
        HybridPublicKey tape_pub;
        std::vector<KeyWrap> wraps; // one per key in the client's list, same order
    };

    // Make a tape key pair and wrap its secret to every key in `key_list`.
    // Each wrap is opened again and compared before the secret is dropped, so a
    // wrap that could never be opened is caught here and not at a restore years
    // later. (That check covers the sealing step; it cannot involve the cards.)
    // Throws std::invalid_argument for an empty list, and for a list with a key
    // whose suite this build cannot wrap to: leaving that card out would start a
    // tape its holder believes they can open.
    TapeKeys CreateTapeKeys(std::span<const OpeningKey> key_list);

    // SHA-256 over the tape's public key and all wraps: what the issuer card signs at tape start.
    Hash TapeKeysHash(const TapeKeys &keys);

    // The tape-start record, as the genesis manifest will carry it.
    struct TapeGenesis
    {
        TapeUuid uuid{};
        IssuerPublicKey issuer;
        Hash key_list_hash{};
        TapeKeys keys;
        CardSignature signature; // over GenesisMessage(uuid, key_list_hash, TapeKeysHash(keys))
    };

    // Start a tape with the issuer card's current key list. Verifies the card's
    // signature before returning; throws CryptoError if it does not check out.
    TapeGenesis StartTape(IssuerCard &issuer);

    [[nodiscard]] bool VerifyGenesis(const TapeGenesis &genesis);

    // The hash the first session continues from (its `prev`).
    Hash GenesisHash(const TapeGenesis &genesis);

    // ── a write session ──────────────────────────────────────────────────────────

    // The public half of a session: stored in the header block of its data file.
    struct SessionRecord
    {
        std::uint64_t generation = 0;
        Hash prev{};                                             // hash of the statement it continues from
        std::array<std::byte, kSlhDsaPublicSize> signer_pub{};   // s_pub
        CardSignature certificate;                               // the card's signature on this session key
        std::array<std::byte, kMlKemCiphertextSize> C{};         // encapsulation to the tape's public key,
        std::array<std::byte, kP384PublicSize> E{};              //   ML-KEM part and P-384 part
    };

    // A session in progress. Lives in the writer's memory only; the secrets are
    // wiped when it is destroyed. Move-only.
    struct WriteSession
    {
        TapeUuid uuid{};
        SessionRecord record;
        SecureBytes<kSlhDsaSecretSize> signer_secret; // s_sec
        SecureBytes<kKeySize> data_key;               // encrypts the data file's blocks
        SecureBytes<kKeySize> index_key;              // encrypts the file list in the manifest
        SecureBytes<kKeySize> name_key;               // keys the name tags; from the card
    };

    // Uses one signature of the issuer card. Verifies the certificate before
    // returning; throws CryptoError if it does not check out.
    WriteSession BeginWriteSession(IssuerCard &issuer, const TapeUuid &uuid, const HybridPublicKey &tape_pub,
                                   const Hash &prev);

    // Signatures made with the session key (SLH-DSA-SHA2-256s, about 30 KB each).
    std::vector<std::byte> SignHeader(const WriteSession &session, std::span<const std::byte> header);
    std::vector<std::byte> SignStatement(const WriteSession &session, const Hash &statement_hash);

    // The card's certificate on a session: that this issuer vouched for this
    // session key, as session `generation` of tape `uuid`, continuing from `prev`.
    [[nodiscard]] bool VerifySessionRecord(const IssuerPublicKey &issuer, const TapeUuid &uuid,
                                           const SessionRecord &record);
    [[nodiscard]] bool VerifyHeaderSignature(const SessionRecord &record, std::span<const std::byte> header,
                                             std::span<const std::byte> signature);
    [[nodiscard]] bool VerifyStatementSignature(const SessionRecord &record, const Hash &statement_hash,
                                                std::span<const std::byte> signature);

    // The issuer card's signature that closed the tape.
    [[nodiscard]] bool VerifyFinal(const IssuerPublicKey &issuer, const TapeUuid &uuid, const Hash &final_hash,
                                   const CardSignature &signature);

    // ── restore ──────────────────────────────────────────────────────────────────

    enum class UnwrapStatus
    {
        Ok,
        NotARecipient,    // the tape has no wrap for this card
        UnsupportedSuite, // there is a wrap for this card, but for a pairing this build cannot open
        Damaged,          // the wrap for this card does not open, or opens to a different key
    };
    struct UnwrapResult
    {
        UnwrapStatus status = UnwrapStatus::Damaged;
        std::optional<HybridSecretKey> tape_secret; // set only when status is Ok
    };

    // Open the tape's secret key with one opening card. The card must be logged
    // in. Costs the card one P-384 agreement and one ML-KEM decapsulation.
    // CardError passes through (PIN missing, unwrap limit reached).
    UnwrapResult UnwrapTapeKey(OpeningCard &card, const TapeKeys &keys);

    struct SessionReadKeys
    {
        SecureBytes<kKeySize> data_key;
        SecureBytes<kKeySize> index_key;
    };

    // The keys of one session, from the tape's secret key. A record that was not
    // made for this tape yields unrelated keys, which then fail to decrypt.
    // Throws CryptoError if the record's P-384 part is not a point on the curve.
    SessionReadKeys OpenSession(const HybridSecretKey &tape_secret, const HybridPublicKey &tape_pub,
                                const TapeUuid &uuid, const SessionRecord &record);

} // namespace tapir::security

#endif // TAPIR_TAPE_KEYS_HPP
