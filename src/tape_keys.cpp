// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

#include "tape_keys.hpp"

#include "byte_writer.hpp"

#include <algorithm>
#include <stdexcept>
#include <utility>

namespace tapir::security
{
    namespace
    {
        // A wrap key and a session's keys each encrypt under a key that comes from
        // a fresh encapsulation and is used for exactly one message, so a fixed
        // nonce cannot repeat under the same key.
        constexpr std::array<std::byte, kGcmNonceSize> kZeroNonce{};

        constexpr std::string_view kWrapLabel = "tapir/v2/wrap";

        // The tape's secret key as it is wrapped: P-384 scalar ‖ ML-KEM seed.
        SecureBytes<kHybridSecretSize> SerialiseSecret(const HybridSecretKey &secret)
        {
            SecureBytes<kHybridSecretSize> out;
            std::copy_n(secret.p384.data(), kP384SecretSize, out.data());
            std::copy_n(secret.mlkem_seed.data(), kMlKemSeedSize, out.data() + kP384SecretSize);
            return out;
        }

        HybridSecretKey ParseSecret(std::span<const std::byte, kHybridSecretSize> bytes)
        {
            HybridSecretKey secret;
            std::copy_n(bytes.data(), kP384SecretSize, secret.p384.data());
            std::copy_n(bytes.data() + kP384SecretSize, kMlKemSeedSize, secret.mlkem_seed.data());
            return secret;
        }

        bool SamePublicKey(const HybridPublicKey &a, const HybridPublicKey &b)
        {
            return a.p384 == b.p384 && a.mlkem == b.mlkem;
        }

        // Session keys are bound to the tape and the session number as well as to
        // the shared secret, so a record moved to another place derives other keys.
        SessionReadKeys DeriveSessionKeys(std::span<const std::byte, kKeySize> shared, const TapeUuid &uuid,
                                          std::uint64_t generation)
        {
            ByteWriter ctx(kTapeUuidSize + 8);
            ctx.Bytes(uuid).U64(generation);
            return SessionReadKeys{DeriveKey(shared, "tapir/v2/data", ctx.View()),
                                   DeriveKey(shared, "tapir/v2/index", ctx.View())};
        }

    } // namespace

    // ── tape start ───────────────────────────────────────────────────────────────

    TapeKeys CreateTapeKeys(std::span<const OpeningKey> key_list)
    {
        if (key_list.empty())
            throw std::invalid_argument("CreateTapeKeys: the key list is empty, nobody could open the tape");
        // Look at every tag before making anything: a key this build cannot wrap
        // to stops the tape start, it is never skipped.
        std::vector<HybridPublicKey> card_keys;
        card_keys.reserve(key_list.size());
        for (std::size_t i = 0; i < key_list.size(); ++i)
        {
            const std::optional<HybridPublicKey> key = SupportedOpeningKey(key_list[i]);
            if (!key)
                throw std::invalid_argument("CreateTapeKeys: key " + std::to_string(i + 1) +
                                            " of the key list is for the pairing '" + key_list[i].suite +
                                            "', which this writer cannot wrap to");
            card_keys.push_back(*key);
        }

        const HybridKeyPair tape = HybridGenerate();
        const SecureBytes<kHybridSecretSize> tape_secret = SerialiseSecret(tape.secret);

        // The serialised form is what the wraps carry, so it is the form that must
        // lead back to the tape's public key.
        if (!SamePublicKey(HybridPublic(ParseSecret(tape_secret.span())), tape.pub))
            throw CryptoError("CreateTapeKeys: the tape secret does not reproduce the tape public key");

        TapeKeys out;
        out.tape_pub = tape.pub;
        out.wraps.reserve(key_list.size());
        const Hash aad = HybridPublicHash(tape.pub); // ties each wrap to this tape's key

        for (std::size_t i = 0; i < key_list.size(); ++i)
        {
            const HybridEncapsulation enc = HybridEncaps(card_keys[i]);
            const SecureBytes<kKeySize> wrap_key = DeriveKey(enc.shared.span(), kWrapLabel);

            KeyWrap wrap;
            wrap.suite = key_list[i].suite;
            wrap.recipient = OpeningKeyHash(key_list[i]);
            wrap.C.assign(enc.C.begin(), enc.C.end());
            wrap.E.assign(enc.E.begin(), enc.E.end());
            wrap.sealed.resize(kHybridSecretSize + kGcmTagSize);
            AesGcmSeal(wrap_key.span(), kZeroNonce, aad, tape_secret.span(), wrap.sealed);

            SecureBytes<kHybridSecretSize> read_back;
            if (!AesGcmOpen(wrap_key.span(), kZeroNonce, aad, wrap.sealed, read_back.span()) ||
                !ConstantTimeEqual(read_back.span(), tape_secret.span()))
                throw CryptoError("CreateTapeKeys: a key wrap does not open to the tape secret");

            out.wraps.push_back(std::move(wrap));
        }
        return out; // `tape` and `tape_secret` are wiped here: the writer keeps no way to decrypt
    }

    Hash TapeKeysHash(const TapeKeys &keys)
    {
        ByteWriter w;
        w.Label("tapir/v2/tape-keys").Bytes(keys.tape_pub.mlkem).Bytes(keys.tape_pub.p384);
        w.U32(static_cast<std::uint32_t>(keys.wraps.size()));
        // A wrap's parts have no fixed size across suites, so each carries its
        // length; the tag is hashed too, so a wrap cannot be relabelled.
        for (const KeyWrap &wrap : keys.wraps)
        {
            w.Label(wrap.suite).Bytes(wrap.recipient);
            w.U32(static_cast<std::uint32_t>(wrap.C.size())).Bytes(wrap.C);
            w.U32(static_cast<std::uint32_t>(wrap.E.size())).Bytes(wrap.E);
            w.U32(static_cast<std::uint32_t>(wrap.sealed.size())).Bytes(wrap.sealed);
        }
        return Sha256Of(w.View());
    }

    TapeGenesis StartTape(IssuerCard &issuer, Certification certification)
    {
        TapeGenesis genesis;
        genesis.issuer = issuer.PublicKey(); // first: a card without keys must fail before any work

        const std::vector<OpeningKey> key_list = issuer.KeyList();
        if (key_list.empty())
            throw CardError(CardStatus::NoKeyList, "StartTape: the issuer card has no client key list");

        genesis.key_list_hash = KeyListHash(key_list);

        // The certificate first: a card no master vouches for must not spend a
        // signature, unless the caller has chosen direct trust.
        const std::vector<std::byte> cert_bytes = issuer.Certificate();
        if (!cert_bytes.empty())
        {
            const std::optional<IssuerCertificate> cert = IssuerCertificateFromBytes(cert_bytes);
            if (!cert || !VerifyIssuerCertificate(*cert, genesis.issuer, genesis.key_list_hash))
                throw CryptoError("StartTape: the issuer card's certificate is not for this card and its key list");
            genesis.certificate = *cert;
        }
        else if (certification != Certification::DirectTrust)
            throw CardError(CardStatus::NotCertified, "StartTape: no master card has certified this issuer card");

        genesis.keys = CreateTapeKeys(key_list);

        IssuerCard::NewTapeResult started = issuer.NewTape(TapeKeysHash(genesis.keys));
        genesis.uuid = started.uuid;
        genesis.signature = std::move(started.genesis_signature);

        // The card computed the key-list hash from its own copy. If its signature
        // does not verify against ours, the list changed under us or the card is faulty.
        if (!VerifyGenesis(genesis))
            throw CryptoError("StartTape: the issuer card's genesis signature does not verify");
        return genesis;
    }

    bool VerifyGenesis(const TapeGenesis &genesis)
    {
        // Only tapir's issuer applet keeps the session rules, and it signs with LMS.
        // Other schemes are for master cards; a writer key in one is refused.
        if (genesis.issuer.scheme != CardSignatureScheme::LmsSha256)
            return false;
        const auto message = GenesisMessage(genesis.uuid, genesis.key_list_hash, TapeKeysHash(genesis.keys));
        return VerifyCardSignature(genesis.issuer, message, genesis.signature) &&
               (!genesis.certificate ||
                VerifyIssuerCertificate(*genesis.certificate, genesis.issuer, genesis.key_list_hash));
    }

    Hash GenesisHash(const TapeGenesis &genesis)
    {
        return Sha256Of(GenesisMessage(genesis.uuid, genesis.key_list_hash, TapeKeysHash(genesis.keys)));
    }

    // ── a write session ──────────────────────────────────────────────────────────

    Hash EncapsulationHash(const SessionRecord &session) { return Sha256OfParts({session.C, session.E}); }

    WriteSession BeginWriteSession(IssuerCard &issuer, const TapeGenesis &genesis, const Hash &prev,
                                   std::uint32_t data_tape_file, std::uint32_t block_factor)
    {
        if (block_factor == 0)
            throw std::invalid_argument("BeginWriteSession: the blocking factor must not be zero");
        // Everything that can fail without the card comes first, so that a bad
        // tape key does not cost one of the card's signatures.
        const HybridEncapsulation enc = HybridEncaps(genesis.keys.tape_pub);

        SessionRecord record;
        record.prev = prev;
        record.C = enc.C;
        record.E = enc.E;
        const Hash fields =
            SessionFieldsHash(data_tape_file, block_factor, EncapsulationHash(record), GenesisHash(genesis));

        IssuerCard::SessionGrant grant = issuer.BeginSession(genesis.uuid, prev, fields);
        record.generation = grant.generation;
        record.start_signature = std::move(grant.start_signature);
        SessionReadKeys keys = DeriveSessionKeys(enc.shared.span(), genesis.uuid, grant.generation);

        WriteSession session{
            genesis.uuid,
            std::move(record),
            data_tape_file,
            block_factor,
            std::move(keys.data_key),
            std::move(keys.index_key),
            std::move(grant.name_key),
        };
        if (!VerifySessionStart(genesis, session.record, data_tape_file, block_factor))
            throw CryptoError("BeginWriteSession: the issuer card's start signature does not verify");
        return session;
    }

    CardSignature EndWriteSession(IssuerCard &issuer, const WriteSession &session, const Hash &body_hash)
    {
        const IssuerPublicKey issuer_key = issuer.PublicKey();
        const Hash statement_hash =
            StatementHashOf(session.uuid, session.record.generation, session.record.prev, body_hash);
        CardSignature signature = issuer.EndSession(session.uuid, session.record.generation, body_hash);
        if (!VerifyStatementSignature(issuer_key, session.uuid, session.record.generation, statement_hash, signature))
            throw CryptoError("EndWriteSession: the issuer card's statement signature does not verify");
        return signature;
    }

    bool VerifySessionStart(const TapeGenesis &genesis, const SessionRecord &record, std::uint32_t data_tape_file,
                            std::uint32_t block_factor)
    {
        const Hash fields =
            SessionFieldsHash(data_tape_file, block_factor, EncapsulationHash(record), GenesisHash(genesis));
        const auto message = SessionStartMessage(genesis.uuid, record.generation, record.prev, fields);
        return VerifyCardSignature(genesis.issuer, message, record.start_signature);
    }

    bool VerifyStatementSignature(const IssuerPublicKey &issuer, const TapeUuid &uuid, std::uint64_t generation,
                                  const Hash &statement_hash, const CardSignature &signature)
    {
        return VerifyCardSignature(issuer, StatementMessage(uuid, generation, statement_hash), signature);
    }

    bool VerifyFinal(const IssuerPublicKey &issuer, const TapeUuid &uuid, const Hash &final_hash,
                     const CardSignature &signature)
    {
        return VerifyCardSignature(issuer, FinalMessage(uuid, final_hash), signature);
    }

    // ── restore ──────────────────────────────────────────────────────────────────

    UnwrapResult UnwrapTapeKey(OpeningCard &card, const TapeKeys &keys)
    {
        const OpeningKey card_key = card.PublicKey();
        const Hash card_id = OpeningKeyHash(card_key);
        const auto wrap = std::find_if(keys.wraps.begin(), keys.wraps.end(),
                                       [&](const KeyWrap &w) { return w.recipient == card_id; });
        if (wrap == keys.wraps.end())
            return UnwrapResult{UnwrapStatus::NotARecipient, std::nullopt};

        // The tag before the bytes. The recipient hash covers the card's suite,
        // so a wrap for this card with another tag has been tampered with.
        if (wrap->suite != card_key.suite)
            return UnwrapResult{UnwrapStatus::Damaged, std::nullopt};
        const std::optional<HybridPublicKey> card_pub = SupportedOpeningKey(card_key);
        if (!card_pub)
            return UnwrapResult{UnwrapStatus::UnsupportedSuite, std::nullopt};
        if (wrap->C.size() != kMlKemCiphertextSize || wrap->E.size() != kP384PublicSize ||
            wrap->sealed.size() != kHybridSecretSize + kGcmTagSize)
            return UnwrapResult{UnwrapStatus::Damaged, std::nullopt};
        const std::span<const std::byte, kMlKemCiphertextSize> C(wrap->C);
        const std::span<const std::byte, kP384PublicSize> E(wrap->E);

        // The P-384 half first: a damaged point is refused there, before the card
        // spends one of its limited ML-KEM decapsulations.
        std::optional<SecureBytes<kP384SharedSize>> ss_p384;
        try
        {
            ss_p384.emplace(card.P384Agree(E));
        }
        catch (const CardError &e)
        {
            if (e.status() != CardStatus::InvalidArgument)
                throw;
            return UnwrapResult{UnwrapStatus::Damaged, std::nullopt};
        }
        const SecureBytes<kMlKemSharedSize> ss_mlkem = card.MlKemDecaps(C);

        const SecureBytes<kKeySize> shared = HybridCombine(ss_mlkem.span(), ss_p384->span(), E, card_pub->p384);
        const SecureBytes<kKeySize> wrap_key = DeriveKey(shared.span(), kWrapLabel);

        SecureBytes<kHybridSecretSize> opened;
        const Hash aad = HybridPublicHash(keys.tape_pub);
        if (!AesGcmOpen(wrap_key.span(), kZeroNonce, aad, wrap->sealed, opened.span()))
            return UnwrapResult{UnwrapStatus::Damaged, std::nullopt};

        // An authentic wrap holds exactly this tape's key. Check anyway: it costs
        // little and the caller is about to decrypt a whole tape with the result.
        HybridSecretKey secret = ParseSecret(opened.span());
        try
        {
            if (!SamePublicKey(HybridPublic(secret), keys.tape_pub))
                return UnwrapResult{UnwrapStatus::Damaged, std::nullopt};
        }
        catch (const CryptoError &)
        {
            return UnwrapResult{UnwrapStatus::Damaged, std::nullopt};
        }
        return UnwrapResult{UnwrapStatus::Ok, std::move(secret)};
    }

    SessionReadKeys OpenSession(const HybridSecretKey &tape_secret, const HybridPublicKey &tape_pub,
                                const TapeUuid &uuid, const SessionRecord &record)
    {
        const SecureBytes<kKeySize> shared = HybridDecaps(tape_secret, tape_pub, record.E, record.C);
        return DeriveSessionKeys(shared.span(), uuid, record.generation);
    }

} // namespace tapir::security
