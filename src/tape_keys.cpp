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

        // The tape's secret key as it is wrapped: P-521 scalar ‖ ML-KEM seed.
        SecureBytes<kHybridSecretSize> SerialiseSecret(const HybridSecretKey &secret)
        {
            SecureBytes<kHybridSecretSize> out;
            std::copy_n(secret.p521.data(), kP521SecretSize, out.data());
            std::copy_n(secret.mlkem_seed.data(), kMlKemSeedSize, out.data() + kP521SecretSize);
            return out;
        }

        HybridSecretKey ParseSecret(std::span<const std::byte, kHybridSecretSize> bytes)
        {
            HybridSecretKey secret;
            std::copy_n(bytes.data(), kP521SecretSize, secret.p521.data());
            std::copy_n(bytes.data() + kP521SecretSize, kMlKemSeedSize, secret.mlkem_seed.data());
            return secret;
        }

        bool SamePublicKey(const HybridPublicKey &a, const HybridPublicKey &b)
        {
            return a.p521 == b.p521 && a.mlkem == b.mlkem;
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

        std::vector<std::byte> HeaderSignedBytes(std::span<const std::byte> header)
        {
            ByteWriter w(32 + header.size());
            w.Label("tapir/v2/header").Bytes(header);
            return w.Take();
        }

        std::vector<std::byte> StatementSignedBytes(const Hash &statement_hash)
        {
            ByteWriter w;
            w.Label("tapir/v2/statement").Bytes(statement_hash);
            return w.Take();
        }
    } // namespace

    // ── tape start ───────────────────────────────────────────────────────────────

    TapeKeys CreateTapeKeys(std::span<const HybridPublicKey> key_list)
    {
        if (key_list.empty())
            throw std::invalid_argument("CreateTapeKeys: the key list is empty, nobody could open the tape");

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

        for (const HybridPublicKey &card_pub : key_list)
        {
            const HybridEncapsulation enc = HybridEncaps(card_pub);
            const SecureBytes<kKeySize> wrap_key = DeriveKey(enc.shared.span(), kWrapLabel);

            KeyWrap wrap;
            wrap.recipient = HybridPublicHash(card_pub);
            wrap.C = enc.C;
            wrap.E = enc.E;
            AesGcmSeal(wrap_key.span(), kZeroNonce, aad, tape_secret.span(), wrap.sealed);

            SecureBytes<kHybridSecretSize> read_back;
            if (!AesGcmOpen(wrap_key.span(), kZeroNonce, aad, wrap.sealed, read_back.span()) ||
                !ConstantTimeEqual(read_back.span(), tape_secret.span()))
                throw CryptoError("CreateTapeKeys: a key wrap does not open to the tape secret");

            out.wraps.push_back(wrap);
        }
        return out; // `tape` and `tape_secret` are wiped here: the writer keeps no way to decrypt
    }

    Hash TapeKeysHash(const TapeKeys &keys)
    {
        ByteWriter w(64 + kMlKemPublicSize + kP521PublicSize + keys.wraps.size() * sizeof(KeyWrap));
        w.Label("tapir/v2/tape-keys").Bytes(keys.tape_pub.mlkem).Bytes(keys.tape_pub.p521);
        w.U32(static_cast<std::uint32_t>(keys.wraps.size()));
        for (const KeyWrap &wrap : keys.wraps)
            w.Bytes(wrap.recipient).Bytes(wrap.C).Bytes(wrap.E).Bytes(wrap.sealed);
        return Sha256Of(w.View());
    }

    TapeGenesis StartTape(IssuerCard &issuer)
    {
        TapeGenesis genesis;
        genesis.issuer = issuer.PublicKey(); // first: a card without keys must fail before any work

        const std::vector<HybridPublicKey> key_list = issuer.KeyList();
        if (key_list.empty())
            throw CardError(CardStatus::NoKeyList, "StartTape: the issuer card has no client key list");

        genesis.key_list_hash = KeyListHash(key_list);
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
        const auto message = GenesisMessage(genesis.uuid, genesis.key_list_hash, TapeKeysHash(genesis.keys));
        return VerifyCardSignature(genesis.issuer, message, genesis.signature);
    }

    Hash GenesisHash(const TapeGenesis &genesis)
    {
        return Sha256Of(GenesisMessage(genesis.uuid, genesis.key_list_hash, TapeKeysHash(genesis.keys)));
    }

    // ── a write session ──────────────────────────────────────────────────────────

    WriteSession BeginWriteSession(IssuerCard &issuer, const TapeUuid &uuid, const HybridPublicKey &tape_pub,
                                   const Hash &prev)
    {
        // Everything that can fail without the card comes first, so that a bad
        // tape key does not cost one of the card's signatures.
        const IssuerPublicKey issuer_key = issuer.PublicKey();
        SlhDsaKeyPair signer = SlhDsaGenerate();
        const HybridEncapsulation enc = HybridEncaps(tape_pub);

        IssuerCard::SessionGrant grant = issuer.BeginSession(uuid, Sha256Of(signer.pub), prev);
        SessionReadKeys keys = DeriveSessionKeys(enc.shared.span(), uuid, grant.generation);

        WriteSession session{
            uuid,
            SessionRecord{grant.generation, prev, signer.pub, std::move(grant.certificate), enc.C, enc.E},
            std::move(signer.secret),
            std::move(keys.data_key),
            std::move(keys.index_key),
            std::move(grant.name_key),
        };
        if (!VerifySessionRecord(issuer_key, uuid, session.record))
            throw CryptoError("BeginWriteSession: the issuer card's session certificate does not verify");
        return session;
    }

    std::vector<std::byte> SignHeader(const WriteSession &session, std::span<const std::byte> header)
    {
        return SlhDsaSign(session.signer_secret.span(), HeaderSignedBytes(header));
    }

    std::vector<std::byte> SignStatement(const WriteSession &session, const Hash &statement_hash)
    {
        return SlhDsaSign(session.signer_secret.span(), StatementSignedBytes(statement_hash));
    }

    bool VerifySessionRecord(const IssuerPublicKey &issuer, const TapeUuid &uuid, const SessionRecord &record)
    {
        const auto message =
            SessionCertMessage(uuid, record.generation, Sha256Of(record.signer_pub), record.prev);
        return VerifyCardSignature(issuer, message, record.certificate);
    }

    bool VerifyHeaderSignature(const SessionRecord &record, std::span<const std::byte> header,
                               std::span<const std::byte> signature)
    {
        return SlhDsaVerify(record.signer_pub, HeaderSignedBytes(header), signature);
    }

    bool VerifyStatementSignature(const SessionRecord &record, const Hash &statement_hash,
                                  std::span<const std::byte> signature)
    {
        return SlhDsaVerify(record.signer_pub, StatementSignedBytes(statement_hash), signature);
    }

    bool VerifyFinal(const IssuerPublicKey &issuer, const TapeUuid &uuid, const Hash &final_hash,
                     const CardSignature &signature)
    {
        return VerifyCardSignature(issuer, FinalMessage(uuid, final_hash), signature);
    }

    // ── restore ──────────────────────────────────────────────────────────────────

    UnwrapResult UnwrapTapeKey(OpeningCard &card, const TapeKeys &keys)
    {
        const HybridPublicKey card_pub = card.PublicKey();
        const Hash card_id = HybridPublicHash(card_pub);
        const auto wrap = std::find_if(keys.wraps.begin(), keys.wraps.end(),
                                       [&](const KeyWrap &w) { return w.recipient == card_id; });
        if (wrap == keys.wraps.end())
            return UnwrapResult{UnwrapStatus::NotARecipient, std::nullopt};

        // The P-521 half first: a damaged point is refused there, before the card
        // spends one of its limited ML-KEM decapsulations.
        std::optional<SecureBytes<kP521SharedSize>> ss_p521;
        try
        {
            ss_p521.emplace(card.P521Agree(wrap->E));
        }
        catch (const CardError &e)
        {
            if (e.status() != CardStatus::InvalidArgument)
                throw;
            return UnwrapResult{UnwrapStatus::Damaged, std::nullopt};
        }
        const SecureBytes<kMlKemSharedSize> ss_mlkem = card.MlKemDecaps(wrap->C);

        const SecureBytes<kKeySize> shared = HybridCombine(ss_mlkem.span(), ss_p521->span(), wrap->E, card_pub.p521);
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
