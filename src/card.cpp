// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

#include "card.hpp"

#include "byte_writer.hpp"
#include "lms.hpp"
#include "security.hpp"

#include <algorithm>
#include <utility>

namespace tapir::security
{

    // ── public keys, fingerprints, signed messages ───────────────────────────────

    Hash IssuerFingerprint(const IssuerPublicKey &key)
    {
        ByteWriter w;
        w.Label("tapir/v2/issuer-key").Bytes(std::array{static_cast<std::byte>(key.scheme)}).Bytes(key.key);
        return Sha256Of(w.View());
    }

    bool VerifyCardSignature(const IssuerPublicKey &key, std::span<const std::byte> message,
                             const CardSignature &signature)
    {
        switch (key.scheme)
        {
        case CardSignatureScheme::LmsSha256:
            // The number beside the signature must be the one the signature itself carries.
            return LmsSignatureNumber(signature.bytes) == signature.number &&
                   LmsVerify(key.key, message, signature.bytes);
        case CardSignatureScheme::HssSha256:
            return HssSignatureNumber(key.key, signature.bytes) == signature.number &&
                   HssVerify(key.key, message, signature.bytes);
        case CardSignatureScheme::MlDsa87:
            return signature.number == 0 && MlDsa87Verify(key.key, message, signature.bytes);
        }
        return false; // a scheme this build does not know
    }

    // ── issuer certificates ──────────────────────────────────────────────────────

    std::vector<std::byte> IssuerCertMessage(const IssuerPublicKey &writer, const Hash &key_list_hash)
    {
        ByteWriter w;
        w.Label("tapir/v2/issuer-cert").U8(static_cast<std::uint8_t>(writer.scheme));
        w.U32(static_cast<std::uint32_t>(writer.key.size())).Bytes(writer.key).Bytes(key_list_hash);
        return w.Take();
    }

    bool VerifyIssuerCertificate(const IssuerCertificate &cert, const IssuerPublicKey &writer,
                                 const Hash &key_list_hash)
    {
        return VerifyCardSignature(cert.master, IssuerCertMessage(writer, key_list_hash), cert.signature);
    }

    std::vector<std::byte> IssuerCertificateBytes(const IssuerCertificate &cert)
    {
        ByteWriter w;
        w.U8(static_cast<std::uint8_t>(cert.master.scheme));
        w.U32(static_cast<std::uint32_t>(cert.master.key.size())).Bytes(cert.master.key);
        w.U32(cert.signature.number);
        w.U32(static_cast<std::uint32_t>(cert.signature.bytes.size())).Bytes(cert.signature.bytes);
        return w.Take();
    }

    std::optional<IssuerCertificate> IssuerCertificateFromBytes(std::span<const std::byte> bytes)
    {
        std::size_t o = 0;
        auto u32 = [&](std::uint32_t &v)
        {
            if (bytes.size() - o < 4)
                return false;
            v = 0;
            for (int i = 0; i < 4; ++i)
                v = (v << 8) | std::to_integer<std::uint32_t>(bytes[o++]);
            return true;
        };
        auto part = [&](std::vector<std::byte> &out)
        {
            std::uint32_t n = 0;
            if (!u32(n) || n == 0 || n > bytes.size() - o)
                return false;
            out.assign(bytes.begin() + static_cast<std::ptrdiff_t>(o),
                       bytes.begin() + static_cast<std::ptrdiff_t>(o + n));
            o += n;
            return true;
        };
        IssuerCertificate cert;
        if (bytes.empty())
            return std::nullopt;
        cert.master.scheme = static_cast<CardSignatureScheme>(std::to_integer<std::uint8_t>(bytes[o++]));
        if (!part(cert.master.key) || !u32(cert.signature.number) || !part(cert.signature.bytes) ||
            o != bytes.size())
            return std::nullopt;
        return cert;
    }

    Hash HybridPublicHash(const HybridPublicKey &key)
    {
        ByteWriter w(kMlKemPublicSize + kP384PublicSize);
        w.Bytes(key.mlkem).Bytes(key.p384);
        return Sha256Of(w.View());
    }

    bool ValidSuiteName(std::string_view suite) noexcept
    {
        if (suite.empty() || suite.size() > 64)
            return false;
        for (const char c : suite)
            if (c <= ' ' || c > '~') // also keeps the zero byte out, which ends a label when hashed
                return false;
        return true;
    }

    OpeningKey MakeOpeningKey(const HybridPublicKey &key)
    {
        return OpeningKey{std::string(kSuiteMlKem1024P384),
                          std::vector<std::byte>(key.mlkem.begin(), key.mlkem.end()),
                          std::vector<std::byte>(key.p384.begin(), key.p384.end())};
    }

    std::optional<HybridPublicKey> SupportedOpeningKey(const OpeningKey &key)
    {
        if (key.suite != kSuiteMlKem1024P384 || key.mlkem.size() != kMlKemPublicSize ||
            key.trad.size() != kP384PublicSize)
            return std::nullopt;
        HybridPublicKey out;
        std::copy(key.mlkem.begin(), key.mlkem.end(), out.mlkem.begin());
        std::copy(key.trad.begin(), key.trad.end(), out.p384.begin());
        return out;
    }

    namespace
    {
        // A tagged key as hashed bytes. The parts have no fixed size across
        // suites, so each carries its length.
        void AppendOpeningKey(ByteWriter &w, const OpeningKey &key)
        {
            w.Label(key.suite);
            w.U32(static_cast<std::uint32_t>(key.mlkem.size())).Bytes(key.mlkem);
            w.U32(static_cast<std::uint32_t>(key.trad.size())).Bytes(key.trad);
        }
    } // namespace

    Hash OpeningKeyHash(const OpeningKey &key)
    {
        ByteWriter w(64 + key.mlkem.size() + key.trad.size());
        w.Label("tapir/v2/opening-key");
        AppendOpeningKey(w, key);
        return Sha256Of(w.View());
    }

    std::vector<std::byte> KeyListBytes(std::span<const OpeningKey> key_list)
    {
        ByteWriter w;
        w.U32(static_cast<std::uint32_t>(key_list.size()));
        for (const OpeningKey &key : key_list)
            AppendOpeningKey(w, key);
        return w.Take();
    }

    std::optional<std::vector<OpeningKey>> KeyListFromBytes(std::span<const std::byte> bytes)
    {
        std::size_t o = 0;
        auto u32 = [&](std::uint32_t &v)
        {
            if (bytes.size() - o < 4)
                return false;
            v = 0;
            for (int i = 0; i < 4; ++i)
                v = (v << 8) | std::to_integer<std::uint32_t>(bytes[o++]);
            return true;
        };
        auto part = [&](std::vector<std::byte> &out)
        {
            std::uint32_t n = 0;
            if (!u32(n) || n > bytes.size() - o)
                return false;
            out.assign(bytes.begin() + static_cast<std::ptrdiff_t>(o),
                       bytes.begin() + static_cast<std::ptrdiff_t>(o + n));
            o += n;
            return true;
        };
        std::uint32_t count = 0;
        if (!u32(count))
            return std::nullopt;
        std::vector<OpeningKey> keys;
        for (std::uint32_t k = 0; k < count; ++k)
        {
            OpeningKey key;
            while (o < bytes.size() && bytes[o] != std::byte{0})
                key.suite.push_back(static_cast<char>(bytes[o++]));
            if (o++ >= bytes.size() || !part(key.mlkem) || !part(key.trad))
                return std::nullopt;
            keys.push_back(std::move(key));
        }
        if (o != bytes.size())
            return std::nullopt;
        return keys;
    }

    Hash KeyListHash(std::span<const OpeningKey> key_list)
    {
        ByteWriter w;
        w.Label("tapir/v2/key-list").Bytes(KeyListBytes(key_list));
        return Sha256Of(w.View());
    }

    std::vector<std::byte> GenesisMessage(const TapeUuid &uuid, const Hash &key_list_hash, const Hash &tape_keys_hash)
    {
        ByteWriter w;
        w.Label("tapir/v2/genesis").Bytes(uuid).Bytes(key_list_hash).Bytes(tape_keys_hash);
        return w.Take();
    }

    Hash SessionFieldsHash(std::uint32_t data_tape_file, std::uint32_t block_factor, const Hash &encapsulation_hash,
                           const Hash &genesis_hash)
    {
        ByteWriter w;
        w.Label("tapir/v2/session-fields").U32(data_tape_file).U32(block_factor);
        w.Bytes(encapsulation_hash).Bytes(genesis_hash);
        return Sha256Of(w.View());
    }

    std::vector<std::byte> SessionStartMessage(const TapeUuid &uuid, std::uint64_t generation, const Hash &prev,
                                               const Hash &fields_hash)
    {
        ByteWriter w;
        w.Label("tapir/v2/session-start").Bytes(uuid).U64(generation).Bytes(prev).Bytes(fields_hash);
        return w.Take();
    }

    std::vector<std::byte> StatementMessage(const TapeUuid &uuid, std::uint64_t generation,
                                            const Hash &statement_hash)
    {
        ByteWriter w;
        w.Label("tapir/v2/statement").Bytes(uuid).U64(generation).Bytes(statement_hash);
        return w.Take();
    }

    Hash StatementHashOf(const TapeUuid &uuid, std::uint64_t generation, const Hash &prev, const Hash &body_hash)
    {
        ByteWriter w;
        w.Label("tapir/v2/statement-hash").Bytes(uuid).U64(generation).Bytes(prev).Bytes(body_hash);
        return Sha256Of(w.View());
    }

    std::vector<std::byte> FinalMessage(const TapeUuid &uuid, const Hash &final_hash)
    {
        ByteWriter w;
        w.Label("tapir/v2/final").Bytes(uuid).Bytes(final_hash);
        return w.Take();
    }

    // ── PIN ──────────────────────────────────────────────────────────────────────

    detail::CardPin::CardPin(std::string_view pin) : pin_hash_(Sha256Of(AsBytes(pin)))
    {
        if (pin.empty())
            throw std::invalid_argument("a card PIN must not be empty");
    }

    void detail::CardPin::Verify(std::string_view pin)
    {
        if (tries_left_ == 0)
            throw CardError(CardStatus::PinBlocked, "card: the PIN is blocked");
        const Hash given = Sha256Of(AsBytes(pin));
        if (ConstantTimeEqual(given, pin_hash_))
        {
            tries_left_ = kCardPinTries;
            verified_ = true;
            return;
        }
        verified_ = false;
        --tries_left_;
        if (tries_left_ == 0)
            throw CardError(CardStatus::PinBlocked, "card: wrong PIN, the PIN is now blocked");
        throw CardError(CardStatus::WrongPin,
                        "card: wrong PIN, " + std::to_string(tries_left_) + " tries left");
    }

    detail::CardPin detail::CardPin::Restore(const Hash &pin_hash, std::uint8_t tries_left)
    {
        CardPin pin("restored"); // any non-empty PIN; its hash is replaced below
        pin.pin_hash_ = pin_hash;
        pin.tries_left_ = std::min(tries_left, kCardPinTries);
        return pin;
    }

    void detail::CardPin::Require() const
    {
        if (!verified_)
            throw CardError(CardStatus::PinRequired, "card: this command needs the PIN first");
    }

    // ── software opening card ────────────────────────────────────────────────────

    SoftOpeningCard::SoftOpeningCard(std::string_view pin, std::uint32_t unwrap_limit)
        : pin_(pin), keys_(HybridGenerate()), unwraps_left_(unwrap_limit)
    {
    }

    OpeningKey SoftOpeningCard::PublicKey() { return MakeOpeningKey(keys_.pub); }

    std::uint32_t SoftOpeningCard::UnwrapsRemaining() { return unwraps_left_; }

    void SoftOpeningCard::Login(std::string_view pin) { pin_.Verify(pin); }

    void SoftOpeningCard::Logout() { pin_.Reset(); }

    SecureBytes<kP384SharedSize> SoftOpeningCard::P384Agree(std::span<const std::byte, kP384PublicSize> point)
    {
        pin_.Require();
        try
        {
            return P384Shared(keys_.secret.p384.span(), point);
        }
        catch (const CryptoError &)
        {
            // The only input-dependent failure of the agreement is a bad point.
            throw CardError(CardStatus::InvalidArgument, "opening card: not a valid P-384 point");
        }
    }

    SecureBytes<kMlKemSharedSize>
    SoftOpeningCard::MlKemDecaps(std::span<const std::byte, kMlKemCiphertextSize> ciphertext)
    {
        pin_.Require();
        if (unwraps_left_ == 0)
            throw CardError(CardStatus::UnwrapLimitReached, "opening card: its lifetime unwrap limit is used up");
        --unwraps_left_; // spent before the operation runs, as a card would do it
        return security::MlKemDecaps(keys_.secret.mlkem_seed.span(), ciphertext);
    }

} // namespace tapir::security
