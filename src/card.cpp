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
    namespace
    {
        constexpr std::string_view kCardSigLabel = "tapir/v2/card-sig";

        // The bytes a software card actually signs: the running number is part of
        // the signed message, which stands in for a hash-based scheme where the
        // number is part of the signature itself.
        std::vector<std::byte> SoftSignedBytes(std::uint32_t number, std::span<const std::byte> message)
        {
            ByteWriter w(kCardSigLabel.size() + 1 + 4 + message.size());
            w.Label(kCardSigLabel).U32(number).Bytes(message);
            return w.Take();
        }

        // A random (version 4) UUID, made the same way as an unencrypted tape's volume_uuid.
        TapeUuid RandomUuid() { return TapeUuid(UuidV4()); }
    } // namespace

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
        case CardSignatureScheme::SoftSlhDsaSha2_256s:
        {
            if (key.key.size() != kSlhDsaPublicSize)
                return false;
            const auto signed_bytes = SoftSignedBytes(signature.number, message);
            return SlhDsaVerify(std::span<const std::byte, kSlhDsaPublicSize>(key.key), signed_bytes,
                                signature.bytes);
        }
        case CardSignatureScheme::LmsSha256:
            // The number beside the signature must be the one the signature itself carries.
            return LmsSignatureNumber(signature.bytes) == signature.number &&
                   LmsVerify(key.key, message, signature.bytes);
        }
        return false; // a scheme this build does not know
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

    Hash KeyListHash(std::span<const OpeningKey> key_list)
    {
        ByteWriter w;
        w.Label("tapir/v2/key-list").U32(static_cast<std::uint32_t>(key_list.size()));
        for (const OpeningKey &key : key_list)
            AppendOpeningKey(w, key);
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

    // ── software issuer card ─────────────────────────────────────────────────────

    SoftIssuerCard::SoftIssuerCard(std::string_view admin_pin, std::uint32_t supply) : pin_(admin_pin), supply_(supply)
    {
    }

    const SoftIssuerCard::Keys &SoftIssuerCard::RequireKeys() const
    {
        if (!keys_)
            throw CardError(CardStatus::NotInitialised, "issuer card: no keys generated yet");
        return *keys_;
    }

    SoftIssuerCard::TapeState &SoftIssuerCard::RequireOpenTape(const TapeUuid &uuid)
    {
        const auto it = tapes_.find(uuid);
        if (it == tapes_.end())
            throw CardError(CardStatus::UnknownTape, "issuer card: this card did not start that tape");
        if (it->second.finished)
            throw CardError(CardStatus::TapeFinished, "issuer card: that tape has been finished");
        return it->second;
    }

    CardSignature SoftIssuerCard::Sign(std::span<const std::byte> message)
    {
        const Keys &keys = RequireKeys();
        if (next_number_ >= supply_)
            throw CardError(CardStatus::SupplyExhausted, "issuer card: the signing key has no signatures left");
        const std::uint32_t number = next_number_++; // spent from here on, whatever happens
        return CardSignature{number, SlhDsaSign(keys.signer.secret.span(), SoftSignedBytes(number, message))};
    }

    IssuerPublicKey SoftIssuerCard::PublicKey()
    {
        const Keys &keys = RequireKeys();
        return IssuerPublicKey{CardSignatureScheme::SoftSlhDsaSha2_256s,
                               std::vector<std::byte>(keys.signer.pub.begin(), keys.signer.pub.end())};
    }

    std::vector<OpeningKey> SoftIssuerCard::KeyList() { return key_list_; }

    std::uint32_t SoftIssuerCard::Remaining() { return supply_ - next_number_; }

    std::uint32_t SoftIssuerCard::HeldBack()
    {
        std::uint32_t held = 0;
        for (const auto &[uuid, tape] : tapes_)
            if (!tape.finished)
                held += tape.open != 0 ? 2 : 1; // its closing, and its open session's statement
        return held;
    }

    void SoftIssuerCard::RequireSupply(std::uint64_t needed, const char *what)
    {
        if (Remaining() < needed)
            throw CardError(CardStatus::SupplyExhausted,
                            std::string("issuer card: too few signatures left to ") + what +
                                "; the rest are held back to end open sessions and close open tapes");
    }

    std::vector<IssuerCard::LedgerEntry> SoftIssuerCard::Ledger()
    {
        std::vector<LedgerEntry> out;
        out.reserve(tape_order_.size());
        for (const TapeUuid &uuid : tape_order_)
        {
            const TapeState &t = tapes_.at(uuid);
            out.push_back(LedgerEntry{uuid, t.sessions, t.finished, t.open != 0, t.newest});
        }
        return out;
    }

    SecureBytes<kKeySize> SoftIssuerCard::NameKey(const TapeUuid &uuid)
    {
        const Keys &keys = RequireKeys();
        // Only for tapes this card started (finished ones included: their names
        // can still be checked). The key of an arbitrary UUID is nobody's business.
        if (!tapes_.contains(uuid))
            throw CardError(CardStatus::UnknownTape, "issuer card: this card did not start that tape");
        return DeriveKey(keys.card_secret.span(), "tapir/v2/name", uuid);
    }

    IssuerCard::NewTapeResult SoftIssuerCard::NewTape(const Hash &tape_keys_hash)
    {
        RequireKeys();
        if (key_list_.empty())
            throw CardError(CardStatus::NoKeyList, "issuer card: no client key list loaded");

        TapeUuid uuid = RandomUuid();
        while (tapes_.contains(uuid)) // 122 random bits: will not happen, but a card must be sure
            uuid = RandomUuid();

        // The start itself, and the closing this tape will need one day, on top of
        // what is held back already. A tape that could never be closed is not started.
        RequireSupply(std::uint64_t{HeldBack()} + 2, "start a tape");

        // Sign first: if the supply is used up, no tape may appear in the ledger.
        const std::vector<std::byte> message = GenesisMessage(uuid, KeyListHash(key_list_), tape_keys_hash);
        CardSignature sig = Sign(message);
        // The first session continues from the tape start (GenesisHash in tape_keys.hpp).
        TapeState tape;
        tape.newest = tape.before = Sha256Of(message);
        tapes_.emplace(uuid, tape);
        tape_order_.push_back(uuid);
        return NewTapeResult{uuid, std::move(sig)};
    }

    bool SoftIssuerCard::Continues(const TapeState &tape, const Hash &hash)
    {
        // Both compared in full, whatever the first says: nothing here is secret,
        // but a card should not grow habits that leak elsewhere.
        const bool newest = ConstantTimeEqual(hash, tape.newest);
        const bool before = ConstantTimeEqual(hash, tape.before);
        return newest || before;
    }

    IssuerCard::SessionGrant SoftIssuerCard::BeginSession(const TapeUuid &uuid, const Hash &prev,
                                                          const Hash &fields_hash)
    {
        RequireKeys();
        TapeState &tape = RequireOpenTape(uuid);
        if (!Continues(tape, prev))
            throw CardError(CardStatus::WrongPrevious,
                            "issuer card: the session does not continue from a statement this card signed");

        // The start itself, and the statement that ends this session, on top of
        // what is held back already (this tape's closing among it). A session that
        // replaces an abandoned one takes over the signature held back for that one.
        RequireSupply(std::uint64_t{HeldBack()} + (tape.open == 0 ? 2 : 1), "start a session");

        // Nothing changes until the signature exists: a refusal costs nothing.
        const std::uint64_t generation = tape.sessions + 1;
        CardSignature start = Sign(SessionStartMessage(uuid, generation, prev, fields_hash));
        tape.sessions = generation; // from now on this number is never given out again
        tape.open = generation;     // a session left open before this one is abandoned
        tape.newest = prev;         // one step back: the statement signed last is forgotten
        tape.before = prev;

        return SessionGrant{generation, std::move(start), NameKey(uuid)};
    }

    CardSignature SoftIssuerCard::EndSession(const TapeUuid &uuid, std::uint64_t generation, const Hash &body_hash)
    {
        TapeState &tape = RequireOpenTape(uuid);
        if (generation == 0 || tape.open != generation)
            throw CardError(CardStatus::NoOpenSession, "issuer card: that session is not open");

        // While a session is open, the tape's newest is the `prev` it began with:
        // BeginSession set it, and nothing changes it before the session ends or
        // is abandoned. The card builds the link to it itself.
        const Hash statement_hash = StatementHashOf(uuid, generation, tape.newest, body_hash);
        CardSignature sig = Sign(StatementMessage(uuid, generation, statement_hash));
        tape.open = 0;
        tape.before = tape.newest;
        tape.newest = statement_hash;
        return sig;
    }

    CardSignature SoftIssuerCard::Finish(const TapeUuid &uuid, const Hash &final_hash)
    {
        TapeState &tape = RequireOpenTape(uuid);
        if (!Continues(tape, final_hash))
            throw CardError(CardStatus::WrongPrevious,
                            "issuer card: the tape is not being closed at a statement this card signed");
        CardSignature sig = Sign(FinalMessage(uuid, final_hash));
        tape.finished = true;
        tape.open = 0;
        tape.newest = tape.before = final_hash;
        return sig;
    }

    void SoftIssuerCard::Login(std::string_view admin_pin) { pin_.Verify(admin_pin); }

    void SoftIssuerCard::Logout() { pin_.Reset(); }

    IssuerPublicKey SoftIssuerCard::GenerateKeys()
    {
        pin_.Require();
        if (keys_)
            throw CardError(CardStatus::AlreadyInitialised, "issuer card: keys already exist");
        Keys keys{SlhDsaGenerate(), SecureBytes<kKeySize>()};
        RandomBytes(keys.card_secret.span());
        keys_.emplace(std::move(keys));
        return PublicKey();
    }

    void SoftIssuerCard::LoadKeyList(std::span<const OpeningKey> key_list)
    {
        pin_.Require();
        // Once. A card that has a list can never be pointed at other client keys,
        // not even by whoever knows the administration PIN.
        if (!key_list_.empty())
            throw CardError(CardStatus::AlreadyInitialised,
                            "issuer card: a key list is already loaded and cannot be replaced");
        if (key_list.empty())
            throw CardError(CardStatus::InvalidArgument, "issuer card: the key list must not be empty");
        // The card keeps the keys as they are and does not judge their suites;
        // it only refuses entries that could not be hashed or stored sensibly.
        for (const OpeningKey &key : key_list)
            if (!ValidSuiteName(key.suite) || key.mlkem.empty() || key.trad.empty())
                throw CardError(CardStatus::InvalidArgument, "issuer card: a key list entry is malformed");
        key_list_.assign(key_list.begin(), key_list.end());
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
