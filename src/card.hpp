// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

// card.hpp — the two smart cards of tapir's encrypted format, as interfaces.
//
// The design splits a service provider from its client:
//
//   * The provider's ISSUER CARD sits in a reader on the writer. It can start
//     tapes, start and end write sessions and close tapes by signing, and it holds the
//     client's list of public keys. It cannot decrypt anything.
//   * The client's OPENING CARDS each hold a hybrid key pair made inside the card.
//     One of them is needed to restore a tape; none is needed to write one.
//
// A card is a sealed box: its secrets never leave it, and the outside world sees
// only public keys and the answers to the commands below. Both interfaces are
// deliberately small and know nothing about tar, manifests or the hybrid
// combiner, so the on-tape format can change without replacing issued cards.
//
// The issuer card is tapir's issuer applet (card/issuer), reached through card
// commands (card_apdu.hpp). The tests run that applet in a card simulator
// (test_sim_card.hpp); a card in a PC/SC reader will be another transport for
// the same commands. tapir has no issuer card of its own in software: its C++
// checks LMS signatures and never makes one.
//
// SoftOpeningCard is an in-memory software opening card with the rules of the
// real one (PIN gate, unwrap limit), for development and tests. It is not a
// security boundary: its keys live in this process.
//
// None of these classes is thread-safe; a card answers one command at a time.

#ifndef TAPIR_CARD_HPP
#define TAPIR_CARD_HPP

#include "crypto.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace tapir::security
{
    using Hash = std::array<std::byte, kHashSize>;

    inline constexpr std::size_t kTapeUuidSize = 16;
    using TapeUuid = std::array<std::byte, kTapeUuidSize>;

    // Wrong PIN entries a card accepts before it blocks the PIN (as a Java Card OwnerPIN does).
    inline constexpr std::uint8_t kCardPinTries = 3;

    // ── errors ───────────────────────────────────────────────────────────────────
    // Why a card refused a command. A real card reports these as status words.
    enum class CardStatus
    {
        NotInitialised,     // the card has no keys yet
        AlreadyInitialised, // the keys, or the key list, exist already; neither can be replaced
        PinRequired,        // the command needs a successful Login first
        WrongPin,
        PinBlocked,         // too many wrong PINs
        NoKeyList,          // issuer card: no client key list loaded
        SupplyExhausted,    // issuer card: the signing key has no signatures left
        UnknownTape,        // issuer card: it never started a tape with this UUID
        TapeFinished,       // issuer card: the tape was closed with Finish
        WrongPrevious,      // issuer card: not a continuation of a statement this card signed
        NoOpenSession,      // issuer card: EndSession for a session that is not the open one
        UnwrapLimitReached, // opening card: its lifetime number of unwraps is used up
        InvalidArgument,    // e.g. a P-384 point that is not on the curve
        NotCertified,       // issuer card: no master card has certified it
    };

    class CardError : public std::runtime_error
    {
    public:
        CardError(CardStatus status, const std::string &what) : std::runtime_error(what), status_(status) {}
        CardStatus status() const noexcept { return status_; }

    private:
        CardStatus status_;
    };

    // ── issuer card signatures ───────────────────────────────────────────────────
    //
    // The issuer applet (card/issuer) signs with LMS, the stateful hash-based
    // scheme of RFC 8554. What that gives the format: a key can make only a set number of
    // signatures, and every signature carries its running number, so the order
    // of everything a card signed is public. The scheme is a tagged choice so a
    // tape says which one it uses.
    enum class CardSignatureScheme : std::uint8_t
    {
        // 1 was the software card's stand-in signer (SLH-DSA), retired: the tests
        // now run the issuer applet itself. A key with that number is refused.
        //
        // The card: LMS on SHA-256, one tree (lms.hpp). The key is the 56-byte LMS
        // public key of the RFC, which names the tree height and the Winternitz
        // width. A signature is the RFC's LMS signature over the message as it
        // is. tapir only checks these; nothing in tapir can make one.
        LmsSha256 = 2,
        // A master card only (issuer certificates). HSS on SHA-256, 1 to 8 levels
        // (lms.hpp): the key is u32(levels) ‖ the top LMS public key, the
        // signature the RFC's HSS signature. The number beside it is the leaf's
        // position across the levels. What PKCS#11 devices sign with CKM_HSS.
        HssSha256 = 3,
        // A master card only. ML-DSA-87 (FIPS 204), pure, empty context: the
        // 2592-byte public key and 4627-byte signature. It has no signature
        // number; the number beside it must be 0. PKCS#11 3.2 CKM_ML_DSA.
        MlDsa87 = 4,
    };

    struct IssuerPublicKey
    {
        CardSignatureScheme scheme{};
        std::vector<std::byte> key;
        friend bool operator==(const IssuerPublicKey &, const IssuerPublicKey &) = default;
    };

    struct CardSignature
    {
        // Position in the key's supply, counted from 0. An LMS signature carries
        // the same number inside `bytes`; one where the two differ is refused.
        std::uint32_t number = 0;
        std::vector<std::byte> bytes;
        friend bool operator==(const CardSignature &, const CardSignature &) = default;
    };

    // What the provider publishes: one fingerprint per issuer card. A verifier takes
    // the public key from the tape and trusts it because its fingerprint is listed.
    Hash IssuerFingerprint(const IssuerPublicKey &key);

    // False for a wrong signature, message, number or key, and for an unknown scheme.
    [[nodiscard]] bool VerifyCardSignature(const IssuerPublicKey &key, std::span<const std::byte> message,
                                           const CardSignature &signature);

    // ── issuer certificates ──────────────────────────────────────────────────────
    //
    // A master card vouches for an issuer (writer) card by signing
    //   "tapir/v2/issuer-cert" ‖ 0 ‖ u8(writer scheme) ‖ u32(key length) ‖ writer key ‖ key-list hash.
    // So a certificate names one writer card and the one client key list that card
    // serves. A client trusts the fingerprints of one or more master cards
    // (trust.hpp) instead of every writer card. The master key is tagged with its
    // scheme: tapir's applet in the master role signs with LMS, and a standard
    // PKCS#11 device may be the master with HSS or ML-DSA-87. A writer card must
    // be tapir's applet, so its key must be LMS (VerifyGenesis).
    std::vector<std::byte> IssuerCertMessage(const IssuerPublicKey &writer, const Hash &key_list_hash);

    struct IssuerCertificate
    {
        IssuerPublicKey master;
        CardSignature signature; // over IssuerCertMessage(writer, key list hash)
        friend bool operator==(const IssuerCertificate &, const IssuerCertificate &) = default;
    };

    // True if `cert` is the master's signature for exactly this writer key and key list.
    [[nodiscard]] bool VerifyIssuerCertificate(const IssuerCertificate &cert, const IssuerPublicKey &writer,
                                               const Hash &key_list_hash);

    // The certificate as the issuer card stores it:
    // u8 master scheme ‖ u32 length ‖ master key ‖ u32 signature number ‖ u32 length ‖ signature.
    std::vector<std::byte> IssuerCertificateBytes(const IssuerCertificate &cert);
    std::optional<IssuerCertificate> IssuerCertificateFromBytes(std::span<const std::byte> bytes);

    // ── opening-card public keys ─────────────────────────────────────────────────
    //
    // An opening card's public key, tagged with the key-exchange pairing ("suite")
    // it belongs to. The tag is what lets one tape be wrapped to cards of
    // different kinds: writer and reader look at the tag before they touch the
    // bytes, and a suite they do not know is carried along as it is instead of
    // being misread. The names are the labels of the IETF composite ML-KEM
    // pairings, which all share one combiner.
    //
    // This build makes and opens wraps for one suite only. That is also its
    // policy: a tape's secret is only as safe as its weakest wrap, so a writer
    // must not wrap to a pairing it has not been told to accept.
    inline constexpr std::string_view kSuiteMlKem1024P384 = "MLKEM1024-P384";

    struct OpeningKey
    {
        std::string suite;
        std::vector<std::byte> mlkem; // the ML-KEM public key
        std::vector<std::byte> trad;  // the traditional (elliptic-curve) public key
        friend bool operator==(const OpeningKey &, const OpeningKey &) = default;
    };

    // A usable tag: 1 to 64 printable ASCII characters without spaces.
    bool ValidSuiteName(std::string_view suite) noexcept;

    // Tag one of this build's hybrid keys with its suite.
    OpeningKey MakeOpeningKey(const HybridPublicKey &key);
    // The key in the form the primitives take. Empty if the suite is not one this
    // build supports, or the parts do not have that suite's sizes.
    std::optional<HybridPublicKey> SupportedOpeningKey(const OpeningKey &key);

    // ── what the issuer card signs ───────────────────────────────────────────────
    // The exact bytes, shared by cards and verifiers (rules in byte_writer.hpp).

    // SHA-256 of a hybrid public key (ML-KEM part, then P-384 part): the short name
    // of a tape's key.
    Hash HybridPublicHash(const HybridPublicKey &key);

    // SHA-256 over a tagged opening-card key: how a wrap names the card it is for.
    Hash OpeningKeyHash(const OpeningKey &key);

    // The client's key list as bytes: u32 count, then for each key its suite and a
    // zero byte, u32 length and the ML-KEM key, u32 length and the other key. The
    // issuer card stores the list in this form.
    std::vector<std::byte> KeyListBytes(std::span<const OpeningKey> key_list);
    // The other way; empty if the bytes are not such a list.
    std::optional<std::vector<OpeningKey>> KeyListFromBytes(std::span<const std::byte> bytes);

    // SHA-256 over the client's whole key list, in order, tags included:
    // "tapir/v2/key-list" ‖ 0 ‖ KeyListBytes(key_list).
    Hash KeyListHash(std::span<const OpeningKey> key_list);

    // Tape start: "tapir/v2/genesis" ‖ uuid ‖ H(key list) ‖ H(tape public key and wraps).
    std::vector<std::byte> GenesisMessage(const TapeUuid &uuid, const Hash &key_list_hash,
                                          const Hash &tape_keys_hash);

    // What a session fixes before its first block is written:
    // SHA-256("tapir/v2/session-fields" ‖ data_tape_file ‖ block_factor ‖ H(C ‖ E) ‖ H(genesis)).
    Hash SessionFieldsHash(std::uint32_t data_tape_file, std::uint32_t block_factor,
                           const Hash &encapsulation_hash, const Hash &genesis_hash);

    // Start of a write session: "tapir/v2/session-start" ‖ uuid ‖ generation ‖ prev ‖ fields hash.
    // `prev` is the hash of the statement this session continues from.
    std::vector<std::byte> SessionStartMessage(const TapeUuid &uuid, std::uint64_t generation, const Hash &prev,
                                               const Hash &fields_hash);

    // End of a write session: "tapir/v2/statement" ‖ uuid ‖ generation ‖ hash of its statement.
    std::vector<std::byte> StatementMessage(const TapeUuid &uuid, std::uint64_t generation,
                                            const Hash &statement_hash);

    // The hash of a session's statement:
    //   SHA-256("tapir/v2/statement-hash" ‖ 0 ‖ uuid ‖ u64(generation) ‖ prev ‖ body_hash),
    // where `body_hash` covers every other field of the statement
    // (StatementBodyHash in tape_format.hpp). The issuer card computes it itself
    // when a session ends, with `prev` taken from its own record of that session,
    // so a statement it signs always names its true session number and the
    // statement the card had as the tape's newest when the session began.
    Hash StatementHashOf(const TapeUuid &uuid, std::uint64_t generation, const Hash &prev, const Hash &body_hash);

    // Tape closed: "tapir/v2/final" ‖ uuid ‖ hash of the last statement.
    std::vector<std::byte> FinalMessage(const TapeUuid &uuid, const Hash &final_hash);

    // ── the issuer card ──────────────────────────────────────────────────────────
    class IssuerCard
    {
    public:
        virtual ~IssuerCard() = default;

        // ·· no PIN: these work whenever the card is plugged in ··

        virtual IssuerPublicKey PublicKey() = 0;
        // The client's opening-card public keys, as loaded by the provider. The
        // card stores them as they are; it does not need to know their suites.
        virtual std::vector<OpeningKey> KeyList() = 0;
        // Signatures the key can still make. Each NewTape, BeginSession, EndSession
        // and Finish uses one, so a tape with N sessions costs 2N + 2.
        virtual std::uint32_t Remaining() = 0;
        // How many of those the card holds back: one to close each open tape and
        // one to end each open session. NewTape and BeginSession are refused
        // (SupplyExhausted) when they would eat into that, so what the card has
        // started it can always end: Remaining() >= HeldBack() at all times.
        virtual std::uint32_t HeldBack() = 0;

        // The card's own record of every tape it started.
        struct LedgerEntry
        {
            TapeUuid uuid{};
            std::uint64_t sessions = 0; // sessions started so far, abandoned ones included
            bool finished = false;
            bool session_open = false;  // started and not yet ended
            Hash newest{};              // what the next session must continue from
        };
        virtual std::vector<LedgerEntry> Ledger() = 0;

        // The name-tag key of a tape this card started,
        // HMAC(card secret, "tapir/v2/name" ‖ uuid). Costs no signature, so a
        // writer can check its file names against the tape before it spends one
        // on a session. BeginSession returns the same key.
        virtual SecureBytes<kKeySize> NameKey(const TapeUuid &uuid) = 0;

        // Start a tape. The card picks the UUID, so nobody can start the same tape
        // twice, and signs GenesisMessage(uuid, H(its key list), tape_keys_hash).
        struct NewTapeResult
        {
            TapeUuid uuid{};
            CardSignature genesis_signature;
        };
        virtual NewTapeResult NewTape(const Hash &tape_keys_hash) = 0;

        // Start one write session: the card signs SessionStartMessage. It numbers
        // the sessions of each tape itself (the first is 1) and never gives out the
        // same number twice. `prev` must be what the card holds as the tape's
        // newest: the tape start, or the last statement it signed. One step back is
        // allowed: the statement before that one, for a run whose manifest never
        // reached the tape; the card then forgets the statement it signed last.
        // Anything else is WrongPrevious. A session that was started and never
        // ended is abandoned by the next BeginSession; its number is not reused.
        // Also returns the tape's name-tag key, for the writer's memory only.
        struct SessionGrant
        {
            std::uint64_t generation = 0;
            CardSignature start_signature; // over SessionStartMessage(...)
            SecureBytes<kKeySize> name_key;
        };
        virtual SessionGrant BeginSession(const TapeUuid &uuid, const Hash &prev, const Hash &fields_hash) = 0;

        // End the open session. The writer hands over only `body_hash`, the hash of
        // what the session wrote; the card computes the statement's hash itself,
        // StatementHashOf(uuid, generation, the prev this session began with,
        // body_hash), signs StatementMessage over it and from then on holds it as
        // the tape's newest. So the writer cannot make the card sign, or later
        // continue from, the hash of an older statement or of one that skips
        // sessions. Once per session; NoOpenSession if `generation` is not the
        // session that is open.
        virtual CardSignature EndSession(const TapeUuid &uuid, std::uint64_t generation,
                                         const Hash &body_hash) = 0;

        // Close a tape for good: signs FinalMessage and refuses further sessions.
        // `final_hash` must be the tape's newest (or one step back, as for
        // BeginSession). An open session is abandoned.
        virtual CardSignature Finish(const TapeUuid &uuid, const Hash &final_hash) = 0;

        // The certificate a master card made for this card (IssuerCertificateBytes),
        // as loaded; empty if none. No PIN: a certificate is public.
        virtual std::vector<std::byte> Certificate() = 0;

        // ·· administration: only after Login ··

        virtual void Login(std::string_view admin_pin) = 0;
        virtual void Logout() = 0;
        // Make the signing key and the card secret inside the card. Once.
        virtual IssuerPublicKey GenerateKeys() = 0;
        // Load the client's key list. Once: a card that holds a list refuses every
        // later load, so a new or replaced opening card means a new issuer card.
        virtual void LoadKeyList(std::span<const OpeningKey> key_list) = 0;
        // Store this card's certificate. Once. The card keeps the bytes as they
        // are; StartTape checks them before a tape is started.
        virtual void LoadCertificate(std::span<const std::byte> certificate) = 0;
    };

    // ── a master card ────────────────────────────────────────────────────────────
    //
    // The provider's root: kept offline, it only certifies issuer cards. One or
    // two of them per provider; a client trusts their fingerprints.
    class MasterCard
    {
    public:
        virtual ~MasterCard() = default;

        virtual IssuerPublicKey PublicKey() = 0;
        virtual std::uint32_t Remaining() = 0;

        virtual void Login(std::string_view admin_pin) = 0;
        virtual void Logout() = 0;
        virtual IssuerPublicKey GenerateKeys() = 0;
        // Sign a certificate for `writer`, serving the key list with this hash. After Login.
        virtual IssuerCertificate Certify(const IssuerPublicKey &writer, const Hash &key_list_hash) = 0;
    };

    // ── an opening card ──────────────────────────────────────────────────────────
    //
    // After its PIN the card answers two generic questions with its two private
    // keys and returns the raw shared secrets. The caller combines them with
    // HybridCombine(); the card knows nothing about tapir.
    class OpeningCard
    {
    public:
        virtual ~OpeningCard() = default;

        // ·· no PIN ··
        virtual OpeningKey PublicKey() = 0;
        // ML-KEM decapsulations the card will still do in its lifetime. The limit
        // exists because the ML-KEM half runs as applet code, which the chip does
        // not protect against power analysis; such attacks need many runs.
        virtual std::uint32_t UnwrapsRemaining() = 0;

        // ·· after Login ··
        virtual void Login(std::string_view pin) = 0;
        virtual void Logout() = 0;
        // P-384 key agreement with the given point; the X coordinate. The card
        // must refuse a point that is not on the curve (InvalidArgument).
        virtual SecureBytes<kP384SharedSize> P384Agree(std::span<const std::byte, kP384PublicSize> point) = 0;
        // ML-KEM-1024 decapsulation. Never reports a bad ciphertext (FIPS 203).
        virtual SecureBytes<kMlKemSharedSize>
        MlKemDecaps(std::span<const std::byte, kMlKemCiphertextSize> ciphertext) = 0;
    };

    // ── software opening card (development and tests; keys live in this process) ──

    namespace detail
    {
        // PIN with a retry counter, as a card keeps it.
        class CardPin
        {
        public:
            explicit CardPin(std::string_view pin);
            // Throws CardError(WrongPin | PinBlocked). A correct PIN restores the tries.
            void Verify(std::string_view pin);
            void Require() const; // throws CardError(PinRequired) unless verified
            void Reset() noexcept { verified_ = false; }
            std::uint8_t tries_left() const noexcept { return tries_left_; }

            // For keeping a software card in a file (soft_card_file.hpp).
            const Hash &pin_hash() const noexcept { return pin_hash_; }
            static CardPin Restore(const Hash &pin_hash, std::uint8_t tries_left);

        private:
            Hash pin_hash_;
            std::uint8_t tries_left_ = kCardPinTries;
            bool verified_ = false;
        };
    }

    class SoftOpeningCard final : public OpeningCard
    {
    public:
        // Generates its hybrid key pair "inside". `unwrap_limit` is the lifetime
        // number of ML-KEM decapsulations.
        SoftOpeningCard(std::string_view pin, std::uint32_t unwrap_limit);

        OpeningKey PublicKey() override;
        std::uint32_t UnwrapsRemaining() override;
        void Login(std::string_view pin) override;
        void Logout() override;
        SecureBytes<kP384SharedSize> P384Agree(std::span<const std::byte, kP384PublicSize> point) override;
        SecureBytes<kMlKemSharedSize> MlKemDecaps(std::span<const std::byte, kMlKemCiphertextSize> ciphertext) override;

        // As for SoftIssuerCard: the whole state, secrets included, as JSON text.
        std::string ExportState() const;
        static SoftOpeningCard ImportState(std::string_view state);

    private:
        detail::CardPin pin_;
        HybridKeyPair keys_;
        std::uint32_t unwraps_left_;
    };

} // namespace tapir::security

#endif // TAPIR_CARD_HPP
