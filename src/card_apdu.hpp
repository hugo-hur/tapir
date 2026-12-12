// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

// card_apdu.hpp — the issuer card reached through card commands (APDUs).
//
// ApduIssuerCard speaks the command set of tapir's issuer applet
// (card/issuer/.../IssuerApplet.java, where the commands are listed) over an
// ApduTransport. The tests run the applet in the jCardSim simulator behind a
// transport of their own (test_sim_card.hpp); a card in a PC/SC reader will be
// another transport. The card enforces every rule; this class only encodes the
// commands, reads long answers in pieces and turns refusals into CardError.

#ifndef TAPIR_CARD_APDU_HPP
#define TAPIR_CARD_APDU_HPP

#include "card.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <string_view>
#include <vector>

namespace tapir::security
{
    class ApduTransport
    {
    public:
        virtual ~ApduTransport() = default;
        // Sends one command APDU and returns the answer: its data, then the two
        // status bytes. Throws std::runtime_error if the card cannot be reached.
        virtual std::vector<std::byte> Transmit(std::span<const std::byte> command) = 0;
    };

    // Encodes the applet's commands, reads long answers in pieces and turns its
    // refusals into CardError. Shared by the two roles of the applet.
    class ApduChannel
    {
    public:
        explicit ApduChannel(std::unique_ptr<ApduTransport> transport);

        // Sends a command; returns the answer's data. A status other than 9000
        // becomes a CardError, or std::runtime_error for one the card should never give.
        std::vector<std::byte> Command(std::uint8_t ins, std::uint16_t p1p2, std::span<const std::byte> data,
                                       bool want_answer, const char *what, std::uint8_t le = 0); // le 0 = up to 256
        // After a command that answers with the length of its output: that output.
        std::vector<std::byte> ReadOutput(std::span<const std::byte> length_answer, const char *what);
        // Sends `bytes` in pieces with the load command, then the end command.
        void Load(std::uint8_t ins, std::uint8_t end_ins, std::span<const std::byte> bytes, const char *what);

        struct Status
        {
            std::uint16_t supply = 0;
            std::uint16_t next = 0;
            std::uint16_t held_back = 0;
            std::uint16_t tapes = 0;
            bool certified = false;
        };
        Status GetStatus();
        IssuerPublicKey PublicKey();
        void Login(std::string_view pin);
        void Logout();
        // Makes the key in steps, one command per pair of leaves, then returns it.
        IssuerPublicKey GenerateKeys();

    private:
        std::unique_ptr<ApduTransport> transport_;
    };

    class ApduIssuerCard : public IssuerCard
    {
    public:
        explicit ApduIssuerCard(std::unique_ptr<ApduTransport> transport);

        IssuerPublicKey PublicKey() override;
        std::vector<OpeningKey> KeyList() override;
        std::uint32_t Remaining() override;
        std::uint32_t HeldBack() override;
        std::vector<LedgerEntry> Ledger() override;
        SecureBytes<kKeySize> NameKey(const TapeUuid &uuid) override;
        NewTapeResult NewTape(const Hash &tape_keys_hash) override;
        SessionGrant BeginSession(const TapeUuid &uuid, const Hash &prev, const Hash &fields_hash) override;
        CardSignature EndSession(const TapeUuid &uuid, std::uint64_t generation, const Hash &body_hash) override;
        CardSignature Finish(const TapeUuid &uuid, const Hash &final_hash) override;
        std::vector<std::byte> Certificate() override;

        void Login(std::string_view admin_pin) override;
        void Logout() override;
        IssuerPublicKey GenerateKeys() override;
        void LoadKeyList(std::span<const OpeningKey> key_list) override;
        void LoadCertificate(std::span<const std::byte> certificate) override;

    private:
        ApduChannel card_;
    };

    // The same applet installed in the master role.
    class ApduMasterCard : public MasterCard
    {
    public:
        explicit ApduMasterCard(std::unique_ptr<ApduTransport> transport);

        IssuerPublicKey PublicKey() override;
        std::uint32_t Remaining() override;
        void Login(std::string_view admin_pin) override;
        void Logout() override;
        IssuerPublicKey GenerateKeys() override;
        IssuerCertificate Certify(const IssuerPublicKey &writer, const Hash &key_list_hash) override;

    private:
        ApduChannel card_;
    };

} // namespace tapir::security

#endif // TAPIR_CARD_APDU_HPP
