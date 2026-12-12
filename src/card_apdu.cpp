// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

#include "card_apdu.hpp"

#include "lms.hpp"

#include <algorithm>
#include <cstdio>
#include <stdexcept>
#include <string>
#include <utility>

namespace tapir::security
{
    namespace
    {
        // The applet's instructions (IssuerApplet.java).
        enum : std::uint8_t
        {
            kInsPublicKey = 0x10,
            kInsStatus = 0x12,
            kInsKeyList = 0x14,
            kInsLedgerEntry = 0x16,
            kInsNameKey = 0x18,
            kInsNewTape = 0x20,
            kInsBeginSession = 0x22,
            kInsEndSession = 0x24,
            kInsFinish = 0x26,
            kInsLogin = 0x30,
            kInsLogout = 0x32,
            kInsGenerateStep = 0x34,
            kInsLoadKeyList = 0x36,
            kInsLoadKeyListEnd = 0x38,
            kInsCertify = 0x40,
            kInsCertificate = 0x42,
            kInsLoadCertificate = 0x44,
            kInsLoadCertificateEnd = 0x46,
            kInsRead = 0xB0,
        };
        constexpr std::uint8_t kCla = 0x80;
        constexpr std::size_t kPiece = 200; // bytes per command when loading a key list or certificate
        // Bytes asked for per READ: 30 data bytes and the status word fill one
        // T=1 block of 32, the size a card uses until the reader raises its IFSD.
        // Some readers never do (the ACR39U with libccid), and then every further
        // block of an answer costs a character waiting time, about 54 ms on a
        // J3R180: a 2.5 KB signature reads in 0.5 s this way instead of 4 s.
        constexpr std::uint8_t kReadPiece = 30;

        std::uint16_t U16(std::span<const std::byte> b, std::size_t off)
        {
            return static_cast<std::uint16_t>((std::to_integer<unsigned>(b[off]) << 8) |
                                              std::to_integer<unsigned>(b[off + 1]));
        }

        std::uint32_t U32(std::span<const std::byte> b, std::size_t off)
        {
            return (std::uint32_t{U16(b, off)} << 16) | U16(b, off + 2);
        }

        std::uint64_t U64(std::span<const std::byte> b, std::size_t off)
        {
            return (std::uint64_t{U32(b, off)} << 32) | U32(b, off + 4);
        }

        void PutU64(std::vector<std::byte> &out, std::uint64_t v)
        {
            for (int shift = 56; shift >= 0; shift -= 8)
                out.push_back(static_cast<std::byte>((v >> shift) & 0xffu));
        }

        [[noreturn]] void Malformed(const char *what)
        {
            throw std::runtime_error(std::string("issuer card: malformed answer to ") + what);
        }

        void NeedSize(std::span<const std::byte> b, std::size_t n, const char *what)
        {
            if (b.size() != n)
                Malformed(what);
        }

        // The applet's refusals (IssuerApplet.java, SW_...), as the software card worded them.
        [[noreturn]] void Refused(std::uint16_t sw, const char *what)
        {
            if ((sw & 0xfff0) == 0x63c0)
            {
                const unsigned left = sw & 0x0f;
                throw CardError(CardStatus::WrongPin, "card: wrong PIN, " + std::to_string(left) + " tries left");
            }
            switch (sw)
            {
            case 0x69a0:
                throw CardError(CardStatus::NotInitialised, "issuer card: no keys generated yet");
            case 0x69a1:
                throw CardError(CardStatus::AlreadyInitialised,
                                "issuer card: the keys, or the key list, exist already and cannot be replaced");
            case 0x69a2:
                throw CardError(CardStatus::NoKeyList, "issuer card: no client key list loaded");
            case 0x69a3:
                throw CardError(CardStatus::SupplyExhausted,
                                std::string("issuer card: too few signatures left to ") + what +
                                    "; the rest are held back to end open sessions and close open tapes");
            case 0x69a4:
                throw CardError(CardStatus::UnknownTape, "issuer card: this card did not start that tape");
            case 0x69a5:
                throw CardError(CardStatus::TapeFinished, "issuer card: that tape has been finished");
            case 0x69a6:
                throw CardError(CardStatus::WrongPrevious,
                                "issuer card: this does not continue from a statement this card signed");
            case 0x69a7:
                throw CardError(CardStatus::NoOpenSession, "issuer card: that session is not open");
            case 0x6982:
                throw CardError(CardStatus::PinRequired, "card: this command needs the PIN first");
            case 0x6983:
                throw CardError(CardStatus::PinBlocked, "card: the PIN is blocked");
            case 0x6a80:
                throw CardError(CardStatus::InvalidArgument, std::string("card: refused the data to ") + what);
            case 0x6d00:
                throw std::runtime_error(std::string("card: this card's role cannot ") + what);
            default:
            {
                char hex[8];
                std::snprintf(hex, sizeof hex, "%04X", sw);
                throw std::runtime_error(std::string("issuer card: unexpected status ") + hex + " to " + what);
            }
            }
        }
    } // namespace

    // ── the channel ──────────────────────────────────────────────────────────────

    ApduChannel::ApduChannel(std::unique_ptr<ApduTransport> transport) : transport_(std::move(transport))
    {
        if (!transport_)
            throw std::invalid_argument("a card needs a transport");
    }

    std::vector<std::byte> ApduChannel::Command(std::uint8_t ins, std::uint16_t p1p2, std::span<const std::byte> data,
                                                bool want_answer, const char *what, std::uint8_t le)
    {
        if (data.size() > 255)
            throw std::logic_error("card: command data longer than one short APDU");
        std::vector<std::byte> apdu{std::byte{kCla}, std::byte{ins}, static_cast<std::byte>(p1p2 >> 8),
                                    static_cast<std::byte>(p1p2 & 0xff)};
        if (!data.empty())
        {
            apdu.push_back(static_cast<std::byte>(data.size()));
            apdu.insert(apdu.end(), data.begin(), data.end());
        }
        if (want_answer)
            apdu.push_back(std::byte{le});
        std::vector<std::byte> answer = transport_->Transmit(apdu);
        if (answer.size() < 2)
            Malformed(what);
        const std::uint16_t sw = U16(answer, answer.size() - 2);
        answer.resize(answer.size() - 2);
        if (sw != 0x9000)
            Refused(sw, what);
        return answer;
    }

    std::vector<std::byte> ApduChannel::ReadOutput(std::span<const std::byte> length_answer, const char *what)
    {
        NeedSize(length_answer, 2, what);
        const std::size_t total = U16(length_answer, 0);
        std::vector<std::byte> out;
        out.reserve(total);
        while (out.size() < total)
        {
            const auto part = Command(kInsRead, static_cast<std::uint16_t>(out.size()), {}, true, what, kReadPiece);
            if (part.empty() || part.size() > total - out.size())
                Malformed(what);
            out.insert(out.end(), part.begin(), part.end());
        }
        return out;
    }

    void ApduChannel::Load(std::uint8_t ins, std::uint8_t end_ins, std::span<const std::byte> bytes, const char *what)
    {
        if (bytes.size() > 0x7fff)
            throw CardError(CardStatus::InvalidArgument, std::string("card: too long to ") + what);
        // Offset 0 starts again, so a load that broke off can simply be repeated.
        for (std::size_t off = 0; off < bytes.size(); off += kPiece)
        {
            const std::size_t n = std::min(kPiece, bytes.size() - off);
            Command(ins, static_cast<std::uint16_t>(off), bytes.subspan(off, n), false, what);
        }
        Command(end_ins, 0, {}, false, what);
    }

    ApduChannel::Status ApduChannel::GetStatus()
    {
        const auto a = Command(kInsStatus, 0, {}, true, "report its status");
        NeedSize(a, 12, "report its status");
        return Status{U16(a, 0), U16(a, 2), U16(a, 4), U16(a, 6), a[11] != std::byte{0}};
    }

    IssuerPublicKey ApduChannel::PublicKey()
    {
        auto a = Command(kInsPublicKey, 0, {}, true, "give its public key");
        NeedSize(a, kLmsPublicKeySize, "give its public key");
        return IssuerPublicKey{CardSignatureScheme::LmsSha256, std::move(a)};
    }

    void ApduChannel::Login(std::string_view pin)
    {
        if (pin.size() > 255)
            throw CardError(CardStatus::WrongPin, "card: wrong PIN");
        const auto *p = reinterpret_cast<const std::byte *>(pin.data());
        Command(kInsLogin, 0, std::span<const std::byte>(p, pin.size()), false, "log in");
    }

    void ApduChannel::Logout() { Command(kInsLogout, 0, {}, false, "log out"); }

    IssuerPublicKey ApduChannel::GenerateKeys()
    {
        const char *what = "generate its keys";
        for (;;)
        {
            const auto a = Command(kInsGenerateStep, 0, {}, true, what);
            NeedSize(a, 4, what);
            const std::uint16_t done = U16(a, 0);
            const std::uint16_t total = U16(a, 2);
            if (done > total || total == 0)
                Malformed(what);
            if (done == total)
                return PublicKey();
        }
    }

    // ── the issuer card ──────────────────────────────────────────────────────────

    ApduIssuerCard::ApduIssuerCard(std::unique_ptr<ApduTransport> transport) : card_(std::move(transport)) {}

    IssuerPublicKey ApduIssuerCard::PublicKey() { return card_.PublicKey(); }

    std::vector<OpeningKey> ApduIssuerCard::KeyList()
    {
        const auto len = card_.Command(kInsKeyList, 0, {}, true, "give its key list");
        const auto bytes = card_.ReadOutput(len, "give its key list");
        if (bytes.empty())
            return {};
        auto keys = KeyListFromBytes(bytes);
        if (!keys)
            Malformed("give its key list");
        return std::move(*keys);
    }

    std::uint32_t ApduIssuerCard::Remaining()
    {
        const ApduChannel::Status s = card_.GetStatus();
        return s.next <= s.supply ? s.supply - s.next : 0;
    }

    std::uint32_t ApduIssuerCard::HeldBack() { return card_.GetStatus().held_back; }

    std::vector<IssuerCard::LedgerEntry> ApduIssuerCard::Ledger()
    {
        const ApduChannel::Status s = card_.GetStatus();
        std::vector<LedgerEntry> out;
        out.reserve(s.tapes);
        for (std::uint16_t i = 0; i < s.tapes; ++i)
        {
            const auto a = card_.Command(kInsLedgerEntry, i, {}, true, "give its ledger");
            NeedSize(a, 58, "give its ledger");
            LedgerEntry e;
            std::copy_n(a.begin(), kTapeUuidSize, e.uuid.begin());
            e.sessions = U64(a, 16);
            e.finished = a[24] != std::byte{0};
            e.session_open = a[25] != std::byte{0};
            std::copy_n(a.begin() + 26, kHashSize, e.newest.begin());
            out.push_back(e);
        }
        return out;
    }

    SecureBytes<kKeySize> ApduIssuerCard::NameKey(const TapeUuid &uuid)
    {
        auto a = card_.Command(kInsNameKey, 0, uuid, true, "give a name key");
        NeedSize(a, kKeySize, "give a name key");
        SecureBytes<kKeySize> key(std::span<const std::byte, kKeySize>(a.data(), kKeySize));
        std::fill(a.begin(), a.end(), std::byte{0});
        return key;
    }

    IssuerCard::NewTapeResult ApduIssuerCard::NewTape(const Hash &tape_keys_hash)
    {
        const char *what = "start a tape";
        const auto out = card_.ReadOutput(card_.Command(kInsNewTape, 0, tape_keys_hash, true, what), what);
        if (out.size() <= kTapeUuidSize + 4)
            Malformed(what);
        NewTapeResult r;
        std::copy_n(out.begin(), kTapeUuidSize, r.uuid.begin());
        r.genesis_signature.number = U32(out, kTapeUuidSize);
        r.genesis_signature.bytes.assign(out.begin() + kTapeUuidSize + 4, out.end());
        return r;
    }

    IssuerCard::SessionGrant ApduIssuerCard::BeginSession(const TapeUuid &uuid, const Hash &prev,
                                                          const Hash &fields_hash)
    {
        const char *what = "start a session";
        std::vector<std::byte> data(uuid.begin(), uuid.end());
        data.insert(data.end(), prev.begin(), prev.end());
        data.insert(data.end(), fields_hash.begin(), fields_hash.end());
        auto out = card_.ReadOutput(card_.Command(kInsBeginSession, 0, data, true, what), what);
        constexpr std::size_t head = 8 + 4 + kKeySize;
        if (out.size() <= head)
            Malformed(what);
        SessionGrant g;
        g.generation = U64(out, 0);
        g.start_signature.number = U32(out, 8);
        g.name_key = SecureBytes<kKeySize>(std::span<const std::byte, kKeySize>(out.data() + 12, kKeySize));
        std::fill(out.begin() + 12, out.begin() + head, std::byte{0});
        g.start_signature.bytes.assign(out.begin() + head, out.end());
        return g;
    }

    CardSignature ApduIssuerCard::EndSession(const TapeUuid &uuid, std::uint64_t generation, const Hash &body_hash)
    {
        const char *what = "end a session";
        std::vector<std::byte> data(uuid.begin(), uuid.end());
        PutU64(data, generation);
        data.insert(data.end(), body_hash.begin(), body_hash.end());
        const auto out = card_.ReadOutput(card_.Command(kInsEndSession, 0, data, true, what), what);
        if (out.size() <= 4)
            Malformed(what);
        return CardSignature{U32(out, 0), std::vector<std::byte>(out.begin() + 4, out.end())};
    }

    CardSignature ApduIssuerCard::Finish(const TapeUuid &uuid, const Hash &final_hash)
    {
        const char *what = "close a tape";
        std::vector<std::byte> data(uuid.begin(), uuid.end());
        data.insert(data.end(), final_hash.begin(), final_hash.end());
        const auto out = card_.ReadOutput(card_.Command(kInsFinish, 0, data, true, what), what);
        if (out.size() <= 4)
            Malformed(what);
        return CardSignature{U32(out, 0), std::vector<std::byte>(out.begin() + 4, out.end())};
    }

    std::vector<std::byte> ApduIssuerCard::Certificate()
    {
        const char *what = "give its certificate";
        return card_.ReadOutput(card_.Command(kInsCertificate, 0, {}, true, what), what);
    }

    void ApduIssuerCard::Login(std::string_view admin_pin) { card_.Login(admin_pin); }

    void ApduIssuerCard::Logout() { card_.Logout(); }

    IssuerPublicKey ApduIssuerCard::GenerateKeys() { return card_.GenerateKeys(); }

    void ApduIssuerCard::LoadKeyList(std::span<const OpeningKey> key_list)
    {
        card_.Load(kInsLoadKeyList, kInsLoadKeyListEnd, KeyListBytes(key_list), "load the key list");
    }

    void ApduIssuerCard::LoadCertificate(std::span<const std::byte> certificate)
    {
        if (certificate.empty())
            throw CardError(CardStatus::InvalidArgument, "issuer card: an empty certificate");
        card_.Load(kInsLoadCertificate, kInsLoadCertificateEnd, certificate, "load its certificate");
    }

    // ── the master card ──────────────────────────────────────────────────────────

    ApduMasterCard::ApduMasterCard(std::unique_ptr<ApduTransport> transport) : card_(std::move(transport)) {}

    IssuerPublicKey ApduMasterCard::PublicKey() { return card_.PublicKey(); }

    std::uint32_t ApduMasterCard::Remaining()
    {
        const ApduChannel::Status s = card_.GetStatus();
        return s.next <= s.supply ? s.supply - s.next : 0;
    }

    void ApduMasterCard::Login(std::string_view admin_pin) { card_.Login(admin_pin); }

    void ApduMasterCard::Logout() { card_.Logout(); }

    IssuerPublicKey ApduMasterCard::GenerateKeys() { return card_.GenerateKeys(); }

    IssuerCertificate ApduMasterCard::Certify(const IssuerPublicKey &writer, const Hash &key_list_hash)
    {
        const char *what = "certify an issuer card";
        // The data is IssuerCertMessage without its label, which the card puts in front itself.
        const std::vector<std::byte> message = IssuerCertMessage(writer, key_list_hash);
        constexpr std::size_t label = sizeof("tapir/v2/issuer-cert"); // with its zero byte
        if (message.size() <= label || message.size() - label > 255)
            throw CardError(CardStatus::InvalidArgument, "master card: that key is too long to certify");
        const auto out = card_.ReadOutput(
            card_.Command(kInsCertify, 0, std::span(message).subspan(label), true, what), what);
        if (out.size() <= 4)
            Malformed(what);
        IssuerCertificate cert;
        cert.master = PublicKey();
        cert.signature = CardSignature{U32(out, 0), std::vector<std::byte>(out.begin() + 4, out.end())};
        return cert;
    }

} // namespace tapir::security
