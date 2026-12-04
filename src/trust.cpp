// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

#include "trust.hpp"

#include <algorithm>

namespace tapir::security
{
    namespace
    {
        std::optional<Hash> HexHash(std::string_view s)
        {
            if (s.size() != 2 * kHashSize)
                return std::nullopt;
            Hash h{};
            for (std::size_t i = 0; i < kHashSize; ++i)
            {
                unsigned v = 0;
                for (const char c : s.substr(2 * i, 2))
                {
                    v <<= 4;
                    if (c >= '0' && c <= '9')
                        v |= static_cast<unsigned>(c - '0');
                    else if (c >= 'a' && c <= 'f')
                        v |= static_cast<unsigned>(c - 'a' + 10);
                    else if (c >= 'A' && c <= 'F')
                        v |= static_cast<unsigned>(c - 'A' + 10);
                    else
                        return std::nullopt;
                }
                h[i] = static_cast<std::byte>(v);
            }
            return h;
        }

        std::string_view Trim(std::string_view s)
        {
            while (!s.empty() && (s.front() == ' ' || s.front() == '\t' || s.front() == '\r'))
                s.remove_prefix(1);
            while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r'))
                s.remove_suffix(1);
            return s;
        }

        bool Contains(const std::vector<Hash> &list, const Hash &h)
        {
            return std::find(list.begin(), list.end(), h) != list.end();
        }
    } // namespace

    std::optional<TrustPolicy> ParseTrustFile(std::string_view text, std::string &error)
    {
        TrustPolicy policy;
        std::size_t line_no = 0;
        while (!text.empty())
        {
            const std::size_t nl = text.find('\n');
            std::string_view line = Trim(text.substr(0, nl));
            text = nl == std::string_view::npos ? std::string_view() : text.substr(nl + 1);
            ++line_no;
            if (line.empty() || line.front() == '#')
                continue;
            const std::size_t sp = line.find_first_of(" \t");
            const std::string_view word = line.substr(0, sp);
            const std::optional<Hash> hash =
                sp == std::string_view::npos ? std::nullopt : HexHash(Trim(line.substr(sp)));
            if (!hash || (word != "master" && word != "writer" && word != "revoked"))
            {
                error = "line " + std::to_string(line_no) +
                        ": expected 'master', 'writer' or 'revoked', then a fingerprint (64 hex digits)";
                return std::nullopt;
            }
            (word == "master" ? policy.masters : word == "writer" ? policy.writers : policy.revoked).push_back(*hash);
        }
        return policy;
    }

    const char *TrustStatusText(TrustStatus status) noexcept
    {
        switch (status)
        {
        case TrustStatus::Ok:
            return "the tape's writer card is certified by a trusted master card";
        case TrustStatus::NothingTrusted:
            return "no master card and no writer card is trusted (the trust file names none)";
        case TrustStatus::UntrustedMaster:
            return "the tape's writer card was certified by a master card that is not trusted";
        case TrustStatus::UntrustedWriter:
            return "the tape's writer card has no certificate and is not trusted directly";
        case TrustStatus::BadCertificate:
            return "the writer card's certificate does not fit this card and its key list";
        case TrustStatus::RevokedWriter:
            return "the tape's writer card is revoked";
        case TrustStatus::BadGenesis:
            return "the writer card's signature on the tape start does not verify";
        }
        return "unknown trust status";
    }

    TrustStatus VerifyTrust(const TapeGenesis &genesis, const TrustPolicy &policy)
    {
        if (policy.masters.empty() && policy.writers.empty())
            return TrustStatus::NothingTrusted;
        // A certificate on the tape must be sound, whichever way the writer card is trusted.
        if (genesis.certificate &&
            !VerifyIssuerCertificate(*genesis.certificate, genesis.issuer, genesis.key_list_hash))
            return TrustStatus::BadCertificate;
        const Hash writer = IssuerFingerprint(genesis.issuer);
        const bool via_master =
            genesis.certificate && Contains(policy.masters, IssuerFingerprint(genesis.certificate->master));
        if (!via_master && !Contains(policy.writers, writer))
            return genesis.certificate ? TrustStatus::UntrustedMaster : TrustStatus::UntrustedWriter;
        if (Contains(policy.revoked, writer))
            return TrustStatus::RevokedWriter;
        if (!VerifyGenesis(genesis))
            return TrustStatus::BadGenesis;
        return TrustStatus::Ok;
    }

} // namespace tapir::security
