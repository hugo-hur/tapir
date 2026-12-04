// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

// trust.hpp — what a client trusts, and the check run before an opening card is used.
//
// A client trusts one or more master cards of its provider, by fingerprint
// (IssuerFingerprint of the master's public key). A master card certifies each
// writer (issuer) card for one client key list (card.hpp, issuer certificates),
// and every tape carries its writer card's certificate in its tape start. So a
// client needs no list of writer cards: a writer card can be added, replaced or
// retired without touching the client's cards, which can stay standard
// ML-KEM + P-384 cards. The check is software only; malware on the client's
// own machine can skip it (see the design doc).
//
// Trust file, one entry per line:
//     master  <64 hex digits>     a trusted master card (one or more)
//     revoked <64 hex digits>     a writer card no longer to be trusted
// Blank lines and lines starting with # are ignored.

#ifndef TAPIR_TRUST_HPP
#define TAPIR_TRUST_HPP

#include "card.hpp"
#include "tape_keys.hpp"

#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace tapir::security
{
    struct TrustPolicy
    {
        std::vector<Hash> masters; // fingerprints of trusted master cards
        std::vector<Hash> revoked; // fingerprints of writer cards no longer trusted
    };

    // Parse a trust file. On a malformed line returns nullopt and says which in `error`.
    std::optional<TrustPolicy> ParseTrustFile(std::string_view text, std::string &error);

    enum class TrustStatus
    {
        Ok,
        NoTrustedMaster, // the policy names no master card at all
        UntrustedMaster, // the tape's writer card was certified by a master not trusted here
        BadCertificate,  // the certificate is not the master's signature for this writer card and key list
        RevokedWriter,   // the writer card is on the revoked list
        BadGenesis,      // the writer card's signature on the tape start does not verify
    };

    const char *TrustStatusText(TrustStatus status) noexcept;

    // The checks, in order: a trusted master; its certificate for this tape's
    // writer card and key list; the writer card not revoked; the writer card's
    // signature on the tape start. Run before an opening card is asked for its
    // PIN. The rest of the tape's signatures are VerifyChain's (tape_format.hpp).
    TrustStatus VerifyTrust(const TapeGenesis &genesis, const TrustPolicy &policy);

} // namespace tapir::security

#endif // TAPIR_TRUST_HPP
