// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

// trust.hpp — what a client trusts, and the check run before an opening card is used.
//
// A client trusts writer (issuer) cards in one of two ways, or both:
//   * through master cards: the client trusts one or more master cards of its
//     provider, by fingerprint (IssuerFingerprint of the master's public key).
//     A master card certifies each writer card for one client key list
//     (card.hpp, issuer certificates), and every tape carries its writer card's
//     certificate. Writer cards can then be added, replaced or retired without
//     touching the client;
//   * directly: the client lists a writer card's own fingerprint. For a
//     provider with a single writer card and no master card; its tapes carry no
//     certificate (StartTape with Certification::DirectTrust).
// The client's opening cards can stay standard ML-KEM + P-384 cards either way.
// The check is software only; malware on the client's own machine can skip it.
//
// Trust file, one entry per line:
//     master  <64 hex digits>     a trusted master card
//     writer  <64 hex digits>     a writer card trusted directly
//     revoked <64 hex digits>     a writer card no longer to be trusted, either way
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
        std::vector<Hash> writers; // fingerprints of writer cards trusted directly
    };

    // Parse a trust file. On a malformed line returns nullopt and says which in `error`.
    std::optional<TrustPolicy> ParseTrustFile(std::string_view text, std::string &error);

    enum class TrustStatus
    {
        Ok,
        NothingTrusted,  // the policy names no master card and no writer card at all
        UntrustedMaster, // the tape's writer card was certified by a master not trusted here
                         // (and is not trusted directly either)
        UntrustedWriter, // the tape has no certificate, and its writer card is not trusted directly
        BadCertificate,  // the certificate is not the master's signature for this writer card and key list
        RevokedWriter,   // the writer card is on the revoked list
        BadGenesis,      // the writer card's signature on the tape start does not verify
    };

    const char *TrustStatusText(TrustStatus status) noexcept;

    // The checks, in order: a certificate the tape carries must be its master's
    // signature for this writer card and key list; the writer card must be
    // trusted, through a trusted master or directly; it must not be revoked;
    // its signature on the tape start must verify. Run before an opening card is
    // asked for its PIN. The rest of the tape's signatures are VerifyChain's
    // (tape_format.hpp).
    TrustStatus VerifyTrust(const TapeGenesis &genesis, const TrustPolicy &policy);

} // namespace tapir::security

#endif // TAPIR_TRUST_HPP
