// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

// soft_card_file.hpp — software cards kept in files, and how a tool names a card.
//
// FOR DEVELOPMENT AND TESTS ONLY. A card file holds the card's secret keys in
// plain text, readable by anyone who can read the file. It gives none of the
// protection a real card gives; it exists so that the tools can be run, and the
// whole write and restore path exercised, before the card applets exist.
//
// What it does take seriously is the card's state. A card's signature counter,
// session counters and ledger must never go backwards, so:
//   * every command that changes the card is written to disk, completely and
//     durably, BEFORE its result is handed to the caller. A crash can lose a
//     signature nobody has seen, but never lets a signature number be used twice;
//   * a card file is locked while a program has it open, as a real card is in
//     one reader at a time.
//
// A tool names a card with a "card spec":
//     soft:<path>      a software card file (this file)
// Other kinds (a card in a PC/SC reader) will get their own prefix.

#ifndef TAPIR_SOFT_CARD_FILE_HPP
#define TAPIR_SOFT_CARD_FILE_HPP

#include "card.hpp"

#include <cstdint>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>

namespace tapir::security
{
    // A card could not be opened or created: unknown kind of spec, missing or
    // damaged file, a card of the wrong kind, a card that is in use.
    class CardOpenError : public std::runtime_error
    {
    public:
        using std::runtime_error::runtime_error;
    };

    // Open the card a spec names. The card stays locked until the returned
    // object is destroyed. Throws CardOpenError.
    std::unique_ptr<IssuerCard> OpenIssuerCard(std::string_view spec);
    std::unique_ptr<OpeningCard> OpenOpeningCard(std::string_view spec);

    // True if the spec names a software card file.
    bool IsSoftCardSpec(std::string_view spec) noexcept;

    // Make a new software card file (mode 0600). Refuses to replace an existing
    // file. The issuer card comes with its keys generated and an empty key list;
    // the opening card with its key pair generated. Throws CardOpenError.
    void CreateSoftIssuerCard(const std::string &path, std::string_view admin_pin, std::uint32_t supply);
    void CreateSoftOpeningCard(const std::string &path, std::string_view pin, std::uint32_t unwrap_limit);

} // namespace tapir::security

#endif // TAPIR_SOFT_CARD_FILE_HPP
