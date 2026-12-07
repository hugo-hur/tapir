// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

// name_form.hpp — the form in which an encrypted tape compares file names.
//
// Two names that are the same text are the same file on an encrypted tape,
// even when their bytes differ: "café" typed with a precomposed é (U+00E9)
// and with e + combining acute (U+0065 U+0301) is one name. Names are compared,
// and name tags computed, over their Unicode NFC form. The bytes a file was
// archived under are kept as they were; only the comparison is normalised.
//
// A name that is not valid UTF-8 is not text, so it has no NFC form; it is
// compared byte for byte. No valid UTF-8 string equals an invalid one, so the
// two kinds of name never meet.
//
// NFC is stable for every character assigned in the Unicode version of the ICU
// that computed it (Unicode's normalization stability policy). A name holding a
// code point that was unassigned then may normalise differently under a later
// Unicode version.

#ifndef TAPIR_NAME_FORM_HPP
#define TAPIR_NAME_FORM_HPP

#include <string>
#include <string_view>

namespace tapir::security
{
    // True if `s` is well-formed UTF-8: no overlong forms, no surrogates, nothing
    // above U+10FFFF, no truncated sequence.
    bool IsValidUtf8(std::string_view s);

    // The NFC form of `name` if it is valid UTF-8, else `name` unchanged.
    // NFC never joins across "/", so the form of a path is the forms of its
    // components joined with "/".
    std::string NameForm(std::string_view name);

} // namespace tapir::security

#endif // TAPIR_NAME_FORM_HPP
