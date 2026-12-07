// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

#include "name_form.hpp"

#include <unicode/bytestream.h>
#include <unicode/normalizer2.h>
#include <unicode/stringpiece.h>

#include <algorithm>
#include <cstdint>
#include <stdexcept>

namespace tapir::security
{
    namespace
    {
        const icu::Normalizer2 &Nfc()
        {
            static const icu::Normalizer2 *const nfc = [] {
                UErrorCode status = U_ZERO_ERROR;
                const icu::Normalizer2 *n = icu::Normalizer2::getNFCInstance(status);
                if (U_FAILURE(status) || n == nullptr)
                    throw std::runtime_error(std::string("ICU has no NFC normaliser: ") + u_errorName(status));
                return n;
            }();
            return *nfc;
        }
    } // namespace

    bool IsValidUtf8(std::string_view s)
    {
        const auto *p = reinterpret_cast<const unsigned char *>(s.data());
        const unsigned char *const end = p + s.size();
        while (p < end)
        {
            const unsigned char c = *p;
            if (c < 0x80)
            {
                ++p;
                continue;
            }
            std::size_t n;
            std::uint32_t cp;
            std::uint32_t min;
            if (c >= 0xC2 && c <= 0xDF)
                n = 1, cp = c & 0x1F, min = 0x80;
            else if (c >= 0xE0 && c <= 0xEF)
                n = 2, cp = c & 0x0F, min = 0x800;
            else if (c >= 0xF0 && c <= 0xF4)
                n = 3, cp = c & 0x07, min = 0x10000;
            else
                return false; // a continuation byte, an overlong lead (C0, C1) or F5..FF
            if (static_cast<std::size_t>(end - p) <= n)
                return false;
            for (std::size_t i = 1; i <= n; ++i)
            {
                if ((p[i] & 0xC0) != 0x80)
                    return false;
                cp = (cp << 6) | (p[i] & 0x3F);
            }
            if (cp < min || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF))
                return false;
            p += n + 1;
        }
        return true;
    }

    std::string NameForm(std::string_view name)
    {
        if (std::all_of(name.begin(), name.end(), [](char c) { return static_cast<unsigned char>(c) < 0x80; }))
            return std::string(name); // ASCII is its own NFC form
        if (!IsValidUtf8(name))
            return std::string(name);

        const icu::Normalizer2 &nfc = Nfc();
        const icu::StringPiece in(name.data(), static_cast<std::int32_t>(name.size()));
        UErrorCode status = U_ZERO_ERROR;
        if (nfc.isNormalizedUTF8(in, status) && U_SUCCESS(status))
            return std::string(name);

        std::string out;
        icu::StringByteSink<std::string> sink(&out, static_cast<std::int32_t>(name.size()));
        status = U_ZERO_ERROR;
        nfc.normalizeUTF8(0, in, sink, nullptr, status);
        if (U_FAILURE(status))
            throw std::runtime_error(std::string("cannot normalise a file name: ") + u_errorName(status));
        return out;
    }

} // namespace tapir::security
