// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

// json_codec.hpp — internal: how the encrypted format's records are written as JSON.
//
// Shared by tape_format.cpp (header blocks) and tape_manifest.cpp (the manifest),
// so that a hash is hex, a key or signature is base64 and the tape-start record
// has one JSON form wherever it appears. Not part of the public interface: it
// pulls in nlohmann/json, which the public headers keep out.

#ifndef TAPIR_JSON_CODEC_HPP
#define TAPIR_JSON_CODEC_HPP

#include "card.hpp"
#include "crypto.hpp"
#include "tape_format.hpp"
#include "tape_keys.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace tapir::security
{
    namespace detail
    {
        using json = nlohmann::json;

        // Upper bounds for what a record may claim, so that garbage on tape cannot
        // make the reader allocate or loop without limit.
        inline constexpr std::size_t kMaxCardSignature = 128u * 1024; // HSS of 8 levels fits
        inline constexpr std::size_t kMaxIssuerKey = 4u * 1024;
        inline constexpr std::size_t kMaxWraps = 256;
        inline constexpr std::size_t kMaxWrapPart = 16u * 1024; // one part of a wrap, any suite

        // ── hex and base64 (strict: no whitespace, canonical padding) ────────────────

        inline constexpr std::string_view kHexDigits = "0123456789abcdef";
        inline constexpr std::string_view kB64Digits = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

        inline std::string ToHex(std::span<const std::byte> data)
        {
            std::string out;
            out.reserve(data.size() * 2);
            for (const std::byte b : data)
            {
                const unsigned v = std::to_integer<unsigned>(b);
                out += kHexDigits[v >> 4];
                out += kHexDigits[v & 0xf];
            }
            return out;
        }

        inline int HexValue(char c) noexcept
        {
            if (c >= '0' && c <= '9')
                return c - '0';
            if (c >= 'a' && c <= 'f')
                return c - 'a' + 10;
            if (c >= 'A' && c <= 'F')
                return c - 'A' + 10;
            return -1;
        }

        // Exactly out.size() bytes or failure.
        inline bool FromHex(std::string_view text, std::span<std::byte> out) noexcept
        {
            if (text.size() != out.size() * 2)
                return false;
            for (std::size_t i = 0; i < out.size(); ++i)
            {
                const int hi = HexValue(text[2 * i]), lo = HexValue(text[2 * i + 1]);
                if (hi < 0 || lo < 0)
                    return false;
                out[i] = static_cast<std::byte>((hi << 4) | lo);
            }
            return true;
        }

        inline std::string ToBase64(std::span<const std::byte> data)
        {
            std::string out;
            out.reserve((data.size() + 2) / 3 * 4);
            std::size_t i = 0;
            for (; i + 3 <= data.size(); i += 3)
            {
                const unsigned v = (std::to_integer<unsigned>(data[i]) << 16) |
                                   (std::to_integer<unsigned>(data[i + 1]) << 8) | std::to_integer<unsigned>(data[i + 2]);
                out += kB64Digits[(v >> 18) & 63];
                out += kB64Digits[(v >> 12) & 63];
                out += kB64Digits[(v >> 6) & 63];
                out += kB64Digits[v & 63];
            }
            const std::size_t rest = data.size() - i;
            if (rest == 1)
            {
                const unsigned v = std::to_integer<unsigned>(data[i]) << 16;
                out += kB64Digits[(v >> 18) & 63];
                out += kB64Digits[(v >> 12) & 63];
                out += "==";
            }
            else if (rest == 2)
            {
                const unsigned v =
                    (std::to_integer<unsigned>(data[i]) << 16) | (std::to_integer<unsigned>(data[i + 1]) << 8);
                out += kB64Digits[(v >> 18) & 63];
                out += kB64Digits[(v >> 12) & 63];
                out += kB64Digits[(v >> 6) & 63];
                out += '=';
            }
            return out;
        }

        inline int B64Value(char c) noexcept
        {
            if (c >= 'A' && c <= 'Z')
                return c - 'A';
            if (c >= 'a' && c <= 'z')
                return c - 'a' + 26;
            if (c >= '0' && c <= '9')
                return c - '0' + 52;
            if (c == '+')
                return 62;
            if (c == '/')
                return 63;
            return -1;
        }

        inline std::optional<std::vector<std::byte>> FromBase64(std::string_view text)
        {
            if (text.size() % 4 != 0)
                return std::nullopt;
            std::size_t pad = 0;
            if (!text.empty() && text.back() == '=')
                pad = (text[text.size() - 2] == '=') ? 2 : 1;

            std::vector<std::byte> out;
            out.reserve(text.size() / 4 * 3);
            for (std::size_t i = 0; i < text.size(); i += 4)
            {
                const bool last = (i + 4 == text.size());
                const std::size_t digits = last ? 4 - pad : 4;
                unsigned v = 0;
                for (std::size_t j = 0; j < 4; ++j)
                {
                    int d = 0;
                    if (j < digits)
                    {
                        d = B64Value(text[i + j]);
                        if (d < 0)
                            return std::nullopt;
                    }
                    else if (text[i + j] != '=')
                        return std::nullopt;
                    v = (v << 6) | static_cast<unsigned>(d);
                }
                // Bits that do not belong to a byte must be zero, so that every
                // byte string has exactly one spelling.
                if ((digits == 2 && (v & 0xffffu) != 0) || (digits == 3 && (v & 0xffu) != 0))
                    return std::nullopt;
                out.push_back(static_cast<std::byte>((v >> 16) & 0xff));
                if (digits >= 3)
                    out.push_back(static_cast<std::byte>((v >> 8) & 0xff));
                if (digits == 4)
                    out.push_back(static_cast<std::byte>(v & 0xff));
            }
            return out;
        }

        // ── reading typed fields out of JSON ─────────────────────────────────────────
        //
        // Every getter clears `ok` when its field is missing or not of the expected
        // form, and returns something harmless. The caller reads all fields and
        // looks at `ok` once.
        class Fields
        {
        public:
            Fields(const json *object, bool &ok) : o_(object && object->is_object() ? object : nullptr), ok_(ok)
            {
                if (!o_)
                    ok_ = false;
            }

            // True if the object has `key`; a missing key is no error here.
            bool Has(const char *key) const { return o_ && o_->contains(key); }

            const json *Find(const char *key) const
            {
                if (!o_)
                    return nullptr;
                const auto it = o_->find(key);
                if (it == o_->end())
                {
                    ok_ = false;
                    return nullptr;
                }
                return &*it;
            }

            template <std::unsigned_integral T>
            T Uint(const char *key) const
            {
                const json *v = Find(key);
                if (!v || !v->is_number_unsigned() || v->get<std::uint64_t>() > std::numeric_limits<T>::max())
                {
                    ok_ = false;
                    return 0;
                }
                return static_cast<T>(v->get<std::uint64_t>());
            }

            std::int64_t Int64(const char *key) const
            {
                const json *v = Find(key);
                if (!v || !v->is_number_integer() ||
                    (v->is_number_unsigned() &&
                     v->get<std::uint64_t>() > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())))
                {
                    ok_ = false;
                    return 0;
                }
                return v->get<std::int64_t>();
            }

            std::string_view String(const char *key) const
            {
                const json *v = Find(key);
                if (!v || !v->is_string())
                {
                    ok_ = false;
                    return {};
                }
                return v->get_ref<const std::string &>();
            }

            void Hex(const char *key, std::span<std::byte> out) const
            {
                if (!FromHex(String(key), out))
                    ok_ = false;
            }

            // Base64 of exactly out.size() bytes.
            void Base64(const char *key, std::span<std::byte> out) const
            {
                const auto bytes = FromBase64(String(key));
                if (!bytes || bytes->size() != out.size())
                {
                    ok_ = false;
                    return;
                }
                std::copy(bytes->begin(), bytes->end(), out.begin());
            }

            // Base64 of 1 … max bytes.
            std::vector<std::byte> Base64Var(const char *key, std::size_t max) const
            {
                auto bytes = FromBase64(String(key));
                if (!bytes || bytes->empty() || bytes->size() > max)
                {
                    ok_ = false;
                    return {};
                }
                return std::move(*bytes);
            }

            Fields Object(const char *key) const { return Fields(Find(key), ok_); }

        private:
            const json *o_;
            bool &ok_;
        };

        // ── JSON form of the records ─────────────────────────────────────────────────

        inline json SignatureJson(const CardSignature &s) { return {{"number", s.number}, {"sig", ToBase64(s.bytes)}}; }

        inline CardSignature SignatureFromJson(const Fields &f)
        {
            CardSignature s;
            s.number = f.Uint<std::uint32_t>("number");
            s.bytes = f.Base64Var("sig", kMaxCardSignature);
            return s;
        }

        inline json GenesisJson(const TapeGenesis &g)
        {
            json wraps = json::array();
            for (const KeyWrap &w : g.keys.wraps)
                wraps.push_back({{"suite", w.suite},
                                 {"recipient", ToHex(w.recipient)},
                                 {"C", ToBase64(w.C)},
                                 {"E", ToBase64(w.E)},
                                 {"W", ToBase64(w.sealed)}});
            json out = {
                {"scheme", kSchemeId},
                {"volume_uuid", UuidToString(g.uuid)},
                {"issuer", {{"scheme", static_cast<unsigned>(g.issuer.scheme)}, {"key", ToBase64(g.issuer.key)}}},
                {"key_list_sha256", ToHex(g.key_list_hash)},
                {"tape_pub", {{"mlkem1024", ToBase64(g.keys.tape_pub.mlkem)}, {"p384", ToBase64(g.keys.tape_pub.p384)}}},
                {"wraps", std::move(wraps)},
                {"signature", SignatureJson(g.signature)},
            };
            if (g.certificate) // absent for a writer card that clients trust directly
                out["issuer_cert"] = {{"master", {{"scheme", static_cast<unsigned>(g.certificate->master.scheme)},
                                                  {"key", ToBase64(g.certificate->master.key)}}},
                                      {"signature", SignatureJson(g.certificate->signature)}};
            return out;
        }

        inline TapeGenesis GenesisFromFields(const Fields &f, bool &ok)
        {
            TapeGenesis g;
            if (f.String("scheme") != kSchemeId)
                ok = false; // a scheme this build does not know how to read
            if (const auto uuid = UuidFromString(f.String("volume_uuid")))
                g.uuid = *uuid;
            else
                ok = false;

            const Fields issuer = f.Object("issuer");
            g.issuer.scheme = static_cast<CardSignatureScheme>(issuer.Uint<std::uint8_t>("scheme"));
            g.issuer.key = issuer.Base64Var("key", kMaxIssuerKey);

            f.Hex("key_list_sha256", g.key_list_hash);
            const Fields tape_pub = f.Object("tape_pub");
            tape_pub.Base64("mlkem1024", g.keys.tape_pub.mlkem);
            tape_pub.Base64("p384", g.keys.tape_pub.p384);

            const json *wraps = f.Find("wraps");
            if (!wraps || !wraps->is_array() || wraps->empty() || wraps->size() > kMaxWraps)
                ok = false;
            else
                for (const json &item : *wraps)
                {
                    const Fields wf(&item, ok);
                    // The sizes of C, E and W depend on the wrap's suite, which this
                    // build may not know: form is checked here, meaning at unwrap.
                    KeyWrap w;
                    w.suite = wf.String("suite");
                    if (!ValidSuiteName(w.suite))
                        ok = false;
                    wf.Hex("recipient", w.recipient);
                    w.C = wf.Base64Var("C", kMaxWrapPart);
                    w.E = wf.Base64Var("E", kMaxWrapPart);
                    w.sealed = wf.Base64Var("W", kMaxWrapPart);
                    g.keys.wraps.push_back(std::move(w));
                }

            g.signature = SignatureFromJson(f.Object("signature"));
            if (f.Has("issuer_cert"))
            {
                const Fields cert = f.Object("issuer_cert");
                const Fields master = cert.Object("master");
                IssuerCertificate c;
                c.master.scheme = static_cast<CardSignatureScheme>(master.Uint<std::uint8_t>("scheme"));
                c.master.key = master.Base64Var("key", kMaxIssuerKey);
                c.signature = SignatureFromJson(cert.Object("signature"));
                g.certificate = std::move(c);
            }
            return g;
        }

    } // namespace detail
} // namespace tapir::security

#endif // TAPIR_JSON_CODEC_HPP
