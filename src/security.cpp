// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

#include "security.hpp"
#include "raii.hpp"

#include <stdexcept>

namespace tapir::security
{
    UuidV4::UuidV4(std::string_view input)
    {
        if (input.size() != 36 || input[8] != '-' || input[13] != '-' || input[18] != '-' || input[23] != '-')
            throw std::invalid_argument("invalid uuid format");
        auto nib = [](char c) -> uint8_t
        {
            if (c >= '0' && c <= '9')
                return c - '0';
            if (c >= 'a' && c <= 'f')
                return c - 'a' + 10;
            if (c >= 'A' && c <= 'F')
                return c - 'A' + 10;
            throw std::invalid_argument("invalid hex char in uuid");
        };
        auto byte_at = [&](int i) -> std::byte
        {
            return std::byte((nib(input[i]) << 4) | nib(input[i + 1]));
        };

        // positions of each hex pair, skipping dashes at 8,13,18,23
        bytes = std::array<std::byte, 16>{{
            byte_at(0),
            byte_at(2),
            byte_at(4),
            byte_at(6), // 8 hex chars
            byte_at(9),
            byte_at(11), // 4 hex chars
            byte_at(14),
            byte_at(16), // 4 hex chars
            byte_at(19),
            byte_at(21), // 4 hex chars
            byte_at(24),
            byte_at(26),
            byte_at(28), // 12 hex chars
            byte_at(30),
            byte_at(32),
            byte_at(34),
        }};
    }

    UuidV4::UuidV4(std::array<std::byte, 16> input) : bytes(input)
    {
        bytes[6] = std::byte((std::to_integer<uint8_t>(bytes[6]) & 0x0F) | 0x40); // version 4
        bytes[8] = std::byte((std::to_integer<uint8_t>(bytes[8]) & 0x3F) | 0x80); // variant 1
    }

    UuidV4::operator std::string() const
    {
        char s[37];
        std::snprintf(s, sizeof s,
                      "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
                      std::to_integer<unsigned>(bytes[0]), std::to_integer<unsigned>(bytes[1]),
                      std::to_integer<unsigned>(bytes[2]), std::to_integer<unsigned>(bytes[3]),
                      std::to_integer<unsigned>(bytes[4]), std::to_integer<unsigned>(bytes[5]),
                      std::to_integer<unsigned>(bytes[6]), std::to_integer<unsigned>(bytes[7]),
                      std::to_integer<unsigned>(bytes[8]), std::to_integer<unsigned>(bytes[9]),
                      std::to_integer<unsigned>(bytes[10]), std::to_integer<unsigned>(bytes[11]),
                      std::to_integer<unsigned>(bytes[12]), std::to_integer<unsigned>(bytes[13]),
                      std::to_integer<unsigned>(bytes[14]), std::to_integer<unsigned>(bytes[15]));
        return std::string(s);
    }

    Sha256::Sha256() : ctx_(EVP_MD_CTX_new())
    {
        EVP_DigestInit_ex(ctx_.get(), EVP_sha256(), nullptr);
    }

    void Sha256::update(const void *p, std::size_t n)
    {
        EVP_DigestUpdate(ctx_.get(), p, n);
    }

    std::string Sha256::hex() const
    {
        std::unique_ptr<EVP_MD_CTX, EvpCtxDeleter> dup(EVP_MD_CTX_new()); // copy so the live context stays usable
        EVP_MD_CTX_copy_ex(dup.get(), ctx_.get());
        unsigned char md[EVP_MAX_MD_SIZE];
        unsigned int len = 0;
        EVP_DigestFinal_ex(dup.get(), md, &len);
        std::string out;
        out.reserve(static_cast<std::size_t>(len) * 2);
        for (unsigned int i = 0; i < len; ++i)
        {
            out += hex_digit(md[i] >> 4);
            out += hex_digit(md[i] & 0x0F);
        }
        return out;
    }

    std::array<std::byte, 32> Sha256::Oneshot(const void *data, std::size_t n)
    {
        std::array<std::byte, 32> output;
        std::unique_ptr<EVP_MD_CTX, EvpCtxDeleter> ctx(EVP_MD_CTX_new());
        EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr);
        EVP_DigestUpdate(ctx.get(), data, n);
        unsigned int len = 0;
        if (EVP_DigestFinal_ex(ctx.get(), reinterpret_cast<unsigned char *>(output.data()), &len) != 1)
            throw std::runtime_error("EVP_DigestFinal_ex exited with error");
        return output;
    }

} // namespace tapir::security
