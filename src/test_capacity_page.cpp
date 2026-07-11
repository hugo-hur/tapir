// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Hugo Hurskainen

// test_capacity_page.cpp — device-free unit test for parse_capacity_page(), the pure
// parser of the SCSI Tape Capacity log page (0x31) used by Tape::capacity()/statfs.
// Feeds it synthetic log pages (no drive needed) and checks the max/remaining values
// and the failure modes (short buffer, wrong page code, missing parameter).
// Run via: make check

#include "tape.hpp"

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <vector>

using namespace tapir;

static int g_pass = 0, g_fail = 0;

#define CHECK(expr)                                                              \
    do {                                                                         \
        if (expr) { ++g_pass; }                                                  \
        else { ++g_fail;                                                         \
               std::fprintf(stderr, "FAIL: %s  (%s:%d)\n",                      \
                            #expr, __FILE__, __LINE__); }                        \
    } while (0)

// Append one 4-byte-value log parameter (code, control=0, len=4, value BE).
static void add_param(std::vector<unsigned char> &p, uint16_t code, uint32_t val)
{
    p.push_back(code >> 8);
    p.push_back(code & 0xff);
    p.push_back(0x00); // control byte
    p.push_back(0x04); // parameter length
    p.push_back(val >> 24);
    p.push_back((val >> 16) & 0xff);
    p.push_back((val >> 8) & 0xff);
    p.push_back(val & 0xff);
}

// Build a full page 0x31 with a 4-byte header + the given parameters.
static std::vector<unsigned char> make_page(const std::vector<unsigned char> &params)
{
    std::vector<unsigned char> page;
    page.push_back(0x31);              // page code
    page.push_back(0x00);              // subpage
    page.push_back(params.size() >> 8);
    page.push_back(params.size() & 0xff);
    page.insert(page.end(), params.begin(), params.end());
    return page;
}

static const std::byte *bytes(const std::vector<unsigned char> &v)
{
    return reinterpret_cast<const std::byte *>(v.data());
}

static void test_valid_page()
{
    std::puts("-- parse_capacity_page: extracts max (0x0003) and remaining (0x0001)");
    std::vector<unsigned char> params;
    add_param(params, 0x0001, 500000);  // remaining MiB
    add_param(params, 0x0003, 1500000); // max MiB (LTO-5 ~1.5 TB)
    const auto page = make_page(params);

    uint64_t max_mib = 0, rem_mib = 0;
    CHECK(parse_capacity_page(bytes(page), page.size(), max_mib, rem_mib));
    CHECK(max_mib == 1500000);
    CHECK(rem_mib == 500000);
}

static void test_param_order_independent()
{
    std::puts("-- parse_capacity_page: parameter order does not matter");
    std::vector<unsigned char> params; // max before remaining, plus an ignored one
    add_param(params, 0x0003, 800000);
    add_param(params, 0x0002, 12345); // alternate-partition remaining: ignored
    add_param(params, 0x0001, 250000);
    const auto page = make_page(params);

    uint64_t max_mib = 0, rem_mib = 0;
    CHECK(parse_capacity_page(bytes(page), page.size(), max_mib, rem_mib));
    CHECK(max_mib == 800000);
    CHECK(rem_mib == 250000);
}

static void test_short_buffer()
{
    std::puts("-- parse_capacity_page: rejects a too-short buffer");
    const unsigned char tiny[2] = {0x31, 0x00};
    uint64_t a = 0, b = 0;
    CHECK(!parse_capacity_page(reinterpret_cast<const std::byte *>(tiny), sizeof(tiny), a, b));
}

static void test_wrong_page_code()
{
    std::puts("-- parse_capacity_page: rejects a non-0x31 page");
    std::vector<unsigned char> params;
    add_param(params, 0x0001, 1);
    add_param(params, 0x0003, 2);
    auto page = make_page(params);
    page[0] = 0x0C; // Sequential-Access Device page, not Tape Capacity
    uint64_t a = 0, b = 0;
    CHECK(!parse_capacity_page(bytes(page), page.size(), a, b));
}

static void test_missing_parameter()
{
    std::puts("-- parse_capacity_page: fails when max (0x0003) is absent");
    std::vector<unsigned char> params;
    add_param(params, 0x0001, 500000); // only remaining, no max
    const auto page = make_page(params);
    uint64_t a = 0, b = 0;
    CHECK(!parse_capacity_page(bytes(page), page.size(), a, b));
}

int main()
{
    std::puts("=== test_capacity_page: SCSI Tape Capacity log page (0x31) parser ===");
    test_valid_page();
    test_param_order_independent();
    test_short_buffer();
    test_wrong_page_code();
    test_missing_parameter();
    std::printf("=== %d passed, %d failed ===\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
