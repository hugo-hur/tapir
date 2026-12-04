#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
# Copyright (C) 2026 Hugo Hurskainen
"""Writes src/test_vectors_hss.hpp: HSS public keys and signatures for test_lms.cpp.

  python3 src/gen_test_vectors_hss.py rfc8554.txt > src/test_vectors_hss.hpp

HSS (RFC 8554 section 6) puts LMS trees in levels; a master card may sign
with it. tapir only checks it, so the test needs signatures from elsewhere:

  * RFC 8554 Appendix F, Test Case 1: two levels, read from the RFC's own
    text (https://www.rfc-editor.org/rfc/rfc8554.txt, given as the argument).
    It comes from outside this project and checks the verifier independently.
  * Keys of one and two levels made with the plain LMS signer of
    gen_test_vectors_lms.py, for the shapes Test Case 1 does not cover.

Run again with the same RFC text it prints the same file.
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gen_test_vectors_lms import ID_A, ID_B, SEED_A, SEED_B, literal, sign, tree, u32  # noqa: E402


def rfc_section(lines, start, end):
    """The hex values between two headings of Appendix F, concatenated."""
    i = next(k for k, line in enumerate(lines) if line.strip() == start)
    j = next(k for k, line in enumerate(lines) if line.strip() == end and k > i)
    out = []
    for line in lines[i + 1:j]:
        if line.startswith("McGrew") or line.startswith("RFC 8554") or "----" in line:
            continue  # page footers and headers, rules
        line = re.sub(r"\|.*\|", "", line).split("#")[0]  # the ASCII column and comments
        out += [t for t in line.split() if re.fullmatch(r"([0-9a-f]{2})+", t)]
    return bytes.fromhex("".join(out))


def lms_key(seed, ident, lmstype, otstype):
    t = tree(seed, ident, lmstype, otstype)
    return t, u32(lmstype) + u32(otstype) + ident + t[1]


def main():
    lines = open(sys.argv[1], encoding="ascii").read().split("\n")
    rfc_pub = rfc_section(lines, "Test Case 1 Public Key", "Test Case 1 Message")
    rfc_msg = rfc_section(lines, "Test Case 1 Message", "Test Case 1 Signature")
    rfc_sig = rfc_section(lines, "Test Case 1 Signature", "Test Case 2 Private Key")
    assert len(rfc_pub) == 60 and rfc_msg.endswith(b"people.\n") and len(rfc_sig) == 2644
    # The leaf position: top q, then bottom q, both trees of height 5.
    top_q = int.from_bytes(rfc_sig[4:8], "big")
    bottom_at = 4 + 1292 + 56
    bottom_q = int.from_bytes(rfc_sig[bottom_at:bottom_at + 4], "big")
    cases = [("rfc8554_test_case_1", rfc_pub, top_q * 32 + bottom_q, rfc_msg, rfc_sig)]

    # One level: an LMS key and signature with the HSS prefixes.
    t, pub = lms_key(SEED_A, ID_A, 5, 3)
    msg = b"tapir/v2/issuer-cert test"
    cases.append(("one_level_h5_w4", u32(1) + pub, 7, msg, u32(0) + sign(t, SEED_A, ID_A, 5, 3, 7, msg)))

    # Two levels: the top tree (W8) signs the bottom tree's key (W4) as its third
    # signature; the bottom signs the message as its 20th.
    t_top, pub_top = lms_key(SEED_A, ID_A, 5, 4)
    t_bot, pub_bot = lms_key(SEED_B, ID_B, 5, 3)
    sig = u32(1) + sign(t_top, SEED_A, ID_A, 5, 4, 2, pub_bot) + pub_bot + sign(t_bot, SEED_B, ID_B, 5, 3, 19, msg)
    cases.append(("two_levels_h5", u32(2) + pub_top, 2 * 32 + 19, msg, sig))

    out = [
        "// SPDX-License-Identifier: LGPL-2.1-or-later",
        "// Copyright (C) 2026 Hugo Hurskainen",
        "",
        "// test_vectors_hss.hpp — HSS public keys and signatures for test_lms.cpp.",
        "// WRITTEN BY src/gen_test_vectors_hss.py; do not edit. rfc8554_test_case_1 is",
        "// RFC 8554 Appendix F, Test Case 1, as printed in the RFC.",
        "",
        "#ifndef TAPIR_TEST_VECTORS_HSS_HPP",
        "#define TAPIR_TEST_VECTORS_HSS_HPP",
        "",
        "#include <cstdint>",
        "#include <string_view>",
        "",
        "namespace hss_vectors",
        "{",
        "    struct Signature",
        "    {",
        "        std::string_view name;",
        "        std::string_view public_key; // hex",
        "        std::uint32_t number;        // the leaf position across the levels",
        "        std::string_view message;    // hex",
        "        std::string_view signature;  // hex",
        "    };",
        "",
        "    inline constexpr Signature kSignatures[] = {",
    ]
    for name, pub, number, msg, sig in cases:
        out += ["        {", '            "%s",' % name, literal(pub, "            ") + ",",
                "            %d," % number, literal(msg, "            ") + ",", literal(sig, "            ") + ",",
                "        },"]
    out += ["    };", "} // namespace hss_vectors", "", "#endif // TAPIR_TEST_VECTORS_HSS_HPP"]
    print("\n".join(out))


if __name__ == "__main__":
    main()
