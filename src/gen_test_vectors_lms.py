#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
# Copyright (C) 2026 Hugo Hurskainen
"""Writes src/test_vectors_lms.hpp: LMS public keys and signatures for test_lms.cpp.

  python3 src/gen_test_vectors_lms.py > src/test_vectors_lms.hpp     (a few minutes)

tapir only verifies LMS signatures; the issuer card makes them. So the test
needs signatures from somewhere else. This script holds a plain LMS signer,
written from the pseudocode of RFC 8554 and nothing else, and prints its
output for fixed inputs. Run again it prints the same file.

Private keys follow Appendix A of the RFC, and the randomizer C comes from the
seed with index 0xFFFD. That is what the Java Card library of the issuer card
does (github.com/hugo-hur/JavacardPQC), so for the same seed, number and
message both give the same bytes. Checked on 2026-12-03 against that
library's own test values: 3 keys and 71 signatures, all equal.
"""
import hashlib
import sys


def H(*parts):
    return hashlib.sha256(b"".join(parts)).digest()


def u32(x):
    return x.to_bytes(4, "big")


def u16(x):
    return x.to_bytes(2, "big")


def u8(x):
    return bytes([x])


# typecode: (w, p, ls) and typecode: height, sections 4.1 and 5.1
OTS = {1: (1, 265, 7), 2: (2, 133, 6), 3: (4, 67, 4), 4: (8, 34, 0)}
LMS = {5: 5, 6: 10, 7: 15, 8: 20, 9: 25}
D_PBLC, D_MESG, D_LEAF, D_INTR = 0x8080, 0x8181, 0x8282, 0x8383


def coef(s, i, w):
    return (s[i * w // 8] >> (8 - (w * (i % (8 // w)) + w))) & ((1 << w) - 1)


def cksm(q, w, ls):
    return (sum((1 << w) - 1 - coef(q, i, w) for i in range(32 * 8 // w)) << ls) & 0xFFFF


def x(seed, ident, q, i):
    return H(ident, u32(q), u16(i), u8(0xFF), seed)


def ots_public(seed, ident, q, otstype):
    w, p, _ = OTS[otstype]
    ys = []
    for i in range(p):
        t = x(seed, ident, q, i)
        for j in range((1 << w) - 1):
            t = H(ident, u32(q), u16(i), u8(j), t)
        ys.append(t)
    return H(ident, u32(q), u16(D_PBLC), *ys)


def tree(seed, ident, lmstype, otstype):
    h = LMS[lmstype]
    t = {}
    for q in range(1 << h):
        t[(1 << h) + q] = H(ident, u32((1 << h) + q), u16(D_LEAF), ots_public(seed, ident, q, otstype))
    for r in range((1 << h) - 1, 0, -1):
        t[r] = H(ident, u32(r), u16(D_INTR), t[2 * r], t[2 * r + 1])
    return t


def sign(t, seed, ident, lmstype, otstype, q, msg):
    w, p, ls = OTS[otstype]
    h = LMS[lmstype]
    c = x(seed, ident, q, 0xFFFD)
    digest = H(ident, u32(q), u16(D_MESG), c, msg)
    full = digest + u16(cksm(digest, w, ls))
    ys = []
    for i in range(p):
        v = x(seed, ident, q, i)
        for j in range(coef(full, i, w)):
            v = H(ident, u32(q), u16(i), u8(j), v)
        ys.append(v)
    r = (1 << h) + q
    path = []
    for _ in range(h):
        path.append(t[r ^ 1])
        r >>= 1
    return u32(q) + u32(otstype) + c + b"".join(ys) + u32(lmstype) + b"".join(path)


SEED_A = bytes(range(0x00, 0x20))
ID_A = bytes(range(0x40, 0x50))
SEED_B = bytes(range(0x20, 0x40))
ID_B = bytes(range(0x50, 0x60))
# RFC 8554 Appendix F, Test Case 2: SEED and I of the top-level tree. Its public
# key ends in the root the RFC prints, 32a58885...f1ad5a8e.
SEED_RFC = bytes.fromhex("558b8966c48ae9cb898b423c83443aae014a72f1b1ab5cc85cf1d892903b5439")
ID_RFC = bytes.fromhex("d08fabd4a2091ff0a8cb4ed834e74534")
RFC_ROOT = "32a58885cd9ba0431235466bff9651c6c92124404d45fa53cf161c28f1ad5a8e"

ABC = b"abc"
ZEROS = bytes(200)

# (name, LMS type, LM-OTS type, seed, identifier, [(q, message), ...])
KEYS = [
    ("h5_w1", 5, 1, SEED_A, ID_A, [(5, ABC)]),
    ("h5_w2", 5, 2, SEED_A, ID_A, [(5, ABC)]),
    ("h5_w4", 5, 3, SEED_A, ID_A, [(0, b""), (31, ZEROS)]),
    ("h5_w8", 5, 4, SEED_A, ID_A, [(0, b""), (5, ABC), (31, ZEROS)]),
    ("h5_w8_other_key", 5, 4, SEED_B, ID_B, [(5, ABC)]),
    ("h10_w4_rfc_key", 6, 3, SEED_RFC, ID_RFC, [(0, b""), (1023, ZEROS)]),
    ("h10_w8", 6, 4, SEED_A, ID_A, [(5, ABC)]),
    ("h15_w4", 7, 3, SEED_A, ID_A, [(32767, ZEROS)]),
]


def literal(data, indent):
    if not data:
        return indent + '""'
    text = data.hex()
    return "\n".join(indent + '"' + text[i:i + 96] + '"' for i in range(0, len(text), 96))


def main():
    out = []
    out.append("// SPDX-License-Identifier: LGPL-2.1-or-later")
    out.append("// Copyright (C) 2026 Hugo Hurskainen")
    out.append("")
    out.append("// test_vectors_lms.hpp — LMS public keys and signatures for test_lms.cpp.")
    out.append("// WRITTEN BY src/gen_test_vectors_lms.py; do not edit. That script says where")
    out.append("// the values come from. The key named h10_w4_rfc_key is the top-level key of")
    out.append("// RFC 8554 Appendix F, Test Case 2.")
    out.append("")
    out.append("#ifndef TAPIR_TEST_VECTORS_LMS_HPP")
    out.append("#define TAPIR_TEST_VECTORS_LMS_HPP")
    out.append("")
    out.append("#include <cstdint>")
    out.append("#include <string_view>")
    out.append("")
    out.append("namespace lms_vectors")
    out.append("{")
    out.append("    struct Signature")
    out.append("    {")
    out.append("        std::string_view key_name;")
    out.append("        std::string_view public_key; // hex, 56 bytes")
    out.append("        std::uint32_t number;        // q")
    out.append("        std::string_view message;    // hex")
    out.append("        std::string_view signature;  // hex")
    out.append("    };")
    out.append("")
    out.append("    inline constexpr Signature kSignatures[] = {")
    for name, lmstype, otstype, seed, ident, cases in KEYS:
        t = tree(seed, ident, lmstype, otstype)
        pub = u32(lmstype) + u32(otstype) + ident + t[1]
        if name == "h10_w4_rfc_key":
            assert pub[24:].hex() == RFC_ROOT, "the RFC's public key is not reproduced"
        for q, msg in cases:
            sig = sign(t, seed, ident, lmstype, otstype, q, msg)
            out.append("        {")
            out.append('            "%s",' % name)
            out.append(literal(pub, "            ") + ",")
            out.append("            %d," % q)
            out.append(literal(msg, "            ") + ",")
            out.append(literal(sig, "            ") + ",")
            out.append("        },")
        print("done:", name, file=sys.stderr, flush=True)
    out.append("    };")
    out.append("} // namespace lms_vectors")
    out.append("")
    out.append("#endif // TAPIR_TEST_VECTORS_LMS_HPP")
    print("\n".join(out))


if __name__ == "__main__":
    main()
