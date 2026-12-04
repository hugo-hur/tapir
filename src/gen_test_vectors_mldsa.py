#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
# Copyright (C) 2026 Hugo Hurskainen
"""Writes src/test_vectors_mldsa.hpp: an ML-DSA-87 key and signatures for test_lms.cpp.

  python3 src/gen_test_vectors_mldsa.py > src/test_vectors_mldsa.hpp

A master card may sign with ML-DSA-87; tapir only checks. The values are made
with the openssl command (3.5 or newer) from a fixed seed, with deterministic
signing, so the script prints the same file each time. tapir checks them with
the same library, so they test tapir's use of it (key import, pure mode, the
empty context), not OpenSSL's ML-DSA itself.
"""
import os
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gen_test_vectors_lms import literal  # noqa: E402

SEED = bytes(range(0xa0, 0xc0))  # the 32-byte seed xi of FIPS 204
MESSAGES = [b"abc", b"tapir/v2/issuer-cert test"]  # openssl will not sign an empty file


def run(*args, data=None):
    return subprocess.run(args, input=data, check=True, capture_output=True).stdout


def main():
    tmp = tempfile.mkdtemp()
    key = os.path.join(tmp, "key.pem")
    run("openssl", "genpkey", "-algorithm", "ML-DSA-87", "-pkeyopt", "hexseed:" + SEED.hex(), "-out", key)
    der = run("openssl", "pkey", "-in", key, "-pubout", "-outform", "DER")
    pub = der[-2592:]
    out = [
        "// SPDX-License-Identifier: LGPL-2.1-or-later",
        "// Copyright (C) 2026 Hugo Hurskainen",
        "",
        "// test_vectors_mldsa.hpp — an ML-DSA-87 key and signatures for test_lms.cpp.",
        "// WRITTEN BY src/gen_test_vectors_mldsa.py; do not edit.",
        "",
        "#ifndef TAPIR_TEST_VECTORS_MLDSA_HPP",
        "#define TAPIR_TEST_VECTORS_MLDSA_HPP",
        "",
        "#include <string_view>",
        "",
        "namespace mldsa_vectors",
        "{",
        "    inline constexpr std::string_view kPublicKey =",
        literal(pub, "        ") + ";",
        "",
        "    struct Signature",
        "    {",
        "        std::string_view message;   // hex",
        "        std::string_view signature; // hex",
        "    };",
        "",
        "    inline constexpr Signature kSignatures[] = {",
    ]
    for msg in MESSAGES:
        path = os.path.join(tmp, "msg")
        with open(path, "wb") as f:
            f.write(msg)
        sig = run("openssl", "pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", path,
                  "-pkeyopt", "deterministic:1")
        assert len(sig) == 4627
        out += ["        {", literal(msg, "            ") + ",", literal(sig, "            ") + ",", "        },"]
    out += ["    };", "} // namespace mldsa_vectors", "", "#endif // TAPIR_TEST_VECTORS_MLDSA_HPP"]
    print("\n".join(out))


if __name__ == "__main__":
    main()
