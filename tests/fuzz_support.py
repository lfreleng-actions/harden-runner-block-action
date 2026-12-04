# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
#
# Plumbing shared by the tests/fuzz_*.py harnesses: the sys.path setup,
# input decoding, the oracle failure helper and the seed directory the
# harness contract asks for. The harnesses import the fuzzing engine
# themselves; this module never does.

from __future__ import annotations

import os
import sys

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
SRC_DIR = os.path.join(TESTS_DIR, "..", "src")


def add_src_to_path() -> None:
    """Make the resolver modules in src/ importable as top-level names."""
    if SRC_DIR not in sys.path:
        sys.path.insert(0, SRC_DIR)


def decode(data: bytes) -> str:
    """Turn fuzz bytes into text, keeping invalid bytes as lone surrogates.

    This is how CPython decodes a command-line argument on Linux, which
    is how the `config` value reaches the resolver.
    """
    return data.decode("utf-8", errors="surrogateescape")


def require(condition: bool, message: str) -> None:
    """Fail the oracle; unlike `assert`, this survives `python -O`."""
    if not condition:
        raise AssertionError(message)


def fuzz_argv(argv: list[str], seeds: list[bytes], seed_dir: str) -> list[str]:
    """Return the engine arguments, with the seed directory appended.

    Contract item 3: unless an argument names an existing file, the
    seeds go in a directory after any directories the caller gave.
    """
    if any(not arg.startswith("-") and os.path.isfile(arg) for arg in argv[1:]):
        return list(argv)
    for index, seed in enumerate(seeds):
        with open(os.path.join(seed_dir, f"seed-{index:03d}"), "wb") as fh:
            fh.write(seed)
    return [*argv, seed_dir]
