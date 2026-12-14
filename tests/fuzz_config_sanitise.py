# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
#
# Fuzz harness for the token sanitiser, src/resolve_config_sanitise.py,
# following version 1 of the organisation's harness contract:
#
#   python tests/fuzz_config_sanitise.py [libFuzzer options] [dir ...]
#   python tests/fuzz_config_sanitise.py [libFuzzer options] file ...
#
# Contract under test, from sanitise(): "Validate every token in the file
# against the mode's grammar. A single non-conforming token is a hard
# error rather than being silently dropped, so untrusted remote content
# cannot smuggle unexpected values into a downstream tool." The README
# ("Allow-list file format") gives the endpoint grammar: a bare host of
# [A-Za-z0-9] then [A-Za-z0-9.-]*, or `*.<host>`, with an optional
# `:<port>` of 1-5 digits in the range 1-65535; comments run from a '#'
# at line start or after whitespace to end of line. The vulns grammar
# is CVE, GHSA, PYSEC, OSV and PVE identifiers. ResolveError is the only
# exception allowed out.
#
# Each input is checked twice, in both modes. As raw file content, every
# token sanitise() returns must conform, appear in the input in order,
# and come back unchanged when re-sanitised in another layout (the
# invariant tests/test_allow_list_format_equivalence.py pins). Read as a
# planted file, built from known-good tokens, known-bad tokens and
# comments in varied layouts, it must yield exactly the good tokens in
# order, or be refused when a bad token is present or none is left.

from __future__ import annotations

import os
import sys
import tempfile
from collections.abc import Callable
from typing import TypeAlias

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import fuzz_support  # noqa: E402
from fuzz_support import decode, require  # noqa: E402

fuzz_support.add_src_to_path()

from resolve_config_grammar import ResolveError  # noqa: E402
from resolve_config_sanitise import sanitise  # noqa: E402

MODES = ("endpoints", "vulns")

_DIGITS = frozenset("0123456789")
_LOWER_ALNUM = frozenset("abcdefghijklmnopqrstuvwxyz0123456789")
_ALNUM = _LOWER_ALNUM | frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZ")
_HOST_CHARS = _ALNUM | {".", "-"}

Outcome: TypeAlias = list[str] | ResolveError
Sanitiser: TypeAlias = Callable[[str, str], list[str]]


def run(raw: str, mode: str) -> Outcome:
    """Sanitise `raw` as the resolver does, keeping a refusal as a value."""
    try:
        return sanitise(raw, mode)
    except ResolveError as exc:
        return exc


def _digits(text: str, least: int, most: int) -> bool:
    return least <= len(text) <= most and all(c in _DIGITS for c in text)


def endpoint_conforms(token: str) -> bool:
    """Tell whether `token` is host[:port] or *.host[:port] (README)."""
    host, sep, port = token.rpartition(":")
    if not sep:
        host, port = token, ""
    elif not (_digits(port, 1, 5) and 1 <= int(port) <= 65535):
        return False
    if host.startswith("*."):
        host = host[2:]
    return host != "" and host[0] in _ALNUM and all(c in _HOST_CHARS for c in host)


def vuln_conforms(token: str) -> bool:
    """Tell whether `token` is a CVE, GHSA, PYSEC, OSV or PVE identifier."""
    parts = token.split("-")
    kind, rest = parts[0], parts[1:]
    if kind == "CVE":
        return len(rest) == 2 and _digits(rest[0], 4, 4) and _digits(rest[1], 4, 10**9)
    if kind == "GHSA":
        return len(rest) == 3 and all(
            len(p) == 4 and all(c in _LOWER_ALNUM for c in p) for p in rest
        )
    if kind in ("PYSEC", "OSV"):
        return len(rest) == 2 and _digits(rest[0], 4, 4) and _digits(rest[1], 1, 10**9)
    if kind == "PVE":
        return len(rest) in (1, 2) and all(_digits(p, 1, 10**9) for p in rest)
    return False


def conforms(token: str, mode: str) -> bool:
    return endpoint_conforms(token) if mode == "endpoints" else vuln_conforms(token)


def check_raw(
    raw: str, mode: str, outcome: Outcome, again: Sanitiser = sanitise
) -> None:
    """Hold the outcome of sanitise(raw, mode) to its documented contract.

    `again` re-sanitises the result in other layouts; only the negative
    controls pass anything but sanitise itself.
    """
    if isinstance(outcome, ResolveError):
        return
    require(type(outcome) is list and len(outcome) > 0, f"empty result {outcome!r}")
    require(len(outcome) <= len(raw.split()), f"more tokens than words: {outcome!r}")
    position = 0
    for token in outcome:
        require(type(token) is str and conforms(token, mode), f"{mode} {token!r}")
        found = raw.find(token, position)
        require(found >= 0, f"token {token!r} is not in the input, in order")
        position = found + len(token)
    for layout in (" ".join(outcome), "\n".join(outcome), "\r\n".join(outcome)):
        require(again(layout, mode) == outcome, f"layout changed {outcome!r}")


ENDPOINT_GOOD = (
    "github.com",
    "github.com:443",
    "*.githubusercontent.com:443",
    "gerrit.o-ran-sc.org:29418",
    "a:1",
    "a.b:65535",
    "x-y.z:00080",
    "9",
    "A.-:22",
)
ENDPOINT_BAD = (
    "*",
    "*:443",
    "*.",
    "*a.com",
    "*.*.a.com",
    "-a.com",
    ".a.com",
    "a.com:",
    ":443",
    "a.com:0",
    "a.com:00000",
    "a.com:65536",
    "a.com:99999",
    "a.com:123456",
    "a.com:-1",
    "a.com:4a3",
    "a_b.com",
    "a/b",
    "a@b",
    "https://a.com",
    "a.com;id",
    "'a.com'",
    "a.com#x",
    "\u00e4.com",
    "a.com\udcff",
)
VULN_GOOD = (
    "CVE-2024-12345",
    "CVE-1999-0001",
    "GHSA-abcd-1234-wxyz",
    "PYSEC-2021-1",
    "OSV-2020-111",
    "PVE-2021-44715",
    "PVE-1",
)
VULN_BAD = (
    "cve-2024-1234",
    "CVE-2024-123",
    "CVE-24-1234",
    "CVE-2024-1234-1",
    "GHSA-ABCD-1234-wxyz",
    "GHSA-abc-1234-wxyz",
    "PYSEC-21-1",
    "OSV-2020-",
    "PVE-",
    "PVE-1-2-3",
    "CVE-\u0662\u0660\u0662\u0664-1234",
    "github.com:443",
)
POOLS = {"endpoints": (ENDPOINT_GOOD, ENDPOINT_BAD), "vulns": (VULN_GOOD, VULN_BAD)}
SEPARATORS = (" ", "\n", "\r\n", "\t", " \n\n", "\f", "\v", "\r")


def planted(data: bytes) -> tuple[str, str, list[str] | None]:
    """Build a file from fuzz bytes, with the tokens it must sanitise to.

    The first byte picks the mode and whether a BOM leads; each later
    byte pair adds a good token, a bad token or a comment holding any
    pooled token. An expected result of None means sanitise() must
    refuse the file.
    """
    head = data[0] if data else 0
    mode = MODES[head & 1]
    good, bad = POOLS[mode]
    commented = good + bad
    pieces = ["\ufeff"] if head & 2 else []
    expected: list[str] = []
    refuse = False
    for i in range(1, len(data) - 1, 2):
        kind, pick = data[i], data[i + 1]
        separator = SEPARATORS[(kind >> 2) % len(SEPARATORS)]
        if kind % 4 < 2:
            token = good[pick % len(good)]
            expected.append(token)
            pieces += [token, separator]
        elif kind % 4 == 2:
            refuse = True
            pieces += [bad[pick % len(bad)], separator]
        elif pick & 0x80:
            pieces += ["\n#", commented[pick % len(commented)], "\n"]
        else:
            pieces += [" \t# ", commented[pick % len(commented)], " x\n"]
    if refuse or not expected:
        return "".join(pieces), mode, None
    return "".join(pieces), mode, expected


def check_planted(
    raw: str, mode: str, expected: list[str] | None, outcome: Outcome
) -> None:
    """Require exactly the planted tokens, or a refusal where one is due."""
    if expected is None:
        require(
            isinstance(outcome, ResolveError),
            f"sanitise({raw!r}, {mode!r}) accepted a bad or empty file: {outcome!r}",
        )
        return
    require(
        type(outcome) is list and outcome == expected,
        f"sanitise({raw!r}, {mode!r}) = {outcome!r}, expected {expected!r}",
    )


def fuzz_one_input(data: bytes) -> None:
    raw = decode(data)
    for mode in MODES:
        check_raw(raw, mode, run(raw, mode))
    planted_raw, mode, expected = planted(data)
    outcome = run(planted_raw, mode)
    check_raw(planted_raw, mode, outcome)
    check_planted(planted_raw, mode, expected, outcome)


SEEDS: list[bytes] = [
    b"",
    b"   \n\t",
    b"# only a comment\n",
    b"\xef\xbb\xbfgithub.com:443\n",
    b"# lfreleng-actions allow-list\n"
    b"github.com:443\n"
    b"api.github.com:443  # REST API\n"
    b"*.githubusercontent.com:443\n"
    b"pypi.org:443\r\n"
    b"files.pythonhosted.org:443\n",
    b"github.com:443 api.github.com:443 *.githubapp.com:443 astral.sh",
    b"CVE-2024-12345 GHSA-abcd-1234-wxyz\n# why\nPYSEC-2021-1 PVE-2021-44715",
    b"foo#bar",
    b"a.com\x0b#x",
    b"a.com\r#x",
    b"a.com:0",
    b"a.com:65535 a.com:65536",
    b"a.com:00000",
    b"a.com:0443",
    b"*",
    b"*:443",
    b"a.com\xff",
    "a.com\u00a0b.com".encode(),
    "a.com\u2028b.com".encode(),
    b"a.com\x1cb.com",
    b"\x00\x01g\x05\x02\x41\x07\x83\x00\x00",
    b"\x01\x00\x00\x01\x01\x02\x02\x03\x83",
    b"\x02" + b"\x00\x01\x04\x02\x08\x03\x0c\x04\x10\x05\x14\x06\x18\x07" * 20,
]


def main() -> None:
    import atheris  # type: ignore[import-not-found]  # Optional fuzzing engine.

    with tempfile.TemporaryDirectory() as seed_dir:
        argv = fuzz_support.fuzz_argv(sys.argv, SEEDS, seed_dir)
        atheris.instrument_all()  # pyright: ignore[reportUnknownMemberType, reportAttributeAccessIssue]  # Optional engine.
        atheris.Setup(argv, fuzz_one_input)
        atheris.Fuzz()


if __name__ == "__main__":
    main()
