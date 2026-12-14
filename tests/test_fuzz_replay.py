# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
#
# Replays the seeds of the tests/fuzz_*.py harnesses through their
# checks without the fuzzing engine installed, and shows every oracle
# rejecting a deliberately wrong result, so a harness that cannot fail
# does not pass unnoticed.

import os
import subprocess
import sys
from pathlib import Path
from typing import Protocol, cast

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import fuzz_config_fetch as fetch  # noqa: E402
import fuzz_config_grammar as grammar  # noqa: E402
import fuzz_config_sanitise as sanitiser  # noqa: E402
import fuzz_support  # noqa: E402

from resolve_config_grammar import ResolveError  # noqa: E402


class FuzzHarness(Protocol):
    __name__: str
    SEEDS: list[bytes]

    def fuzz_one_input(self, data: bytes) -> None: ...


HARNESSES: list[FuzzHarness] = [
    cast(FuzzHarness, grammar),
    cast(FuzzHarness, sanitiser),
    cast(FuzzHarness, fetch),
]
ENGINE = "atheris"


@pytest.mark.parametrize(
    ("harness", "seed"),
    [(h, s) for h in HARNESSES for s in h.SEEDS],
    ids=[f"{h.__name__}-{i}" for h in HARNESSES for i in range(len(h.SEEDS))],
)
def test_seed_holds(harness: FuzzHarness, seed: bytes) -> None:
    harness.fuzz_one_input(seed)


def test_harnesses_import_without_the_engine():
    assert ENGINE not in sys.modules


def test_only_harnesses_carry_the_discovery_text():
    root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
    try:
        listed = subprocess.run(
            ["git", "-C", root, "ls-files", "-z", "--", "*.py"],
            capture_output=True,
            check=True,
        )
    except (OSError, subprocess.CalledProcessError):
        pytest.skip("not a git checkout")
    needle = f"import {ENGINE}"
    carriers: set[str] = set()
    for path in listed.stdout.decode("utf-8").split("\0"):
        if not path:
            continue
        with open(os.path.join(root, path), encoding="utf-8") as fh:
            if needle in fh.read():
                carriers.add(path)
    assert carriers == {
        "tests/fuzz_config_fetch.py",
        "tests/fuzz_config_grammar.py",
        "tests/fuzz_config_sanitise.py",
    }


def test_seed_directory_follows_the_contract(tmp_path: Path) -> None:
    seed_dir = tmp_path / "seeds"
    seed_dir.mkdir()
    argv = ["harness.py", "-runs=0", str(tmp_path)]
    assert fuzz_support.fuzz_argv(argv, [b"a", b"b"], str(seed_dir)) == [
        *argv,
        str(seed_dir),
    ]
    assert sorted(p.read_bytes() for p in seed_dir.iterdir()) == [b"a", b"b"]

    crash = tmp_path / "crash-input"
    crash.write_bytes(b"x")
    argv = ["harness.py", str(crash)]
    assert fuzz_support.fuzz_argv(argv, [b"c"], str(tmp_path / "unused")) == argv


# Negative controls: each oracle must reject a wrong answer.

GOOD = grammar.run("lfit/.github//allow_list.txt@main")


def _grammar_result(**changes: object) -> dict[str, object]:
    assert not isinstance(GOOD, ResolveError)
    return {**GOOD, **changes}


@pytest.mark.parametrize(
    "wrong",
    [
        {"host_org": "-lfit"},
        {"host_org": "lfit\n"},
        {"host_org": "a" * 40},
        {"host_org": "evil"},
        {"repo": ".."},
        {"repo": "re po"},
        {"ref": "-main"},
        {"ref": "a..b"},
        {"ref": "r" * 256},
        {"ref": "v2"},
        {"candidates": ["../allow_list.txt"]},
        {"candidates": []},
        {"candidates": [".github/harden-runner/allow_list.txt"]},
        {"path_explicit": 1},
        {"fallback_dir": ".github"},
        {"comment": "a\nb"},
    ],
)
def test_grammar_raw_oracle_rejects(wrong: dict[str, object]) -> None:
    with pytest.raises(AssertionError):
        grammar.check_raw("lfit/.github//allow_list.txt@main", _grammar_result(**wrong))


def test_grammar_raw_oracle_requires_newline_refusal():
    with pytest.raises(AssertionError):
        grammar.check_raw("lfit@main\n# hidden", _grammar_result())


def test_grammar_raw_oracle_rejects_unexpected_keys():
    with pytest.raises(AssertionError):
        grammar.check_raw(
            "lfit/.github//allow_list.txt@main", _grammar_result(extra="x")
        )


@pytest.mark.parametrize(
    ("data", "wrong"),
    [
        (b"lfit|repo|dir/file.txt|v1", {"repo": ".github"}),
        (b"lfit|repo|dir/file.txt|v1", {"candidates": ["dir/file.txt", "x"]}),
        (b"lfit|repo|dir/file.txt|v1", {"path_explicit": 1}),
        (b"\x03org|.github|custom.txt|", {"comment": ""}),
        (b"\x03org|.github|custom.txt|", {"ref": "main"}),
    ],
)
def test_grammar_planted_oracle_rejects(data: bytes, wrong: dict[str, object]) -> None:
    spec, expected = grammar.planted(data)
    assert expected is not None
    with pytest.raises(AssertionError):
        grammar.check_planted(spec, expected, {**expected, **wrong})


def test_grammar_planted_oracle_requires_refusal():
    spec, expected = grammar.planted(b"\x10org|..||")
    assert expected is None
    with pytest.raises(AssertionError):
        grammar.check_planted(spec, expected, _grammar_result())


def test_grammar_planted_oracle_rejects_refusal_of_valid_spec():
    spec, expected = grammar.planted(b"lfit|repo|dir/file.txt|v1")
    with pytest.raises(AssertionError):
        grammar.check_planted(spec, expected, ResolveError("refused"))


@pytest.mark.parametrize(
    ("mode", "raw", "wrong"),
    [
        ("endpoints", "a.com b.com", []),
        ("endpoints", "a.com b.com", ["b.com", "a.com"]),
        ("endpoints", "a.com b.com", ["a.com", "b.com", "b.com"]),
        ("endpoints", "a.com:0", ["a.com:0"]),
        ("endpoints", "a.com:65536", ["a.com:65536"]),
        ("endpoints", "*:443", ["*:443"]),
        ("endpoints", "a.com/x", ["a.com/x"]),
        ("endpoints", "a.com", ["c.com"]),
        ("vulns", "cve-2024-1234", ["cve-2024-1234"]),
        ("vulns", "GHSA-ABCD-1234-wxyz", ["GHSA-ABCD-1234-wxyz"]),
    ],
)
def test_sanitise_raw_oracle_rejects(mode: str, raw: str, wrong: list[str]) -> None:
    with pytest.raises(AssertionError):
        sanitiser.check_raw(raw, mode, wrong)


def test_sanitise_raw_oracle_rejects_layout_dependence():
    def drops_duplicates(raw: str, mode: str) -> list[str]:
        return list(dict.fromkeys(sanitiser.sanitise(raw, mode)))

    with pytest.raises(AssertionError):
        sanitiser.check_raw(
            "a.com a.com", "endpoints", ["a.com", "a.com"], drops_duplicates
        )


def test_sanitise_planted_oracle_rejects():
    raw, mode, expected = sanitiser.planted(sanitiser.SEEDS[-1])
    assert expected is not None and len(expected) > 1
    for wrong in (expected[:-1], expected[::-1], [*expected, expected[0]]):
        with pytest.raises(AssertionError):
            sanitiser.check_planted(raw, mode, expected, wrong)
    with pytest.raises(AssertionError):
        sanitiser.check_planted(raw, mode, expected, ResolveError("refused"))


def test_sanitise_planted_oracle_requires_refusal():
    raw, mode, expected = sanitiser.planted(b"\x00\x02\x00")
    assert expected is None
    with pytest.raises(AssertionError):
        sanitiser.check_planted(raw, mode, expected, ["github.com"])


@pytest.mark.parametrize(
    ("stderr", "wrong"),
    [
        ("HTTP 404", "HTTP 404"),
        ("HTTP 401", "HTTP 401"),
        ("HTTP 600", "HTTP 600"),
        ("HTTP 503", "HTTP 0503"),
        ("Repository not found", "Repository not found"),
        ("x", "early EOF"),
        ("early EOF", None),
    ],
)
def test_transient_oracle_rejects(stderr: str, wrong: str | None) -> None:
    with pytest.raises(AssertionError):
        fetch.check_transient(stderr, wrong)


def test_transient_planted_oracle_rejects():
    stderr, verdict = fetch.planted_transient(b"\x01\x04")
    assert verdict == "HTTP 403"
    for wrong in ("", "HTTP 404", "RPC failed"):
        with pytest.raises(AssertionError):
            fetch.check_transient_planted(stderr, verdict, wrong)


@pytest.mark.parametrize(
    ("lines", "found", "log"),
    [
        ("+onap", "", ""),
        ("+onap\n+o-ran-sc", ".github/harden-runner/onap/allow_list.txt", ""),
        ("+onap\n+o-ran-sc", "", ""),
        ("+lfit", ".github/harden-runner/lfit/allow_list.txt", ""),
        ("+..", ".github/harden-runner/../allow_list.txt", ""),
        ("+a b", ".github/harden-runner/a b/allow_list.txt", ""),
        ("+a/b", ".github/harden-runner/a/b/allow_list.txt", ""),
        ("+onap", ".github/harden-runner/onap/allow_list.txt", "noise\n"),
    ],
)
def test_sole_org_oracle_rejects(lines: str, found: str, log: str) -> None:
    with pytest.raises(AssertionError):
        fetch.check_sole_org(fetch.listing(lines), found, log)
