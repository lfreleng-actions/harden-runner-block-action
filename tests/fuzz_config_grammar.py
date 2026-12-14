# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
#
# Fuzz harness for the `config` grammar, src/resolve_config_grammar.py,
# following version 1 of the organisation's harness contract:
#
#   python tests/fuzz_config_grammar.py [libFuzzer options] [dir ...]
#   python tests/fuzz_config_grammar.py [libFuzzer options] file ...
#
# Contract under test. resolve() turns a `config` value into "concrete
# fetch coordinates", and anything it cannot resolve raises ResolveError,
# "A hard error that must fail the action." The coordinates become git
# arguments and in-repo paths, so an accepted result must keep to the
# rules resolve_config_grammar.py documents:
#   - host org: "1-39 chars, alphanumerics and single hyphens, no
#     leading/trailing hyphen, no consecutive hyphens";
#   - repo: "alphanumerics plus '.', '_', '-'", never '.' or '..';
#   - ref: HEAD, or "safe to hand to the git CLI as a positional
#     argument": no leading '-' or '/', no '..' or '@{', at most 255
#     characters from [A-Za-z0-9._/-];
#   - in-repo path: "No empty segments, no '..', no slashes [in a
#     segment], no shell metacharacters", and it stays in the repository;
#   - a newline is refused, and split_comment() must "NOT" let a comment
#     hide one.
#
# Each input is checked twice. As raw text, resolve() must refuse it or
# return a result with the properties above. Read as planted fields
# (org|repo|path|ref), it must resolve to exactly the coordinates those
# fields name, following the README's `config` grammar and defaults, or
# be refused where a field breaks a documented limit.
#
# Single '.' path segments (`//./f`, `lfit//a/./b`) are accepted: they
# pass the segment check and never leave the repository, so the oracle
# allows them and checks containment instead. A path of only '.'
# segments (`//./.`) names the repository root itself; the fetch reads
# blobs alone (`_read_blob`), so a directory never yields content.

from __future__ import annotations

import json
import os
import posixpath
import sys
import tempfile
from collections.abc import Mapping
from typing import TypeAlias, TypeGuard, cast

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import fuzz_support  # noqa: E402
from fuzz_support import decode, require  # noqa: E402

fuzz_support.add_src_to_path()

from resolve_config_grammar import (  # noqa: E402
    ResolvedConfig,
    ResolveError,
    resolve,
)

WORKFLOW_ORG = "lfit"
FAMILY = "harden-runner"
DEFAULT_REPO = ".github"
DEFAULT_FILENAME = "allow_list.txt"
DIR_FAMILY = f".github/{FAMILY}"
DIR_SPECIFIC = f"{DIR_FAMILY}/{WORKFLOW_ORG}"
ORG_MAX = 39
REF_MAX = 255

_ALNUM = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")
_ORG_CHARS = _ALNUM | {"-"}
_SEGMENT_CHARS = _ALNUM | {".", "_", "-"}
_REF_CHARS = _SEGMENT_CHARS | {"/"}
_KEYS = {
    "host_org",
    "repo",
    "ref",
    "candidates",
    "path_explicit",
    "fallback_dir",
    "fallback_filename",
    "comment",
}

Outcome: TypeAlias = Mapping[str, object] | ResolveError


def _is_string_list(value: object) -> TypeGuard[list[str]]:
    if not isinstance(value, list):
        return False
    items = cast(list[object], value)
    return all(type(item) is str for item in items)


def run(spec: str) -> Outcome:
    """Resolve `spec` the way the CLI does, keeping a refusal as a value."""
    try:
        return resolve(spec, workflow_org=WORKFLOW_ORG, family=FAMILY)
    except ResolveError as exc:
        return exc


def _valid_org(org: str) -> bool:
    return (
        1 <= len(org) <= ORG_MAX
        and all(c in _ORG_CHARS for c in org)
        and not org.startswith("-")
        and not org.endswith("-")
        and "--" not in org
    )


def _valid_repo(repo: str) -> bool:
    return repo not in ("", ".", "..") and all(c in _SEGMENT_CHARS for c in repo)


def _valid_ref(ref: str) -> bool:
    if ref == "HEAD":
        return True
    return (
        1 <= len(ref) <= REF_MAX
        and all(c in _REF_CHARS for c in ref)
        and not ref.startswith(("-", "/"))
        and ".." not in ref
        and "@{" not in ref
    )


def _valid_path(path: str) -> bool:
    segments = path.split("/")
    safe = all(
        seg not in ("", "..") and all(c in _SEGMENT_CHARS for c in seg)
        for seg in segments
    )
    root = "/repository-root"
    joined = posixpath.normpath(posixpath.join(root, path))
    return safe and (joined == root or joined.startswith(f"{root}/"))


def _search_chain(filename: str) -> list[str]:
    return [f"{DIR_SPECIFIC}/{filename}", f"{DIR_FAMILY}/{filename}"]


def check_raw(spec: str, outcome: Outcome) -> None:
    """Hold the outcome of resolve(spec) to the documented properties."""
    stripped = spec.strip()
    if "\n" in stripped or "\r" in stripped:
        require(
            isinstance(outcome, ResolveError),
            f"config with a newline was accepted: {spec!r}",
        )
    if isinstance(outcome, ResolveError):
        return
    require(set(outcome) == _KEYS, f"unexpected result keys {sorted(outcome)}")

    host_org = outcome["host_org"]
    if type(host_org) is not str:
        raise AssertionError(f"host org {host_org!r}")
    repo = outcome["repo"]
    if type(repo) is not str:
        raise AssertionError(f"repo {repo!r}")
    ref = outcome["ref"]
    if type(ref) is not str:
        raise AssertionError(f"ref {ref!r}")
    candidates = outcome["candidates"]
    comment = outcome["comment"]
    require(_valid_org(host_org), f"host org {host_org!r}")
    require(host_org == WORKFLOW_ORG or host_org in spec, f"invented org {host_org!r}")
    require(_valid_repo(repo), f"repo {repo!r}")
    require(repo == DEFAULT_REPO or repo in spec, f"invented repo {repo!r}")
    require(_valid_ref(ref), f"ref {ref!r}")
    require(ref == "HEAD" or f"@{ref}" in spec, f"invented ref {ref!r}")
    if type(comment) is not str:
        raise AssertionError(f"comment {comment!r}")
    require("\n" not in comment and "\r" not in comment, f"comment {comment!r}")
    require(comment == "" or comment in spec, f"invented comment {comment!r}")

    if not _is_string_list(candidates) or len(candidates) == 0:
        raise AssertionError(f"unsafe candidates {candidates!r}")
    require(
        all(_valid_path(candidate) for candidate in candidates),
        f"unsafe candidates {candidates!r}",
    )
    explicit = outcome["path_explicit"]
    if type(explicit) is not bool:
        raise AssertionError(f"path_explicit {explicit!r}")
    if explicit:
        require(len(candidates) == 1, f"explicit path searched {candidates!r}")
        require(str(candidates[0]) in spec, f"invented path {candidates[0]!r}")
        require(
            outcome["fallback_dir"] == "" and outcome["fallback_filename"] == "",
            "explicit path carries a fallback",
        )
    else:
        filename = outcome["fallback_filename"]
        if not isinstance(filename, str):
            raise AssertionError(f"invented filename {filename!r}")
        require(
            filename == DEFAULT_FILENAME or f"//{filename}" in spec,
            f"invented filename {filename!r}",
        )
        require(candidates == _search_chain(filename), f"chain {candidates!r}")
        require(outcome["fallback_dir"] == DIR_FAMILY, "wrong fallback dir")

    # The CLI prints the result as JSON on a UTF-8 stdout.
    text = json.dumps(outcome)
    require(json.loads(text.encode("utf-8").decode("utf-8")) == outcome, "JSON")


def _filtered(text: str, allowed: frozenset[str]) -> str:
    return "".join(c for c in text if c in allowed)


def planted(data: bytes) -> tuple[str, Mapping[str, object] | None]:
    """Build a spec from fuzz bytes, with the result it must resolve to.

    The text splits on '|' into org, repo, path and ref fields, each
    filtered to the characters its grammar allows; the first byte picks
    the layout. An expected result of None means resolve() must refuse.
    """
    fields = (decode(data).split("|") + ["", "", "", ""])[:4]
    layout = data[0] if data else 0
    refuse = False

    org = "-".join(p for p in _filtered(fields[0], _ORG_CHARS).split("-") if p)
    repo = _filtered(fields[1], _SEGMENT_CHARS)
    segments = [s for s in fields[2].split("/") if _filtered(s, _SEGMENT_CHARS)]
    segments = [_filtered(s, _SEGMENT_CHARS) for s in segments]
    ref = _filtered(fields[3], _REF_CHARS)

    host_org, host_repo, repospec = WORKFLOW_ORG, DEFAULT_REPO, ""
    if org:
        host_org, repospec = org, org
        refuse |= len(org) > ORG_MAX
        if repo:
            host_repo, repospec = repo, f"{org}/{repo}"
            refuse |= repo in (".", "..")

    explicit = len(segments) > 1
    fallback_dir, filename = DIR_FAMILY, DEFAULT_FILENAME
    subpath = "//" if layout & 8 else ""
    if segments:
        subpath = "//" + "/".join(segments)
        refuse |= ".." in segments
    if explicit:
        fallback_dir, filename = "", ""
        candidates = ["/".join(segments)]
    else:
        filename = segments[0] if segments else DEFAULT_FILENAME
        candidates = _search_chain(filename)

    at_ref = ""
    expected_ref = "HEAD"
    if ref:
        at_ref, expected_ref = f"@{ref}", ref
        refuse |= ref != "HEAD" and (
            ref.startswith(("-", "/")) or ".." in ref or len(ref) > REF_MAX
        )
    elif layout & 16:
        at_ref = "@HEAD"

    core = f"{repospec}{subpath}{at_ref}"
    refuse |= core == ""
    spec = core
    comment = ""
    if layout & 2:
        spec, comment = f"{spec} # note", "note"
    if layout & 1:
        spec = f" \t{spec}\t "
    if refuse:
        return spec, None
    expected: ResolvedConfig = {
        "host_org": host_org,
        "repo": host_repo,
        "ref": expected_ref,
        "candidates": candidates,
        "path_explicit": explicit,
        "fallback_dir": fallback_dir,
        "fallback_filename": filename,
        "comment": comment,
    }
    return spec, expected


def check_planted(
    spec: str, expected: Mapping[str, object] | None, outcome: Outcome
) -> None:
    """Require exactly the planted result, or a refusal where one is due."""
    if expected is None:
        require(
            isinstance(outcome, ResolveError),
            f"resolve({spec!r}) accepted an invalid field: {outcome!r}",
        )
        return
    if isinstance(outcome, ResolveError):
        raise AssertionError(f"resolve({spec!r}) refused: {outcome!r}")
    require(set(outcome) == set(expected), f"keys {sorted(outcome)}")
    for key, want in expected.items():
        got = outcome[key]
        require(
            type(got) is type(want) and got == want,
            f"resolve({spec!r})[{key!r}] = {got!r}, expected {want!r}",
        )


def fuzz_one_input(data: bytes) -> None:
    spec = decode(data)
    check_raw(spec, run(spec))
    planted_spec, expected = planted(data)
    outcome = run(planted_spec)
    check_raw(planted_spec, outcome)
    check_planted(planted_spec, expected, outcome)


SEEDS: list[bytes] = [
    b"",
    b"lfit",
    b"lfreleng-actions@main",
    b"lfit/.github//allow_list.txt@v1.2.3",
    b"onap/ci-management//.github/harden-runner/onap/allow_list.txt"
    b"@0123456789abcdef0123456789abcdef01234567 # pinned",
    b"//custom.txt",
    b"//",
    b"@main",
    b"//./f",
    b"//./.",
    b"lfit//.",
    b"lfit//a/./b",
    b"lfit@main\n# hidden",
    b"lfit\r@main",
    b"lfit # a\rb",
    b"a@b@c",
    b"a//b//c",
    b"a/b/c",
    b"/lfit/",
    b"-bad",
    b"bad-",
    b"ba--d",
    b"lfit/..",
    b"lfit/.",
    b"lfit/...",
    b"lfit@",
    b"lfit@-x",
    b"lfit@/x",
    b"lfit@a..b",
    b"lfit@a@{1}",
    b"lfit//../x",
    b"lfit//a/../b",
    b"lfit//a\\b",
    b"lfit//a b/c",
    b"lfit//a//b",
    b"lfit\xff\xfe@main",
    "lfit/r\u00e9po".encode(),
    b"lfit@" + b"r" * REF_MAX,
    b"lfit@" + b"r" * (REF_MAX + 1),
    b"o" * ORG_MAX,
    b"o" * (ORG_MAX + 1),
    b"lfit|repo|dir/file.txt|v1",
    b"\x03org|.github|custom.txt|",
    b"\x08org||..|main",
    b"\x10org|..||",
    b"\x1fo-r-g|r.e_p-o|a/./b|refs/heads/x",
    b"o|r|a/b|" + b"r" * REF_MAX,
    b"o|r|a/b|" + b"r" * (REF_MAX + 1),
    b"x" * (ORG_MAX + 1) + b"|r||",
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
