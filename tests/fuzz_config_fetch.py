# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
#
# Fuzz harness for the checks src/resolve_config_fetch.py makes on what
# a remote returns, following version 1 of the organisation's harness
# contract:
#
#   python tests/fuzz_config_fetch.py [libFuzzer options] [dir ...]
#   python tests/fuzz_config_fetch.py [libFuzzer options] file ...
#
# Contracts under test:
#   - _transient_fetch_failure(stderr): "Name a fetch failure worth
#     retrying, or return '' when it is not. A refused or dropped request
#     (HTTP 403, 408, 429, 5xx, or a connection-level error) may succeed
#     on a later attempt. An unknown ref, a missing repository, HTTP 401
#     or 404, or anything unrecognised will not". It never raises.
#   - _sole_org_match(), through _is_sole_org_entry(): "Return the one
#     org-specific file in the tree, or '' if not exactly one", where a
#     match is "<fallback_dir>/<org>/<fallback_filename>" with "a safe
#     path segment (never '.' or '..' ...), and not a candidate we
#     already tried". Several matches log one line saying how many.
#
# _is_sole_org_entry() is driven through its caller, which feeds it the
# lines of `git ls-tree` output, so a line never holds a line break.
# The git call is replaced by a function returning the fuzz input as
# that output, and the log is captured on a strict UTF-8 stream.

from __future__ import annotations

import contextlib
import io
import os
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import fuzz_support  # noqa: E402
from fuzz_support import decode, require  # noqa: E402

fuzz_support.add_src_to_path()

from resolve_config_fetch import (  # noqa: E402
    _sole_org_match,  # pyright: ignore[reportPrivateUsage]  # Test the fallback contract.
    _transient_fetch_failure,  # pyright: ignore[reportPrivateUsage]  # Test retry classification.
)

# The connection-level failures the docstring names, as git reports them.
PHRASES = (
    "Could not resolve host",
    "Failed to connect",
    "Connection reset",
    "Operation timed out",
    "early EOF",
    "RPC failed",
)
TRANSIENT_CODES = frozenset([403, 408, 429, *range(500, 600)])
_DIGITS = frozenset("0123456789")


def check_transient(stderr: str, result: object) -> None:
    """Hold _transient_fetch_failure(stderr) to the documented answers."""
    require(type(result) is str, f"result {result!r} is not a string")
    if not isinstance(result, str) or result == "":
        return
    if result.startswith("HTTP "):
        code = result[len("HTTP ") :]
        require(
            len(code) == 3
            and all(c in _DIGITS for c in code)
            and int(code) in TRANSIENT_CODES,
            f"{result!r} is not a retryable HTTP status",
        )
        return
    # The production matcher is case-insensitive in re's own sense.
    require(
        any(re.fullmatch(re.escape(p), result, re.IGNORECASE) for p in PHRASES),
        f"{result!r} is not a connection-level failure",
    )
    require(result in stderr, f"{result!r} is not in the input")


NOISE = (
    "",
    "error: ",
    "remote: Enumerating objects: 5, done.",
    "fatal: unable to access 'https://github.com/o/r.git/': ",
    "warning: redirecting to https://github.com/o/r.git/",
)
STATUS_FORMS = (
    "fatal: unable to access 'https://github.com/o/r.git/': "
    "The requested URL returned error: {code}",
    "error: RPC failed; HTTP {code} curl 22 The requested URL returned error: {code}",
    "RPC failed; HTTP {code}",
)
CODES = (
    100,
    200,
    401,
    402,
    403,
    404,
    407,
    408,
    409,
    428,
    429,
    430,
    499,
    500,
    503,
    599,
    600,
    999,
)
CONNECTION = (
    ("Could not resolve host: github.com", "Could not resolve host"),
    ("Failed to connect to github.com port 443 after 3 ms", "Failed to connect"),
    ("error: RPC failed; curl 56 Connection reset by peer", "RPC failed"),
    ("curl 56 Connection reset by peer", "Connection reset"),
    ("Operation timed out after 30000 milliseconds", "Operation timed out"),
    ("fetch-pack: unexpected disconnect\nfatal: early EOF", "early EOF"),
    ("could not resolve host: GITHUB.COM", "could not resolve host"),
    ("fatal: EARLY eof", "EARLY eof"),
)
FATAL = (
    "fatal: couldn't find remote ref refs/heads/nope",
    "remote: Repository not found.",
    "error: Server does not allow request for unadvertised object; not our ref",
    "FATAL: COULDN'T FIND REMOTE REF X",
)


def planted_transient(data: bytes) -> tuple[str, str]:
    """Build git stderr from fuzz bytes, with the verdict it must get.

    Each byte pair adds a noise line, an HTTP status line, a
    connection-level failure or a fatal failure. A fatal failure wins;
    otherwise the first status decides; otherwise the first connection
    failure is named.
    """
    lines: list[str] = []
    fatal = False
    status: int | None = None
    connection = ""
    for i in range(0, len(data) - 1, 2):
        kind, pick = data[i] % 4, data[i + 1]
        if kind == 0:
            lines.append(NOISE[pick % len(NOISE)])
        elif kind == 1:
            code = CODES[pick % len(CODES)]
            form = STATUS_FORMS[(pick // len(CODES)) % len(STATUS_FORMS)]
            lines.append(form.format(code=code))
            status = code if status is None else status
        elif kind == 2:
            text, phrase = CONNECTION[pick % len(CONNECTION)]
            lines.append(text)
            connection = connection or phrase
        else:
            lines.append(FATAL[pick % len(FATAL)])
            fatal = True
    if fatal:
        verdict = ""
    elif status is not None:
        verdict = f"HTTP {status}" if status in TRANSIENT_CODES else ""
    else:
        verdict = connection
    return "\n".join(lines), verdict


def check_transient_planted(stderr: str, expected: str, result: object) -> None:
    """Require exactly the verdict the planted stderr calls for."""
    require(
        type(result) is str and result == expected,
        f"_transient_fetch_failure({stderr!r}) = {result!r}, expected {expected!r}",
    )


FALLBACK_DIR = ".github/harden-runner"
FALLBACK_FILENAME = "allow_list.txt"
CANDIDATES = (
    f"{FALLBACK_DIR}/lfit/{FALLBACK_FILENAME}",
    f"{FALLBACK_DIR}/{FALLBACK_FILENAME}",
)
RESOLVED_SHA = "0123456789abcdef0123456789abcdef01234567"
_SEGMENT_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-"
)


def listing(text: str) -> str:
    """Expand each line that starts with '+' into a fallback-shaped path."""
    return "\n".join(
        f"{FALLBACK_DIR}/{line[1:]}/{FALLBACK_FILENAME}"
        if line.startswith("+")
        else line
        for line in text.split("\n")
    )


def run_sole_org(stdout: str) -> tuple[str, str]:
    """Run _sole_org_match on `stdout` as git's output; return it and the log."""
    calls: list[list[str]] = []

    def git(args: list[str]) -> subprocess.CompletedProcess[str]:
        calls.append(list(args))
        return subprocess.CompletedProcess(args, 0, stdout=stdout, stderr="")

    buffer = io.BytesIO()
    stream = io.TextIOWrapper(buffer, encoding="utf-8", errors="strict")
    with contextlib.redirect_stderr(stream):
        found = _sole_org_match(
            git, RESOLVED_SHA, list(CANDIDATES), FALLBACK_DIR, FALLBACK_FILENAME
        )
    stream.flush()
    expected_call = ["ls-tree", "-r", "--name-only", RESOLVED_SHA, FALLBACK_DIR]
    require(calls == [expected_call], f"unexpected git calls {calls!r}")
    return found, buffer.getvalue().decode("utf-8")


def expected_sole_org(stdout: str) -> tuple[str, int]:
    """Return the one org-specific path in `stdout` and the match count."""
    prefix = f"{FALLBACK_DIR}/"
    suffix = f"/{FALLBACK_FILENAME}"
    first = ""
    count = 0
    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if len(line) <= len(prefix) + len(suffix):
            continue
        if not (line.startswith(prefix) and line.endswith(suffix)):
            continue
        org = line[len(prefix) : -len(suffix)]
        if org in (".", "..") or any(c not in _SEGMENT_CHARS for c in org):
            continue
        if line in CANDIDATES:
            continue
        count += 1
        first = first or line
    return (first if count == 1 else ""), count


def check_sole_org(stdout: str, found: str, log: str) -> None:
    """Require the one safe org-specific path, and a log line when several."""
    want, count = expected_sole_org(stdout)
    require(
        type(found) is str and found == want,
        f"sole-org match in {stdout!r} = {found!r}, expected {want!r}",
    )
    if count > 1:
        require(
            log.count("\n") == 1 and f"({count} matches)" in log,
            f"ambiguous fallback logged {log!r}, expected {count} matches",
        )
    else:
        require(log == "", f"unexpected log {log!r}")


def fuzz_one_input(data: bytes) -> None:
    text = decode(data)
    check_transient(text, _transient_fetch_failure(text))
    stderr, verdict = planted_transient(data)
    result = _transient_fetch_failure(stderr)
    check_transient(stderr, result)
    check_transient_planted(stderr, verdict, result)
    stdout = listing(text)
    found, log = run_sole_org(stdout)
    check_sole_org(stdout, found, log)


SEEDS: list[bytes] = [
    b"",
    b"fatal: unable to access 'https://github.com/o/r.git/': "
    b"The requested URL returned error: 503",
    b"error: RPC failed; HTTP 429 curl 22 The requested URL returned error: 429",
    b"The requested URL returned error: 404",
    b"The requested URL returned error: 401",
    b"RPC failed; HTTP 5031",
    b"HTTP \xd9\xa5\xd9\xa0\xd9\xa3",
    b"fatal: couldn't find remote ref refs/heads/nope\nHTTP 503",
    b"remote: Repository not found.",
    b"Could not resolve host: github.com",
    b"fatal: early eof",
    "Connection re\u017fet".encode(),
    b"+onap",
    b"+onap\n+lfit\n+.\n+..\n+a b\n",
    b"+lfit",
    b".github/harden-runner/allow_list.txt",
    b"  +onap  \n.github/harden-runner/x/y/allow_list.txt",
    b"+onap\r\n+o-ran-sc\r\n",
    b"+onap\x85+lfit",
    b"+on\xffap",
    b"\x01\x05\x02\x03\x00\x01\x03\x00",
    b"\x01\x06\x01\x2a\x02\x01",
    b"\x02\x00\x02\x07\x00\x04",
    b"\x01\x04",
    b"\x01\x1f\x02\x03",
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
