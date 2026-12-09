#!/usr/bin/env python3
"""Guard 1 (manifest-purity): fail if Cargo.lock resolves any package from outside
crates.io (a stray path/git dependency would show up here), apart from OpenMLS pinned to
one exact revision and the mls-didwebvh crate pinned to one exact revision of its repository,
or to the one revision of its fork named below.

This crate is meant to build from a bare checkout with no path dependencies and no git
dependency but those. A dependency that resolves fine inside a larger workspace can silently fail (or
worse, secretly succeed by pulling in code that only exists in that larger context)
from a bare checkout of just this repo. This guard catches that at the manifest level
in milliseconds, before the slower standalone-build CI job even runs.

Usage: check_manifest_purity.py [--self-test]
"""

import re
import sys
from pathlib import Path

CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"
# OpenMLS tracks its main branch, always at an exact revision, so a build is reproducible.
OPENMLS_AT_A_REVISION = re.compile(r"^git\+https://github\.com/openmls/openmls\?rev=([0-9a-f]{40})#\1$")
# mls-didwebvh, the did_webvh credential's reference crate, is not released on crates.io yet. It is taken from its
# repository at an exact revision, and only that one crate may come from there.
DIDWEBVH_AT_A_REVISION = re.compile(r"^git\+https://github\.com/MarkAtwood/mimid\?rev=([0-9a-f]{40})#\1$")
FROM_DIDWEBVH_REPOSITORY = {"mls-didwebvh"}
# The [patch] in Cargo.toml takes mls-didwebvh from a fork instead: the upstream revision this crate names, with only
# its exact serde_json pin moved to =1.0.157 for the RUSTSEC-2026-0649 and RUSTSEC-2026-0650 advisories. Its did:webvh
# outputs are byte-identical to the upstream revision's. Only this one revision of the fork is accepted; moving it is a
# decision, made here.
DIDWEBVH_FORK_REVISION = "829e89fcd0bb31928fdb6359b1a31f44acc34ec5"
DIDWEBVH_FORK = f"git+https://github.com/havenmessenger/mimid?rev={DIDWEBVH_FORK_REVISION}#{DIDWEBVH_FORK_REVISION}"
EXPECTED_LOCAL = {"crypto-core"}


def packages(lockfile: str) -> list[tuple[str, str | None]]:
    """Each package's name and source; a package with no `source` is a local path package."""
    out = []
    for block in lockfile.split("[[package]]")[1:]:
        name = re.search(r'^name = "([^"]+)"$', block, re.MULTILINE)
        source = re.search(r'^source = "([^"]+)"$', block, re.MULTILINE)
        out.append((name.group(1) if name else "?", source.group(1) if source else None))
    return out


def check(lockfile: str) -> str | None:
    """None when the lockfile is pure, otherwise what is wrong with it."""
    listed = packages(lockfile)
    unexpected = {name for name, source in listed if source is None} - EXPECTED_LOCAL
    if unexpected:
        return (
            f"MANIFEST-PURITY VIOLATION: unexpected local/path package(s) with no "
            f"registry source: {sorted(unexpected)}. crypto-core must resolve every "
            f"dependency from crates.io, no path=/git= dependencies."
        )
    bad_sources = set()
    revisions = {"openmls": set(), "mls-didwebvh": set()}
    for name, source in listed:
        if source is None:
            continue
        openmls = OPENMLS_AT_A_REVISION.match(source)
        didwebvh = DIDWEBVH_AT_A_REVISION.match(source) if name in FROM_DIDWEBVH_REPOSITORY else None
        if openmls:
            revisions["openmls"].add(openmls.group(1))
        elif didwebvh:
            revisions["mls-didwebvh"].add(didwebvh.group(1))
        elif name in FROM_DIDWEBVH_REPOSITORY and source == DIDWEBVH_FORK:
            revisions["mls-didwebvh"].add(DIDWEBVH_FORK_REVISION)
        elif not source.startswith(CRATES_IO):
            bad_sources.add((name, source))
    if bad_sources:
        return f"MANIFEST-PURITY VIOLATION: non-crates.io sources found: {sorted(bad_sources)}"
    # One revision of each: two would link two copies, and two members of one group could then validate differently.
    several = {repo: sorted(revs) for repo, revs in revisions.items() if len(revs) > 1}
    if several:
        return f"MANIFEST-PURITY VIOLATION: more than one revision of {several}"
    return None


def self_test() -> int:
    rev = "1" * 40
    other = "2" * 40

    def lock(*entries: tuple[str, str | None]) -> str:
        blocks = ["version = 4\n"]
        for name, source in entries:
            block = f'[[package]]\nname = "{name}"\nversion = "0.1.0"\n'
            if source is not None:
                block += f'source = "{source}"\n'
            blocks.append(block)
        return "\n".join(blocks)

    upstream = f"git+https://github.com/MarkAtwood/mimid?rev={rev}#{rev}"
    base = [("crypto-core", None), ("serde", CRATES_IO)]
    cases = [
        ("crates.io only", base, True),
        ("openmls at a revision", base + [("openmls", f"git+https://github.com/openmls/openmls?rev={rev}#{rev}")], True),
        ("mls-didwebvh upstream at a revision", base + [("mls-didwebvh", upstream)], True),
        ("mls-didwebvh from the named fork revision", base + [("mls-didwebvh", DIDWEBVH_FORK)], True),
        ("mls-didwebvh from another fork revision",
         base + [("mls-didwebvh", f"git+https://github.com/havenmessenger/mimid?rev={other}#{other}")], False),
        ("another crate from the fork", base + [("mimi-mls", DIDWEBVH_FORK)], False),
        ("another crate from upstream", base + [("mimi-mls", upstream)], False),
        ("the fork by branch",
         base + [("mls-didwebvh", "git+https://github.com/havenmessenger/mimid?branch=main#" + rev)], False),
        ("two mls-didwebvh revisions", base + [("mls-didwebvh", upstream), ("mls-didwebvh", DIDWEBVH_FORK)], False),
        ("an unknown git source", base + [("serde", f"git+https://github.com/serde-rs/serde?rev={rev}#{rev}")], False),
        ("a path package", base + [("vendored", None)], False),
    ]
    wrong = 0
    for name, entries, must_pass in cases:
        verdict = check(lock(*entries))
        if (verdict is None) != must_pass:
            wrong += 1
            print(f"self-test: {name}: expected {'a pass' if must_pass else 'a failure'}, got {verdict or 'a pass'}")
    print("self-test: ok" if not wrong else f"self-test: {wrong} case(s) wrong")
    return 1 if wrong else 0


def main(argv: list[str]) -> int:
    if "--self-test" in argv:
        return self_test()
    lockfile_path = Path(__file__).resolve().parent.parent / "Cargo.lock"
    if not lockfile_path.exists():
        print(f"error: {lockfile_path} not found", file=sys.stderr)
        return 2
    verdict = check(lockfile_path.read_text())
    if verdict:
        print(verdict, file=sys.stderr)
        return 1
    print(
        "manifest-purity: OK (deps resolve to crates.io, OpenMLS at one revision, or mls-didwebvh at one revision of its "
        "repository or the named fork; only crypto-core is local)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
