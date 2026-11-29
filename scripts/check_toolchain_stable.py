#!/usr/bin/env python3
"""The native build is held to a stable toolchain, and a nightly toolchain is used only for the wasm32 target.

The RUSTSEC-2026-0620 ignore in deny.toml rests on this: curve25519-dalek 4.x builds its affected AVX-512 backend only
when it is compiled with a nightly toolchain, and the advisory concerns x86_64 only. So the ignore holds while

    rust-toolchain.toml names a stable release (`channel = "1.96.0"`), and
    every use of a nightly toolchain in CI and in scripts is a wasm32-unknown-unknown build.

It fails closed: a toolchain file it cannot read, a channel that is not a stable release, and any line in a workflow,
shell script, cargo config, Makefile or justfile that names nightly and is neither installing that toolchain nor building or adding the wasm32 target are
failures. Comments and step names are not uses.

Usage: check_toolchain_stable.py [--root DIR]
       check_toolchain_stable.py --self-test
"""

from __future__ import annotations

import re
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

STABLE = re.compile(r"\d+\.\d+\.\d+")
WASM = "wasm32-unknown-unknown"


def channel_problems(text: str) -> list[str]:
    """Why a rust-toolchain.toml's text does not pin a stable release."""
    try:
        channel = tomllib.loads(text)["toolchain"]["channel"]
    except (tomllib.TOMLDecodeError, KeyError, TypeError):
        return ["rust-toolchain.toml: no [toolchain] channel could be read"]
    if not isinstance(channel, str) or not STABLE.fullmatch(channel):
        return [f"rust-toolchain.toml: channel {channel!r} is not a stable release"]
    return []


def line_is_allowed(line: str) -> bool:
    """Whether a non-comment line that names nightly is one of the allowed forms."""
    stripped = line.strip()
    if re.match(r"-?\s*name:", stripped):
        return True
    if WASM in stripped:
        return True
    return bool(re.fullmatch(r"rustup toolchain install nightly-\d{4}-\d{2}-\d{2}(\s+--profile\s+minimal)?", stripped))


def nightly_problems(path: str, text: str) -> list[str]:
    """Every line of `text` that uses a nightly toolchain other than for the wasm32 target."""
    problems = []
    for number, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if stripped.startswith("#") or "nightly" not in stripped.lower():
            continue
        if not line_is_allowed(line):
            problems.append(f"{path}:{number}: a nightly toolchain used for something other than {WASM}: {stripped}")
    return problems


def scanned_files(root: Path) -> list[Path]:
    """The tracked files that choose a build's toolchain: workflows, shell scripts, cargo config, make and just files."""
    listed = subprocess.run(
        ["git", "ls-files", ".github/workflows", "scripts/*.sh", ".cargo", "Makefile", "justfile"],
        cwd=root,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.split()
    return [root / name for name in listed]


def problems_in(root: Path) -> list[str]:
    toolchain = root / "rust-toolchain.toml"
    if not toolchain.is_file():
        return ["rust-toolchain.toml: missing"]
    if (root / "rust-toolchain").exists():
        return ["rust-toolchain: a second toolchain file, which rustup would read instead"]
    problems = channel_problems(toolchain.read_text())
    for path in scanned_files(root):
        if path.is_file():
            problems += nightly_problems(str(path.relative_to(root)), path.read_text(errors="replace"))
    return problems


def self_test() -> int:
    """Every rule meets a planted defect it must catch, and the allowed forms pass."""
    failures = []
    for text, want in [
        ('[toolchain]\nchannel = "1.96.0"\n', 0),
        ('[toolchain]\nchannel = "nightly"\n', 1),
        ('[toolchain]\nchannel = "nightly-2026-03-28"\n', 1),
        ('[toolchain]\nchannel = "stable"\n', 1),
        ("[toolchain]\n", 1),
        ("not toml [", 1),
    ]:
        if len(channel_problems(text)) != want:
            failures.append(f"channel {text!r}: expected {want} problem(s)")
    allowed = """
      # Uses nightly-2026-03-28 for the WASM build.
      - name: install pinned nightly + wasm32 target
        run: |
          rustup toolchain install nightly-2026-03-28 --profile minimal
          rustup target add wasm32-unknown-unknown --toolchain nightly-2026-03-28
          cargo +nightly-2026-03-28 build --release --target wasm32-unknown-unknown
"""
    if nightly_problems("allowed.yml", allowed):
        failures.append(f"allowed forms were refused: {nightly_problems('allowed.yml', allowed)}")
    for planted in [
        "          cargo +nightly-2026-03-28 test",
        "      - uses: dtolnay/rust-toolchain@nightly",
        "          toolchain: nightly",
        "      RUSTUP_TOOLCHAIN: nightly-2026-03-28",
        "rustup default nightly",
        "rustup toolchain install nightly-2026-03-28 && cargo +nightly-2026-03-28 build",
    ]:
        if not nightly_problems("planted.yml", planted):
            failures.append(f"planted nightly use was not caught: {planted.strip()}")
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        subprocess.run(["git", "init", "-q"], cwd=root, check=True)
        if not problems_in(root):
            failures.append("a tree with no rust-toolchain.toml passed")
    for failure in failures:
        print(f"check_toolchain_stable self-test: {failure}", file=sys.stderr)
    if failures:
        return 1
    print("check_toolchain_stable self-test: ok")
    return 0


def main(argv: list[str]) -> int:
    if argv == ["--self-test"]:
        return self_test()
    root = Path(argv[1]) if len(argv) == 2 and argv[0] == "--root" else Path(__file__).resolve().parent.parent
    if argv and argv[0] != "--root":
        print(__doc__, file=sys.stderr)
        return 2
    problems = problems_in(root)
    for problem in problems:
        print(problem, file=sys.stderr)
    if problems:
        return 1
    print("toolchain: native stable, nightly only for wasm32")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
