#!/usr/bin/env python3
"""No build of this crate compiles serde_json with its raw_value feature.

serde_json's RawValue paths have carried advisories (RUSTSEC-2026-0649 and RUSTSEC-2026-0650, fixed in 1.0.157), and
every RawValue path is compiled only with the raw_value feature: `mod raw` in lib.rs and the RawValue token checks in
de.rs, value/de.rs and value/ser.rs. Without it the private token is an ordinary map key, and parsing stays under the
deserializer's recursion limit. Nothing here uses RawValue, so this keeps that surface out of every build, which holds
while

    cargo's resolved graph, with every feature of this crate on, gives no serde_json the raw_value feature.

The graph is the widest this crate can build: all features, every target platform, build and dev dependencies, so a
crate anywhere in it that turned the feature on would show. It fails closed: a graph cargo cannot give, or one that
cannot be read, is a failure.

Usage: check_serde_json_raw_value.py [--root DIR]
       check_serde_json_raw_value.py --self-test
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

CRATE = "serde_json"
FEATURE = "raw_value"


def resolved_graph(root: Path) -> dict:
    """Cargo's resolved graph for the crate under `root`, every feature on, from the lock."""
    done = subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--locked", "--all-features"],
        cwd=root,
        capture_output=True,
        text=True,
    )
    if done.returncode != 0:
        raise ValueError(f"cargo metadata failed: {done.stderr.strip()[-300:]}")
    return json.loads(done.stdout)


def graph_problems(metadata: dict) -> list[str]:
    """Every serde_json in the resolved graph that is built with raw_value, or why the graph cannot be read."""
    try:
        names = {package["id"]: package["name"] for package in metadata["packages"]}
        nodes = metadata["resolve"]["nodes"]
        found = [node for node in nodes if names.get(node["id"]) == CRATE]
        problems = [f"{node['id']} is built with {FEATURE}" for node in found if FEATURE in node["features"]]
    except (KeyError, TypeError) as e:
        return [f"cargo's resolved graph cannot be read ({e!r})"]
    if not found:
        return [f"no {CRATE} in the resolved graph: the ignores no longer match anything and should be removed"]
    return problems


def problems_in(root: Path) -> list[str]:
    try:
        return graph_problems(resolved_graph(root))
    except (ValueError, OSError) as e:
        return [str(e)]


def self_test() -> int:
    """Each rule meets a planted defect it must catch, and the allowed graph passes."""

    def graph(serde_features: list[str], other_features: list[str]) -> dict:
        return {
            "packages": [{"id": "serde_json 1.0.154", "name": CRATE}, {"id": "other 0.1.0", "name": "other"}],
            "resolve": {
                "nodes": [
                    {"id": "serde_json 1.0.154", "features": serde_features},
                    {"id": "other 0.1.0", "features": other_features},
                ]
            },
        }

    failures = []
    cases = [
        ("serde_json without raw_value, another crate's own raw_value feature", graph(["default", "std"], [FEATURE]), 0),
        ("serde_json with raw_value", graph(["default", FEATURE, "std"], []), 1),
        ("no serde_json at all", {"packages": [], "resolve": {"nodes": []}}, 1),
        ("no resolve section", {"packages": []}, 1),
        ("a node without features", {"packages": [{"id": "s", "name": CRATE}], "resolve": {"nodes": [{"id": "s"}]}}, 1),
    ]
    for name, metadata, want in cases:
        if len(graph_problems(metadata)) != want:
            failures.append(f"{name}: expected {want} problem(s), got {graph_problems(metadata)}")
    with tempfile.TemporaryDirectory() as directory:
        if not problems_in(Path(directory)):
            failures.append("a tree cargo cannot read passed")
    for failure in failures:
        print(f"check_serde_json_raw_value self-test: {failure}", file=sys.stderr)
    if failures:
        return 1
    print("check_serde_json_raw_value self-test: ok")
    return 0


def main(argv: list[str]) -> int:
    if argv == ["--self-test"]:
        return self_test()
    if argv and not (len(argv) == 2 and argv[0] == "--root"):
        print(__doc__, file=sys.stderr)
        return 2
    root = Path(argv[1]) if argv else Path(__file__).resolve().parent.parent
    problems = problems_in(root)
    for problem in problems:
        print(problem, file=sys.stderr)
    if problems:
        return 1
    print(f"{CRATE}: built without {FEATURE} in every resolved build")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
