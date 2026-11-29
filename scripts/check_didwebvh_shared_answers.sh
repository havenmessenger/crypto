#!/usr/bin/env bash
# The did_webvh shared answers (tests/vectors/didwebvh/answers.txt and uri_successors.json) are the same files, byte for
# byte, as the interop repository's copies at the revision tests/vectors/didwebvh/PROVENANCE names. This crate's tests
# hold its reader to its copy and the interop hub's tests hold that reader to the interop copy, so a difference between
# the two copies would let the readers drift apart unseen. Run by CI, which has network; the unit tests stay offline.
set -euo pipefail

dir="tests/vectors/didwebvh"
# INTEROP_REV overrides the pinned revision: the scheduled job passes `main`, to see the interop answers moving before
# the pin is bumped.
rev="${INTEROP_REV:-$(sed -n 's/^interop revision: \([0-9a-f]\{40\}\)$/\1/p' "$dir/PROVENANCE")}"
if [ -z "$rev" ]; then
    echo "check_didwebvh_shared_answers: $dir/PROVENANCE names no interop revision (a line 'interop revision: <40 hex>')" >&2
    exit 1
fi
base="${INTEROP_RAW_BASE:-https://raw.githubusercontent.com/havenmessenger/interop}"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
status=0
for name in answers.txt uri_successors.json; do
    if ! curl -fsSL --retry 3 "$base/$rev/$dir/$name" -o "$work/$name"; then
        echo "check_didwebvh_shared_answers: could not fetch $name at interop $rev" >&2
        status=1
        continue
    fi
    if cmp -s "$dir/$name" "$work/$name"; then
        echo "OK $name matches interop $rev"
    else
        echo "check_didwebvh_shared_answers: $dir/$name differs from the interop copy at $rev:" >&2
        diff "$dir/$name" "$work/$name" | head -20 >&2 || true
        status=1
    fi
done
exit "$status"
