#!/usr/bin/env python3
"""Run one disjoint part of the existing resume test filter; fail closed."""

import argparse
from collections import Counter
import re
import subprocess


CARGO = ["cargo", "test", "--locked", "--offline", "--all-targets", "--"]
SHARDS = ("resume", "resume-passphrase-state", "resume-passphrase-update-release")


def inventory(prefix):
    result = subprocess.run(
        CARGO + [prefix, "--list", "--format", "terse", "--color", "never"],
        stdout=subprocess.PIPE,
        text=True,
        check=True,
    )
    names = []
    for line in result.stdout.splitlines():
        if not line or re.fullmatch(r"\d+ tests?, \d+ benchmarks?", line):
            continue
        name, separator, kind = line.rpartition(": ")
        if not separator or kind != "test" or not name.startswith(prefix):
            raise SystemExit(f"Unexpected resume test inventory line: {line!r}")
        names.append(name)
    if not names or len(names) != len(set(names)):
        raise SystemExit("Empty or duplicate resume test inventory")
    return names


def partition(names, prefix):
    groups = {shard: [] for shard in SHARDS}
    for name in names:
        tail = name.removeprefix(prefix)
        if tail.startswith((
            "recovery_tests::passphrase_update::",
            "recovery_tests::passphrase_release_",
        )):
            shard = "resume-passphrase-update-release"
        elif tail.startswith((
            "recovery_tests::first_passphrase_",
            "recovery_tests::passphrase_",
        )):
            shard = "resume-passphrase-state"
        else:
            # All other current and future matches of the old filter.
            shard = "resume"
        groups[shard].append(name)

    if any(not group for group in groups.values()):
        raise SystemExit("At least one resume shard is empty")
    if Counter(name for group in groups.values() for name in group) != Counter(names):
        raise SystemExit("Resume shard coverage differs from the original filter")
    return groups


def run_selected(names):
    # Use the full Rust test names, not overlapping substring filters.
    # Keep the original all-targets, debug profile and default test threading.
    passed = Counter()
    with subprocess.Popen(
        CARGO + ["--exact", "--format", "pretty", "--color", "never"] + names,
        stdout=subprocess.PIPE,
        text=True,
        bufsize=1,
    ) as process:
        for line in process.stdout:
            print(line, end="", flush=True)
            match = re.fullmatch(r"test (.+) \.\.\. ok", line.rstrip("\r\n"))
            if match:
                passed[match.group(1)] += 1
        returncode = process.wait()
    if returncode:
        raise SystemExit(returncode)
    expected = Counter(names)
    if passed != expected:
        raise SystemExit(
            f"Resume results differ from selected tests: "
            f"missing={list((expected - passed).elements())}, "
            f"unexpected={list((passed - expected).elements())}"
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("shard", choices=SHARDS)
    parser.add_argument("prefix")
    args = parser.parse_args()
    if not args.prefix:
        parser.error("the original test filter must not be empty")

    groups = partition(inventory(args.prefix), args.prefix)
    for shard, names in groups.items():
        print(f"{shard}: {len(names)} selected from original filter", flush=True)
    selected = sorted(groups[args.shard])
    for name in selected:
        print(f"Selected: {name}", flush=True)
    run_selected(selected)
    print(f"Verified all {len(selected)} selected resume tests passed", flush=True)


if __name__ == "__main__":
    main()
