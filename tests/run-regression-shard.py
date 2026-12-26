#!/usr/bin/env python3
"""Split the existing ordinary regression suite without losing test names."""

import argparse
from collections import Counter
import re
import subprocess


CARGO = ["cargo", "test", "--locked", "--offline"]
ALL_TARGETS = ["--all-targets"]
CLI_TARGETS = ["--test", "document_cli", "--test", "key_cli"]


def inventory(targets, filters):
    result = subprocess.run(
        CARGO + targets + ["--"] + filters
        + ["--list", "--format", "terse", "--color", "never"],
        stdout=subprocess.PIPE,
        text=True,
        check=True,
    )
    names = Counter()
    for line in result.stdout.splitlines():
        if not line or re.fullmatch(r"\d+ tests?, \d+ benchmarks?", line):
            continue
        name, separator, kind = line.rpartition(": ")
        if not separator or kind != "test" or not name:
            raise SystemExit(f"Unexpected regression test inventory line: {line!r}")
        names[name] += 1
    if not names:
        raise SystemExit("Empty regression test inventory")
    return names


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("shard", choices=("core", "cli"))
    parser.add_argument("cleanup_filter")
    parser.add_argument("resume_filter")
    args = parser.parse_args()
    if not args.cleanup_filter or not args.resume_filter:
        parser.error("the existing excluded suite filters must not be empty")
    filters = ["--skip", args.cleanup_filter, "--skip", args.resume_filter]

    # Both runners use the same CLI test targets and original exclusions.
    cli = inventory(CLI_TARGETS, filters)
    if args.shard == "cli":
        targets, selected = CLI_TARGETS, filters
    else:
        # Keep --all-targets so new test targets are included automatically.
        # libtest skip filters are substrings; explicitly list all three
        # inventories to detect collisions or any other coverage loss.
        original = inventory(ALL_TARGETS, filters)
        selected = filters + [
            item for name in sorted(cli) for item in ("--skip", name)
        ]
        core = inventory(ALL_TARGETS, selected)
        combined = core + cli
        if combined != original:
            raise SystemExit(
                "Regression shard coverage differs from the original filter: "
                f"missing={dict(original - combined)}, "
                f"unexpected={dict(combined - original)}"
            )
        print(
            f"Verified original {original.total()} = "
            f"core {core.total()} + CLI {cli.total()} test names",
            flush=True,
        )
        targets = ALL_TARGETS

    # Retain the original debug profile, test threading and skip filters.
    subprocess.run(CARGO + targets + ["--"] + selected, check=True)


if __name__ == "__main__":
    main()
