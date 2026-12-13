#!/usr/bin/env python3
"""Parse a ginkgo v2 JSON report (critest) into an inventory TSV + counts.

Usage: parse-report.py <critest.json> [out.tsv]
Columns: state <tab> full-test-name
Also prints total/passed/failed/skipped/pending counts to stdout.
Handles the ginkgo v2 report shape: a list containing one suite dict
with a SpecReports list (State / ContainerHierarchyTexts /
LeafNodeText), plus flatter variants for robustness.
Host-side analysis helper only — it never reads a runtime socket.
"""
import collections
import json
import sys


def load_specs(path):
    data = json.load(open(path))
    specs = []

    def collect(item):
        if isinstance(item, dict) and "SpecReports" in item:
            specs.extend(item["SpecReports"])
        elif isinstance(item, dict) and "specs" in item:
            specs.extend(item["specs"])
        elif isinstance(item, dict):
            specs.append(item)

    if isinstance(data, list):
        for item in data:
            collect(item)
    elif isinstance(data, dict):
        collect(data)
    return specs


def spec_name(s):
    texts = [
        t
        for t in (s.get("ContainerHierarchyTexts") or s.get("text") or [])
        if isinstance(t, str) and t.strip()
    ]
    leaf = s.get("LeafNodeText") or ""
    parts = texts + ([leaf] if leaf else [])
    return " / ".join(p for p in parts if p)


def spec_state(s):
    return str(s.get("State") or s.get("state") or "?").lower()


def main():
    path = sys.argv[1]
    out = sys.argv[2] if len(sys.argv) > 2 else None
    specs = load_specs(path)
    counts = collections.Counter()
    rows = []
    for s in specs:
        state = spec_state(s)
        counts[state] += 1
        rows.append(f"{state}\t{spec_name(s)}")
    if out:
        with open(out, "w") as f:
            f.write("\n".join(rows) + "\n")
    # The suite's own headline counts exclude the empty-name suite
    # pseudo-report ginkgo emits; report both raw and named totals.
    named = [r for r in rows if r.split("\t", 1)[1].strip()]
    passed = counts.get("passed", 0)
    print(
        f"reports={len(specs)} named={len(named)} "
        f"passed={passed} failed={counts.get('failed',0)} "
        f"skipped={counts.get('skipped',0)} pending={counts.get('pending',0)}"
    )
    if out:
        print(f"inventory written: {out}")


if __name__ == "__main__":
    main()
