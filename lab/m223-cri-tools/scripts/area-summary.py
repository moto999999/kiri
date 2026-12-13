#!/usr/bin/env python3
"""Map a critest inventory.tsv (state<TAB>name) to the M2.23 report areas.

One primary area per spec, by documented rules (first match wins).
Prints a Markdown table row set + totals. Host-side analysis only.
"""
import sys

AREAS = [
    "RuntimeService",
    "RunPodSandbox",
    "Container lifecycle",
    "ImageService",
    "Streaming",
    "Logs",
    "Stats/metrics",
    "Security/isolation",
    "Cleanup/concurrency",
]


def area(name):
    low = name.lower()
    if "runtime info" in low:
        return "RuntimeService"
    if "nri" in low:
        # Suite-unconfigured specs (no -nri-socket): count under the
        # lifecycle area they exercise; the report footnotes them.
        if "pod sandbox" in low and "container" not in low:
            return "RunPodSandbox"
        return "Container lifecycle"
    if "idempotence" in low:
        return "Cleanup/concurrency"
    if "metrics" in low or "descriptors" in low:
        return "Stats/metrics"
    if "benchmark" in low:
        if "image" in low:
            return "ImageService"
        if "container" in low and "podsandbox" not in low:
            return "Container lifecycle"
        return "RunPodSandbox"
    if "image manager" in low or "image consistency" in low or "image volume" in low or "image identifier" in low:
        return "ImageService"
    if "streaming" in low:
        return "Streaming"
    if "should support container exec" in low:
        return "Streaming"
    if "should support container log" in low or "reopening container log" in low or "support log" in low:
        return "Logs"
    if "stats" in low:
        return "Stats/metrics"
    if (
        "apparmor" in low
        or "security context" in low
        or "selinux" in low
        or "seccomp" in low
        or "nonewprivs" in low
        or "namespaceoption" in low
        or "usernamespaces" in low
        or "supplementalgroups" in low
        or "mount readonly" in low
        or "mount propagation" in low
        or "oom" in low
    ):
        return "Security/isolation"
    if "[k8s.io] podsandbox" in low:
        return "RunPodSandbox"
    return "Container lifecycle"


def main():
    counts = {a: {"passed": 0, "failed": 0, "skipped": 0, "pending": 0} for a in AREAS}
    total = {"passed": 0, "failed": 0, "skipped": 0, "pending": 0}
    for line in open(sys.argv[1]):
        line = line.rstrip("\n")
        if "\t" not in line:
            continue
        state, name = line.split("\t", 1)
        if not name.strip():
            continue
        a = area(name)
        if state in counts[a]:
            counts[a][state] += 1
            total[state] += 1
    print("| Area | Passed | Failed | Skipped | Not covered | Notes |")
    print("|---|---:|---:|---:|---:|---|")
    for a in AREAS:
        c = counts[a]
        print(f"| {a} | {c['passed']} | {c['failed']} | {c['skipped']} | - | |")
    print(f"| **Total** | {total['passed']} | {total['failed']} | {total['skipped']} | - | 142 named specs |")


if __name__ == "__main__":
    main()
