"""Check two sets of mixed workload traces produced by the balloon example."""

import argparse
import csv
import re
from pathlib import Path
from statistics import median


def measure(path, candidate):
    with path.open() as trace:
        rows = list(csv.DictReader(trace))
    log = path.with_suffix(".log").read_text()
    marks = dict(re.findall(r"^(start|compile|stream|streamed|done|refill|refilled) (\d+\.\d+)$", log, re.M))
    try:
        start, compile_at, stream, streamed, done, refill, end = (
            float(marks[key]) for key in "start compile stream streamed done refill refilled".split()
        )
    except KeyError as error:
        raise SystemExit(f"{path}: missing guest marker {error}") from error

    if not start < compile_at < stream < streamed <= done < refill < end:
        raise SystemExit(f"{path}: invalid guest timings")
    if len(rows) != 48:
        raise SystemExit(f"{path}: incomplete mixed run ({len(rows)} of 48 samples)")
    if int(rows[-1]["elapsed_ms"]) < (end - start) * 1000:
        raise SystemExit(f"{path}: trace ends before the allocation completes")
    # Guest pages are 4 KiB. The host footprint can stay flat while the balloon holds memory.
    held = max(int(row["inflated_pages"]) - int(row["deflated_pages"]) for row in rows) / 256
    if candidate and held <= 0:
        raise SystemExit(f"{path}: the balloon never inflated")
    peak = max(int(row["footprint_mib"]) for row in rows)
    return peak, held, done - compile_at, streamed - stream, end - refill, end - start


def summarize(name, paths, candidate):
    results = [measure(path, candidate) for path in paths]
    values = tuple(map(median, zip(*results)))
    print(name, *(round(value, 3) for value in values), sep=",")
    return values


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", nargs="+", required=True, type=Path)
    parser.add_argument("--candidate", nargs="+", required=True, type=Path)
    args = parser.parse_args()
    if len(args.baseline) != len(args.candidate):
        parser.error("use the same number of runs for both builds")
    print("median,peak_mib,held_mib,build_s,stream_s,refill_s,total_s")
    before = summarize("baseline", args.baseline, False)
    after = summarize("candidate", args.candidate, True)
    if after[-1] > 1.10 * before[-1]:
        raise SystemExit("workload took over 10% longer")


if __name__ == "__main__":
    main()
