#!/usr/bin/env python3
"""Shows the results of compare.py as a table. Usage: scripts/compare-table.py <results.jsonl>"""
import collections, json, statistics, sys

rows = collections.defaultdict(list)
for line in open(sys.argv[1]):
    row = json.loads(line)
    rows[row["setup"]].append(row)
print(f"{'setup':26} runs  right  score  median tokens  median new tokens  median steps  median seconds  cost")
for setup, runs in sorted(rows.items()):
    def median(value):
        return statistics.median(value(run) for run in runs)
    right = sum(run["score"] == 2 for run in runs) / len(runs)
    points = sum(run["score"] for run in runs) / 2 / len(runs)
    print(f"{setup:26} {len(runs):4}  {right:5.0%}  {points:5.0%}  {median(lambda r: r['read_tokens'] + r['output_tokens']):13,.0f}  {median(lambda r: r['new_tokens']):17,.0f}  "
          f"{median(lambda r: r['steps']):12.0f}  {median(lambda r: r['seconds']):14.0f}  {sum(r['cost'] or 0 for r in runs):.2f}")
