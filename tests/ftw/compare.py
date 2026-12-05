"""Compare go-ftw's end-to-end results with the in-process mapping harness.

usage: compare.py <go-ftw -o json result> <WAF_CORPUS_REPORT from crs_corpus.rs> [known gaps file]
Exits 1 when the gaps differ from the known gaps (default tests/ftw/known-gaps.txt).
"""
import json
import os
import sys
from collections import Counter

ftw = json.load(open(sys.argv[1]))
harness = json.load(open(sys.argv[2]))

ok = set(ftw.get("success") or []) | set(ftw.get("forced-pass") or [])
failed = set(ftw.get("failed") or []) | set(ftw.get("forced-fail") or [])
skipped = set(ftw.get("skipped") or []) | set(ftw.get("ignored") or [])

common = [t for t in harness if t in ok or t in failed]
wire_pass = [t for t in common if harness[t]["wire"]]
e2e_pass_of_wire = [t for t in wire_pass if t in ok]
gaps = sorted(t for t in wire_pass if t in failed)
gains = sorted(t for t in common if t in ok and not harness[t]["wire"])
only_ftw = sorted(t for t in ok | failed if t not in harness)

print(f"go-ftw: {len(ok)} passed, {len(failed)} failed, {len(skipped)} skipped")
print(f"tests run by both: {len(common)}")
print(f"  passing in the harness (wire path): {len(wire_pass)}")
print(f"  of those, passing end to end:       {len(e2e_pass_of_wire)}")
print(f"  harness pass, end-to-end fail:      {len(gaps)}")
by_rule = Counter(t.split("-")[0] for t in gaps)
for rule, n in by_rule.most_common():
    print(f"    {rule}: {n}  ({', '.join(t for t in gaps if t.startswith(rule + '-'))})")
print(f"  end-to-end pass, harness fail:      {len(gains)}  {' '.join(gains[:20])}")
only_ok = [t for t in only_ftw if t in ok]
print(f"tests only go-ftw runs (encoded requests etc.): {len(only_ftw)}, {len(only_ok)} passing")

known_path = sys.argv[3] if len(sys.argv) > 3 else os.path.join(os.path.dirname(__file__), "known-gaps.txt")
known_name = os.path.basename(known_path)
known = {l.split()[0] for l in open(known_path) if l.strip() and not l.startswith("#")}
new, fixed = sorted(set(gaps) - known), sorted(known - set(gaps))
if new or fixed:
    print(f"gaps differ from {known_name}: new {new}, no longer failing {fixed}")
    sys.exit(1)
print(f"gaps match {known_name}")
