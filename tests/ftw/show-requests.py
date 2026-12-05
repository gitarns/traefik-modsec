"""Show what the service received for given go-ftw tests (request log of waf-ftw).

usage: show-requests.py <requests.jsonl> <test id>...   e.g. 931131-2
The test request is the one following the test's start marker request.
"""
import json
import sys

lines = [json.loads(l) for l in open(sys.argv[1], errors="replace").read().replace("\x00", "").splitlines() if l.strip()]
for test in sys.argv[2:]:
    for i, req in enumerate(lines):
        marker = next((v for k, v in req["headers"] if k.lower() == "x-crs-test"), "")
        if marker.startswith(test + "-") and marker.endswith("-s"):
            nxt = lines[i + 1] if i + 1 < len(lines) else None
            if nxt and not any(k.lower() == "x-crs-test" for k, _ in nxt["headers"]):
                hdrs = [h for h in nxt["headers"] if h[0] not in ("User-Agent", "Accept")]
                print(f"{test}: {nxt['method']} {nxt['uri']!r} {nxt['proto']} rules={nxt['rules']}")
                print(f"    headers={hdrs}")
            else:
                print(f"{test}: no request reached the WAF between the markers")
            break
    else:
        print(f"{test}: no start marker found")
