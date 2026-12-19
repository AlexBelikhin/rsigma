"""Run three inert, exact alert controls using the normal RSigma daemon CLI."""
import argparse
import hashlib
import json
import subprocess
import tempfile
from pathlib import Path

RULE_ID = "c50137a2-7244-4a46-9e7a-856b48071df0"
RULES = f"""title: Synthetic pulse
id: 5ee9e216-aba3-4916-8a3b-09ad66b2581a
logsource:
    category: fixture
detection:
    marker:
        action: pulse
    condition: marker
---
title: Three synthetic pulses
id: {RULE_ID}
correlation:
    type: event_count
    rules: [5ee9e216-aba3-4916-8a3b-09ad66b2581a]
    group-by: [group]
    timespan: 2m
    condition:
        gte: 3
"""
CASES = {
    "permuted_negative": [("head", "11:03:38.900"), ("expired", "11:03:38.100"), ("terminal", "11:05:38.500")],
    "sorted_negative": [("expired", "11:03:38.100"), ("head", "11:03:38.900"), ("terminal", "11:05:38.500")],
    "permuted_positive_at_cutoff": [("head", "11:03:38.900"), ("at-cutoff", "11:03:38.500"), ("terminal", "11:05:38.500")],
}


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def run(binary, rule_file, events):
    wire = "".join(json.dumps(event) + "\n" for event in events)
    command = [str(binary), "engine", "daemon", "-r", str(rule_file), "--input", "stdin",
               "--api-addr", "127.0.0.1:0", "--timestamp-fallback", "skip",
               "--include-event", "--correlation-event-mode", "full"]
    result = subprocess.run(command, input=wire, capture_output=True, text=True, timeout=30)
    if result.returncode:
        raise RuntimeError(f"daemon rc={result.returncode}\n{result.stderr[-3000:]}")
    records = [json.loads(line) for line in result.stdout.splitlines() if line.strip()]
    return [{"rule_id": row["rule_id"], "count": row["aggregated_value"], "events": row["events"]}
            for row in records if "correlation_type" in row]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rsigma", required=True, type=lambda s: Path(s).resolve(strict=True))
    args = parser.parse_args()
    receipt = {"rsigma_sha256": sha(args.rsigma), "cases": {}}
    with tempfile.TemporaryDirectory(prefix="rsigma-expiry-") as directory:
        rule_file = Path(directory) / "rules.yml"
        rule_file.write_text(RULES)
        for name, arrivals in CASES.items():
            events = [{"id": event_id, "action": "pulse", "group": "fixture",
                       "@timestamp": f"2026-10-12T{time}Z"} for event_id, time in arrivals]
            expected_hit = name == "permuted_positive_at_cutoff"
            expected = [{"rule_id": RULE_ID, "count": 3, "events": events}] if expected_hit else []
            receipt["cases"][name] = {"expected": expected, "actual": run(args.rsigma, rule_file, events)}
    receipt["passed"] = all(row["expected"] == row["actual"] for row in receipt["cases"].values())
    print(json.dumps(receipt, indent=2))
    raise SystemExit(0 if receipt["passed"] else 1)


if __name__ == "__main__":
    main()
