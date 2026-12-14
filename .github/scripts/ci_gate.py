"""Evaluate GitHub's complete needs context and emit a small gate summary."""

import argparse
import json
import os
from pathlib import Path

from ci_policy import CiPolicyError, evaluate_gate


def evaluate_gate_json(payload):
    if not isinstance(payload, str):
        raise CiPolicyError("malformed-needs-json")
    try:
        needs = json.loads(payload)
    except json.JSONDecodeError:
        raise CiPolicyError("malformed-needs-json") from None
    return evaluate_gate(needs)


def write_gate_summary(payload, summary_path):
    summary = evaluate_gate_json(payload)
    if summary_path is not None:
        summary_path = Path(summary_path)
        temporary = summary_path.with_name(summary_path.name + ".tmp")
        temporary.write_text(
            json.dumps(summary, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
            newline="\n",
        )
        temporary.replace(summary_path)
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--summary", type=Path)
    args = parser.parse_args()
    try:
        summary = write_gate_summary(os.environ.get("NEEDS_JSON", ""), args.summary)
    except (CiPolicyError, OSError) as error:
        code = str(error) if isinstance(error, CiPolicyError) else "summary-io-error"
        parser.exit(1, f"CI gate failed: {code}\n")
    print(json.dumps(summary, sort_keys=True))


if __name__ == "__main__":
    main()
