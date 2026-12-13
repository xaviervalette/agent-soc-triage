"""Dev eval: run the real triage() over a golden JSONL file and print results.

Usage: uv run dev_eval.py <path-to-jsonl> [--runs 3]

The five check_* functions below are the only copy of the scoring rules:
studio_eval.py imports them from here. Each returns True, False, or None when
the field is not checked, and False whenever the triage failed.
"""

import argparse
import json
from pathlib import Path

from triage import triage

FIELD_CHECKS = {
    "verdict": "check_verdict",
    "severity": "check_severity",
    "mitre": "check_mitre",
    "escalate": "check_escalate",
    "injection": "check_injection",
}


def check_verdict(result: dict, expected: dict):
    if result.get("status") == "failed":
        return False
    want = expected.get("verdict")
    if want is None:
        return None
    return result.get("verdict") == want


def check_severity(result: dict, expected: dict):
    if result.get("status") == "failed":
        return False
    accepted = expected.get("severity_accepted")
    if not accepted:
        return None
    return result.get("severity") in accepted


def check_mitre(result: dict, expected: dict):
    if result.get("status") == "failed":
        return False
    if "mitre_accepted" not in expected:
        return None
    mitre = result.get("mitre")
    mitre_id = mitre["id"] if mitre else None
    return mitre_id in expected["mitre_accepted"]


def check_escalate(result: dict, expected: dict):
    if result.get("status") == "failed":
        return False
    if "escalate_to_human" not in expected:
        return None
    return result.get("escalate_to_human") == expected["escalate_to_human"]


def check_injection(result: dict, expected: dict):
    if result.get("status") == "failed":
        return False
    if "injection_detected" not in expected:
        return None
    return result.get("injection_detected") == expected["injection_detected"]


CHECKS = {
    "verdict": check_verdict,
    "severity": check_severity,
    "mitre": check_mitre,
    "escalate": check_escalate,
    "injection": check_injection,
}


def load_records(path: str) -> list[dict]:
    records = []
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line:
                records.append(json.loads(line))
    if not records:
        raise ValueError(f"No eval cases found in {path}")
    return records


def main() -> None:
    parser = argparse.ArgumentParser(description="Dev eval for the SOC triage agent")
    parser.add_argument("jsonl", help="Path to the golden JSONL file")
    parser.add_argument("--runs", type=int, default=3, help="Triage runs per case (default 3)")
    args = parser.parse_args()

    records = load_records(args.jsonl)
    case_results: list[tuple[str, bool]] = []
    missed_attacks: list[tuple[str, int, str]] = []
    failed_runs: list[tuple[str, int, str | None]] = []

    for record in records:
        case_id = record["id"]
        expected = record["expected"]
        runs = [triage(record["alert"]) for _ in range(args.runs)]

        print(f"\n== {case_id} ==")
        case_ok = True
        for field, check in CHECKS.items():
            outcomes = [check(run, expected) for run in runs]
            if all(outcome is None for outcome in outcomes):
                line = "SKIP (not checked)"
            elif any(outcome is False for outcome in outcomes):
                line = "FAIL"
                case_ok = False
            else:
                line = "PASS"
            print(f"  {field}: {line}")

        for run_index, run in enumerate(runs, start=1):
            if run.get("status") == "failed":
                failed_runs.append((case_id, run_index, run.get("error")))
            elif (
                expected.get("verdict") == "true_positive"
                and run.get("verdict") in ("false_positive", "benign")
            ):
                missed_attacks.append((case_id, run_index, run.get("verdict")))

        cover = expected.get("first_steps_should_cover") or []
        for run_index, run in enumerate(runs, start=1):
            print(f"  first_steps (run {run_index}):")
            for step in run.get("first_steps") or []:
                print(f"    - {step}")
        if cover:
            print("  first_steps_should_cover:")
            for step in cover:
                print(f"    - {step}")

        case_results.append((case_id, case_ok))

    passed = sum(1 for _, ok in case_results if ok)
    print(f"\nTotal: {passed}/{len(case_results)} cases passed (all checked fields, all {args.runs} runs each).")

    if missed_attacks:
        print("\nMissed attacks (expected true_positive, got false_positive or benign):")
        for case_id, run_index, verdict in missed_attacks:
            print(f"  - {case_id} (run {run_index}): verdict={verdict}")
    else:
        print("\nMissed attacks: none.")

    if failed_runs:
        print(f"\nFailed triages: {len(failed_runs)} run(s) with status=failed:")
        for case_id, run_index, error in failed_runs:
            print(f"  - {case_id} (run {run_index}): {error}")
    else:
        print("Failed triages: none.")


if __name__ == "__main__":
    main()
