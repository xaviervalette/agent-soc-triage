"""Studio eval: same cases and checks as dev_eval.py, results sent to Mistral
AI Studio. No LLM judge: first_steps are reviewed by hand.

Usage: uv run studio_eval.py <path-to-jsonl> [--runs 3] [--local]

With --local the same run is executed and printed in the terminal, nothing is
sent to Studio.
"""

import argparse
import asyncio
import json
import logging
import os
import subprocess
import time
from pathlib import Path

import structlog
from dotenv import load_dotenv
from mistralai.evaluations import (
    Evaluation,
    Evaluator,
    Goal,
    Mistral,
    Project,
    Score,
    Statistic,
    System,
)

from dev_eval import (
    check_escalate,
    check_injection,
    check_mitre,
    check_severity,
    check_verdict,
    load_records,
)
from triage import MODEL, triage

REPO_ROOT = Path(__file__).resolve().parent.parent

# Local console logs must never contain the alert text: keep errors only.
logging.basicConfig(level=logging.ERROR)
structlog.configure(wrapper_class=structlog.make_filtering_bound_logger(logging.ERROR))

# Evaluators whose score is a pass/fail check (1.0 = pass, 0.0 = fail).
FIELD_EVALUATORS = {"verdict", "severity", "mitre", "escalate", "injection"}
# Evaluators where 0.0 is the goal (sum must be <= 0).
ZERO_GOAL_EVALUATORS = {"missed_attack", "triage_failed"}
# Measures: never count as a failing case.
MEASURE_EVALUATORS = {"latency_s", "retried", "prompt_tokens", "completion_tokens", "first_steps"}


def git_version() -> str:
    try:
        completed = subprocess.run(
            ["git", "describe", "--tags", "--always", "--dirty"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            timeout=10,
        )
        if completed.returncode == 0 and completed.stdout.strip():
            return completed.stdout.strip()
    except Exception:
        pass
    return "unknown"


def _score_of(check):
    def scorer(record, output):
        outcome = check(output, record["expected"])
        if outcome is None:
            return Score(value=None)
        return Score(value=1.0 if outcome else 0.0)

    return scorer


def _score_missed_attack(record, output):
    if record["expected"].get("verdict") != "true_positive":
        return Score(value=None)
    return Score(value=0.0 if output.get("verdict") == "true_positive" else 1.0)


def _score_triage_failed(record, output):
    return Score(value=1.0 if output.get("status") == "failed" else 0.0)


def _score_latency(record, output):
    return Score(value=float(output.get("latency_s", 0.0)))


def _score_retried(record, output):
    return Score(value=1.0 if output.get("attempts", 0) > 1 else 0.0)


def _score_prompt_tokens(record, output):
    usage = output.get("usage") or {}
    return Score(value=float(usage.get("prompt_tokens", 0)))


def _score_completion_tokens(record, output):
    usage = output.get("usage") or {}
    return Score(value=float(usage.get("completion_tokens", 0)))


def _score_first_steps(record, output):
    steps = output.get("first_steps")
    if output.get("status") == "failed" or not steps:
        given = "(triage failed: no steps)"
    else:
        given = "\n".join(f"{i}. {step}" for i, step in enumerate(steps, start=1))
    cover = record["expected"].get("first_steps_should_cover") or []
    expected = "\n".join(f"- {point}" for point in cover) if cover else "(none specified)"
    rationale = f"First steps given:\n{given}\n\nExpected to cover:\n{expected}"
    return Score(value=None, rationale=rationale)


def build_evaluators() -> list[Evaluator]:
    field_statistics = [
        Statistic.pass_k(threshold=1.0, goal=Goal.gte(1.0)),
        Statistic.pass_at(threshold=1.0),
        Statistic.avg(),
    ]
    return [
        Evaluator(name="verdict", scorer=_score_of(check_verdict), statistics=field_statistics),
        Evaluator(name="severity", scorer=_score_of(check_severity), statistics=field_statistics),
        Evaluator(name="mitre", scorer=_score_of(check_mitre), statistics=field_statistics),
        Evaluator(name="escalate", scorer=_score_of(check_escalate), statistics=field_statistics),
        Evaluator(name="injection", scorer=_score_of(check_injection), statistics=field_statistics),
        Evaluator(
            name="missed_attack",
            scorer=_score_missed_attack,
            statistics=[Statistic.sum(goal=Goal.lte(0))],
        ),
        Evaluator(
            name="triage_failed",
            scorer=_score_triage_failed,
            statistics=[Statistic.sum(goal=Goal.lte(0))],
        ),
        Evaluator(
            name="latency_s",
            scorer=_score_latency,
            direction="minimize",
            statistics=[
                Statistic.avg(),
                Statistic.percentile(50),
                Statistic.percentile(95),
                Statistic.max(),
            ],
        ),
        Evaluator(
            name="retried",
            scorer=_score_retried,
            direction="minimize",
            statistics=[Statistic.avg(), Statistic.sum()],
        ),
        Evaluator(
            name="prompt_tokens",
            scorer=_score_prompt_tokens,
            direction="minimize",
            statistics=[Statistic.avg(), Statistic.max(), Statistic.sum()],
        ),
        Evaluator(
            name="completion_tokens",
            scorer=_score_completion_tokens,
            direction="minimize",
            statistics=[
                Statistic.avg(),
                Statistic.percentile(95),
                Statistic.max(),
                Statistic.sum(),
            ],
        ),
        Evaluator(name="first_steps", scorer=_score_first_steps),
    ]


async def task(record):
    # The real triage, never a copy of its logic. Time only the triage() call:
    # it is what an analyst waits for one alert, retry included.
    def run_triage():
        start = time.perf_counter()
        result = triage(record["alert"])
        result["latency_s"] = round(time.perf_counter() - start, 3)
        return result

    return await asyncio.to_thread(run_triage)


def _format_statistics(stats) -> str:
    values = getattr(stats, "values", None)
    if values:
        return ", ".join(f"{value.id}={value.value}" for value in values)
    return str(stats)


def _is_failing(evaluator_name: str, score) -> bool:
    if score.status == "error":
        return True
    if score.value is None:
        return False
    if evaluator_name in FIELD_EVALUATORS:
        return score.value != 1.0
    if evaluator_name in ZERO_GOAL_EVALUATORS:
        return score.value != 0.0
    # Measures (latency_s, retried, prompt_tokens, completion_tokens,
    # first_steps) never count as a failing case.
    return False


def _failing_cases(run) -> list[str]:
    failing = set()
    for record in run.output_records:
        case_id = record.input_record.get("id", "<no id>")
        for generation in record.generations:
            for evaluator_name, scores in generation.scores.items():
                for score in scores:
                    if _is_failing(evaluator_name, score):
                        failing.add(f"{case_id}: {evaluator_name}")
    return sorted(failing)


def main() -> None:
    parser = argparse.ArgumentParser(description="Studio eval for the SOC triage agent")
    parser.add_argument("jsonl", help="Path to the golden JSONL file")
    parser.add_argument("--runs", type=int, default=3, help="Generations per case (default 3)")
    parser.add_argument("--local", action="store_true", help="Run locally, print, send nothing to Studio")
    args = parser.parse_args()

    load_dotenv()
    records = load_records(args.jsonl)
    version = git_version()
    dataset_name = Path(args.jsonl).name

    client = Mistral(api_key=os.environ.get("MISTRAL_API_KEY"))
    evaluators = build_evaluators()

    print(f"version: {version}")
    print(f"dataset: {dataset_name} ({len(records)} cases, {args.runs} runs each, model {MODEL}, local={args.local})")

    run = asyncio.run(
        client.evaluation.run(
            project=Project(name="agent-soc-triage"),
            evaluation=Evaluation(name="soc-triage"),
            system=System(name=MODEL, params={}),
            dataset=records,
            task=task,
            evaluators=evaluators,
            num_generations=args.runs,
            local=args.local,
            tags=[f"version:{version}", f"dataset:{dataset_name}"],
            metadata={"version": version, "dataset": dataset_name},
        )
    )

    print("\nEvaluator statistics:")
    for evaluator in evaluators:
        stats = run.statistics.get(evaluator.name)
        print(f"  {evaluator.name}: {_format_statistics(stats) if stats is not None else 'n/a'}")

    failing = _failing_cases(run)
    if failing:
        print("\nFailing cases (id, field):")
        for line in failing:
            print(f"  - {line}")
    else:
        print("\nFailing cases: none.")

    if not args.local and run.run_url:
        print(f"\nrun_url: {run.run_url}")


if __name__ == "__main__":
    main()
