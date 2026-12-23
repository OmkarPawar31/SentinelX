"""E1: detection accuracy on the synthetic dataset.

Runs the real parser + detection + alert-processing pipeline over one or more
seeds, matches produced alerts to scenario labels, and stores the metrics in
``eval_runs`` (read by the dashboard) and ``eval/results``.
"""

from __future__ import annotations

import argparse
import asyncio
import sys
from datetime import datetime
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
for _candidate in (_ROOT, _ROOT / "backend"):
    if _candidate.is_dir() and str(_candidate) not in sys.path:
        sys.path.insert(0, str(_candidate))

from eval.harness import (  # noqa: E402
    build_run_doc,
    finish,
    parse_dataset,
    run_pipeline,
    store_run,
    temporary_dir,
    write_csv,
    write_result,
)
from eval.metrics import compute_e1  # noqa: E402
from sentinelx.config import get_settings  # noqa: E402

TUNING_SEED = 1337
TEST_SEED = 2024


async def evaluate(seed: int) -> dict[str, object]:
    settings = get_settings()
    with temporary_dir() as tmp:
        dataset = parse_dataset(seed, Path(tmp))
    result = await run_pipeline(dataset=dataset, settings=settings)
    timestamps = [
        event["timestamp"]
        for event in dataset.events
        if isinstance(event.get("timestamp"), datetime)
    ]
    metrics = compute_e1(
        dataset.labels,
        result.alerts,
        dataset_start=min(timestamps) if timestamps else None,
        dataset_end=max(timestamps) if timestamps else None,
    )
    metrics["pipeline"] = {
        "linux_lines": dataset.linux_lines,
        "windows_lines": dataset.windows_lines,
        "parsed_events": len(dataset.events),
        "parse_failures": dataset.parse_failures,
        "events_inserted": result.events_inserted,
        "elapsed_seconds": result.elapsed_seconds,
    }
    run_doc = build_run_doc(
        kind="E1",
        dataset_id=dataset.dataset_id,
        seed=seed,
        metrics=metrics,
        notes=(
            "Episode matching is one-to-one by expected rule id, entity overlap "
            "and time overlap with a two-minute span tolerance; the held-out "
            "seed is not used to tune any rule."
        ),
        settings=settings,
        dataset_hash=dataset.manifest_hash,
    )
    await store_run(run_doc, settings)
    write_result(f"e1_seed{seed}.json", run_doc)
    per_rule = metrics["per_rule"]
    write_csv(
        f"e1_seed{seed}_per_rule.csv",
        [{"rule_id": rule_id, **row} for rule_id, row in per_rule.items()],
    )
    write_csv(
        f"e1_seed{seed}_scenarios.csv",
        [
            {
                **scenario,
                "expected_rule_ids": ",".join(scenario["expected_rule_ids"]),
                "matched_rule_ids": ",".join(scenario["matched_rule_ids"]),
                "missing_rule_ids": ",".join(scenario["missing_rule_ids"]),
            }
            for scenario in metrics["scenarios"]
        ],
    )
    write_csv(
        f"e1_seed{seed}_benign_windows.csv",
        [{**metrics["benign_window_fpr"]}],
    )
    await finish(settings)
    return metrics


def _print_row(seed: int, metrics: dict[str, object]) -> None:
    print(
        f"seed {seed}: TP={metrics['true_positives']} "
        f"FP={metrics['false_positives']} FN={metrics['false_negatives']} "
        f"precision={metrics['precision']} recall={metrics['recall']} "
        f"F1={metrics['f1']} coverage={metrics['scenario_coverage']}"
    )


async def main(seeds: list[int]) -> None:
    print("== E1 detection accuracy ==")
    for seed in seeds:
        metrics = await evaluate(seed)
        _print_row(seed, metrics)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run E1 detection evaluation")
    parser.add_argument(
        "--seed",
        type=int,
        action="append",
        dest="seeds",
        help="Dataset seed(s) to evaluate; defaults to tuning + test seed",
    )
    args = parser.parse_args()
    asyncio.run(main(args.seeds or [TUNING_SEED, TEST_SEED]))
