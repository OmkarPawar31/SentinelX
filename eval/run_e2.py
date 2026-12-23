"""E2: correlation value (alerts collapsed into incidents).

Reuses the real pipeline and measures how alerts are grouped into incidents:
reduction ratio, grouping purity, one-incident-per-scenario coverage, and
whether the multi-stage chain lands in a single incident.
"""

from __future__ import annotations

import argparse
import asyncio
import sys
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
from eval.metrics import compute_e2  # noqa: E402
from sentinelx.config import get_settings  # noqa: E402

TUNING_SEED = 1337
TEST_SEED = 2024


async def evaluate(seed: int) -> dict[str, object]:
    settings = get_settings()
    with temporary_dir() as tmp:
        dataset = parse_dataset(seed, Path(tmp))
    result = await run_pipeline(dataset=dataset, settings=settings)
    metrics = compute_e2(dataset.labels, result.alerts, result.incidents)
    run_doc = build_run_doc(
        kind="E2",
        dataset_id=dataset.dataset_id,
        seed=seed,
        metrics=metrics,
        notes=(
            "Correlation groups alerts by shared user/source IP within the "
            "configured window; purity is the share of alerts in an incident "
            "attributed to its dominant scenario; over-merge counts incidents "
            "holding alerts from at least two scenarios."
        ),
        settings=settings,
        dataset_hash=dataset.manifest_hash,
    )
    await store_run(run_doc, settings)
    write_result(f"e2_seed{seed}.json", run_doc)
    write_csv(
        f"e2_seed{seed}.csv",
        [{key: value for key, value in metrics.items() if key != "incidents"}],
    )
    write_csv(
        f"e2_seed{seed}_incidents.csv",
        [
            {**row, "scenarios": ",".join(row["scenarios"])}
            for row in metrics["incidents"]
        ],
    )
    await finish(settings)
    return metrics


def _print_row(seed: int, metrics: dict[str, object]) -> None:
    print(
        f"seed {seed}: alerts={metrics['alerts_total']} "
        f"incidents={metrics['incidents_total']} "
        f"reduction={metrics['alert_to_incident_reduction']}x "
        f"purity={metrics['grouping_purity']} "
        f"single_incident={metrics['scenarios_single_incident']}/"
        f"{metrics['scenarios_with_alerts']} "
        f"chain_linked={metrics['chain_linked_to_single_incident']}"
    )


async def main(seeds: list[int]) -> None:
    print("== E2 correlation value ==")
    for seed in seeds:
        metrics = await evaluate(seed)
        _print_row(seed, metrics)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run E2 correlation evaluation")
    parser.add_argument(
        "--seed",
        type=int,
        action="append",
        dest="seeds",
        help="Dataset seed(s) to evaluate; defaults to tuning + test seed",
    )
    args = parser.parse_args()
    asyncio.run(main(args.seeds or [TUNING_SEED, TEST_SEED]))
