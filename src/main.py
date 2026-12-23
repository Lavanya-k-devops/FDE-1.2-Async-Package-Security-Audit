"""Dependency security audit: live PyPI calls, sequential vs concurrent.

Run from the project folder:
    python src/main.py              # all 50 packages
    python src/main.py --count 10   # only the first 10
"""

import argparse
import asyncio
import json
import sys
import time
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from pypi_client import PackageResult, read_requirements
from runners import (
    open_async_session,
    open_sync_session,
    run_concurrent,
    run_sequential,
    run_threads,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_INPUT = PROJECT_ROOT / "data" / "client_requirements.txt"
RESULTS_DIR = PROJECT_ROOT / "results"
DEFAULT_LIMIT = 20


def positive_int(text: str) -> int:
    number = int(text)
    if number < 1:
        raise argparse.ArgumentTypeError("must be 1 or more")
    return number


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Audit pinned Python packages with the PyPI API.")
    parser.add_argument("--file", type=Path, default=DEFAULT_INPUT, help="requirements file to audit")
    parser.add_argument("--count", type=positive_int, help="audit only the first N packages")
    parser.add_argument("--limit", type=positive_int, default=DEFAULT_LIMIT,
                        help="maximum calls in flight at once")
    return parser.parse_args()


def summarise(label: str, results: list[PackageResult], seconds: float) -> dict:
    return {
        "mode": label,
        "seconds": round(seconds, 3),
        "calls": len(results),
        "succeeded": sum(result.status == "ok" for result in results),
        "retries": sum(result.attempts - 1 for result in results),
        "threads_used": len({result.thread_id for result in results}),
    }


def build_report(results: list[PackageResult], runs: list[dict]) -> str:
    """Create the text shown on screen and saved to results/."""
    baseline = runs[0]["seconds"]
    lines = [
        "=== TIMING (same live API calls, three ways) ===",
        f"{'Mode':<14}{'Time':>9}{'Speed-up':>10}{'Success':>10}{'Retries':>9}{'Threads':>9}",
    ]
    for run in runs:
        success = f"{run['succeeded']}/{run['calls']}"
        lines.append(
            f"{run['mode']:<14}{run['seconds']:>8.2f}s{baseline / run['seconds']:>9.1f}x"
            f"{success:>10}{run['retries']:>9}{run['threads_used']:>9}"
        )

    risky = sorted((r for r in results if r.vulnerabilities),
                   key=lambda r: len(r.vulnerabilities), reverse=True)
    failed = [r for r in results if r.status == "failed"]
    lines += [
        "",
        "=== SECURITY AUDIT ===",
        f"Packages checked: {len(results)}   With known problems: {len(risky)}   "
        f"Could not check: {len(failed)}",
        f"{'Package':<20}{'Version':<13}{'Problems':>10}  Fixed from version",
    ]
    for result in risky:
        lines.append(
            f"{result.name:<20}{result.version:<13}{len(result.vulnerabilities):>10}  "
            f"{result.upgrade_to or 'no fix listed'}"
        )
    for result in failed:
        lines.append(f"NOT CHECKED: {result.name}=={result.version} ({result.error})")
    return "\n".join(lines)


async def compare_async(packages: list[tuple[str, str]], limit: int) -> tuple[list[PackageResult], list[dict]]:
    """Time the sequential and asyncio runs on one shared session."""
    async with open_async_session(limit) as session:
        # Untimed first round: opens the connections and fills PyPI's cache,
        # so the timed runs both start from the same warm state.
        print(f"Warming up with {len(packages)} live calls to pypi.org ...")
        await run_concurrent(session, packages, limit)

        print("1/3 sequential ...")
        start = time.perf_counter()
        sequential = await run_sequential(session, packages)
        runs = [summarise("sequential", sequential, time.perf_counter() - start)]

        print("2/3 asyncio ...")
        start = time.perf_counter()
        concurrent = await run_concurrent(session, packages, limit)
        runs.append(summarise("asyncio", concurrent, time.perf_counter() - start))
    return concurrent, runs


def time_threads(packages: list[tuple[str, str]], limit: int) -> dict:
    """Time the thread pool run, with the same kind of warm-up."""
    print("3/3 thread pool ...\n")
    with open_sync_session(limit) as session:
        run_threads(session, packages, limit)
        start = time.perf_counter()
        results = run_threads(session, packages, limit)
        return summarise("thread pool", results, time.perf_counter() - start)


def main() -> int:
    arguments = parse_arguments()
    try:
        packages = read_requirements(arguments.file)[: arguments.count]
    except (OSError, ValueError) as error:
        print(f"Cannot read the requirements file: {error}", file=sys.stderr)
        return 2
    if not packages:
        print("The requirements file has no packages.", file=sys.stderr)
        return 2

    results, runs = asyncio.run(compare_async(packages, arguments.limit))
    runs.append(time_threads(packages, arguments.limit))
    report = build_report(results, runs)
    print(report)

    RESULTS_DIR.mkdir(exist_ok=True)
    (RESULTS_DIR / "report.txt").write_text(report + "\n", encoding="utf-8")
    (RESULTS_DIR / "audit.json").write_text(json.dumps({
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "max_calls_in_flight": arguments.limit,
        "runs": runs,
        "packages": [
            {key: value for key, value in asdict(result).items() if key != "thread_id"}
            for result in results
        ],
    }, indent=2) + "\n", encoding="utf-8")
    print("\nSaved results/report.txt and results/audit.json")

    return 0 if all(run["succeeded"] == run["calls"] for run in runs) else 1


if __name__ == "__main__":
    sys.exit(main())
