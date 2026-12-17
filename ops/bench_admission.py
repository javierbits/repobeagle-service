"""Deterministic one-week admission simulation benchmark (not a unit test)."""

import argparse
import json
import random
import time

from rb_service.admission import AdmissionConfig, _iso, simulate


def build_events(rate=750.0, seed=1234):
    rng = random.Random(seed)
    start = 1800000000.0
    week = 7 * 86400
    count = int(rate * 168)
    events = []
    for i in range(count):
        ts = start + (i + rng.random()) * (week / count)
        hot = rng.random() < 0.25
        publisher = "hotorg" if hot else f"pub{rng.randrange(400)}"
        r = rng.random()
        if r < 0.08:
            change_class, cost = "code_or_loader_change", 2_000_000
        elif r < 0.30:
            change_class, cost = "weight_change", 80_000_000
        elif r < 0.60:
            change_class, cost = "metadata_change", 20_000
        else:
            change_class, cost = "docs_only", 10_000
        events.append(
            {
                "repo": f"{publisher}/model{rng.randrange(300)}",
                "sha": f"{i:040x}",
                "spec": "v2:" + "a" * 64,
                "action": "download",
                "visibility": "public",
                "observed_at": _iso(ts),
                "change_class": change_class,
                "estimated_bytes": cost,
                "curated": rng.random() < 0.10,
                "watched": rng.random() < 0.02,
                "previously_trusted": False,
                "provider": "huggingface",
                "publisher": publisher,
            }
        )
    return events, start, start + week


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rate", type=float, default=750.0)
    parser.add_argument("--capacities", default="6,12,24,60")
    args = parser.parse_args()
    events, start, end = build_events(args.rate)
    cfg = AdmissionConfig(max_queue_jobs=500, max_per_publisher=3, max_provider_share=0.4)
    for capacity in [float(x) for x in args.capacities.split(",")]:
        started = time.monotonic()
        result = simulate(events, cfg, capacity_per_hour=capacity, start=start, end=end)
        print(
            json.dumps(
                {
                    "capacity_per_hour": capacity,
                    "wall_s": round(time.monotonic() - started, 2),
                    **{
                        key: result[key]
                        for key in (
                            "arrivals",
                            "admitted",
                            "admitted_curated",
                            "admitted_watched",
                            "deferred_total",
                            "deferred",
                            "unique_jobs",
                            "changed_weights",
                            "peak_backlog",
                            "remaining_backlog",
                            "wait_seconds",
                            "starved",
                            "estimated_download_bytes",
                            "storage_growth_bytes",
                            "projected_catchup_seconds",
                        )
                    },
                },
                sort_keys=True,
            )
        )


if __name__ == "__main__":
    main()
