"""Publish aggregate pilot evidence without raw flows or model binaries."""

from pathlib import Path
import json
import pandas as pd
from metastream.experiment import read_runs, compare, write_json


def main():
    out = Path("docs/results")
    out.mkdir(parents=True, exist_ok=True)
    rows, stress, comparisons = [], [], []
    entries = []
    for group in ["research_runs", "research_tuned"]:
        cohort = [(p, r) for p, r in read_runs(group) if r["provenance"] == "public benchmark"]
        for p, r in cohort:
            row = {
                key: r[key]
                for key in [
                    "id",
                    "dataset",
                    "model",
                    "fusion",
                    "window_minutes",
                    "seed",
                    "test_n",
                    "timestamp",
                    "origin_digest",
                ]
            }
            row.update(protocol=group, **r["performance"])
            rows.append(
                {
                    **row,
                    **{k: v for k, v in r["metrics"].items() if isinstance(v, (float, int))},
                    "transfer_mae": r["transfer"]["metrics"]["mae"] if r["transfer"] else None,
                }
            )
            for i in r["robustness"]:
                stress.append(
                    {
                        **{
                            k: row[k]
                            for k in [
                                "id",
                                "dataset",
                                "model",
                                "fusion",
                                "window_minutes",
                                "seed",
                                "protocol",
                            ]
                        },
                        **{k: v for k, v in i.items() if k != "confusion_matrix"},
                    }
                )
            if group == "research_runs":
                entries.append((p, r))
    if not rows:
        raise SystemExit("No completed public benchmark runs")
    for p, r in entries:
        baseline = "naive" if r["task"] == "forecast" else "transformer"
        ref = next(
            (
                (q, s)
                for q, s in entries
                if s["model"] == baseline
                and s["fusion"] == "none"
                and all(
                    r[k] == s[k]
                    for k in ["dataset", "window_minutes", "seed", "origin_digest", "input_sha256"]
                )
            ),
            None,
        )
        if ref and p != ref[0]:
            comparisons.append(
                dict(reference=ref[1]["id"], candidate=r["id"], **compare(ref, (p, r)))
            )
    pd.DataFrame(rows).to_csv(out / "runs.csv", index=False)
    pd.DataFrame(stress).to_csv(out / "metadata_stress.csv", index=False)
    write_json(out / "paired.json", comparisons)
    replay = []
    for path in sorted(Path("research_runs/replays").glob("*/replay.json")):
        r = json.loads(path.read_text())
        if r["config"]["provenance"] == "public benchmark":
            replay.extend(dict(dataset=r["dataset"], **v) for v in r["results"])
    pd.DataFrame(replay).to_csv(out / "replay.csv", index=False)
    print(
        f"Exported {len(rows)} runs, {len(stress)} interventions and {len(replay)} replay settings."
    )


if __name__ == "__main__":
    main()
