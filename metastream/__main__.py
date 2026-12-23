import argparse
from pathlib import Path

from .data import CADENCE, load
from .experiment import read_config, suite, write_json


def main():
    parser = argparse.ArgumentParser(description="Run local MetaStream experiments")
    parser.add_argument("command", choices=["run", "audit", "replay"])
    parser.add_argument("config")
    args = parser.parse_args()
    cfg = read_config(args.config)
    if args.command == "run":
        suite(cfg)
        return
    dataset = load(cfg)
    if args.command == "audit":
        print(dataset.quality)
        return
    from uuid import uuid4
    from .drift import replay

    root = Path(cfg.get("output", "research_runs")) / "replays" / uuid4().hex
    root.mkdir(parents=True)
    results = []
    for scenario in cfg.get(
        "scenarios", ["observed", "sudden", "gradual", "recurring", "temporal"]
    ):
        for policy in ["static", "periodic", "adaptive"]:
            for detector in ["adwin", "page_hinkley", "ks"]:
                df, stats = replay(
                    dataset.partitions[0],
                    dataset.partitions[-1],
                    CADENCE[cfg["dataset"]],
                    scenario,
                    policy,
                    detector,
                    cfg.get("replay_interval", 64),
                )
                file = f"{scenario}-{policy}-{detector}.csv"
                df.to_csv(root / file, index=False)
                results.append(dict(**stats, file=file))
    write_json(
        root / "replay.json",
        dict(dataset=cfg["dataset"], config=cfg, input_sha256=dataset.versions, results=results),
    )
    print(root)


if __name__ == "__main__":
    main()
