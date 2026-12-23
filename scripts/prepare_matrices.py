"""Convert an official matrix archive once, preserving its provenance."""

import argparse
import json
from pathlib import Path

from metastream.data import CADENCE, digest, matrices


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dataset", choices=CADENCE)
    parser.add_argument("archive", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    frame = matrices(args.archive, args.dataset)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    frame.to_csv(args.output, index=False)
    manifest = dict(
        dataset=args.dataset,
        archive_sha256=digest(args.archive),
        csv_sha256=digest(args.output),
        rows=len(frame),
        unit="Mbit/s",
    )
    args.output.with_suffix(".json").write_text(json.dumps(manifest, indent=2))
    print(json.dumps(manifest))


if __name__ == "__main__":
    main()
