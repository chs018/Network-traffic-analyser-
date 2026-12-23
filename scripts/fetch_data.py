"""Download and verify the public benchmark files used by the pilot."""

import argparse
from pathlib import Path
from urllib.request import urlopen, Request
from tempfile import NamedTemporaryFile
from shutil import copyfileobj

from metastream.data import digest

UNSW = "https://huggingface.co/datasets/Mireu-Lab/UNSW-NB15/resolve/3eb02c4/"
SNDLIB = "https://sndlib.put.poznan.pl/download/"
FILES = {
    "abilene": [
        (
            "abilene.sndlib.tgz",
            SNDLIB + "directed-abilene-zhang-5min-over-6months-ALL.tgz",
            "74b144fd947a672ef49989de7bac028b02a96f39d17d4e3d5e61c862e9a48b30",
        )
    ],
    "geant": [
        (
            "geant.sndlib.tgz",
            SNDLIB + "directed-geant-uhlig-15min-over-4months-ALL.tgz",
            "3d5907990ea054a557c2d1e42d946f62a25893a3d8d675cf391685d6849607e5",
        )
    ],
    "unsw_nb15": [
        (
            "unsw-train.csv",
            UNSW + "train.csv",
            "734fe6642edf758f7c94d7d9149426b49d202fe8e7bf0bef47392489c3c0a559",
        ),
        (
            "unsw-test.csv",
            UNSW + "test.csv",
            "bec7dd5ec88dc2a0ccc7a07879d338395ed7421750f675fd0339e07dfe0648fa",
        ),
    ],
    "cicids2017": [
        (
            "cic-friday.csv",
            "https://huggingface.co/datasets/DarkingRayleigh/CIC-IDS2017/resolve/main/Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",
            "6ff1580f5f81c0ae28a26f7631721018577f5f7c5e0feac28b795fcfe7b411ee",
        )
    ],
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dataset", choices=list(FILES) + ["all"])
    args = parser.parse_args()
    root = Path("data/raw")
    root.mkdir(parents=True, exist_ok=True)
    for ds in FILES if args.dataset == "all" else [args.dataset]:
        for name, url, expected in FILES[ds]:
            path = root / name
            if path.exists():
                if digest(path) != expected:
                    raise ValueError(f"Existing {path} differs from pilot input")
            else:
                with NamedTemporaryFile(dir=root, delete=False) as temp:
                    tmp = Path(temp.name)
                try:
                    with (
                        urlopen(
                            Request(url, headers={"User-Agent": "MetaStream-research"}), timeout=60
                        ) as src,
                        tmp.open("wb") as out,
                    ):
                        copyfileobj(src, out)
                    if digest(tmp) != expected:
                        raise ValueError(f"Checksum mismatch for {name}")
                    # Hard-linking claims a new name atomically without overwriting another download.
                    path.hardlink_to(tmp)
                finally:
                    tmp.unlink(missing_ok=True)
            print(f"Verified {path}")


if __name__ == "__main__":
    main()
