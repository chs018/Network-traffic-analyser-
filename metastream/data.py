"""Dataset adapters. Only explicit, prediction-time fields leave this module."""

from dataclasses import dataclass
from pathlib import Path
import hashlib
import re
import tarfile
import xml.etree.ElementTree as ET

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split

CADENCE = {"abilene": 5, "geant": 15}
FLOW_FIELDS = {
    "cicids2017": [
        "flow_duration",
        "total_fwd_packets",
        "total_backward_packets",
        "total_length_of_fwd_packets",
        "total_length_of_bwd_packets",
        "flow_packets_s",
        "flow_bytes_s",
        "flow_iat_mean",
        "packet_length_std",
    ],
    "unsw_nb15": [
        "dur",
        "spkts",
        "dpkts",
        "sbytes",
        "dbytes",
        "rate",
        "sinpkt",
        "dinpkt",
        "sjit",
        "djit",
        "sload",
        "dload",
    ],
}
META = {
    "sampling_minutes",
    "hour",
    "weekday",
    "protocol",
    "service",
    "state",
    "capacity_mbps",
    "source_description",
    "collection_context",
    "network_type",
    "measurement_source",
    "operating_condition",
}
UNSW_RAW = """srcip sport dstip dsport proto state dur sbytes dbytes sttl dttl sloss dloss
service sload dload spkts dpkts swin dwin stcpb dtcpb smeansz dmeansz trans_depth
res_bdy_len sjit djit stime ltime sinpkt dinpkt tcprtt synack ackdat is_sm_ips_ports
ct_state_ttl ct_flw_http_mthd is_ftp_login ct_ftp_cmd ct_srv_src ct_srv_dst ct_dst_ltm
ct_src_ltm ct_src_dport_ltm ct_dst_sport_ltm ct_dst_src_ltm attack_cat label""".split()


def digest(path):
    with open(path, "rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def matrices(path, dataset):
    """Stream SNDlib XML directly from tgz without extracting archive members."""
    rows = []
    with tarfile.open(path, "r|gz") as archive:
        for member in archive:
            if not member.isfile() or not member.name.endswith(".xml"):
                continue
            if dataset not in member.name.lower() or member.size > 4_000_000:
                raise ValueError("Unexpected matrix archive member")
            root = ET.parse(archive.extractfile(member)).getroot()
            meta = root.find("{*}meta")
            if (
                meta.findtext("{*}unit") != "MBITPERSEC"
                or meta.findtext("{*}granularity") != f"{CADENCE[dataset]}min"
            ):
                raise ValueError("Inconsistent matrix units or cadence")
            values = [float(v.text) for v in root.findall(".//{*}demandValue")]
            if any(v < 0 or not np.isfinite(v) for v in values):
                raise ValueError("Invalid traffic demand")
            rows.append((meta.findtext("{*}time"), sum(values) if values else np.nan))
    frame = pd.DataFrame(rows, columns=["timestamp", "traffic_mbps"])
    frame["timestamp"] = pd.to_datetime(frame.timestamp, format="%Y%m%d-%H%M")
    return frame.sort_values("timestamp")


@dataclass
class Dataset:
    partitions: list
    features: list
    metadata: list
    quality: dict
    versions: dict


def _read(path, dataset):
    path = Path(path)
    if path.suffix in {".tgz", ".gz"} and dataset in CADENCE:
        return matrices(path, dataset)
    if dataset == "unsw_nb15":
        header = pd.read_csv(path, encoding="latin1", nrows=0)
        if (
            len(header.columns) == len(UNSW_RAW)
            and "label" not in header.columns.str.lower().str.strip()
        ):
            allowed = set(FLOW_FIELDS[dataset]) | {"proto", "service", "state", "ltime", "label"}
            return pd.read_csv(
                path,
                header=None,
                names=UNSW_RAW,
                usecols=lambda c: c in allowed,
                encoding="latin1",
                low_memory=False,
            )
    frame = pd.read_csv(path, encoding="latin1", low_memory=False)
    frame.columns = [re.sub(r"[^a-z0-9]+", "_", c.strip().lower()).strip("_") for c in frame]
    return frame


def load(cfg):
    ds = cfg["dataset"]
    forecast = ds in CADENCE
    if not forecast and ds not in FLOW_FIELDS:
        raise ValueError(f"Unknown dataset {ds}")
    paths = [Path(p) for p in cfg["paths"]]
    official = cfg.get("official_test")
    parts = []
    versions = {}
    for path in paths + ([Path(official)] if official else []):
        df = _read(path, ds)
        versions[str(path)] = digest(path)
        df["_official_test"] = bool(official and path == Path(official))
        parts.append(df)
    f = pd.concat(parts, ignore_index=True)
    raw = len(f)
    if forecast:
        f["time"] = pd.to_datetime(f["timestamp"], errors="raise")
        f["target"] = pd.to_numeric(f["traffic_mbps"], errors="coerce").replace(
            [np.inf, -np.inf], np.nan
        )
        f["traffic_mbps"] = f.target
        if (f.target < 0).any():
            raise ValueError("Negative demand")
        features = ["traffic_mbps"]
        f["sampling_minutes"] = CADENCE[ds]
        f["hour"] = f.time.dt.hour
        f["weekday"] = f.time.dt.dayofweek
    else:
        features = [c for c in FLOW_FIELDS[ds] if c in f]
        if not features or "label" not in f:
            raise ValueError("Expected a headered flow CSV with measurements and label")
        labels = f.label.astype("string").str.strip().str.lower().replace("", pd.NA)
        if ds == "cicids2017":
            allowed = labels.str.fullmatch(
                r"benign|bot|ddos|portscan|infiltration|heartbleed|ftp-patator|ssh-patator|dos .+|web attack.+",
                na=True,
            )
            if not allowed.all():
                raise ValueError("Unrecognised CIC-IDS2017 label. Check the file schema.")
        f["target"] = (
            labels.map({"0": 0, "1": 1})
            if ds == "unsw_nb15"
            else labels.ne("benign").where(labels.notna()).astype("Float64")
        )
        if "timestamp" in f:
            if not cfg.get("timestamp_format"):
                raise ValueError("Provide timestamp_format for flow start times")
            f["time"] = pd.to_datetime(f.timestamp, format=cfg["timestamp_format"])
            duration = "flow_duration" if ds == "cicids2017" else "dur"
            f["time"] += pd.to_timedelta(
                pd.to_numeric(f[duration], errors="raise"), unit="us" if ds == "cicids2017" else "s"
            )
        elif "ltime" in f:
            f["time"] = pd.to_datetime(f.ltime, unit="s")
        f = f.rename(columns={"proto": "protocol"})
        f[features] = (
            f[features].apply(pd.to_numeric, errors="coerce").replace([np.inf, -np.inf], np.nan)
        )
    for key, value in cfg.get("context", {}).items():
        if key not in {
            "capacity_mbps",
            "source_description",
            "collection_context",
            "network_type",
            "measurement_source",
            "operating_condition",
        }:
            raise ValueError("Unexpected context key")
        f[key] = value
    metadata = sorted(META.intersection(f.columns))
    if forecast and "capacity_mbps" in metadata:
        metadata.append("prior_utilisation")
    # Calendar fields are deliberately excluded on scheduled intrusion benchmarks.
    if not forecast:
        metadata = [c for c in metadata if c not in {"hour", "weekday"}]
    keep = list(
        dict.fromkeys(
            features
            + [c for c in metadata if c in f]
            + ["target", "_official_test"]
            + (["time"] if "time" in f else [])
        )
    )
    f = f[keep].copy()
    invalid = int(f.target.isna().sum())
    f = f.dropna(subset=["target"])
    # Deduplicate observable signatures independently of labels and split flags.
    signature = [c for c in keep if c not in {"target", "_official_test"}]
    duplicates = f.duplicated(signature)
    distinct_labels = f.drop_duplicates(signature + ["target"])
    conflicting_signatures = int(distinct_labels.duplicated(signature).sum())
    f = f.loc[~duplicates].copy()
    if forecast and f.time.duplicated().any():
        raise ValueError("Multiple demand values at the same time")
    timed = "time" in f
    if timed:
        if f.time.isna().any():
            raise ValueError("Missing decision timestamp in timed input")
        f = f.sort_values("time", kind="stable")
    split_seed = cfg.get("split_seed", 17)
    limit = cfg.get("limit")
    if limit and not official:
        f = f.iloc[:limit] if timed else f.sample(min(limit, len(f)), random_state=split_seed)
    if official:
        if forecast:
            raise ValueError("Official test option is for flow CSVs")
        tr, test = f.loc[~f._official_test], f.loc[f._official_test]
        if limit:
            tr = (
                tr.iloc[:limit]
                if timed
                else tr.sample(min(len(tr), limit), random_state=split_seed)
            )
            test = (
                test.iloc[:limit]
                if timed
                else test.sample(min(len(test), limit), random_state=split_seed)
            )
        if timed:
            if tr.time.max() >= test.time.min():
                raise ValueError("Official partition violates temporal order")
            boundary = tr.time.iloc[int(0.8 * len(tr))]
            train, val = tr[tr.time < boundary], tr[tr.time >= boundary]
        else:
            train, val = train_test_split(
                tr, test_size=0.2, stratify=tr.target, random_state=split_seed
            )
        policy = "official test / " + (
            "chronological validation" if timed else "stratified validation"
        )
    elif timed:
        a, b = [f.time.iloc[int(len(f) * p)] for p in (0.6, 0.8)]
        train, val, test = f[f.time < a], f[(f.time >= a) & (f.time < b)], f[f.time >= b]
        policy = "chronological 60/20/20"
    else:
        train, rest = train_test_split(f, test_size=0.4, stratify=f.target, random_state=split_seed)
        val, test = train_test_split(
            rest, test_size=0.5, stratify=rest.target, random_state=split_seed
        )
        policy = "stratified 60/20/20 (no timestamps)"
    splits = [train, val, test]
    if any(part.empty for part in splits):
        raise ValueError("Empty partition")
    quality = dict(
        raw_rows=raw,
        unusable_targets=invalid,
        duplicate_rows=int(duplicates.sum()),
        conflicting_signatures=conflicting_signatures,
        split_policy=policy,
        partitions=[len(x) for x in splits],
        missing=train[[c for c in features + metadata if c in train]].isna().mean().to_dict(),
        train_statistics=train[features].describe().to_dict(),
        train_correlation=train[features].corr().to_dict(),
    )
    if not forecast:
        quality["class_counts"] = [p.target.value_counts().to_dict() for p in splits]
    if timed:
        quality["periods"] = [[str(p.time.min()), str(p.time.max())] for p in splits]
    return Dataset(splits, features, metadata, quality, versions)
