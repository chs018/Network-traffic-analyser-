"""Training-only input transforms and interventions on whole metadata fields."""

from dataclasses import dataclass, replace
import re
import numpy as np
import pandas as pd
from sklearn.preprocessing import StandardScaler

from .data import CADENCE

NUMERIC = {"sampling_minutes", "capacity_mbps", "prior_utilisation"}
TEXT = {"source_description"}


@dataclass
class Batch:
    x: np.ndarray
    meta: np.ndarray
    y: np.ndarray
    ids: np.ndarray
    last: np.ndarray
    seasonal: np.ndarray


class MetadataEncoder:
    """One numeric value or up to eight train-vocabulary token IDs per field, plus mask."""

    def fit(self, frame, fields):
        self.fields = list(fields)
        self.vocabs, self.stats = {}, {}
        for col in fields:
            if col in NUMERIC:
                s = pd.to_numeric(frame[col], errors="coerce").replace([np.inf, -np.inf], np.nan)
                self.stats[col] = (s.mean() if s.count() else 0.0, s.std(ddof=0) or 1.0)
            else:
                if col in {
                    "measurement_source",
                    "source_description",
                    "collection_context",
                    "network_type",
                    "operating_condition",
                } and frame[col].nunique() > max(32, 0.1 * len(frame)):
                    raise ValueError(f"High-cardinality {col} may identify individual observations")
                tokens = {token for v in frame[col].dropna() for token in self.tokens(col, v)}
                self.vocabs[col] = {token: i + 2 for i, token in enumerate(sorted(tokens))}
        return self

    @staticmethod
    def tokens(col, value):
        if col in TEXT:
            return re.findall(r"\w+", str(value).casefold())[:8]
        return [str(value).strip().casefold()]

    def transform(self, frame):
        values = np.zeros((len(frame), len(self.fields), 9), dtype="float32")
        for j, col in enumerate(self.fields):
            for i, value in enumerate(frame[col] if col in frame else [None] * len(frame)):
                if pd.isna(value) or str(value).strip() in {"", "-"}:
                    continue
                if col in self.stats:
                    value = pd.to_numeric(value, errors="coerce")
                    if not np.isfinite(value):
                        continue
                    mean, std = self.stats[col]
                    values[i, j, 0] = (value - mean) / std
                else:
                    tokens = self.tokens(col, value)
                    if not tokens:
                        continue
                    values[i, j, : len(tokens)] = [self.vocabs[col].get(t, 1) for t in tokens]
                values[i, j, -1] = 1
        return values


def intervene(batch, seed, missing=0.0, shuffle=False, remove=None):
    rng = np.random.default_rng(seed)
    m = batch.meta.copy()
    if shuffle:
        m = m[rng.permutation(len(m))]
    if missing:
        m[rng.random(m.shape[:2]) < missing] = 0
    if remove is not None:
        m[:, remove] = 0
    return replace(batch, meta=m)


def _examples(frame, features, cfg):
    ds = cfg["dataset"]
    if ds not in CADENCE:
        x = frame[features].to_numpy(dtype=float)[:, None, :]
        ids = (
            frame.time.astype(str) + "/" + frame.index.astype(str)
            if "time" in frame
            else frame.index
        )
        return x, frame, np.asarray(ids, dtype=str), np.zeros(len(x)), np.zeros(len(x)), features
    cadence = CADENCE[ds]
    minutes = cfg["window_minutes"]
    if minutes not in (1, 5, 15, 30, 60) or minutes % cadence:
        raise ValueError("Window must be supported by the native cadence")
    length, season = minutes // cadence, 1440 // cadence
    # Use identical forecast origins for every allowed history length and daily baseline.
    warm = max(60 // cadence, season) if cfg.get("daily_baseline", True) else 60 // cadence
    a = frame.target.to_numpy(dtype=float)
    discontinuity = frame.time.diff().ne(pd.Timedelta(minutes=cadence)).cumsum().to_numpy()
    idx = np.arange(warm, len(a))
    idx = idx[discontinuity[idx] == discontinuity[idx - warm]]
    if not len(idx):
        raise ValueError("Too few consecutive observations in a partition for this warm-up")
    history = a[idx[:, None] + np.arange(-length, 0)]
    count = np.arange(1, length + 1)
    mean = history.cumsum(axis=1) / count
    var = np.maximum(0.0, (history**2).cumsum(axis=1) / count - mean**2)
    delta = np.diff(history, prepend=history[:, :1], axis=1)
    features = [
        "demand_mbps",
        "running_mean_mbps",
        "running_std_mbps",
        "running_variance",
        "change_mbps",
        "min_mbps",
        "max_mbps",
        "volume_Mbit",
    ]
    channels = [
        history,
        mean,
        np.sqrt(var),
        var,
        delta,
        np.minimum.accumulate(history, axis=1),
        np.maximum.accumulate(history, axis=1),
        history * cadence * 60,
    ]
    # Capacity is context. Exclude capacity-derived channels from the traffic-only baseline.
    seasonal = a[idx - season] if warm >= season else np.full(len(idx), np.nan)
    targets = frame.iloc[idx].copy()
    if "capacity_mbps" in frame:
        capacity = pd.to_numeric(frame.capacity_mbps, errors="coerce").to_numpy(dtype=float)[
            idx - 1
        ]
        targets["prior_utilisation"] = np.divide(
            history[:, -1],
            capacity,
            out=np.full(len(capacity), np.nan),
            where=np.isfinite(capacity) & (capacity > 0),
        )
    return (
        np.stack(channels, axis=2),
        targets,
        targets.time.astype(str).to_numpy(),
        history[:, -1],
        seasonal,
        features,
    )


class Preprocessor:
    def fit(self, dataset, cfg):
        self.cfg = dict(cfg)
        self.columns = dataset.features
        x, target, *_, self.names = _examples(dataset.partitions[0], self.columns, cfg)
        flat = x.reshape(-1, len(self.names))
        self.medians = pd.DataFrame(flat).median().fillna(0).to_numpy()
        self.scaler = StandardScaler().fit(np.where(np.isfinite(flat), flat, self.medians))
        self.metadata = MetadataEncoder().fit(target, dataset.metadata)
        return self

    def transform(self, frame):
        x, target, ids, last, seasonal, _ = _examples(frame, self.columns, self.cfg)
        flat = x.reshape(-1, x.shape[-1])
        scaled = self.scaler.transform(np.where(np.isfinite(flat), flat, self.medians))
        return Batch(
            scaled.reshape(x.shape).astype("float32"),
            self.metadata.transform(target),
            target.target.to_numpy(dtype=float),
            ids,
            last,
            seasonal,
        )
