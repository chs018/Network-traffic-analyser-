"""Metrics and paired inference on predictions at matching origins."""

import numpy as np
from sklearn import metrics as sk


def evaluate(y, scores, task, threshold=0.5, scale=None):
    if not np.isfinite(scores).all():
        raise ValueError("Non-finite predictions")
    if task == "forecast":
        error = scores - y
        denom = abs(y) + abs(scores)
        mae = float(np.abs(error).mean())
        mse = float(np.square(error).mean())
        return dict(
            mae=mae,
            mse=mse,
            rmse=np.sqrt(mse),
            smape=200
            * np.divide(abs(error), denom, out=np.zeros_like(error), where=denom != 0).mean(),
            mase=mae / scale if scale and scale > 0 else None,
        )
    pred = (scores >= threshold).astype(int)
    tn, fp, fn, tp = sk.confusion_matrix(y, pred, labels=[0, 1]).ravel()
    binary = len(np.unique(y)) == 2
    return dict(
        accuracy=sk.accuracy_score(y, pred),
        precision=sk.precision_score(y, pred, zero_division=0),
        recall=sk.recall_score(y, pred, zero_division=0),
        macro_f1=sk.f1_score(y, pred, labels=[0, 1], average="macro", zero_division=0),
        weighted_f1=sk.f1_score(y, pred, average="weighted", zero_division=0),
        roc_auc=sk.roc_auc_score(y, scores) if binary else None,
        average_precision=sk.average_precision_score(y, scores) if binary else None,
        pr_auc=sk.auc(*sk.precision_recall_curve(y, scores)[1::-1]) if binary else None,
        false_positive_rate=fp / (fp + tn) if fp + tn else None,
        confusion_matrix=[[int(tn), int(fp)], [int(fn), int(tp)]],
    )


def paired(reference, candidate, block=1, repeats=1000, seed=17):
    """Circular paired block bootstrap; losses must be aligned and ordered."""
    a, b = np.asarray(reference), np.asarray(candidate)
    if a.shape != b.shape or a.ndim != 1 or len(a) < 2 or not 1 <= block <= len(a):
        raise ValueError("Provide aligned losses and a valid block length")
    diff = a - b
    n = len(a)
    rng = np.random.default_rng(seed)
    means = np.empty(repeats)
    for i in range(repeats):
        starts = rng.integers(n, size=int(np.ceil(n / block)))
        indices = ((starts[:, None] + np.arange(block)) % n).flatten()[:n]
        means[i] = diff[indices].mean()
    effect = diff.mean()
    return dict(
        n=n,
        block=block,
        loss_reduction=effect,
        ci95=np.quantile(means, [0.025, 0.975]).tolist(),
        p_two_sided=(1 + np.sum(abs(means - effect) >= abs(effect))) / (repeats + 1),
        relative_percent=100 * effect / a.mean() if a.mean() else None,
    )


def aligned_comparison(a, b, block):
    if a.origin.duplicated().any() or b.origin.duplicated().any():
        raise ValueError("Origins must be unique")
    frame = a.merge(b, on="origin", suffixes=("_a", "_b"), validate="one_to_one")
    if (
        len(frame) != len(a)
        or len(frame) != len(b)
        or not np.array_equal(frame.actual_a, frame.actual_b)
    ):
        raise ValueError("Incompatible evaluation cohorts")
    return paired(frame.loss_a, frame.loss_b, block)


def seed_summary(frame, keys, metric):
    from scipy.stats import t

    agg = frame.groupby(keys, dropna=False)[metric].agg(["mean", "std", "count"]).reset_index()
    radius = t.ppf(0.975, agg["count"] - 1) * agg["std"] / np.sqrt(agg["count"])
    return agg.assign(ci_low=agg["mean"] - radius, ci_high=agg["mean"] + radius)
