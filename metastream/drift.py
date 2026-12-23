"""Chronological test-then-update replay of a one-lag traffic forecaster."""

from collections import deque
from time import perf_counter
import tracemalloc
import numpy as np
import pandas as pd
from scipy.stats import ks_2samp
from sklearn.linear_model import Ridge
from river import drift


def replay(train, test, minutes, scenario, policy, detector, interval=64):
    if interval < 8:
        raise ValueError("Replay interval must be at least 8")
    if policy not in {"static", "periodic", "adaptive"} or scenario not in {
        "observed",
        "sudden",
        "gradual",
        "recurring",
        "temporal",
    }:
        raise ValueError("Unknown replay protocol")
    indices = np.arange(len(test))
    start, end = len(test) // 3, 2 * len(test) // 3
    active = indices >= start
    scale = train.target.std() or 1.0
    observed = test.target.to_numpy().copy()
    # Synthetic interventions on the held-out series are labelled in the artifacts.
    if scenario == "sudden":
        observed += scale * 2 * active
    if scenario == "gradual":
        observed += 2 * scale * np.clip((indices - start) / max(1, end - start), 0, 1)
    if scenario == "recurring":
        observed += 2 * scale * (active & (indices < end))
    if scenario == "temporal":
        observed += scale * active * np.sin(2 * np.pi * indices * minutes / 1440)
    changes = [] if scenario == "observed" else [start]
    if scenario == "recurring":
        changes.append(end)
    ad = (
        drift.ADWIN()
        if detector == "adwin"
        else drift.PageHinkley()
        if detector == "page_hinkley"
        else None
    )
    if ad is None and detector != "ks":
        raise ValueError("Unknown detector")
    delta = pd.Timedelta(minutes=minutes)
    pairs = [
        (a, b)
        for a, b, step in zip(
            train.target.iloc[:-1], train.target.iloc[1:], train.time.diff().iloc[1:]
        )
        if step == delta
    ]
    history = deque(pairs[-interval * 2 :], maxlen=interval * 2)

    def fit():
        arr = np.array(history)
        return Ridge(alpha=1.0).fit(arr[:, :1], arr[:, 1])

    model = fit()
    errors = deque(maxlen=2 * interval)
    alarms, records = [], []
    tracemalloc.start()
    begin = perf_counter()
    try:
        for i in range(1, len(observed)):
            if test.time.iloc[i] - test.time.iloc[i - 1] != delta:
                continue
            x, y = observed[i - 1 : i], observed[i]
            p = float(model.coef_[0] * x[0] + model.intercept_)
            err = abs(p - y)
            errors.append(err / scale)
            if ad is not None:
                ad.update(err / scale)
                alarm = ad.drift_detected
            else:
                e = list(errors)
                alarm = (
                    len(e) == 2 * interval
                    and i % interval == 0
                    and ks_2samp(e[:interval], e[interval:]).pvalue < 0.01
                )
            if alarm:
                alarms.append(i)
            records.append(
                dict(
                    step=i,
                    time=str(test.time.iloc[i]),
                    actual=y,
                    predicted=p,
                    error=err,
                    alarm=bool(alarm),
                )
            )
            history.append((x[0], y))
            if (policy == "periodic" and i % interval == 0) or (policy == "adaptive" and alarm):
                model = fit()
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    elapsed = perf_counter() - begin
    timeline = pd.DataFrame(records)
    if timeline.empty:
        raise ValueError("No contiguous pairs for replay")
    # Only injected boundaries have known timing. Count one match per boundary.
    matched, delays, recovery = set(), [], []
    baseline = timeline.loc[timeline.step < start, "error"].mean()
    rolling = timeline.error.rolling(min(16, interval)).mean()
    for j, c in enumerate(changes):
        stop = changes[j + 1] if j + 1 < len(changes) else len(observed)
        candidates = [v for v in alarms if c <= v < min(stop, c + interval)]
        delays.append(candidates[0] - c if candidates else None)
        if candidates:
            matched.add(candidates[0])
        recovered = timeline.loc[
            (timeline.step >= c + 15) & (timeline.step < stop) & (rolling <= baseline), "step"
        ]
        recovery.append(int(recovered.iloc[0] - c) if len(recovered) else None)
    return timeline, dict(
        policy=policy,
        scenario=scenario,
        detector=detector,
        mae=timeline.error.mean(),
        changes=changes,
        detection_delay_steps=delays,
        recovery_steps=recovery,
        false_alarms_per_observation=(len(alarms) - len(matched)) / len(timeline)
        if changes
        else None,
        missed_changes=delays.count(None) if changes else None,
        mae_change=timeline.loc[timeline.step >= start, "error"].mean() - baseline,
        peak_python_bytes=peak,
        observations_per_second=len(timeline) / elapsed,
    )
