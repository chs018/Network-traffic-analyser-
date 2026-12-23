"""Run immutable, local, file-backed experiments."""

from dataclasses import replace
from datetime import datetime, timezone
from importlib import metadata
from pathlib import Path
from time import perf_counter
import hashlib
import json
import platform
import uuid

import numpy as np
import pandas as pd
import psutil
import yaml

from .data import CADENCE, load
from .encoding import Preprocessor, intervene
from .evaluation import aligned_comparison, evaluate
from .explain import explain
from .models import DEEP, Estimator


def clean(v):
    if isinstance(v, dict):
        return {str(k): clean(value) for k, value in v.items()}
    if isinstance(v, (list, tuple)):
        return [clean(i) for i in v]
    if isinstance(v, np.generic):
        return clean(v.item())
    if isinstance(v, float) and not np.isfinite(v):
        return None
    return v


def write_json(path, data):
    path.write_text(json.dumps(clean(data), indent=2, allow_nan=False), encoding="utf-8")


def read_config(path):
    cfg = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    if cfg.get("provenance") not in {"public benchmark", "demonstration"}:
        raise ValueError("Declare dataset provenance")
    return cfg


def report(run):
    lines = [
        f"# {run['dataset']} · {run['model']} · {run['fusion']} fusion",
        "",
        f"Run `{run['id']}` used {run['provenance']} data. Split policy was {run['quality']['split_policy']}.",
        f"Seed {run['seed']}. Held-out observations {run['test_n']}.",
        "",
        "| Held-out metric | Value |",
        "|---|---:|",
    ]
    lines += [
        f"| {k} | {v:.6g} |" for k, v in run["metrics"].items() if isinstance(v, (float, int))
    ]
    lines += [
        "",
        "Input versions, validation scores, measurement settings and the full configuration are in run.json.",
        "Intervals and comparisons apply only to the sampled dataset and period.",
    ]
    lines += [
        "",
        "## Evaluation cohort",
        "",
        f"Split sizes before windowing: {run['quality']['partitions']}.",
        f"Traffic features: {', '.join(run['features'])}.",
        f"Metadata fields available: {', '.join(run['metadata']) or 'none'}.",
        f"Prediction cohort digest: `{run['origin_digest']}`.",
    ]
    metric = "mae" if run["task"] == "forecast" else "macro_f1"
    if run["robustness"]:
        lines += ["", "## Metadata interventions", "", f"| Condition | {metric} |", "|---|---:|"]
        lines += [f"| {row['condition']} | {row[metric]:.5g} |" for row in run["robustness"]]
    if run["transfer"]:
        result = run["transfer"]
        lines += [
            "",
            "## Transfer",
            "",
            f"On {result['dataset']}, {result['observations']} predictions gave {metric} {result['metrics'][metric]:.5g}.",
        ]
    perf = run["performance"]
    fit_time = (
        f"Frozen checkpoint setup took {perf['setup_s']:.3f} s."
        if "pretrained" in run
        else f"Training took {perf['training_s']:.3f} s."
    )
    lines += [
        "",
        "## Computational cost",
        "",
        f"{fit_time} Median single-observation latency was {perf['latency_ms']:.3f} ms.",
        "",
        "## Data versions",
        "",
    ]
    lines += [f"- `{path}` · `{sha}`" for path, sha in run["input_sha256"].items()]
    return "\n".join(lines)


def _track(root, run, folder):
    import mlflow

    uri = "sqlite:///" + (root.resolve() / "tracking.sqlite3").as_posix()
    mlflow.set_tracking_uri(uri)
    mlflow.set_experiment("MetaStream")
    with mlflow.start_run(run_name=run["id"]):
        mlflow.log_params(
            {
                k: run[k]
                for k in ["dataset", "model", "fusion", "seed", "window_minutes", "provenance"]
            }
        )
        mlflow.log_metrics(
            {k: float(v) for k, v in run["metrics"].items() if isinstance(v, (int, float))}
        )
        mlflow.log_artifact(str(folder / "run.json"))
        mlflow.log_artifact(str(folder / "report.md"))


def _tune(cfg, name, task, enc, train, val):
    import optuna

    sampler = optuna.samplers.TPESampler(seed=cfg["seed"])
    study = optuna.create_study(direction="minimize", sampler=sampler)

    def objective(trial):
        params = dict(
            lr=trial.suggest_float("lr", 0.0003, 0.003, log=True),
            width=trial.suggest_categorical("width", [16, 24, 32]),
        )
        model = Estimator(name, task, enc, {**cfg, **params}).fit(train, val)
        return float(np.abs(model.predict(val) - val.y).mean())

    study.optimize(objective, n_trials=cfg["trials"])
    return {**cfg, **study.best_params}, [dict(params=t.params, loss=t.value) for t in study.trials]


def transfer_frame(cfg, external):
    """Aggregate finer target intervals to source resolution using complete bins."""
    source = CADENCE[cfg["dataset"]]
    target = CADENCE[external["dataset"]]
    if source % target:
        raise ValueError("Transfer requires a compatible equal or finer target cadence")
    dataset = load(external)
    frame = dataset.partitions[-1].set_index("time")
    groups = frame.target.resample(f"{source}min")
    series = groups.mean().where(groups.count() == source // target).dropna()
    f = series.rename("target").reset_index()
    f["traffic_mbps"], f["sampling_minutes"] = f.target, source
    f["hour"], f["weekday"] = f.time.dt.hour, f.time.dt.dayofweek
    return f, dataset.versions


def run_one(cfg, d, prep, batches, target=None):
    name = cfg["model"]
    task = "forecast" if cfg["dataset"] in CADENCE else "flow"
    train, val, test = batches
    root = Path(cfg.get("output", "research_runs"))
    run_id = f"{cfg['dataset']}-{name}-{uuid.uuid4().hex[:12]}"
    folder = root / run_id
    folder.mkdir(parents=True)
    cfg = dict(
        cfg, demand_scale=float(prep.scaler.scale_[0]), demand_mean=float(prep.scaler.mean_[0])
    )
    tuning = []
    begin = perf_counter()
    if cfg.get("trials") and name in DEEP - {"autoencoder"}:
        cfg, tuning = _tune(cfg, name, task, prep.metadata, train, val)
    estimator = Estimator(name, task, prep.metadata, cfg).fit(train, val)
    seconds = perf_counter() - begin
    scores = estimator.score(test)
    t0 = perf_counter()
    estimator.score(test)
    elapsed = max(perf_counter() - t0, 1e-9)
    single = type(test)(**{k: v[:1] for k, v in vars(test).items()})
    timings = []
    for _ in range(7):
        t0 = perf_counter()
        estimator.score(single)
        timings.append(perf_counter() - t0)
    training_series = d.partitions[0]
    scale = None
    if task == "forecast":
        s = training_series.set_index("time").target
        denom = (s - s.shift(freq=pd.Timedelta(minutes=CADENCE[cfg["dataset"]]))).abs().mean()
        scale = float(denom) if np.isfinite(denom) else None

    def metrics(batch, s):
        return evaluate(batch.y, s, task, estimator.threshold, scale)

    def predictions(batch, s):
        pred = s if task == "forecast" else (s >= estimator.threshold).astype(int)
        return pd.DataFrame(
            dict(
                origin=batch.ids, actual=batch.y, score=s, prediction=pred, loss=abs(batch.y - pred)
            )
        )

    pred = predictions(test, scores)
    pred.to_csv(folder / "predictions.csv", index=False)
    metrics_test = metrics(test, scores)
    estimator.save(folder / "checkpoint.joblib", prep)
    perf = dict(
        training_s=seconds,
        latency_ms=np.median(timings) * 1000,
        observations_per_second=len(test.y) / elapsed,
        process_rss_bytes=psutil.Process().memory_info().rss,
        bundle_bytes=(folder / "checkpoint.joblib").stat().st_size,
        parameters=sum(p.numel() for p in estimator.model.parameters()) if name in DEEP else None,
    )
    if name == "chronos":
        perf.update(
            training_s=0.0,
            setup_s=seconds,
            parameters=sum(p.numel() for p in estimator.model.model.parameters()),
        )
    robustness = []
    if cfg["fusion"] != "none":
        interventions = [
            (f"missing_{p}", intervene(test, cfg["seed"], missing=p), p)
            for p in (0, 0.1, 0.25, 0.5, 0.75, 1.0)
        ]
        interventions += [("shuffled", intervene(test, cfg["seed"], shuffle=True), None)]
        interventions += [
            (f"without_{key}", intervene(test, cfg["seed"], remove=i), None)
            for i, key in enumerate(prep.metadata.fields)
        ]
        for condition, batch, missing in interventions:
            s = estimator.score(batch)
            row = dict(condition=condition, missing_fraction=missing, **metrics(batch, s))
            if task != "forecast":
                row["mean_confidence"] = np.maximum(s, 1 - s).mean()
            robustness.append(row)
    transfer = None
    if target is not None:
        frame, versions = target
        external = prep.transform(frame)
        s = estimator.score(external)
        transfer = dict(
            dataset=cfg["transfer"]["dataset"],
            versions=versions,
            metrics=metrics(external, s),
            observations=len(s),
        )
        predictions(external, s).to_csv(folder / "transfer.csv", index=False)
    packages = {}
    libraries = [
        "numpy",
        "pandas",
        "scikit-learn",
        "torch",
        "xgboost",
        "shap",
        "optuna",
        "mlflow-skinny",
        "river",
    ]
    if name == "chronos":
        libraries.extend(["chronos-forecasting", "transformers", "safetensors"])
    for p in libraries:
        try:
            packages[p] = metadata.version(p)
        except metadata.PackageNotFoundError:
            pass
    run = clean(
        dict(
            id=run_id,
            timestamp=datetime.now(timezone.utc).isoformat(),
            task=task,
            dataset=cfg["dataset"],
            model=name,
            fusion=cfg["fusion"],
            seed=cfg["seed"],
            provenance=cfg["provenance"],
            window_minutes=cfg.get("window_minutes") if task == "forecast" else None,
            test_n=len(scores),
            config=cfg,
            input_sha256=d.versions,
            features=prep.names,
            metadata=prep.metadata.fields,
            quality=d.quality,
            metadata_missing_fraction=(
                dict(zip(prep.metadata.fields, 1 - test.meta[:, :, -1].mean(0)))
                if prep.metadata.fields
                else {}
            ),
            origin_digest=hashlib.sha256("\n".join(test.ids).encode()).hexdigest(),
            metrics=metrics_test,
            validation=metrics(val, estimator.score(val)),
            performance=perf,
            hardware=dict(
                os=platform.system(),
                cpu=platform.processor(),
                cores=psutil.cpu_count(),
                training_device=cfg.get("device", "cpu"),
                inference_device=cfg.get("device", "cpu") if name == "chronos" else "cpu",
                python=platform.python_version(),
            ),
            packages=packages,
            threshold=estimator.threshold,
            mase_training_scale=scale,
            robustness=robustness,
            transfer=transfer,
            tuning=tuning,
            history=estimator.history,
        )
    )
    if cfg.get("explain", True) and name not in {"naive", "seasonal", "chronos"}:
        run["explanations"] = clean(explain(estimator, test, train, prep, cfg))
    if name == "chronos":
        run["features"] = [prep.names[0]]
        run["pretrained"] = dict(
            model_id=cfg.get("chronos_model_id", Path(cfg["chronos_path"]).name),
            revision=cfg.get("chronos_revision"),
            weights_sha256=estimator.weights_sha256,
            context_steps=test.x.shape[1],
            horizon_steps=1,
            num_samples=estimator.model.model.config.num_samples,
            point_forecast="lower sample median",
            fine_tuned=False,
        )
    if task == "forecast":
        midpoint = len(scores) // 2
        run["periods"] = (
            [
                metrics(replace(test, y=test.y[sl]), scores[sl])
                for sl in (slice(0, midpoint), slice(midpoint, None))
            ]
            if midpoint
            else []
        )
    write_json(folder / "run.json", run)
    (folder / "report.md").write_text(report(run), encoding="utf-8")
    if cfg.get("mlflow"):
        _track(root, run, folder)
    (folder / "COMPLETE").touch(exist_ok=False)
    print(
        json.dumps(dict(event="completed", id=run_id, metrics=metrics_test), default=float),
        flush=True,
    )
    return root / run_id


def suite(cfg):
    data = load(cfg)
    target = transfer_frame(cfg, cfg["transfer"]) if cfg.get("transfer") else None
    folders = []
    for window in cfg.get("windows", [30]):
        config = dict(cfg, window_minutes=window)
        prep = Preprocessor().fit(data, config)
        batches = [prep.transform(f) for f in data.partitions]
        for name in cfg["models"]:
            modes = (
                cfg.get("fusions", ["none"])
                if name == cfg.get("fusion_model", "transformer")
                else ["none"]
            )
            for fusion in modes:
                for seed in cfg.get("seeds", [17]):
                    spec = dict(config, model=name, fusion=fusion, seed=seed)
                    folders.append(run_one(spec, data, prep, batches, target))
    return folders


def read_runs(root="research_runs"):
    return [
        (p.parent, json.loads(p.read_text(encoding="utf-8")))
        for p in sorted(Path(root).glob("*/run.json"))
        if (p.parent / "COMPLETE").is_file()
    ]


def compare(a, b):
    p, r = a
    q, s = b
    for key in ["dataset", "input_sha256", "origin_digest", "provenance", "task"]:
        if r[key] != s[key]:
            raise ValueError(f"Comparison mismatch in {key}")
    block = (
        max(1, round(r["test_n"] ** (1 / 3)))
        if "chronological" in r["quality"]["split_policy"]
        else 1
    )
    return aligned_comparison(
        pd.read_csv(p / "predictions.csv"), pd.read_csv(q / "predictions.csv"), block
    )
