"""Streamlit research views backed by completed experiment artifacts."""

import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import pandas as pd
import plotly.express as px
import streamlit as st

from metastream.evaluation import seed_summary
from metastream.experiment import compare, read_config, read_runs, report

PAGES = [
    "Research Overview",
    "Dataset Explorer",
    "Data Preprocessing",
    "Exploratory Data Analysis",
    "Feature Engineering",
    "Metadata Explorer",
    "Model Training",
    "Experiment Management",
    "Model Comparison",
    "Time-Series Forecasting",
    "Anomaly Detection",
    "Metadata Robustness Analysis",
    "Concept Drift Analysis",
    "Explainable AI",
    "Ablation Study",
    "Statistical Analysis",
    "Research Report Generator",
    "System Health and Configuration",
]
LABELS = {
    "mae": "MAE (Mbit/s)",
    "actual": "Observed demand (Mbit/s)",
    "prediction": "Forecast (Mbit/s)",
    "latency_ms": "Single prediction latency (ms)",
    "macro_f1": "Macro F1",
    "origin": "Forecast origin (dataset time)",
    "missing_fraction": "Fraction masked",
    "value": "Demand (Mbit/s)",
    "epoch": "Epoch",
}


def chart(fig):
    fig.update_layout(
        template="plotly_white",
        margin=dict(t=22, l=12, r=12, b=12),
        legend_title_text="",
        colorway=["#2159be", "#169381", "#da8228", "#7558b9"],
    )
    st.plotly_chart(fig, use_container_width=True)


def table(obj):
    st.dataframe(obj, use_container_width=True, hide_index=True)


def model_label(run):
    pretrained = run.get("pretrained")
    if pretrained:
        return f"{pretrained['model_id']} (pretrained)"
    return run["model"]


def registry(entries):
    return pd.DataFrame(
        [
            dict(
                id=r["id"],
                dataset=r["dataset"],
                model=model_label(r),
                fusion=r["fusion"],
                seed=r["seed"],
                window=r["window_minutes"],
                n=r["test_n"],
                timestamp=r["timestamp"],
                **{k: v for k, v in r["metrics"].items() if isinstance(v, (int, float))},
                **r["performance"],
            )
            for _, r in entries
        ]
    )


def training():
    config = st.selectbox(
        "Experiment configuration",
        sorted(Path("configs").glob("*.yaml")),
        format_func=lambda p: p.stem,
    )
    cfg = read_config(config)
    st.json(cfg, expanded=False)
    if st.button("Run configured experiments", type="primary"):
        with st.spinner("Training and evaluating on local data"):
            # A separate process keeps Torch seeds and MLflow active runs local to this session.
            interpreter = sys.executable
            if cfg.get("runner_venv"):
                runtime = Path(cfg["runner_venv"]) / (
                    "Scripts/python.exe" if os.name == "nt" else "bin/python"
                )
                if runtime.is_file():
                    interpreter = str(runtime.resolve())
            result = subprocess.run(
                [interpreter, "-m", "metastream", "run", str(config)],
                capture_output=True,
                text=True,
                errors="replace",
            )
            if result.returncode:
                st.error(
                    result.stderr.strip().splitlines()[-1]
                    if result.stderr.strip()
                    else "Training stopped before completion."
                )
            else:
                st.success(f"Experiments saved to {cfg.get('output', 'research_runs')}.")


def drift_page(root):
    items = sorted(root.glob("replays/*/replay.json"))
    if not items:
        st.info("Run the replay command to inspect drift timelines.")
        return
    artifact = st.selectbox("Replay", items, format_func=lambda p: p.parent.name)
    data = json.loads(artifact.read_text())
    st.caption(
        data["dataset"]
        + " · Injected scenarios modify the measured holdout. Observed replay uses the original series."
    )
    rows = pd.DataFrame(data["results"])
    scenario = st.selectbox("Scenario", rows.scenario.unique())
    group = rows[rows.scenario == scenario]
    table(group.drop(columns="file"))
    name = st.selectbox("Timeline", group.file)
    timeline = pd.read_csv(artifact.parent / name)
    fig = px.line(
        timeline,
        x="time",
        y=["actual", "predicted"],
        labels={"value": "Demand (Mbit/s)", "time": "Dataset time"},
    )
    alarms = timeline[timeline.alarm]
    fig.add_scatter(x=alarms.time, y=alarms.actual, mode="markers", name="Drift alarm")
    chart(fig)


def render(root=Path("research_runs")):
    st.markdown(
        """<style>.stApp{background:linear-gradient(135deg,#f5f8fd,#fff 70%);color:#172944}
    [data-testid="stMetric"]{background:rgba(255,255,255,.85);border:1px solid #d5e2f2;
    border-radius:12px;padding:1rem} h1,h2,h3{letter-spacing:-.025em}</style>""",
        unsafe_allow_html=True,
    )
    st.sidebar.header("MetaStream")
    page = st.sidebar.selectbox("Research page", PAGES)
    if root == Path("research_runs") and Path("research_tuned").is_dir():
        root = st.sidebar.radio(
            "Study",
            [root, Path("research_tuned")],
            format_func=lambda p: (
                "Benchmark runs" if p.name == "research_runs" else "Validation tuning"
            ),
        )
    st.title(page)
    if page == "Model Training":
        training()
        return
    if page == "Concept Drift Analysis":
        drift_page(root)
        return
    entries = read_runs(root)
    if page == "System Health and Configuration":
        st.write(
            f"Python {platform.python_version()} · {platform.system()} · {len(entries)} completed runs"
        )
        st.code(str(root.resolve()))
        for file in sorted(Path("configs").glob("*.yaml")):
            with st.expander(file.name):
                st.code(file.read_text(), language="yaml")
        return
    if page == "Research Overview":
        st.subheader("Metadata-aware traffic forecasting and anomaly detection")
        st.write(
            "How do metadata availability and reliability affect prediction error on held-out traffic?"
        )
    if not entries:
        st.info(
            "No completed experiments. Open Model Training after preparing a benchmark dataset."
        )
        return
    provenance = st.sidebar.selectbox(
        "Data provenance", sorted({r["provenance"] for _, r in entries})
    )
    entries = [(p, r) for p, r in entries if r["provenance"] == provenance]
    all_runs = registry(entries)
    if page == "Research Overview":
        a, b, c = st.columns(3)
        a.metric("Completed runs", len(entries))
        b.metric("Datasets", all_runs.dataset.nunique())
        c.metric("Model architectures", all_runs.model.nunique())
        st.caption(provenance.title())
        table(
            all_runs.sort_values("timestamp", ascending=False)[
                ["dataset", "model", "fusion", "window", "seed", "n"]
            ].head(12)
        )
        return
    ds = st.sidebar.selectbox("Dataset", sorted(all_runs.dataset.unique()))
    entries = [(p, r) for p, r in entries if r["dataset"] == ds]
    frame = registry(entries)
    if page == "Experiment Management":
        table(frame)
        st.download_button("Download registry", frame.to_csv(index=False), "experiments.csv")
        return
    if page in {"Metadata Robustness Analysis", "Ablation Study", "Metadata Explorer"}:
        entries = [
            (p, r)
            for p, r in entries
            if r["metadata"] and (page == "Metadata Explorer" or r["robustness"])
        ]
    if page in {"Anomaly Detection", "Time-Series Forecasting"}:
        task = "flow" if page == "Anomaly Detection" else "forecast"
        entries = [(p, r) for p, r in entries if r["task"] == task]
    if not entries:
        st.info("This dataset has no completed runs for the selected analysis.")
        return
    options = {r["id"]: (p, r) for p, r in entries}
    chosen = st.selectbox(
        "Experiment",
        options,
        format_func=lambda k: (
            f"{model_label(options[k][1])} · {options[k][1]['fusion']} · seed {options[k][1]['seed']} · {k[-6:]}"
        ),
    )
    folder, r = options[chosen]
    st.caption(
        f"{provenance.title()} · {r['quality']['split_policy']} · {r['test_n']:,} test observations"
    )
    pred = pd.read_csv(folder / "predictions.csv")
    metric = "mae" if r["task"] == "forecast" else "macro_f1"
    quality = r["quality"]
    if page == "Dataset Explorer":
        st.json(
            dict(
                input_sha256=r["input_sha256"],
                source_rows=quality["raw_rows"],
                periods=quality.get("periods"),
                class_counts=quality.get("class_counts"),
            ),
            expanded=True,
        )
        table(pd.DataFrame(quality["train_statistics"]).T.reset_index(names="Training feature"))
    elif page == "Data Preprocessing":
        st.write(
            f"Removed {quality['duplicate_rows']:,} repeated signatures and {quality['unusable_targets']:,} missing targets."
        )
        table(
            pd.DataFrame(
                {
                    "Partition": ["Training", "Validation", "Test"],
                    "Raw observations": quality["partitions"],
                }
            )
        )
        st.write("Training missingness before imputation")
        table(
            pd.Series(quality["missing"], name="Fraction missing")
            .rename_axis("Field")
            .reset_index()
        )
    elif page == "Exploratory Data Analysis":
        corr = pd.DataFrame(quality["train_correlation"])
        chart(
            px.imshow(
                corr.astype(float),
                zmin=-1,
                zmax=1,
                color_continuous_scale="RdBu",
                labels={"color": "Training correlation"},
            )
        )
        chart(
            px.histogram(
                pred,
                x="actual",
                labels={
                    "actual": "Test demand (Mbit/s)" if r["task"] == "forecast" else "Binary class"
                },
            )
        )
    elif page == "Feature Engineering":
        st.write(
            f"History length in minutes: {r['window_minutes']}"
            if r["task"] == "forecast"
            else "Inputs describe one completed flow."
        )
        table(pd.DataFrame({"Model input": r["features"]}))
    elif page == "Metadata Explorer":
        table(
            pd.Series(r["metadata_missing_fraction"], name="Test fraction missing")
            .rename_axis("Metadata field")
            .reset_index()
        )
    elif page == "Model Comparison":
        frame = frame[
            frame.id.isin(
                [
                    s["id"]
                    for _, s in entries
                    if s["origin_digest"] == r["origin_digest"]
                    and s["input_sha256"] == r["input_sha256"]
                ]
            )
        ]
        chart(
            px.scatter(
                frame,
                x="latency_ms",
                y=metric,
                color="model",
                symbol="fusion",
                hover_data=["seed", "window"],
                labels=LABELS,
            )
        )
        table(frame[["model", "fusion", "seed", "window", metric, "training_s", "bundle_bytes"]])
    elif page == "Time-Series Forecasting":
        fig = px.line(pred, x="origin", y=["actual", "prediction"], labels=LABELS)
        if r.get("pretrained"):
            info = r["pretrained"]
            st.caption(
                f"Frozen checkpoint {info['model_id']} · revision {info['revision']} · "
                f"{info['context_steps']} historical observations · {info['horizon_steps']}-step forecast"
            )
            peers = {
                s["id"]: (p, s)
                for p, s in entries
                if p != folder
                and all(
                    s[key] == r[key]
                    for key in ("input_sha256", "origin_digest", "window_minutes", "seed")
                )
            }
            if peers:
                ids = sorted(peers, key=lambda k: peers[k][1]["model"] != "naive")
                reference = st.selectbox(
                    "Same-holdout comparison",
                    ids,
                    format_func=lambda k: (
                        f"{model_label(peers[k][1])} · {peers[k][1]['fusion']} · {k[-6:]}"
                    ),
                )
                ref_folder, ref = peers[reference]
                delta = compare((ref_folder, ref), (folder, r))
                ref_pred = pd.read_csv(ref_folder / "predictions.csv")
                fig.add_scatter(
                    x=ref_pred.origin,
                    y=ref_pred.prediction,
                    mode="lines",
                    name=f"{model_label(ref)} forecast",
                )
                a, b = st.columns(2)
                a.metric("Pretrained MAE (Mbit/s)", f"{r['metrics']['mae']:,.2f}")
                b.metric("Comparison MAE (Mbit/s)", f"{ref['metrics']['mae']:,.2f}")
                lo, hi = delta["ci95"]
                st.caption(
                    f"Comparison MAE minus pretrained MAE was {delta['loss_reduction']:.2f} Mbit/s. "
                    f"The paired 95% interval was {lo:.2f} to {hi:.2f} across {delta['n']} forecast origins."
                )
        chart(fig)
        if r["transfer"]:
            st.subheader("Cross-network holdout")
            st.json(r["transfer"])
        st.write("First and second halves of the test period")
        table(pd.DataFrame(r["periods"]))
    elif page == "Anomaly Detection":
        from sklearn.metrics import roc_curve, precision_recall_curve

        chart(
            px.imshow(
                r["metrics"]["confusion_matrix"],
                text_auto=True,
                labels={"x": "Predicted class", "y": "Observed class", "color": "Flows"},
            )
        )
        if pred.actual.nunique() == 2:
            fpr, tpr, _ = roc_curve(pred.actual, pred.score)
            pr, rec, _ = precision_recall_curve(pred.actual, pred.score)
            chart(
                px.line(
                    x=fpr, y=tpr, labels={"x": "False positive rate", "y": "True positive rate"}
                )
            )
            chart(px.line(x=rec, y=pr, labels={"x": "Recall", "y": "Precision"}))
    elif page in {"Ablation Study", "Metadata Robustness Analysis"}:
        rows = pd.DataFrame(r["robustness"])
        if page == "Ablation Study":
            baseline = rows.loc[rows.condition == "missing_0", metric].iloc[0]
            rows = rows[rows.condition.str.startswith("without_")].copy()
            rows["delta"] = rows[metric] - baseline
            chart(
                px.bar(
                    rows,
                    x="condition",
                    y="delta",
                    labels={"condition": "Removed field", "delta": f"Change in {LABELS[metric]}"},
                )
            )
        else:
            chart(
                px.line(
                    rows.dropna(subset="missing_fraction"),
                    x="missing_fraction",
                    y=metric,
                    markers=True,
                    labels=LABELS,
                )
            )
            table(
                rows[~rows.condition.str.startswith("without_")].drop(
                    columns="confusion_matrix", errors="ignore"
                )
            )
    elif page == "Explainable AI":
        explanation = r.get("explanations", {})
        for key in ["permutation_loss_increase", "shap_mean_abs", "integrated_gradients_abs"]:
            if key in explanation:
                st.subheader(key.replace("_", " ").title())
                values = (
                    pd.Series(explanation[key]).rename_axis("Feature").reset_index(name="Value")
                )
                chart(px.bar(values, x="Value", y="Feature", orientation="h"))
        if "attention" in explanation:
            chart(
                px.imshow(
                    explanation["attention"],
                    x=r["metadata"],
                    labels={"x": "Metadata", "y": "History step", "color": "Attention weight"},
                )
            )
            st.caption(
                "Attention weights describe this example's computation. Predictive sensitivity is measured separately by ablation."
            )
        table(pred.head(10))
    elif page == "Statistical Analysis":
        compatible = [
            (p, s)
            for p, s in entries
            if s["origin_digest"] == r["origin_digest"] and s["input_sha256"] == r["input_sha256"]
        ]
        comparable_frame = frame[frame.id.isin([s["id"] for _, s in compatible])].fillna(
            {"window": 0}
        )
        if not comparable_frame.duplicated(["model", "fusion", "window", "seed"]).any():
            table(seed_summary(comparable_frame, ["model", "fusion", "window"], metric))
        choices = {s["id"]: (p, s) for p, s in compatible if p != folder and s["seed"] == r["seed"]}
        if choices:
            other = st.selectbox("Paired candidate", choices)
            st.json(compare((folder, r), choices[other]))
    elif page == "Research Report Generator":
        body = report(r)
        st.markdown(body)
        st.download_button("Download Markdown report", body, r["id"] + ".md")
    if r["history"] and page in {
        "Model Comparison",
        "Time-Series Forecasting",
        "Anomaly Detection",
    }:
        chart(
            px.line(
                pd.DataFrame(r["history"]),
                x="epoch",
                y=["training", "validation"],
                labels={**LABELS, "value": "Optimization loss"},
            )
        )
