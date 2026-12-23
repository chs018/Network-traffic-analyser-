# MetaStream

**Metadata-Aware Deep Learning for Streaming Network Traffic Forecasting and Anomaly Detection**

MetaStream extends NetTraffic IDS with offline experiments on two distinct tasks. It forecasts the next aggregate backbone traffic measurement on Abilene and GÉANT and scores completed flows from CIC-IDS2017 and UNSW-NB15. Its research question is how metadata availability, quality and reliability affect accuracy, robustness and generalisation.

The repository includes measured CPU pilot results, reproducible YAML configurations, a Streamlit research workspace and the original packet-analysis workspace. [Results and interpretation](docs/RESULTS.md) · [Pre-implementation audit](docs/AUDIT.md) · [Research paper draft](paper/metastream.tex)

## Quick start

Use Python 3.11 or above from the repository root. A clean environment avoids binary package conflicts. On Windows activate the environment with `.venv\Scripts\activate`. On Linux or macOS use `source .venv/bin/activate`.

```shell
python -m venv .venv
# Activate the environment before installing.
python -m pip install -e ".[neural,dashboard,research,test]"
python -m pytest -q
python -m streamlit run app.py
```

The dashboard opens at [localhost:8501](http://localhost:8501). Select **MetaStream research** for experiment data or **NetTraffic IDS** for the original PCAP workflow. The legacy workspace additionally needs the capture and UI dependencies in `requirements.txt` and TShark on the system path. Install the pinned legacy stack in a Python 3.11 environment when using the original saved models. Opening the research workspace in a fresh checkout shows an empty registry until a run completes.

## Reproduce a benchmark

Acquire the checksummed public files described in the [dataset guide](docs/DATASET_DOCUMENTATION.md). The following commands convert the matrices, run the pilot comparisons and replay the chronological Abilene holdout.

```shell
python -m scripts.fetch_data all
python -m scripts.prepare_matrices abilene data/raw/abilene.sndlib.tgz data/processed/abilene.csv
python -m scripts.prepare_matrices geant data/raw/geant.sndlib.tgz data/processed/geant.csv
python -m metastream run configs/laptop.yaml
python -m metastream run configs/geant.yaml
python -m metastream run configs/unsw.yaml
python -m metastream run configs/cic.yaml
python -m metastream replay configs/laptop.yaml
```

Use `python -m metastream audit configs/unsw.yaml` to inspect the data before training. `configs/tuning.yaml` runs validation-only Optuna trials and logs the selected model to local MLflow. `configs/gpu.yaml` expands the budget and requests CUDA. The foundation-model configuration requires the local Chronos weights and the `foundation` extra. [Reproducibility guide](docs/REPRODUCIBILITY.md)

## What a run contains

Each completed directory under `research_runs/` contains the fitted preprocessing and model checkpoint, individual test predictions, a Markdown report and a JSON manifest with dataset hashes, hyperparameters, hardware, timing, per-epoch losses, metrics and applicable robustness or explanation outputs. A completion marker makes finished experiments visible to the dashboard. Reports and charts read these artifacts. The local runs directory and raw datasets are excluded from Git.

| Location | Responsibility |
|---|---|
| `metastream/data.py`, `encoding.py` | Schema allowlists, chronological or stratified splits, native-resolution windows, metadata vocabulary and missingness |
| `metastream/models.py`, `neural.py` | Task-specific estimators, four neural fusion methods, checkpoint loading |
| `metastream/experiment.py`, `evaluation.py` | Run registry, transfer, metrics, confidence intervals and paired comparisons |
| `metastream/drift.py`, `explain.py` | Offline replay, drift alarms, attribution and intervention studies |
| `dashboard/research.py` | Eighteen research views within the existing Streamlit entry point |
| `capture/`, `analysis/`, `detection/`, `ml/`, `database/` | Original NetTraffic IDS implementation and its SQLite workflow |
| `notebooks/`, `paper/`, `docs/`, `tests/` | Reproducible analyses, paper draft, protocol, measured results and automated checks |

## Interpretation

The laptop protocol is a bounded pilot with two training seeds. The flow benchmarks have different schemas and the timestamp-free CSVs cannot establish temporal generalisation. Backbone demand matrices provide aggregate rates. Their measurement cadence and metadata availability constrain the hypotheses that can be tested. The original IDS demonstration and its heuristic labels are outside the benchmark registry.

[Research methodology](docs/RESEARCH_METHODOLOGY.md) · [Experiment design](docs/EXPERIMENT_DESIGN.md) · [Model architecture](docs/MODEL_ARCHITECTURE.md) · [Limitations](docs/LIMITATIONS.md)
