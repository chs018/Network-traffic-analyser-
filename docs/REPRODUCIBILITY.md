# Reproducing the pilot

Run commands from the repository root. The research code operates on local CSVs or SNDlib XML archives. Acquisition is a separate command. Dataset loaders do not download data or capture traffic.

1. Create and activate a virtual environment. Install `python -m pip install -e ".[neural,dashboard,research,test]"`. The core supports Python 3.11 and newer. The reported pilots used Windows, Python 3.14.4, torch 2.12.0 CPU, pandas 3.0.3, numpy 2.4.4, scikit-learn 1.8.0 and XGBoost 3.2.0. River 0.27.0, Optuna 5.1.0, SHAP 0.54.1 and MLflow Skinny 3.19.0 supplied the optional integrations.
2. Run `python -m scripts.fetch_data all`. Checksum verification also works offline when the five files already exist.
3. Run the two `scripts.prepare_matrices` commands in the README. Keep the sidecar JSON with each CSV. The pilot archives contained 48,096 Abilene and 11,460 GÉANT matrices. CSV hashes can differ across platforms because of newline conventions. Archive hashes identify the source bytes.
4. Run the four CPU YAML files from the README. Each run receives a fresh directory and ID. The split seed is fixed independently of the training seed. Repeated launches therefore create replicates that need to be identified before pooling. The full GPU configuration uses five seeds and all eligible observations with a longer training budget.
5. Run `python -m metastream run configs/tuning.yaml` for a separate tracked three-trial validation study. The SQLite tracking database is under research_tuned. Use `mlflow ui --backend-store-uri sqlite:///research_tuned/tracking.sqlite3` with the full MLflow UI installed. Per-run JSON is also usable without an MLflow server.
6. Run `python -m metastream replay configs/laptop.yaml` for five scenarios × three update policies × three detectors. Run `python -m scripts.export_results` to regenerate shareable aggregate CSVs and paired comparison evidence. Archive or separate independent repetitions before exporting a new study.
7. Run `python -m pytest -q` and `python -m streamlit run app.py`. Use the Jupyter kernel for this environment to execute the ten notebooks in notebooks/. The first five prepare data or fit models. The remainder read completed runs.

## Model persistence and tracking

Load only a local checkpoint produced by your experiment. `model, pre = Estimator.load(path)` restores both the model and its fitted transforms. To reproduce a score, load the matching version of the dataset, transform the held-out partition and call `model.score(batch)`. Thresholds, early-stopping history, seeds and array transformations travel with the checkpoint. JSON manifests include the Python and library versions and whole-file SHA-256 digests. Training starts from a fixed seed. PyTorch requests deterministic algorithms where supported. Timings and predictions can vary across versions, hardware and thread scheduling.

## Foundation and container profiles

The optional profile expects Amazon's Chronos-T5-Tiny revision 66d386d in data/raw/chronos-t5-tiny. Place config.json, generation_config.json and model.safetensors there. The pilot weights digest is eed458758bd8165d80f496a90bcd2cfed9f1bf7d7b08677acd64e0f7d72bdcf2. In a compatible environment install the foundation extra and run `python -m metastream run configs/foundation.yaml`. Loading is local-only. This profile uses frozen weights and no fine-tuning. [Amazon model card](https://huggingface.co/amazon/chronos-t5-tiny)

Build with `docker build -t metastream .`. Run the UI with `docker run --rm -p 8501:8501 -v "./data:/app/data" -v "./research_runs:/app/research_runs" metastream`. Mounts make local datasets and experiments available to the container. In a clean checkout create the data and research_runs directories first. The GitHub Actions workflow installs the research extras and runs pytest on Linux using local test fixtures.

## Verification scope

The verified Chronos run used a clean Python 3.14.4 CPU environment with torch 2.12.0, chronos-forecasting 2.2.2 and transformers 4.57.6. From this workspace, rerun it with `.\.foundation\py314\Scripts\python.exe -m metastream run configs/foundation.yaml`. To reproduce that environment on another workstation, create a fresh Python 3.14 virtual environment at `.foundation/py314` and install those versions and the project's core dependencies. Model Training uses the profile's `runner_venv` when present. Results views use saved artifacts in the regular dashboard environment.

The test suite covers timestamp gaps, unsupported resolution, train-only scaler fitting, future-value invariance, class metrics, masks and unseen tokens, every fusion shape, checkpoint round-trips, a raw-to-report run, replay ordering and Streamlit views. The legacy integration script checked twelve dashboard modules and two runtime imports. The existing PyShark compatibility check passed all six checks with the bundled IPv4 fragmentation capture. Those checks used the locally installed TShark and PyShark. Legacy model assets were preserved.

All ten notebooks were validated against the notebook schema and their code cells executed in order against the local pilot artifacts. The original phase 2 through 6 CLI checks each returned exit code zero in an isolated copy using the existing synthetic PCAP. Their synthetic-label scores are excluded from the research snapshot. The root Streamlit application was exercised with completed forecast, classification, robustness, ablation, statistics and replay artifacts and with the original workspace selected.

To reproduce the manuscript figure, install Matplotlib and run `python -m scripts.plot_pilot` after exporting results. Build the draft from the paper directory with two passes of `pdflatex metastream.tex` in a TeX environment containing IEEEtran and booktabs. All citation keys and the figure file were checked locally. A TeX compiler was unavailable here.
