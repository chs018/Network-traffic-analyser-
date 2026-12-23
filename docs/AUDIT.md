# Repository audit and implementation plan

The original application reads offline PCAPs through PyShark/TShark, parses packet records, computes traffic, protocol, bandwidth and health summaries, applies four heuristic detectors, and stores observations and alerts in SQLite. The Streamlit router exposes nine operational views. Its CSV, JSON and text exports are implemented in dashboard/pages/reports_page.py. The demonstration generator inserts synthetic traffic into the operational database.

The source inventory included all Python modules, top-level scripts, dependency pins, configuration, model manifests and data/artifact inventory. A read-only SQLite query found the four documented application tables plus traffic_logs. TShark read the first frame of the bundled fragmentation capture. The repository has CLI phase checks under test-prefixed names. verify_integration.py is primarily a syntax and import check. Several other verification scripts train or write artifacts, so they are unsuitable as isolated unit tests.

| Area | Gap or inconsistency | Implementation decision |
|---|---|---|
| Data | Bundled PCAPs and a small packet CSV, no four-dataset benchmark | Use local flow tables and measurement matrices, record data digests and provenance |
| ML | ml/train_model.py is a scaffold. Separate classifier and anomaly training scripts exist. DatasetBuilder synthesizes labels, and preprocessing fits before splitting | Isolate benchmark supervision, split first and retain fitted transforms |
| Reports | PDFGenerator.generate is a placeholder. The active exports page is distinct from dashboard/report_page.py | Produce an artifact-backed research report |
| Documentation | Old README describes phase-one startup, live capture, stale page paths, PDF completion and a missing LICENSE | Document actual entry points, dataset terms and verification limits |
| Compatibility | Pins and saved pickles come from different environments. XGBoost is an optional legacy path | Avoid rewriting saved models and record versions with new runs |
| Evaluation | Duplicate fallback inference paths and shared SQLite state make it difficult to attribute scores to a specific input or split | Store each research run in an independent directory |

Implementation order is data adapters and split invariants, metadata and task-specific estimators, held-out stress tests and replay, artifact readers for the dashboard, then regression tests and reproducible reports. Only measured results from identified inputs qualify for reporting.

The upgrade also corrected the fit-before-split path in the original DataPreprocessor and anomaly trainer. Newly trained legacy models use training-only imputation, clipping, variance selection and scaling. Existing saved models retain their original training provenance.
