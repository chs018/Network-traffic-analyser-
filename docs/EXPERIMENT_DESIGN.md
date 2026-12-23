# Experiment design

| Question | Intervention | Artifact or view |
|---|---|---|
| 1. Which models predict well? | Use the same held-out rows for task-appropriate classical, simple and neural models | Model Comparison |
| 2. Does context help? | Compare the same supervised backbone with fusion disabled and enabled | Per-seed predictions, paired losses |
| 3. Where should fusion occur? | Early, hidden, late and attention fusion, identical epoch cap, width and split | Model Comparison, parameter counts |
| 4. Can context be missing? | Mask independent example-field cells at 0, 10, 25, 50, 75 or 100 percent using nested seeded masks | Metadata Robustness Analysis |
| 5. Can context be incorrect? | Jointly shuffle metadata rows within the holdout, preserving the joint marginal distribution | Shuffled score row |
| 6. Does history length matter? | Vary the window with a common warm-up and fixed test origins | Abilene 15 and 60 minutes |
| 7. Does a model transfer? | Compare consecutive halves of the future holdout. Apply the fitted GÉANT pipeline to complete 15-minute aggregates of held-out Abilene | Time-Series Forecasting, transfer.csv |
| 8. What happens when traffic changes? | Replay observed demand and inject level, ramp, recurring and periodic perturbations | Concept Drift Analysis |
| 9. What does prediction cost? | Measure wall time, batch throughput, single-item latency, memory and serialized size | Model Comparison |
| 10. Which fields matter? | Remove one whole field, including its validity indicator, at inference with parameters fixed | Ablation Study |

The stress tests measure sensitivity at inference. Missing cells become the missing-field representation. The 0% condition preserves existing missingness. For a probabilistic binary classifier, confidence is the mean maximum predicted class probability; calibration is a separate question. Fixed budgets apply within each neural family. Trees and closed-form baselines have different training procedures. Fusion changes parameter count. Optuna lives in a separate output registry so tuned and fixed-budget results can be identified.

## Streaming protocol

Replay aggregate rates, predict each interval from its preceding observation, score after observation, then make that observation eligible for updating a ridge autoregression. All policies start with the same recent training pairs. Periodic fits use the configured interval; adaptive fits use alarms. Compare ADWIN, Page-Hinkley and non-overlapping checks of adjacent-window two-sample KS statistics on absolute error scaled by training variability.

Use the original holdout for observed replay. Controlled scenarios inject changes beginning one-third of the way through the holdout; recurring shifts end at two-thirds. A matched alarm is the first within one configured interval of an injected boundary. Extra alarms per evaluated observation count as false alarms. Missing delays stay null. Recovery is the first complete 16-step moving mean error after the boundary that falls to or below the pre-change mean. Unknown natural changepoints do not receive delay or false-alarm labels. Adaptive and static policies can coincide if a detector never fires.
