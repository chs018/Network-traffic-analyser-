# Model architecture

All trainable models expose fit, score, predict, save and load. Validation and held-out evaluation share the evaluator. Each checkpoint bundles the fitted model, numeric transforms, field vocabulary and feature order. Only load trusted local joblib artifacts. A classification score is either a supervised probability or a one-class anomaly score with a stored threshold.

| Task | Model family | Input and learning objective |
|---|---|---|
| Forecast | Last value and previous day | Deterministic references on identical origins |
| Forecast | Linear regression | Flattened scaled histories and causal within-window summaries, least squares |
| Forecast | LSTM, Transformer Encoder | Standardised scalar demand with squared loss |
| Completed flow | Logistic regression, random forest, XGBoost | Binary labels from the benchmark |
| Completed flow | Isolation Forest, bottleneck autoencoder | Normal examples only, isolation score or reconstruction MSE |
| Completed flow | GRU, LSTM, TCN, Transformer Encoder | One completed flow with binary cross-entropy |
| Forecast extension | Pretrained Chronos-T5-Tiny | Frozen published weights, historical rates in original units, median sampled one-step forecast |

The scratch Transformer projects input channels to a common width, adds learned positions and applies a two-head encoder layer. All inputs are historical at the forecast origin. The TCN uses residual left-padded convolutions with dilation one and two. The recurrent models keep the final sequence state. The encoder-decoder anomaly model compresses the flat measurement vector through a smaller ReLU bottleneck.

## Metadata

Each eligible numeric field is standardised and projected to a learned vector. Categorical fields have separate embedding tables. Source descriptions use a training vocabulary and a masked mean of up to eight learned token embeddings. Field identity and missing-field vectors remain distinct. Numeric and text metadata can be absent at evaluation.

Early fusion concatenates mean context with each input step. Intermediate fusion combines context with the final hidden representation before the nonlinear head. Late fusion combines the scalar model output and metadata vector in a final prediction layer. Attention fusion queries field tokens from temporal states using multihead attention and adds the resulting context to the states. Traffic-only models have no metadata branch. Attention plots show model internals; permutation and ablation quantify sensitivity to interventions.

SHAP uses linear or tree explainers for compatible estimators. Integrated Gradients integrates the scalar neural output derivative over 32 intervals from zero in standardised feature space with fixed metadata. The output is the logit for a classifier and standardised prediction for a neural forecaster. Permuting a channel across examples preserves its internal history but can break dependence with correlated channels. Aggregated attributions have model-specific scales.
