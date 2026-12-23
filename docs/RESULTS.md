# Measured CPU pilot results

The pilot completed 82 fixed-budget runs across four public benchmarks with seeds 17 and 29, one Optuna-selected Abilene run, and one frozen Chronos-T5-Tiny evaluation. The 84 manifests include deterministic baselines repeated for pairing. The export contains 270 metadata interventions and 45 replay configurations. [Run metrics](results/runs.csv) · [Interventions](results/metadata_stress.csv) · [Paired comparisons](results/paired.json) · [Replay measurements](results/replay.csv)

## Metadata effects on completed flows

On 4,000 held-out UNSW-NB15 flows, the early-fusion Transformer's mean macro F1 reached 0.6978 using protocol, service and state. Removing all three during inference reduced it to 0.4195. Jointly shuffled metadata yielded 0.5838. The random forest and XGBoost traffic-only baselines achieved 0.8250 and 0.8268, respectively.

| UNSW-NB15 Transformer | Original metadata | All fields masked |
|---|---:|---:|
| Traffic only | 0.4918 | Same input |
| Early fusion | 0.6978 | 0.4195 |
| Intermediate fusion | 0.5940 | 0.5040 |
| Late fusion | 0.4752 | 0.5735 |
| Attention fusion | 0.6831 | 0.5002 |

Masking only service reduced early-fusion macro F1 to 0.5177, and masking only state reduced it to 0.5192. Masking only protocol improved it to 0.7883. The CIC Friday DDoS subset gave a traffic-only random forest 0.9991 mean macro F1 on 1,200 stratified test flows. The shared collection session and single attack family limit what this score establishes.

![Held-out UNSW-NB15 metadata masking curves](../paper/pilot.png)

## Forecasting

| Dataset and history | Test origins | Persistence MAE | Linear MAE | Scratch Transformer MAE | Attention Transformer MAE |
|---|---:|---:|---:|---:|---:|
| Abilene, 15 minutes | 519 | 70.06 | 67.36 | 97.87 | 140.82 |
| Abilene, 60 minutes | 519 | 70.06 | 63.87 | 97.23 | 120.06 |
| GÉANT, 30 minutes | 269 | 1,094.55 | 1,174.17 | 3,011.35 | 2,308.52 |

Errors are in Mbit/s on the distributed data scale. The 60-minute Abilene linear model reduced absolute error by 6.19 Mbit/s relative to persistence, an 8.84% reduction. Its exploratory paired circular-block bootstrap interval was 2.93–9.38 Mbit/s with length-eight blocks and 1,000 replicates. Both models had identical predictions across seeds. GÉANT contains extreme positive measurements that strongly affect some metrics.

On Abilene coarsened to fifteen-minute intervals, the GÉANT-trained attention Transformer had mean transfer MAE of 31,474.47 Mbit/s, compared with 67.05 for persistence. The transfer retains the source model's scaling parameters. The separately tuned 15-minute Abilene attention run recorded 84.27 Mbit/s MAE at seed 17 after three validation-only trials.

### Pretrained Chronos on Abilene

Run `abilene-chronos-bc26870a9b0e` used twelve five-minute observations to predict the next interval. All 519 timestamps and target values matched the earlier Abilene runs, spanning 2004-03-13 04:45 through 2004-03-14 23:55 in dataset time. The point estimate was the lower median of 20 samples from the frozen checkpoint at seed 17.

| Model, 60-minute history configuration and seed 17 | MAE (Mbit/s) | RMSE (Mbit/s) |
|---|---:|---:|
| Linear regression | 63.87 | 78.88 |
| Pretrained Chronos-T5-Tiny | 69.17 | 86.48 |
| Last-value persistence | 70.06 | 87.62 |
| Traffic-only Transformer trained from scratch | 99.30 | 122.64 |

Chronos had sMAPE of 2.75% and MASE of 0.704. Its MAE improvement over persistence was 0.89 Mbit/s with a paired 95% block-bootstrap interval of −1.92 to 3.91. Linear regression's MAE was 5.31 Mbit/s lower than Chronos's, with a paired interval of 2.32 to 8.55. Both intervals use 1,000 replicates and eight-origin blocks.

## Replay and explanations

For the injected sudden shift, all three adaptive detectors missed the boundary within the 64-step matching window. Each recorded 81.27 Mbit/s MAE and recovery to the pre-change moving-error criterion after 31 steps. The source series contains measured traffic. The interventions and their boundaries are synthetic. The explanation artifacts include SHAP for CIC logistic and tree classifiers, attention on individual examples, traffic-channel permutation and Integrated Gradients for supervised neural models.

## Verification

The local verification suite passed 21 pytest cases. All 84 completed checkpoints were reloaded and rescored on their original test inputs. The frozen Chronos checkpoint reproduced all 519 stored predictions exactly. All ten notebooks' code cells executed, and the five original phase scripts passed in isolation. GPU training, container execution, hosted CI and TeX compilation remain outside this verified result set.

## Verified resume bullets

- Built an offline PyTorch and scikit-learn platform for network-demand forecasting and flow anomaly detection, with chronological evaluation and four metadata fusion architectures.
- Executed 82 fixed-budget runs across four public datasets and measured the effect of missing, shuffled and individually ablated metadata on held-out predictions.
- Implemented 45 drift replay configurations using ADWIN, Page-Hinkley and distribution tests, and exposed experiment artifacts through an 18-page Streamlit research dashboard.
