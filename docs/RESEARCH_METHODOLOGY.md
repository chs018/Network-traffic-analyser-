# Research methodology

For each backbone, predict aggregate rate one native interval ahead using completed intervals. At a forecast origin t, temporal inputs end at t−1 and the known calendar describes the target interval. For detection, score one completed flow using its released summary; event-level sequences would require reliably timestamped flows. A one-step recurrent classifier on the partitioned flow tables tests a nonlinear architecture and cannot establish a benefit from long-range recurrence.

## Split and fit

Sort timestamped rows and establish 60/20/20 boundaries before constructing windows. Rows sharing a timestamp stay together. Generate each partition independently, removing windows that span discontinuities. The pilot applies a full day of warm-up to all forecast models so daily persistence and short history lengths share exactly the same origins. If daily persistence is disabled the common warm-up is 60 minutes. Targets with missing measurements are dropped and their timestamps remain gaps. On untimed tables, stratify once with split seed 17. With a supplied test file, reserve it before validation. Keep the training partition first when removing duplicate signatures across files.

Median imputation, StandardScaler, metadata vocabularies, neural target scaling and model fitting use training observations. Model selection uses validation loss. Novel tokens use an unknown index and absent fields use a separate validity mask. Isolation Forest and the reconstruction model fit on normal training flows. A predeclared 95th percentile of normal validation scores sets their alert thresholds.

## Measurements

Classification exports binary precision and recall for the attack class, accuracy, macro and support-weighted F1, ROC-AUC, trapezoidal PR-AUC, average precision, false-positive rate and a 2×2 confusion matrix. Undefined rates have null values. Forecasts export MAE, MSE, RMSE, sMAPE and MASE. A zero/zero sMAPE term contributes zero. MASE uses the mean absolute one-step difference of contiguous training observations. It is undefined for a zero denominator.

Single-item inference latency uses the median of seven warmed calls. Throughput times a separate held-out batch. Neural inference runs on CPU after checkpoint selection, even when the training device is CUDA. RSS measures the whole process at reporting time and bundle size includes preprocessing. The replay separately records peak traced Python allocations. These measurements use different memory definitions and exclude hardware-level GPU memory accounting.

The paired analysis aligns forecast origins and verifies actual outcomes before bootstrapping loss differences. Time series use circular blocks of approximately n^(1/3) origins. Sample-level intervals assume local stationarity; evaluate sensitivity to alternative blocks and multiple time periods. Seed intervals use Student's t and quantify optimisation variability conditional on one split. Treat two-seed intervals and comparisons among many models as exploratory.
