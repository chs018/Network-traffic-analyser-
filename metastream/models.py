"""Task-checked estimators. Model bundles are local, trusted research artifacts."""

from copy import deepcopy
import random
import joblib
import numpy as np
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.linear_model import LinearRegression, LogisticRegression

DEEP = {"lstm", "gru", "tcn", "transformer", "autoencoder"}
FORECAST = {"naive", "seasonal", "linear", "lstm", "transformer", "chronos"}
FLOW = {"logistic", "forest", "xgboost", "isolation"} | DEEP


class Estimator:
    def __init__(self, name, task, encoder, cfg):
        if name not in (FORECAST if task == "forecast" else FLOW):
            raise ValueError(f"{name} does not support {task}")
        self.name, self.task, self.encoder, self.cfg = name, task, encoder, dict(cfg)
        self.fusion = cfg.get("fusion", "none")
        if self.fusion != "none" and name not in DEEP - {"autoencoder"}:
            raise ValueError("Fusion requires a supervised neural model")
        self.history = []
        self.threshold = 0.5
        self.model = None

    def fit(self, train, val):
        seed = self.cfg["seed"]
        random.seed(seed)
        np.random.seed(seed)
        x = train.x.reshape(len(train.y), -1)
        if self.name in {"naive", "seasonal"}:
            if self.name == "seasonal" and not np.isfinite(train.seasonal).all():
                raise ValueError("Daily seasonal baseline needs daily warm-up")
        elif self.name == "chronos":
            from chronos import ChronosPipeline
            from pathlib import Path
            import torch
            from .data import digest

            path = Path(self.cfg["chronos_path"]).resolve(strict=True)
            self.weights_sha256 = digest(path / "model.safetensors")
            expected = self.cfg.get("chronos_weights_sha256")
            if expected and self.weights_sha256 != expected:
                raise ValueError("Local Chronos weights differ from the configured checkpoint")
            torch.manual_seed(seed)
            torch.set_num_threads(self.cfg.get("threads", 1))
            self.model = ChronosPipeline.from_pretrained(
                str(path),
                local_files_only=True,
                torch_dtype=torch.float32,
                use_safetensors=True,
            )
            # A single-device model needs no dispatch hooks. Keep its checkpoint serializable.
            self.model.model.to(self.cfg.get("device", "cpu")).eval().requires_grad_(False)
        elif self.name in DEEP:
            self._fit_neural(train, val)
        elif self.name == "isolation":
            self.model = IsolationForest(
                n_estimators=self.cfg.get("trees", 80), random_state=seed, n_jobs=1
            ).fit(x[train.y == 0])
        else:
            if self.name == "xgboost":
                from xgboost import XGBClassifier

                self.model = XGBClassifier(
                    n_estimators=self.cfg.get("trees", 80), max_depth=5, random_state=seed, n_jobs=1
                )
            else:
                self.model = {
                    "linear": LinearRegression(),
                    "logistic": LogisticRegression(max_iter=600),
                    "forest": RandomForestClassifier(
                        n_estimators=self.cfg.get("trees", 80), random_state=seed, n_jobs=1
                    ),
                }[self.name]
            self.model.fit(x, train.y)
        if self.name in {"isolation", "autoencoder"}:
            normal = self.score(val)[val.y == 0]
            if not len(normal):
                raise ValueError("Calibration needs normal validation examples")
            self.threshold = float(np.quantile(normal, 0.95))
        return self

    def _fit_neural(self, train, val):
        import torch
        from torch import nn
        from .neural import SequenceNet

        cfg = self.cfg
        torch.manual_seed(cfg["seed"])
        torch.set_num_threads(cfg.get("threads", 1))
        torch.use_deterministic_algorithms(True, warn_only=True)
        device = cfg.get("device", "cpu")
        width = cfg.get("width", 24)
        auto = self.name == "autoencoder"
        if auto:
            dims = int(np.prod(train.x.shape[1:]))
            bottleneck = max(1, min(dims // 2, width))
            self.model = nn.Sequential(
                nn.Flatten(), nn.Linear(dims, bottleneck), nn.ReLU(), nn.Linear(bottleneck, dims)
            )
        else:
            self.model = SequenceNet(train.x.shape[1:], self.encoder, self.name, self.fusion, width)
        self.model.to(device)
        self.center = train.y.mean() if self.task == "forecast" else 0.0
        self.scale = (train.y.std() or 1.0) if self.task == "forecast" else 1.0

        def tensors(b):
            idx = (b.y == 0) if auto else slice(None)
            if not len(b.y[idx]):
                raise ValueError("Normal examples are required for reconstruction")
            return torch.utils.data.TensorDataset(
                torch.from_numpy(b.x[idx]),
                torch.from_numpy(b.meta[idx]),
                torch.tensor((b.y[idx] - self.center) / self.scale, dtype=torch.float32),
            )

        criterion = nn.BCEWithLogitsLoss() if self.task != "forecast" and not auto else nn.MSELoss()
        optim = torch.optim.Adam(self.model.parameters(), lr=cfg.get("lr", 0.001))

        def epoch(loader, training):
            self.model.train(training)
            total = 0.0
            with torch.set_grad_enabled(training):
                for x, m, y in loader:
                    x, m, y = x.to(device), m.to(device), y.to(device)
                    loss = (
                        criterion(self.model(x), x.flatten(1))
                        if auto
                        else criterion(self.model(x, m), y)
                    )
                    if training:
                        optim.zero_grad()
                        loss.backward()
                        nn.utils.clip_grad_norm_(self.model.parameters(), 1.0)
                        optim.step()
                    total += float(loss.detach()) * len(x)
            return total / len(loader.dataset)

        train_loader = torch.utils.data.DataLoader(
            tensors(train), batch_size=cfg.get("batch", 128), shuffle=True
        )
        val_loader = torch.utils.data.DataLoader(tensors(val), batch_size=512)
        best, best_state, stale = np.inf, None, 0
        for e in range(cfg.get("epochs", 8)):
            tr, va = epoch(train_loader, True), epoch(val_loader, False)
            self.history.append(dict(epoch=e + 1, training=tr, validation=va))
            if va < best:
                best, best_state, stale = va, deepcopy(self.model.state_dict()), 0
            else:
                stale += 1
                if stale >= cfg.get("patience", 3):
                    break
        if best_state is None:
            raise ValueError("Training failed to produce a finite validation loss")
        self.model.load_state_dict(best_state)
        self.model.cpu().eval()

    def score(self, batch):
        if self.name in {"naive", "seasonal"}:
            return (batch.last if self.name == "naive" else batch.seasonal).copy()
        x = batch.x.reshape(len(batch.y), -1)
        if self.name == "chronos":
            import torch

            torch.manual_seed(self.cfg["seed"])
            out = []
            for i in range(0, len(x), 32):
                history = (
                    batch.x[i : i + 32, :, 0] * self.cfg["demand_scale"] + self.cfg["demand_mean"]
                ).astype("float32")
                samples = self.model.predict(torch.tensor(history), prediction_length=1)
                out.extend(samples[:, :, 0].median(dim=1).values.cpu().tolist())
            return np.asarray(out)
        if self.name == "isolation":
            return -self.model.score_samples(x)
        if self.name not in DEEP:
            return (
                self.model.predict(x)
                if self.task == "forecast"
                else self.model.predict_proba(x)[:, 1]
            )
        import torch

        outputs = []
        with torch.no_grad():
            for i in range(0, len(x), 512):
                v, m = (
                    torch.from_numpy(batch.x[i : i + 512]),
                    torch.from_numpy(batch.meta[i : i + 512]),
                )
                if self.name == "autoencoder":
                    result = ((self.model(v) - v.flatten(1)) ** 2).mean(1)
                else:
                    result = self.model(v, m)
                    result = (
                        result * self.scale + self.center
                        if self.task == "forecast"
                        else result.sigmoid()
                    )
                outputs.extend(result.tolist())
        return np.asarray(outputs)

    def predict(self, batch):
        score = self.score(batch)
        return score if self.task == "forecast" else (score >= self.threshold).astype(int)

    def save(self, path, preprocessor):
        joblib.dump((self, preprocessor), path, compress=3)

    @staticmethod
    def load(path):
        return joblib.load(path)
