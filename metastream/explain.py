"""Held-out model explanations. All permutation deltas are predictive associations."""

from dataclasses import replace
import numpy as np
from .models import DEEP


def explain(est, batch, train, prep, cfg):
    rng = np.random.default_rng(cfg["seed"])
    # Ordered spread across the holdout limits the cost on laptops.
    ids = np.linspace(0, len(batch.y) - 1, min(128, len(batch.y)), dtype=int)
    b = type(batch)(**{k: v[ids] for k, v in vars(batch).items()})

    def loss(z):
        p = est.predict(z)
        return np.abs(p - z.y).mean()

    base = loss(b)
    importance = {}
    for j, key in enumerate(prep.names):
        x = b.x.copy()
        x[:, :, j] = x[rng.permutation(len(x)), :, j]
        importance[key] = loss(replace(b, x=x)) - base
    result = {"permutation_loss_increase": importance, "examples": len(ids)}
    if est.name in DEEP - {"autoencoder"}:
        import torch

        x, m = torch.from_numpy(b.x[:16]), torch.from_numpy(b.meta[:16])
        grads = []
        for alpha in np.linspace(0, 1, 33):
            point = (x * float(alpha)).requires_grad_(True)
            (grad,) = torch.autograd.grad(est.model(point, m).sum(), point)
            grads.append(grad.detach())
        ig = x * ((torch.stack(grads[:-1]) + torch.stack(grads[1:])) / 2).mean(0)
        result["integrated_gradients_abs"] = dict(zip(prep.names, ig.abs().mean((0, 1)).tolist()))
        if est.fusion == "attention":
            with torch.no_grad():
                result["attention"] = est.model(x[:1], m[:1], weights=True)[0].tolist()
    if cfg.get("shap") and est.name in {"forest", "xgboost", "linear", "logistic"}:
        import shap

        background = train.x[:100].reshape(min(100, len(train.y)), -1)
        obs = b.x[:16].reshape(min(16, len(b.y)), -1)
        if est.name in {"linear", "logistic"}:
            values = shap.LinearExplainer(est.model, background)(obs).values
        else:
            values = shap.TreeExplainer(est.model)(obs).values
            if values.ndim == 3:
                values = values[:, :, 1]
        result["shap_mean_abs"] = dict(
            zip(
                prep.names, abs(values).reshape(len(obs), -1, len(prep.names)).mean((0, 1)).tolist()
            )
        )
    return result
