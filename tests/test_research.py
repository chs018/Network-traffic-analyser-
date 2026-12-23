import io
import tarfile

import numpy as np
import pandas as pd
import pytest

from metastream.data import load, matrices
from metastream.encoding import MetadataEncoder, Preprocessor, intervene
from metastream.evaluation import aligned_comparison, evaluate, paired
from metastream.experiment import read_runs, suite
from metastream.models import Estimator


@pytest.fixture
def series(tmp_path):
    path = tmp_path / "series.csv"
    pd.DataFrame(
        {
            "timestamp": pd.date_range("2020-01-01", periods=300, freq="5min"),
            "traffic_mbps": np.arange(300) + np.sin(np.arange(300)),
        }
    ).to_csv(path, index=False)
    return dict(
        dataset="abilene",
        paths=[str(path)],
        provenance="demonstration",
        window_minutes=15,
        daily_baseline=False,
        models=["linear"],
        windows=[15],
        output=str(tmp_path / "runs"),
        seeds=[17],
        epochs=1,
        width=8,
        explain=False,
    )


def test_matrix_adapter(tmp_path):
    for ds, step in [("abilene", 5), ("geant", 15)]:
        xml = f"<network><meta><time>20050101-0000</time><unit>MBITPERSEC</unit><granularity>{step}min</granularity></meta><demands><demand><demandValue>3.5</demandValue></demand></demands></network>".encode()
        path = tmp_path / (ds + ".tgz")
        with tarfile.open(path, "w:gz") as t:
            m = tarfile.TarInfo(ds + ".xml")
            m.size = len(xml)
            t.addfile(m, io.BytesIO(xml))
        assert matrices(path, ds).traffic_mbps.tolist() == [3.5]


@pytest.mark.parametrize("ds,field", [("cicids2017", " Flow Duration"), ("unsw_nb15", "dur")])
def test_flow_adapter(tmp_path, ds, field):
    path = tmp_path / "flows.csv"
    labels = [0, 1] * 60 if ds == "unsw_nb15" else ["BENIGN", "DDoS"] * 60
    frame = pd.DataFrame(
        {
            field: np.arange(120, dtype=float),
            "label": labels,
            "proto": ["tcp", "udp"] * 60,
            "attack_cat": labels,
            "source_ip": ["hidden"] * 120,
        }
    )
    frame.loc[0, field] = np.inf
    pd.concat([frame, frame.iloc[:1]]).to_csv(path, index=False)
    d = load(dict(dataset=ds, paths=[path]))
    assert d.quality["duplicate_rows"] == 1
    assert len(d.quality["class_counts"]) == 3
    assert not {"source_ip", "attack_cat", "label"}.intersection(d.features + d.metadata)
    pre = Preprocessor().fit(d, dict(dataset=ds))
    assert all(np.isfinite(pre.transform(p).x).all() for p in d.partitions)


def test_split_transform_and_future_invariance(series):
    d = load(series)
    tr, val, te = d.partitions
    assert tr.time.max() < val.time.min() < val.time.max() < te.time.min()
    pre = Preprocessor().fit(d, series)
    orig = pre.transform(te)
    altered = te.copy()
    altered.iloc[-1, altered.columns.get_loc("target")] += 1e6
    assert np.array_equal(orig.x, pre.transform(altered).x)
    assert np.allclose(orig.last, te.target.iloc[11:-1])
    assert orig.ids[0] == str(te.time.iloc[12])
    assert pre.scaler.mean_[0] < val.target.min()
    assert orig.x.shape == (48, 3, 8)
    with pytest.raises(ValueError, match="cadence"):
        Preprocessor().fit(d, {**series, "window_minutes": 1})
    gap = te.drop(te.index[20])
    assert len(pre.transform(gap).y) == len(orig.y) - 13


def test_heldout_only_outliers(series):
    d = load(series)
    p = Preprocessor().fit(d, series)
    d.partitions[-1].loc[:, "target"] = 1e12
    other = Preprocessor().fit(d, series)
    np.testing.assert_array_equal(p.scaler.mean_, other.scaler.mean_)


def test_metadata_and_masks(series):
    f = pd.DataFrame(
        {
            "capacity_mbps": [100.0, 200.0],
            "protocol": ["tcp", "udp"],
            "source_description": ["router sampled", "historic router"],
        }
    )
    enc = MetadataEncoder().fit(f, list(f))
    z = enc.transform(pd.DataFrame({"protocol": ["novel", None], "capacity_mbps": [150.0, None]}))
    assert z.shape == (2, 3, 9) and z[0, 1, 0] == 1 and z[0, 1, -1] == 1
    assert not z[1].any() and z[0, 0, 0] == 0 and z[0, 0, -1] == 1
    d = load(series)
    b = Preprocessor().fit(d, series).transform(d.partitions[1])
    assert not intervene(b, 17, missing=1).meta.any()
    assert b.meta.any()


@pytest.mark.parametrize("mode", ["none", "early", "intermediate", "late", "attention"])
def test_neural_interface(series, mode, tmp_path):
    pytest.importorskip("torch")
    d = load(series)
    p = Preprocessor().fit(d, series)
    tr, va, te = map(p.transform, d.partitions)
    cfg = {**series, "fusion": mode, "seed": 17}
    model = Estimator("transformer", "forecast", p.metadata, cfg).fit(tr, va)
    assert model.score(te).shape == te.y.shape
    if mode == "none":
        np.testing.assert_array_equal(model.score(te), model.score(intervene(te, 17, missing=1)))
    path = tmp_path / "checkpoint.joblib"
    model.save(path, p)
    restored, prep = Estimator.load(path)
    np.testing.assert_array_equal(restored.score(prep.transform(d.partitions[-1])), model.score(te))


def test_metrics_and_statistics():
    m = evaluate(np.array([0.0, 0.0]), np.array([0.0, 2.0]), "forecast", scale=2.0)
    assert m["smape"] == 100 and m["mae"] == 1 and m["mase"] == 0.5
    scores = evaluate(np.array([1, 0, 0, 1]), np.array([0.3, 0.7, 0.1, 0.9]), "flow")
    assert scores["confusion_matrix"] == [[1, 1], [1, 1]] and scores["false_positive_rate"] == 0.5
    assert evaluate(np.ones(2), np.ones(2), "flow")["pr_auc"] is None
    assert paired([3, 4, 5], [1, 2, 3], block=2)["ci95"] == [2, 2]
    a = pd.DataFrame(dict(origin=["a", "b"], actual=[1, 2], loss=[1, 2]))
    with pytest.raises(ValueError):
        aligned_comparison(a, a.iloc[:1], 1)


def test_end_to_end_tracking_report(series):
    (folder,) = suite(series)
    rows = read_runs(series["output"])
    assert len(rows) == 1
    _, r = rows[0]
    assert len(r["input_sha256"]) == 1 and r["provenance"] == "demonstration"
    pred = pd.read_csv(folder / "predictions.csv")
    assert r["metrics"]["mae"] == pytest.approx(pred.loss.mean())
    assert str(r["test_n"]) in (folder / "report.md").read_text(encoding="utf-8")
    assert (folder / "checkpoint.joblib").exists()


def test_stream_replay(series):
    pytest.importorskip("river")
    from metastream.drift import replay

    tr, _, te = load(series).partitions
    args = (tr, te, 5, "sudden", "adaptive", "adwin", 8)
    timeline, stats = replay(*args)
    assert len(timeline) == len(te) - 1 and stats["changes"] == [20]
    te = te.copy()
    te.iloc[-1, te.columns.get_loc("target")] += 1e5
    changed, _ = replay(tr, te, *args[2:])
    np.testing.assert_array_equal(timeline.predicted, changed.predicted)


def test_dashboard_artifacts(series):
    from streamlit.testing.v1 import AppTest
    from dashboard.research import PAGES

    suite(series)
    code = f"from dashboard.research import render\nfrom pathlib import Path\nrender(Path({series['output']!r}))"
    ui = AppTest.from_string(code, default_timeout=45).run()
    for page in PAGES:
        ui.sidebar.selectbox[0].set_value(page).run()
        assert not ui.exception, page
