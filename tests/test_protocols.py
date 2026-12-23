import numpy as np
import pandas as pd
import pytest
from metastream.data import load, UNSW_RAW
from metastream.encoding import Preprocessor
from metastream.experiment import read_runs, suite, transfer_frame


def test_unsw_headerless_ordering(tmp_path):
    path = tmp_path / "raw.csv"
    rows = pd.DataFrame(0, index=range(120), columns=UNSW_RAW)
    rows["dur"] = np.arange(120)
    rows["ltime"] = np.repeat(np.arange(60), 2)
    rows["label"] = np.arange(120) % 2
    rows.iloc[::-1].to_csv(path, index=False, header=False)
    data = load(dict(dataset="unsw_nb15", paths=[path]))
    train, val, test = data.partitions
    assert train.time.max() < val.time.min() < val.time.max() < test.time.min()
    assert "srcip" not in train and "attack_cat" not in train


def test_official_test_duplicates_and_ordinal_ids(tmp_path):
    path = tmp_path / "train.csv"
    other = tmp_path / "test.csv"
    rows = pd.DataFrame(dict(dur=np.arange(200), label=np.arange(200) % 2))
    rows[:100].to_csv(path, index=False)
    rows[95:].to_csv(other, index=False)
    cfg = dict(dataset="unsw_nb15", paths=[path], official_test=other)
    d = load(cfg)
    assert min(d.partitions[-1].dur) == 100
    assert d.quality["duplicate_rows"] == 5


def test_capacity_metadata_uses_previous_interval(tmp_path):
    path = tmp_path / "series.csv"
    pd.DataFrame(
        {
            "timestamp": pd.date_range("2020", periods=300, freq="5min"),
            "traffic_mbps": np.arange(300),
            "capacity_mbps": 1000,
        }
    ).to_csv(path, index=False)
    cfg = dict(dataset="abilene", paths=[path], window_minutes=15, daily_baseline=False)
    d = load(cfg)
    pre = Preprocessor().fit(d, cfg)
    holdout = d.partitions[-1].copy()
    b = pre.transform(holdout)
    holdout.iloc[12, holdout.columns.get_loc("target")] += 10000
    other = pre.transform(holdout)
    assert (b.meta[0] == other.meta[0]).all()
    assert not (b.meta[1] == other.meta[1]).all()


def test_transfer_preserves_native_mean_and_discards_gaps(tmp_path):
    path = tmp_path / "series.csv"
    f = pd.DataFrame(
        {
            "timestamp": pd.date_range("2020", periods=300, freq="5min"),
            "traffic_mbps": np.arange(300),
        }
    )
    f.drop(index=295).to_csv(path, index=False)
    frame, _ = transfer_frame(dict(dataset="geant"), dict(dataset="abilene", paths=[path]))
    assert (frame.sampling_minutes == 15).all()
    assert frame.iloc[-1].target == 298 and 295 not in frame.target.values


def test_legacy_scaler_training_partition_only():
    from ml.preprocessing import DataPreprocessor, PreprocessConfig

    x = np.arange(400, dtype=float).reshape(200, 2)
    y = np.arange(200) % 2
    pre = DataPreprocessor(PreprocessConfig(clip_outliers=False))
    raw_train, _, _, _ = pre.train_test_split(x, y)
    _, test, _, _ = pre.fit_transform_split(x, y, ["a", "b"])
    np.testing.assert_allclose(pre.scaler.mean_, raw_train.mean(axis=0))
    assert np.isfinite(test).all()


def test_local_mlflow(tmp_path, monkeypatch):
    mlflow = pytest.importorskip("mlflow")
    monkeypatch.chdir(tmp_path)
    path = tmp_path / "sample.csv"
    pd.DataFrame({"dur": np.arange(240, dtype=float), "label": np.arange(240) % 2}).to_csv(
        path, index=False
    )
    cfg = dict(
        dataset="unsw_nb15",
        provenance="demonstration",
        models=["logistic"],
        paths=[str(path)],
        output=str(tmp_path / "tracked"),
        mlflow=True,
        explain=False,
    )
    prior = mlflow.get_tracking_uri()
    try:
        suite(cfg)
        _, r = read_runs(cfg["output"])[0]
        client = mlflow.MlflowClient()
        exp = client.get_experiment_by_name("MetaStream")
        (record,) = client.search_runs([exp.experiment_id])
        assert record.data.tags["mlflow.runName"] == r["id"]
        assert record.data.metrics["macro_f1"] == r["metrics"]["macro_f1"]
        assert {a.path for a in client.list_artifacts(record.info.run_id)} == {
            "run.json",
            "report.md",
        }
    finally:
        mlflow.set_tracking_uri(prior)
