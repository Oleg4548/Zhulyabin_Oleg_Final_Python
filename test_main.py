import json
import logging
import os
import subprocess
import sys
from unittest.mock import Mock

import pandas as pd
import pytest

import main


def test_read_events(tmp_path, caplog):
    path = tmp_path / "eve.json"
    path.write_text(
        '{"src_ip":"8.8.8.8"}\n\n'
        'ошибка\n{"src_ip":123}\n{"src_ip":"abc"}\n'
        'null\n[]\n"текст"\n{"src_ip":true}\n'
        '{"src_ip":"8.8.8.8"}\n', encoding="utf-8-sig"
    )
    df = main.load_events(path)
    assert main.group_events(df).to_dict("records") == [{"src_ip": "8.8.8.8", "count": 2}]
    assert "строка 3" in caplog.text


def test_empty_log(tmp_path):
    path = tmp_path / "empty.json"
    path.write_text("{}\n", encoding="utf-8")
    with pytest.raises(ValueError):
        main.load_events(path)


def test_severity():
    for severity, points in [(1, 20), (2, 12), (3, 5), (4, 2), (7, 2)]:
        assert main.get_severity_score({"severity": severity}) == points
    for value in [True, False, None, "1", 0, -1, [], float("nan"), float("inf")]:
        assert main.get_severity_score({"severity": value}) == 0


def test_score():
    assert main.calculate_risk(0, 0, 0) == 0
    assert main.calculate_risk(5, 0, 12) == 27
    assert main.calculate_risk(10, 5, 20) == 75
    assert main.calculate_risk(100, 100, 30) == 100


@pytest.mark.parametrize("value", [
    "5", True, False, None, float("nan"), float("inf"), float("-inf"), -1, 1.5, 5.0
])
def test_invalid_numbers(value):
    assert main.calculate_risk(value, 0, 5) is None
    assert main.calculate_risk(3, value, 5) is None
    assert main.calculate_risk(3, 0, value) is None
    assert main.risk_level(value) == "Нет оценки"


def test_risk_levels():
    assert main.risk_level(24) == "Низкий"
    assert main.risk_level(25) == main.risk_level(49) == "Средний"
    assert main.risk_level(50) == main.risk_level(74) == "Высокий"
    assert main.risk_level(75) == main.risk_level(100) == "Критический"
    assert main.risk_level(101) == "Нет оценки"


def test_custom_thresholds(tmp_path):
    path = tmp_path / "config.json"
    path.write_text('{"medium_threshold":10,"high_threshold":35,"critical_threshold":100}',
                    encoding="utf-8")
    thresholds = main.load_config(path)["thresholds"]
    assert main.risk_level(9, thresholds) == "Низкий"
    assert main.risk_level(10, thresholds) == "Средний"
    assert main.risk_level(35, thresholds) == "Высокий"
    assert main.risk_level(99, thresholds) == "Высокий"
    assert main.risk_level(100, thresholds) == "Критический"


def test_invalid_thresholds(tmp_path):
    path = tmp_path / "config.json"
    for config in [
        {"medium_threshold": 0}, {"medium_threshold": True}, {"medium_threshold": "5"},
        {"high_threshold": 25}, {"high_threshold": 50.0}, {"high_threshold": None},
        {"critical_threshold": 49}, {"critical_threshold": 101}
    ]:
        path.write_text(json.dumps(config), encoding="utf-8")
        with pytest.raises(ValueError):
            main.load_config(path)


def test_empty_table(tmp_path):
    df = pd.DataFrame()
    stats = main.merge_data(main.group_events(df), {})
    report = main.respond_to_threats(main.assess_risks(df, stats))
    assert report.empty
    main.plot_charts(report, tmp_path)
    assert not list(tmp_path.glob("*.png"))


def test_invalid_risk(tmp_path):
    df = pd.DataFrame([{"src_ip": "8.8.8.8"}])
    stats = main.merge_data(main.group_events(df), {})
    stats["count"] = -1
    report = main.respond_to_threats(main.assess_risks(df, stats))
    assert report.loc[0, "risk_level"] == "Нет оценки"
    assert report.loc[0, "action"] == "Проверить исходные данные"
    main.save_reports(report, tmp_path)
    rows = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
    csv = pd.read_csv(tmp_path / "report.csv", encoding="utf-8-sig")
    for field in ("vt_points", "event_points", "severity_points", "risk_score"):
        assert rows[0][field] is None
        assert pd.isna(csv.loc[0, field])
        assert str(report[field].dtype) == "Int64"


def test_mixed_scores():
    df = pd.DataFrame({"src_ip": ["192.168.1.2", "192.168.1.3"]})
    stats = main.merge_data(main.group_events(df), {})
    stats.loc[1, "count"] = -1
    report = main.assess_risks(df, stats)
    assert list(report["risk_level"]) == ["Низкий", "Нет оценки"]
    assert report.loc[0, "event_points"] == 3
    assert pd.isna(report.loc[1, "event_points"])


def test_dns_only():
    df = pd.DataFrame([{"src_ip": "192.168.1.2", "event_type": "dns"}])
    stats = main.merge_data(main.group_events(df), {})
    result = main.assess_risks(df, stats)
    assert result.loc[0, "risk_score"] == 3
    assert not result.loc[0, "vt_checked"]
    assert pd.isna(result.loc[0, "malicious"])


def test_critical_action(caplog):
    ip = "192.0.2.1"
    df = pd.DataFrame({"src_ip": [ip] * 10, "alert": [{"severity": 1}] + [None] * 9})
    fake_stats = {ip: {"malicious": 5, "suspicious": 0}}
    stats = main.merge_data(main.group_events(df), fake_stats)
    result = main.respond_to_threats(main.assess_risks(df, stats))
    assert result.loc[0, "vt_points"] == 25
    assert result.loc[0, "event_points"] == 30
    assert result.loc[0, "severity_points"] == 20
    assert result.loc[0, "risk_score"] == 75
    assert "Имитация блокировки" in result.loc[0, "action"]
    assert caplog.records[-1].levelno == logging.CRITICAL


def test_invalid_cache(tmp_path):
    path = tmp_path / "cache.json"
    assert main.load_cache(path) == {}
    path.write_text("{", encoding="utf-8")
    assert main.load_cache(path) == {}

    stats = pd.DataFrame({"src_ip": ["8.8.8.8"]})
    for entry in [None, {}, {"malicious": "0", "suspicious": 1},
                  {"malicious": 0, "suspicious": True}, {"malicious": -1, "suspicious": 0}]:
        result = main.merge_data(stats, {"8.8.8.8": entry})
        assert not result.loc[0, "vt_checked"]


def test_env(tmp_path, monkeypatch):
    path = tmp_path / ".env"
    path.write_text('VT_API_KEY="example"\n', encoding="utf-8")
    monkeypatch.setenv("VT_API_KEY", "existing")
    main.load_env(path)
    assert os.getenv("VT_API_KEY") == "existing"
    monkeypatch.delenv("VT_API_KEY")
    main.load_env(path)
    assert os.getenv("VT_API_KEY") == "example"


def test_public_ips(monkeypatch, tmp_path):
    stats = {"malicious": 0, "suspicious": 1}
    response = Mock(status_code=200)
    response.json.return_value = {"data": {"attributes": {"last_analysis_stats": stats}}}
    get = Mock(return_value=response)
    monkeypatch.setattr(main.requests, "get", get)

    path = tmp_path / "config.json"
    path.write_text('{"timeout":7}', encoding="utf-8")
    config = main.load_config(path)
    ips = ["192.168.1.2", "127.0.0.1", "не IP", "8.8.8.8", "8.8.8.8"]
    assert main.get_vt_results(ips, "test", {}, config["timeout"]) == {"8.8.8.8": stats}
    assert get.call_count == 1
    assert get.call_args.kwargs["timeout"] == 7


@pytest.mark.parametrize("status", [401, 403, 429])
def test_switch_to_cache(status, monkeypatch):
    get = Mock(return_value=Mock(status_code=status))
    sleep = Mock()
    monkeypatch.setattr(main.requests, "get", get)
    monkeypatch.setattr(main.time, "sleep", sleep)
    ips = ["8.8.8.8", "1.1.1.1"]
    cache = {ip: {"malicious": 0, "suspicious": 0} for ip in ips}
    assert main.get_vt_results(ips, "test", cache) == cache
    assert get.call_count == 1
    sleep.assert_not_called()


def test_timeout(monkeypatch):
    get = Mock(side_effect=main.requests.Timeout())
    monkeypatch.setattr(main.requests, "get", get)
    cache = {"9.9.9.9": {"malicious": 0, "suspicious": 1}}
    assert main.get_vt_results(["9.9.9.9"], "test", cache) == cache


def test_key_not_logged(monkeypatch, caplog):
    key = "a" * 64
    error = main.requests.RequestException("x-apikey=" + key)
    monkeypatch.setattr(main.requests, "get", Mock(side_effect=error))
    caplog.set_level(logging.INFO)
    assert main.get_vt_results(["8.8.8.8"], key, {}) == {}
    assert "8.8.8.8" in caplog.text
    assert key not in caplog.text
    assert "x-apikey" not in caplog.text


def test_data_unchanged():
    ip = "8.8.8.8"
    cache = {ip: {"malicious": 0, "suspicious": 0}}
    data = main.get_vt_results([ip], None, cache)
    data[ip]["malicious"] = 1
    assert cache[ip]["malicious"] == 0

    df = pd.DataFrame([{"src_ip": ip, "alert": {"severity": 1}}])
    original = df.copy()
    stats = main.group_events(df)
    merged = main.merge_data(stats, data)
    scores = main.assess_risks(df, merged)
    main.respond_to_threats(scores)
    assert df.equals(original)
    assert "malicious" not in stats
    assert "risk_score" not in merged
    assert "action" not in scores


def test_config(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "config.example.json").write_text('{"format":"csv"}', encoding="utf-8")
    assert main.load_config()["format"] == "csv"
    (tmp_path / "config.json").write_text("[]", encoding="utf-8")
    with pytest.raises(ValueError):
        main.load_config()
    (tmp_path / "config.json").write_text("{", encoding="utf-8")
    with pytest.raises(ValueError):
        main.load_config()


def test_invalid_timeout(tmp_path):
    path = tmp_path / "config.json"
    for value in ["15", True, 0, -1, 5.0, None, float("nan"), float("inf")]:
        path.write_text(json.dumps({"timeout": value}), encoding="utf-8")
        with pytest.raises(ValueError):
            main.load_config(path)


def test_cli_thresholds(tmp_path):
    config = tmp_path / "config.json"
    config.write_text('{"critical_threshold":90}', encoding="utf-8")
    subprocess.run([
        sys.executable, "main.py", "--offline", "--config", str(config),
        "--medium-threshold", "14", "--high-threshold", "33",
        "--critical-threshold", "50", "--output-dir", str(tmp_path)
    ], check=True)
    rows = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
    assert [row["risk_score"] for row in rows] == [50, 33, 27, 14, 6]
    assert [row["risk_level"] for row in rows] == [
        "Критический", "Высокий", "Средний", "Средний", "Низкий"
    ]
    assert "Имитация блокировки" in rows[0]["action"]


def test_offline_report(tmp_path):
    log = tmp_path / "monitor.log"
    log.write_text("Предыдущий запуск\n", encoding="utf-8")
    subprocess.run([
        sys.executable, "main.py", "--offline", "--config", "config.example.json",
        "--output-dir", str(tmp_path)
    ], check=True)
    text = log.read_text(encoding="utf-8")
    assert text.startswith("Предыдущий запуск\n")
    assert "Анализ завершён" in text
    assert "Непубличный IP 192.168.1.2 пропущен" in text

    rows = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
    csv = pd.read_csv(tmp_path / "report.csv", encoding="utf-8-sig")
    assert len(rows) == len(csv) == 5
    assert csv["count"].sum() == 27
    scores = [row["risk_score"] for row in rows]
    assert scores == list(csv["risk_score"]) == [50, 33, 27, 14, 6]
    parts = ["vt_points", "event_points", "severity_points"]
    assert list(csv[parts].sum(axis=1)) == scores
    assert [rows[0][name] for name in parts] == [0, 30, 20]
    for name in parts:
        assert [row[name] for row in rows] == list(csv[name])
    assert sum(row["vt_checked"] for row in rows) == 3
    for row in rows:
        for field in ("malicious", "suspicious"):
            if row["vt_checked"]:
                assert type(row[field]) is int
            else:
                assert row[field] is None

    for name in ("top_ips.png", "risk_levels.png", "monitor.log"):
        assert (tmp_path / name).stat().st_size > 0
