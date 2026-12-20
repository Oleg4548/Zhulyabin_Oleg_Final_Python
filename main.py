import argparse
import ipaddress
import json
import logging
import math
import os
import time
from numbers import Integral

import matplotlib
import pandas as pd
import requests

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.ticker import MaxNLocator

DEFAULT_TIMEOUT = 15


# Для счётчиков и баллов нужны целые значения в диапазоне Int64
def valid_integer(value):
    if isinstance(value, bool) or not isinstance(value, Integral):
        return False
    return 0 <= int(value) < 2**63 and math.isfinite(value)


def get_thresholds(config):
    medium = config.get("medium_threshold", 25)
    high = config.get("high_threshold", 50)
    critical = config.get("critical_threshold", 75)
    if not all(valid_integer(n) for n in (medium, high, critical)):
        raise ValueError("Пороги риска должны быть целыми числами")
    if not 0 < medium < high < critical <= 100:
        raise ValueError("Проверьте пороги риска. Нужно 0 < medium < high < critical <= 100")
    return medium, high, critical


def load_config(filename=None, timeout=None, threshold_args=None):
    if not filename:
        for path in ("config.json", "config.example.json"):
            if os.path.isfile(path):
                filename = path
                break
    config = {}
    if filename:
        with open(filename, encoding="utf-8-sig") as file:
            config = json.load(file)

    if not isinstance(config, dict):
        raise ValueError("В файле настроек нужен объект JSON")
    if type(config.get("offline", False)) is not bool:
        raise ValueError("offline принимает только true или false")
    if timeout is None:
        timeout = config.get("timeout", DEFAULT_TIMEOUT)
    if not valid_integer(timeout) or timeout == 0:
        raise ValueError("Таймаут должен быть целым положительным числом")
    config["timeout"] = int(timeout)

    if threshold_args:
        for name in ("medium_threshold", "high_threshold", "critical_threshold"):
            if threshold_args.get(name) is not None:
                config[name] = threshold_args[name]
    config["thresholds"] = get_thresholds(config)
    return config


def load_env(filename=".env"):
    if "VT_API_KEY" in os.environ or not os.path.isfile(filename):
        return

    try:
        with open(filename, encoding="utf-8-sig") as file:
            for line in file:
                key, sep, value = line.partition("=")
                if sep and key.strip() == "VT_API_KEY":
                    os.environ["VT_API_KEY"] = value.strip().strip("'\"")
                    break
    except (OSError, ValueError):
        logging.warning("Не удалось прочитать .env, используем кеш")


def load_cache(filename):
    try:
        with open(filename, encoding="utf-8-sig") as file:
            cache = json.load(file)
        if isinstance(cache, dict):
            return cache
    except (OSError, ValueError):
        logging.warning("Не удалось прочитать кеш %s", filename)
        return {}

    logging.warning("Некорректный формат кеша %s", filename)
    return {}


# В журнале EVE каждая строка содержит одно событие
def load_events(filename):
    events = []
    with open(filename, encoding="utf-8-sig") as file:
        for number, line in enumerate(file, start=1):
            if not line.strip():
                continue
            try:
                event = json.loads(line)
                if not isinstance(event, dict) or not isinstance(event.get("src_ip"), str):
                    raise ValueError
                event["src_ip"] = str(ipaddress.ip_address(event["src_ip"]))
                events.append(event)
            except ValueError:
                logging.warning("Пропущена строка %s в журнале", number)

    if not events:
        raise ValueError("В журнале нет корректных событий")
    return pd.DataFrame(events)


def group_events(df):
    if df.empty:
        return pd.DataFrame(columns=["src_ip", "count"])
    stats = df.groupby("src_ip").size().reset_index(name="count")
    return stats.sort_values("count", ascending=False).reset_index(drop=True)


def valid_stats(stats):
    if not isinstance(stats, dict):
        return False
    for name in ("malicious", "suspicious"):
        value = stats.get(name)
        if type(value) is not int or not valid_integer(value):
            return False
    return True


def check_ip(ip, api_key, timeout=DEFAULT_TIMEOUT):
    url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
    try:
        headers = {"x-apikey": api_key}
        response = requests.get(url, headers=headers, timeout=timeout, allow_redirects=False)
        if response.status_code != 200:
            logging.warning("VirusTotal, %s — HTTP %s", ip, response.status_code)
            return response.status_code, None

        stats = response.json()["data"]["attributes"]["last_analysis_stats"]
        if valid_stats(stats):
            logging.info("Получен ответ API для %s", ip)
            return 200, stats
        logging.warning("Некорректная статистика для %s", ip)
    except (requests.RequestException, ValueError, KeyError, TypeError, OverflowError):
        logging.warning("Не удалось получить данные VirusTotal для %s", ip)
    return None, None


def get_vt_results(ip_list, api_key, cache, timeout=DEFAULT_TIMEOUT):
    results = {}
    last_request = None
    seen = set()

    for ip in ip_list:
        try:
            if not isinstance(ip, str):
                raise ValueError
            address = ipaddress.ip_address(ip)
        except ValueError:
            logging.warning("Пропущен неверный IP")
            continue

        ip = str(address)
        if ip in seen:
            continue
        seen.add(ip)
        if "%" in ip:
            logging.info("Пропущен IPv6-адрес с локальной зоной")
            continue
        if not address.is_global or address.is_multicast:
            logging.info("Непубличный IP %s пропущен, запрос в VirusTotal не нужен", ip)
            continue

        stats = None
        if api_key:
            if last_request is not None:
                elapsed = time.monotonic() - last_request
                time.sleep(max(0, 16 - elapsed))
            last_request = time.monotonic()
            status, stats = check_ip(ip, api_key, timeout)
            if status in (401, 403, 429):
                logging.warning("До конца запуска используем только кеш")
                api_key = None

        if stats is None and valid_stats(cache.get(ip)):
            stats = cache[ip]
            logging.info("Использован кеш для %s", ip)

        if stats is None:
            logging.warning("Нет данных VirusTotal для %s", ip)
        else:
            results[ip] = stats.copy()
    return results


def merge_data(ip_stats, vt_results):
    ip_stats = ip_stats.copy()
    checked = {}
    for ip, stats in vt_results.items():
        if valid_stats(stats):
            checked[ip] = stats

    for column in ("malicious", "suspicious"):
        values = [checked.get(ip, {}).get(column) for ip in ip_stats["src_ip"]]
        ip_stats[column] = pd.array(values, dtype="Int64")

    ip_stats["vt_checked"] = ip_stats["src_ip"].isin(checked)
    return ip_stats


def get_severity_score(alert):
    if not isinstance(alert, dict):
        return 0
    severity = alert.get("severity")
    if type(severity) is not int or severity < 1:
        return 0
    points = {1: 20, 2: 12, 3: 5}
    return points.get(severity, 2)


def calculate_risk(count, malicious, severity_score, details=False):
    for value in (count, malicious, severity_score):
        if not valid_integer(value):
            logging.warning("Неверные данные для расчёта риска")
            return (None, None, None, None) if details else None

    vt_points = min(int(malicious) * 5, 50)
    event_points = min(int(count) * 3, 30)
    severity_points = min(int(severity_score), 20)
    score = vt_points + event_points + severity_points
    if details:
        return vt_points, event_points, severity_points, score
    return score


def risk_level(score, thresholds=None):
    if not valid_integer(score) or score > 100:
        return "Нет оценки"
    if thresholds is None:
        thresholds = get_thresholds({})
    medium, high, critical = thresholds
    if score >= critical:
        return "Критический"
    if score >= high:
        return "Высокий"
    if score >= medium:
        return "Средний"
    return "Низкий"


def assess_risks(df, ip_stats, thresholds=None):
    ip_stats = ip_stats.copy()
    max_points = {}
    if "alert" in df.columns:
        points = df["alert"].apply(get_severity_score)
        max_points = points.groupby(df["src_ip"]).max().to_dict()

    # Если проверки не было, ноль используем только при расчёте
    scores = []
    for _, row in ip_stats.iterrows():
        malicious = row["malicious"] if row["vt_checked"] else 0
        severity = max_points.get(row["src_ip"], 0)
        scores.append(calculate_risk(row["count"], malicious, severity, details=True))

    columns = ["vt_points", "event_points", "severity_points", "risk_score"]
    ip_stats[columns] = pd.DataFrame(scores, columns=columns, index=ip_stats.index, dtype="Int64")
    ip_stats["risk_level"] = [risk_level(s, thresholds) for s in ip_stats["risk_score"]]
    return ip_stats


def get_action(level):
    if level == "Критический":
        return "Имитация блокировки IP и уведомление"
    elif level == "Высокий":
        return "Уведомление об угрозе"
    elif level == "Средний":
        return "Дополнительная проверка"
    elif level == "Низкий":
        return "Запись в журнал"
    return "Проверить исходные данные"


# Реагирование на угрозы
def respond_to_threats(ip_stats):
    ip_stats = ip_stats.copy()
    ip_stats["action"] = ip_stats["risk_level"].apply(get_action)

    for _, row in ip_stats.iterrows():
        if row["risk_level"] == "Нет оценки":
            logging.warning("%s — нет оценки. Проверьте исходные данные", row["src_ip"])
            continue
        message = f'{row["src_ip"]} — {row["risk_level"]} ({row["risk_score"]}/100)'
        message += f'. {row["action"]}'

        if not row["vt_checked"]:
            message += " (неполная оценка риска)"

        if row["risk_level"] == "Критический":
            logging.critical(message)
        elif row["risk_level"] in ["Высокий", "Средний"]:
            logging.warning(message)
        else:
            logging.info(message)

    return ip_stats


# Сохранение отчётов
def save_reports(ip_stats, output_dir, report_format="both"):
    if report_format not in ("csv", "json", "both"):
        raise ValueError("Формат отчёта должен быть csv, json или both")
    output_dir = output_dir or "."
    os.makedirs(output_dir, exist_ok=True)

    if report_format in ["csv", "both"]:
        path = os.path.join(output_dir, "report.csv")
        ip_stats.to_csv(path, index=False, encoding="utf-8-sig")
        logging.info("Отчёт сохранён: %s", path)

    if report_format in ["json", "both"]:
        path = os.path.join(output_dir, "report.json")
        ip_stats.to_json(
            path,
            orient="records",
            force_ascii=False,
            indent=4
        )
        logging.info("Отчёт сохранён: %s", path)


def save_chart(data, title, xlabel, ylabel, path, color="steelblue"):
    fig, ax = plt.subplots(figsize=(8, 4))

    try:
        bars = ax.bar(data.index, data.values, color=color)
        ax.bar_label(bars, padding=3)
        if any(len(str(label)) > 16 for label in data.index):
            plt.setp(ax.get_xticklabels(), rotation=25, ha="right")
        ax.set_title(title)
        ax.set_xlabel(xlabel)
        ax.set_ylabel(ylabel)
        ax.set_ylim(0, max(1, data.max()) * 1.15)
        ax.yaxis.set_major_locator(MaxNLocator(nbins=6, integer=True))

        fig.tight_layout()
        fig.savefig(path, dpi=150)
        logging.info("График сохранён: %s", path)

    finally:
        plt.close(fig)


def plot_charts(ip_stats, output_dir="."):
    if ip_stats.empty:
        logging.warning("Нет данных для построения графиков")
        return

    output_dir = output_dir or "."
    os.makedirs(output_dir, exist_ok=True)

    top = ip_stats.set_index("src_ip")["count"].nlargest(5)

    save_chart(
        top, "Топ-5 IP-адресов по количеству событий",
        "IP-адрес", "Количество событий",
        os.path.join(output_dir, "top_ips.png")
    )

    levels = ["Низкий", "Средний", "Высокий", "Критический"]
    colors = ["green", "orange", "red", "darkred"]
    counts = ip_stats["risk_level"].value_counts()
    if "Нет оценки" in counts.index:
        levels.append("Нет оценки")
        colors.append("gray")
    counts = counts.reindex(levels, fill_value=0)

    save_chart(
        counts, "Распределение IP по уровням риска",
        "Уровень риска", "Количество IP-адресов",
        os.path.join(output_dir, "risk_levels.png"),
        color=colors
    )


def main():
    parser = argparse.ArgumentParser(description="Анализ событий Suricata")
    parser.add_argument("--config", help="Файл настроек JSON")
    parser.add_argument("--logs", "--input", help="Журнал Suricata")
    parser.add_argument("--cache", help="Кеш VirusTotal")
    parser.add_argument("--output-dir", help="Папка результатов")
    parser.add_argument("--timeout", type=int, help="Таймаут запроса в секундах")
    parser.add_argument("--medium-threshold", type=int, help="Порог среднего риска")
    parser.add_argument("--high-threshold", type=int, help="Порог высокого риска")
    parser.add_argument("--critical-threshold", type=int, help="Порог критического риска")
    parser.add_argument("--format", choices=["csv", "json", "both"])
    parser.add_argument("--offline", action="store_true", help="Без запросов к API")
    args = parser.parse_args()

    try:
        config = load_config(args.config, args.timeout, vars(args))

        logs = args.logs or config.get("logs", "eve.json")
        cache_file = args.cache or config.get("cache", "vt_cache.json")
        output_dir = args.output_dir or config.get("output_dir") or "results"
        report_format = args.format or config.get("format", "both")

        if report_format not in ("csv", "json", "both"):
            raise ValueError("Допустимые форматы отчёта — csv, json, both")

        paths = (logs, cache_file, output_dir)
        if not all(isinstance(p, str) and p.strip() for p in paths):
            raise ValueError("Проверь пути к файлам и папке результатов")

        os.makedirs(output_dir, exist_ok=True)
        log_path = os.path.join(output_dir, "monitor.log")

        logging.basicConfig(
            level=logging.INFO,
            format="%(asctime)s %(levelname)s %(message)s",
            handlers=[
                logging.StreamHandler(),
                logging.FileHandler(log_path, mode="a", encoding="utf-8")
            ],
            force=True
        )

        df = load_events(logs)
        ip_stats = group_events(df)

        logging.info("Событий: %s, уникальных IP: %s", len(df), len(ip_stats))

        api_key = None

        if not args.offline and not config.get("offline", False):
            load_env()
            api_key = os.getenv("VT_API_KEY", "").strip()
            hex_chars = "0123456789abcdefABCDEF"
            if api_key and (len(api_key) != 64 or not all(c in hex_chars for c in api_key)):
                logging.warning("Некорректный формат VT_API_KEY, используем кеш")
                api_key = None

        if not api_key:
            logging.info("Режим без запросов к API. Кеш: %s", cache_file)

        cache = load_cache(cache_file)
        vt_results = get_vt_results(ip_stats["src_ip"], api_key, cache, config["timeout"])

        logging.info("Получены данные VirusTotal для %s IP", len(vt_results))

        ip_stats = merge_data(ip_stats, vt_results)
        ip_stats = assess_risks(df, ip_stats, config["thresholds"])
        ip_stats = respond_to_threats(ip_stats)

        save_reports(ip_stats, output_dir, report_format)
        plot_charts(ip_stats, output_dir)

        logging.info("Анализ завершён")
        return 0

    except (OSError, ValueError) as error:
        logging.error("Ошибка: %s", error)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
