"""Автоматизированный мониторинг и реагирование на угрозы."""

from __future__ import annotations

import argparse
import ipaddress
import json
import logging
import os
import smtplib
import ssl
import sys
import time
from email.message import EmailMessage
from pathlib import Path
from typing import Any

import matplotlib.pyplot as plt
import pandas as pd
import requests

LOGGER = logging.getLogger("monitor")

SOFTWARE_MAP: dict[str, str] = {
    "nmap": "Nmap",
    "apache": "Apache HTTP Server",
    "nginx": "nginx",
    "openssh": "OpenSSH",
    "curl": "curl",
    "smb": "Samba",
    "rdp": "RDP",
    "mysql": "MySQL",
    "postgresql": "PostgreSQL",
    "redis": "Redis",
}

RISK_COLORS: dict[str, str] = {
    "критический": "#FF2A55",
    "высокий": "#FF7A00",
    "средний": "#FFD60A",
    "низкий": "#00E5FF",
}

REPORT_COLUMNS: list[str] = [
    "src_ip",
    "events_count",
    "alerts",
    "software",
    "cve",
    "cvss",
    "vt_malicious",
    "risk_score",
    "risk_level",
]

DEFAULT_RISK_WEIGHTS: dict[str, float] = {
    "cvss_weight": 4.0,
    "vt_weight": 3.0,
    "freq_weight": 3.0,
}

DEFAULT_CONFIG: dict[str, Any] = {
    "log_path": "data/eve_simple.json",
    "report_format": "json",
    "output_dir": "reports",
    "email_to": "",
    "use_mock_apis": False,
    "min_cvss": 0.0,
    "vt_request_delay_sec": 16.0,
    "max_vt_lookups": None,
    "vt_cache_path": "reports/vt_cache.json",
    "request_timeout": 10,
    "risk_weights": dict(DEFAULT_RISK_WEIGHTS),
}

MOCK_VT_SCORES: dict[str, int] = {
    "185.220.101.4": 12,
    "91.240.118.22": 5,
}

MOCK_VULNERS_DB: dict[str, tuple[str, float]] = {
    "Apache HTTP Server": ("CVE-2021-41773", 9.8),
    "OpenSSH": ("CVE-2023-38408", 9.8),
    "nginx": ("CVE-2021-23017", 7.7),
    "Nmap": ("CVE-2018-15173", 5.0),
    "HTTP": ("CVE-2023-44487", 7.5),
}

NON_CVE_STATUSES: set[str] = {
    "NONE",
    "UNKNOWN",
    "ERROR",
    "NO_KEY",
    "TIMEOUT",
    "RATE_LIMIT",
}


def setup_logging(out_dir: str) -> None:
    """Configure file logging inside the target output directory."""
    Path(out_dir).mkdir(parents=True, exist_ok=True)
    if not LOGGER.handlers:
        LOGGER.setLevel(logging.INFO)
        log_file = Path(out_dir) / "monitor.log"
        handler = logging.FileHandler(log_file, encoding="utf-8")
        formatter = logging.Formatter(
            "%(asctime)s [%(levelname)s] %(message)s"
        )
        handler.setFormatter(formatter)
        LOGGER.addHandler(handler)


def load_env(path: str = ".env") -> None:
    """Load environment variables from a UTF-8 (including BOM) .env file."""
    env_path = Path(path)
    if not env_path.exists():
        return
    try:
        lines = env_path.read_text(encoding="utf-8-sig").splitlines()
    except OSError as exc:
        LOGGER.warning("Не удалось прочитать .env (%s): %s", path, exc)
        return

    for raw_line in lines:
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        clean_key = key.strip()
        clean_val = val.strip().strip('"').strip("'")
        os.environ.setdefault(clean_key, clean_val)


def load_config(path: str = "config.json") -> dict[str, Any]:
    """Load configuration from JSON and merge with default settings."""
    cfg: dict[str, Any] = {
        **DEFAULT_CONFIG,
        "risk_weights": dict(DEFAULT_RISK_WEIGHTS),
    }
    cfg_path = Path(path)
    if not cfg_path.exists():
        return cfg

    try:
        data = json.loads(cfg_path.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError) as exc:
        LOGGER.warning("Ошибка чтения конфига %s: %s", path, exc)
        return cfg

    if isinstance(data, dict):
        raw_weights = data.get("risk_weights")
        merged_weights = {
            **DEFAULT_RISK_WEIGHTS,
            **(raw_weights if isinstance(raw_weights, dict) else {}),
        }
        cfg.update(data)
        cfg["risk_weights"] = merged_weights
    return cfg


def is_private_ip(ip_address_str: str) -> bool:
    """Return True if IP is private, loopback, reserved, or invalid."""
    try:
        addr = ipaddress.ip_address(ip_address_str)
        return (
            addr.is_private
            or addr.is_loopback
            or addr.is_reserved
            or addr.is_multicast
        )
    except ValueError:
        return True


def detect_software(event: dict[str, Any], alert: str) -> str:
    """Infer software name from an EVE event dictionary and alert signature."""
    if event.get("software"):
        return str(event["software"]).strip()
    http_section = event.get("http")
    user_agent = (
        str(http_section.get("http_user_agent", ""))
        if isinstance(http_section, dict)
        else ""
    )
    haystack = f"{alert} {user_agent}".lower()
    for token, canonical_name in SOFTWARE_MAP.items():
        if token in haystack:
            return canonical_name
    proto = str(event.get("app_proto", "")).strip()
    if proto and proto.lower() not in ("failed", "unknown"):
        return proto.upper()
    return "Unknown"


def parse_suricata_logs(log_path: str) -> pd.DataFrame:
    """Parse Suricata EVE JSON lines into a DataFrame of security events."""
    columns = ["timestamp", "src_ip", "alert", "software"]
    path = Path(log_path)
    if not path.exists():
        LOGGER.error(
            "Файл лога не найден: %s (продолжаем с пустым набором событий)",
            log_path,
        )
        return pd.DataFrame(columns=columns)

    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        LOGGER.error("Ошибка чтения файла лога %s: %s", log_path, exc)
        return pd.DataFrame(columns=columns)

    alerts: list[dict[str, str]] = []
    other_events: list[dict[str, str]] = []
    bad_lines = 0

    for line_no, raw_line in enumerate(lines, 1):
        if not raw_line.strip():
            continue
        try:
            event = json.loads(raw_line)
        except json.JSONDecodeError:
            bad_lines += 1
            LOGGER.warning(
                "Повреждённая JSON-строка %d в %s — пропущена",
                line_no,
                log_path,
            )
            continue

        if not isinstance(event, dict) or not event.get("src_ip"):
            continue

        raw_alert = event.get("alert")
        signature = (
            raw_alert.get("signature")
            if isinstance(raw_alert, dict)
            else raw_alert
        )
        fallback_sig = signature or event.get("event_type") or "Event"
        alert_text = str(fallback_sig).strip()
        row = {
            "timestamp": str(event.get("timestamp", "")),
            "src_ip": str(event["src_ip"]).strip(),
            "alert": alert_text,
            "software": detect_software(event, alert_text),
        }
        event_type = str(event.get("event_type", "")).lower()
        if event_type in ("alert", ""):
            alerts.append(row)
        else:
            other_events.append(row)

    if bad_lines:
        LOGGER.info("Пропущено повреждённых строк лога: %d", bad_lines)

    records = alerts or other_events
    return pd.DataFrame(records) if records else pd.DataFrame(columns=columns)


def query_virustotal(
    ip_address_str: str,
    api_key: str | None,
    timeout: float = 10.0,
    use_mock: bool = False,
    delay: float = 16.0,
    cache: dict[str, dict[str, Any]] | None = None,
    last_ts: list[float] | None = None,
    skip_net: bool = False,
) -> dict[str, Any]:
    """Fetch malicious engine count for an IP address from VirusTotal."""
    if cache is not None and ip_address_str in cache:
        return cache[ip_address_str]

    if use_mock:
        default_score = 0 if is_private_ip(ip_address_str) else 2
        malicious = MOCK_VT_SCORES.get(ip_address_str, default_score)
        result = {"ip": ip_address_str, "malicious": malicious}
        if cache is not None:
            cache[ip_address_str] = result
        return result

    if is_private_ip(ip_address_str):
        return {"ip": ip_address_str, "malicious": 0}

    if skip_net:
        LOGGER.info(
            "Пропущен запрос к VirusTotal для %s (достигнут лимит запросов)",
            ip_address_str,
        )
        return {"ip": ip_address_str, "malicious": 0}

    if not api_key:
        LOGGER.warning(
            "Не задан ключ VirusTotal — проверка %s пропущена",
            ip_address_str,
        )
        return {"ip": ip_address_str, "malicious": 0}

    if last_ts:
        elapsed = time.monotonic() - last_ts[0]
        if elapsed < delay:
            time.sleep(delay - elapsed)

    try:
        if last_ts is not None:
            last_ts[:] = [time.monotonic()]
        base_url = "https://www.virustotal.com/api/v3/ip_addresses"
        url = f"{base_url}/{ip_address_str}"
        response = requests.get(
            url,
            headers={"x-apikey": api_key},
            timeout=timeout,
        )
        if response.status_code == 404:
            malicious = 0
        elif response.status_code == 429:
            LOGGER.warning(
                "Превышен лимит запросов VirusTotal (HTTP 429) для %s",
                ip_address_str,
            )
            return {"ip": ip_address_str, "malicious": 0}
        else:
            response.raise_for_status()
            stats = (
                response.json()
                .get("data", {})
                .get("attributes", {})
                .get("last_analysis_stats", {})
            )
            malicious = int(stats.get("malicious") or 0)

        result = {"ip": ip_address_str, "malicious": malicious}
        if cache is not None:
            cache[ip_address_str] = result
        return result
    except requests.Timeout:
        LOGGER.error("Таймаут запроса к VirusTotal для %s", ip_address_str)
        return {"ip": ip_address_str, "malicious": 0}
    except requests.RequestException as exc:
        LOGGER.error(
            "Ошибка запроса к VirusTotal для %s: %s",
            ip_address_str,
            exc,
        )
        return {"ip": ip_address_str, "malicious": 0}


def extract_cvss(source_doc: dict[str, Any]) -> float:
    """Extract numeric CVSS score from a Vulners search hit source document."""
    for field in ("cvss", "cvss3"):
        value = source_doc.get(field)
        if isinstance(value, (int, float)):
            return float(value)
        if isinstance(value, dict):
            cvss_v3 = value.get("cvssV3")
            nested_score = (
                cvss_v3.get("baseScore")
                if isinstance(cvss_v3, dict)
                else None
            )
            score = value.get("score") or nested_score
            if isinstance(score, (int, float)):
                return float(score)
    return 0.0


def query_vulners(
    software: str,
    api_key: str | None,
    timeout: float = 10.0,
    use_mock: bool = False,
    min_cvss: float = 0.0,
) -> dict[str, Any]:
    """Search vulnerabilities and maximum CVSS score for detected software."""
    if not software or software == "Unknown":
        return {"cve": "NONE", "cvss": 0.0}

    if use_mock:
        cve_id, score = MOCK_VULNERS_DB.get(software, ("CVE-2024-0001", 5.5))
        if score >= min_cvss:
            return {"cve": cve_id, "cvss": score}
        return {"cve": "NONE", "cvss": 0.0}

    if not api_key:
        LOGGER.warning(
            "Не задан ключ Vulners — поиск уязвимостей для '%s' пропущен",
            software,
        )
        return {"cve": "NO_KEY", "cvss": 0.0}

    try:
        response = requests.post(
            "https://vulners.com/api/v3/search/lucene/",
            headers={
                "X-Api-Key": api_key,
                "Content-Type": "application/json",
            },
            json={
                "query": software,
                "skip": 0,
                "size": 3,
                "fields": ["id", "cvss", "cvelist"],
            },
            timeout=timeout,
        )
        if response.status_code == 429:
            LOGGER.warning(
                "Превышен лимит запросов Vulners (HTTP 429) для '%s'",
                software,
            )
            return {"cve": "RATE_LIMIT", "cvss": 0.0}
        response.raise_for_status()

        best_cve = "NONE"
        max_cvss = 0.0
        search_items = response.json().get("data", {}).get("search", [])
        for item in search_items:
            source_doc = item.get("_source") or {}
            score = extract_cvss(source_doc)
            cve_list = source_doc.get("cvelist") or []
            if score >= min_cvss and score >= max_cvss:
                max_cvss = score
                fallback_id = source_doc.get("id", "UNKNOWN")
                best_cve = str(cve_list[0] if cve_list else fallback_id)
        return {"cve": best_cve, "cvss": round(max_cvss, 1)}
    except requests.Timeout:
        LOGGER.error("Таймаут запроса к Vulners для '%s'", software)
        return {"cve": "TIMEOUT", "cvss": 0.0}
    except requests.RequestException as exc:
        LOGGER.error("Ошибка запроса к Vulners для '%s': %s", software, exc)
        return {"cve": "ERROR", "cvss": 0.0}


def calculate_risk_score(
    cvss: float,
    vt_malicious: int,
    event_count: int,
    max_events: int,
    weights: dict[str, float] | None = None,
) -> float:
    """Compute a normalized threat risk score in the range 0.0 to 10.0."""
    active_weights = weights or DEFAULT_RISK_WEIGHTS
    norm_cvss = min(max(cvss / 10.0, 0.0), 1.0)
    norm_vt = min(max(vt_malicious / 10.0, 0.0), 1.0)
    norm_freq = min(max(event_count / max(float(max_events), 1.0), 0.0), 1.0)
    raw_score = (
        active_weights["cvss_weight"] * norm_cvss
        + active_weights["vt_weight"] * norm_vt
        + active_weights["freq_weight"] * norm_freq
    )
    return round(min(max(raw_score, 0.0), 10.0), 2)


def classify_risk_level(score: float) -> str:
    """Map a numeric risk score to a severity tier."""
    if score >= 8.0:
        return "критический"
    if score >= 5.5:
        return "высокий"
    if score >= 3.0:
        return "средний"
    return "низкий"


def _load_vt_cache(cache_path: Path) -> dict[str, dict[str, Any]]:
    """Load cached VirusTotal lookup entries from disk if available."""
    if not cache_path.exists():
        return {}
    try:
        loaded = json.loads(cache_path.read_text(encoding="utf-8"))
        if isinstance(loaded, dict):
            return loaded
    except (OSError, json.JSONDecodeError) as exc:
        LOGGER.warning("Не удалось прочитать кэш VT %s: %s", cache_path, exc)
    return {}


def _save_vt_cache(cache_path: Path, cache: dict[str, dict[str, Any]]) -> None:
    """Persist VirusTotal lookup cache entries to disk."""
    try:
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        cache_path.write_text(
            json.dumps(cache, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
    except OSError as exc:
        LOGGER.warning("Не удалось сохранить кэш VT %s: %s", cache_path, exc)


def _evaluate_software_list(
    software_list: list[str],
    vuln_cache: dict[str, dict[str, Any]],
    vulners_key: str | None,
    cfg: dict[str, Any],
) -> tuple[float, str]:
    """Return max CVSS score and CVE summary string for software list."""
    min_cvss = float(cfg.get("min_cvss", 0.0))
    max_cvss = 0.0
    notes: list[str] = []

    for software in software_list:
        if software not in vuln_cache:
            vuln_cache[software] = query_vulners(
                software,
                vulners_key,
                timeout=float(cfg["request_timeout"]),
                use_mock=bool(cfg["use_mock_apis"]),
                min_cvss=min_cvss,
            )
        vuln_info = vuln_cache[software]
        max_cvss = max(max_cvss, float(vuln_info["cvss"]))
        cve_label = str(vuln_info["cve"])
        if cve_label not in NON_CVE_STATUSES:
            notes.append(f"{software}: {cve_label} ({vuln_info['cvss']})")

    return max_cvss, "; ".join(notes) if notes else "NONE"


def correlate_and_analyze(
    df_logs: pd.DataFrame,
    cfg: dict[str, Any],
    vt_key: str | None,
    vulners_key: str | None,
) -> pd.DataFrame:
    """Correlate events by source IP and compute threat risk scores."""
    if df_logs.empty:
        return pd.DataFrame(columns=REPORT_COLUMNS)

    ip_counts = df_logs["src_ip"].value_counts().to_dict()
    max_events = max(ip_counts.values())
    cache_path = Path(cfg["vt_cache_path"])
    vt_cache = _load_vt_cache(cache_path)
    vuln_cache: dict[str, dict[str, Any]] = {}
    last_ts: list[float] = []
    net_calls = 0
    max_lookups = cfg.get("max_vt_lookups")
    rows: list[dict[str, Any]] = []

    sorted_ips = sorted(
        df_logs["src_ip"].unique(),
        key=lambda ip_val: ip_counts[ip_val],
        reverse=True,
    )

    for ip_addr in sorted_ips:
        group = df_logs[df_logs["src_ip"] == ip_addr]
        event_count = len(group)
        software_list = sorted(group["software"].unique())
        need_net = (
            not cfg["use_mock_apis"]
            and ip_addr not in vt_cache
            and not is_private_ip(ip_addr)
        )
        skip_net = (
            need_net
            and isinstance(max_lookups, int)
            and max_lookups > 0
            and net_calls >= max_lookups
        )

        vt_result = query_virustotal(
            ip_addr,
            vt_key,
            timeout=float(cfg["request_timeout"]),
            use_mock=bool(cfg["use_mock_apis"]),
            delay=float(cfg["vt_request_delay_sec"]),
            cache=vt_cache,
            last_ts=last_ts,
            skip_net=skip_net,
        )
        if need_net and not skip_net:
            net_calls += 1

        max_cvss, cve_summary = _evaluate_software_list(
            software_list,
            vuln_cache,
            vulners_key,
            cfg,
        )
        malicious_count = int(vt_result["malicious"])
        risk_score = calculate_risk_score(
            max_cvss,
            malicious_count,
            event_count,
            max_events,
            weights=cfg["risk_weights"],
        )
        rows.append(
            {
                "src_ip": ip_addr,
                "events_count": event_count,
                "alerts": "; ".join(sorted(group["alert"].unique())),
                "software": ", ".join(software_list),
                "cve": cve_summary,
                "cvss": max_cvss,
                "vt_malicious": malicious_count,
                "risk_score": risk_score,
                "risk_level": classify_risk_level(risk_score),
            }
        )

    _save_vt_cache(cache_path, vt_cache)
    result_df = pd.DataFrame(rows)
    return result_df.sort_values("risk_score", ascending=False).reset_index(
        drop=True
    )


def respond_to_threats(df: pd.DataFrame) -> None:
    """Emit structured log responses according to calculated threat levels."""
    for _, row in df.iterrows():
        ip_addr = row["src_ip"]
        level = row["risk_level"]
        score = row["risk_score"]
        if level == "критический":
            LOGGER.critical(
                "[BLOCK + ALERT] Критический риск (%s) для %s: "
                "блокировка и алерт.",
                score,
                ip_addr,
            )
        elif level == "высокий":
            LOGGER.warning(
                "[ALERT] Высокий риск (%s) для %s: отправка уведомления.",
                score,
                ip_addr,
            )
        else:
            LOGGER.info(
                "[LOG] Уровень '%s' (%s) для %s: записано в журнал.",
                level,
                score,
                ip_addr,
            )


def save_report(df: pd.DataFrame, out_dir: str, report_format: str) -> Path:
    """Save the analyzed threat table to JSON or CSV."""
    output_path = Path(out_dir)
    output_path.mkdir(parents=True, exist_ok=True)
    if report_format.lower() == "csv":
        target = output_path / "threat_report.csv"
        df.to_csv(target, index=False, encoding="utf-8")
        return target

    target = output_path / "threat_report.json"
    records = df.to_dict(orient="records")
    target.write_text(
        json.dumps(records, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    return target


def _create_dark_figure(
    width: float,
    height: float,
    title: str,
    xlabel: str = "",
    ylabel: str = "",
) -> tuple[plt.Figure, plt.Axes, str, str]:
    """Create a dark-themed Matplotlib figure and axes pair."""
    fig_bg = "#06080F"
    axes_bg = "#0D121F"
    grid_color = "#1E293B"
    plt.rcParams["axes.edgecolor"] = "#334155"
    fig, ax = plt.subplots(figsize=(width, height), dpi=200)
    fig.patch.set_facecolor(fig_bg)
    ax.set_facecolor(axes_bg)
    ax.set_title(
        title,
        color="#F8FAFC",
        fontsize=13,
        fontweight="bold",
        loc="left",
        pad=12,
    )
    if xlabel:
        ax.set_xlabel(xlabel, color="#94A3B8")
    if ylabel:
        ax.set_ylabel(ylabel, color="#94A3B8")
    ax.tick_params(colors="#F8FAFC", length=0)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.set_axisbelow(True)
    return fig, ax, fig_bg, grid_color


def generate_charts(df: pd.DataFrame, out_dir: str) -> list[Path]:
    """Generate top-threat and risk-distribution PNG charts."""
    output_path = Path(out_dir)
    output_path.mkdir(parents=True, exist_ok=True)
    chart_paths: list[Path] = []

    fig, ax, fig_bg, grid_color = _create_dark_figure(
        8.6,
        4.8,
        "Топ-5 IP по уровню риска",
        xlabel="Оценка риска (0–10)",
    )
    ax.xaxis.grid(True, linestyle="--", color=grid_color)
    if not df.empty:
        top_df = df.head(5).iloc[::-1]
        bar_colors = [
            RISK_COLORS.get(lvl, "#00E5FF") for lvl in top_df["risk_level"]
        ]
        bars = ax.barh(
            top_df["src_ip"],
            top_df["risk_score"],
            height=0.55,
            color=bar_colors,
            edgecolor=bar_colors,
            linewidth=1.2,
        )
        ax.set_xlim(0, 11.8)
        for bar, (_, row) in zip(bars, top_df.iterrows()):
            color = RISK_COLORS.get(row["risk_level"], "#00E5FF")
            lvl_upper = str(row["risk_level"]).upper()
            label = f"{row['risk_score']:.2f} • {lvl_upper}"
            ax.text(
                float(row["risk_score"]) + 0.2,
                bar.get_y() + bar.get_height() / 2,
                label,
                va="center",
                color=color,
                fontweight="bold",
                fontsize=9,
            )
    else:
        ax.text(
            0.5,
            0.5,
            "Нет данных",
            ha="center",
            va="center",
            color="#94A3B8",
        )
    plt.tight_layout()
    top_chart = output_path / "top_threats_risk_score.png"
    plt.savefig(top_chart, dpi=200, facecolor=fig_bg)
    plt.close(fig)
    chart_paths.append(top_chart)

    fig, ax, fig_bg, grid_color = _create_dark_figure(
        7.2,
        4.8,
        "Распределение угроз по уровням риска",
        ylabel="Количество IP",
    )
    ax.yaxis.grid(True, linestyle="--", color=grid_color)
    if not df.empty:
        levels_order = [
            lvl for lvl in RISK_COLORS if lvl in df["risk_level"].values
        ]
        counts = [int((df["risk_level"] == lvl).sum()) for lvl in levels_order]
        bar_colors = [RISK_COLORS[lvl] for lvl in levels_order]
        bars = ax.bar(
            levels_order,
            counts,
            width=0.5,
            color=bar_colors,
            edgecolor=bar_colors,
            linewidth=1.2,
        )
        ax.set_ylim(0, max(counts) * 1.25 + 0.5)
        for bar, count_val, color in zip(bars, counts, bar_colors):
            ax.text(
                bar.get_x() + bar.get_width() / 2,
                count_val + max(counts) * 0.03,
                str(count_val),
                ha="center",
                va="bottom",
                color=color,
                fontweight="bold",
                fontsize=10,
            )
    else:
        ax.text(
            0.5,
            0.5,
            "Нет данных",
            ha="center",
            va="center",
            color="#94A3B8",
        )
    plt.tight_layout()
    dist_chart = output_path / "risk_levels_distribution.png"
    plt.savefig(dist_chart, dpi=200, facecolor=fig_bg)
    plt.close(fig)
    chart_paths.append(dist_chart)
    return chart_paths


def _count_risk_levels(df: pd.DataFrame) -> tuple[int, int, int, int]:
    """Return counts of critical, high, medium, and low risk entries."""
    if df.empty:
        return 0, 0, 0, 0
    crit = int((df["risk_level"] == "критический").sum())
    high = int((df["risk_level"] == "высокий").sum())
    med = int((df["risk_level"] == "средний").sum())
    low = int((df["risk_level"] == "низкий").sum())
    return crit, high, med, low


def _build_email_message(
    recipients: list[str],
    smtp_from: str,
    report_path: Path,
    chart_paths: list[Path],
    df: pd.DataFrame,
) -> EmailMessage:
    """Build an EmailMessage containing summary text and report attachments."""
    msg = EmailMessage()
    msg["Subject"] = "FDM Threat Monitor — Отчёт по угрозам и графики"
    msg["From"] = smtp_from
    msg["To"] = ", ".join(recipients)

    crit_cnt, high_cnt, med_cnt, low_cnt = _count_risk_levels(df)
    if not df.empty:
        top_lines = [
            (
                f"  - {row['src_ip']}: {row['risk_level']} "
                f"({float(row['risk_score']):.2f}) | {row['software']}"
            )
            for _, row in df.head(5).iterrows()
        ]
        top_block = "\n".join(top_lines)
    else:
        top_block = "  - Нет данных"

    body = (
        "Сформирован отчёт Suricata Threat Monitor.\n\n"
        f"Всего уникальных IP: {len(df)}\n"
        f"Уровни риска: критический={crit_cnt}, высокий={high_cnt}, "
        f"средний={med_cnt}, низкий={low_cnt}\n\n"
        f"Топ источников по риску:\n{top_block}\n\n"
        "Во вложении: файл отчёта и графики."
    )
    msg.set_content(body)

    attachments = [
        candidate
        for candidate in [report_path, *chart_paths]
        if candidate.exists() and candidate.is_file()
    ]
    for file_path in attachments:
        payload = file_path.read_bytes()
        suffix = file_path.suffix.lower()
        if suffix == ".png":
            msg.add_attachment(
                payload,
                maintype="image",
                subtype="png",
                filename=file_path.name,
            )
        elif suffix == ".csv":
            msg.add_attachment(
                payload,
                maintype="text",
                subtype="csv",
                filename=file_path.name,
            )
        else:
            msg.add_attachment(
                payload,
                maintype="application",
                subtype="json",
                filename=file_path.name,
            )

    return msg


def _deliver_smtp_message(
    msg: EmailMessage,
    smtp_host: str,
    smtp_port: int,
    smtp_user: str,
    smtp_pass: str,
    use_ssl: bool,
    use_starttls: bool,
    timeout: float,
) -> None:
    """Deliver a prepared EmailMessage using SSL or STARTTLS."""
    sock_timeout = max(float(timeout), 25.0)
    tls_context = ssl.create_default_context()
    if use_ssl:
        with smtplib.SMTP_SSL(
            smtp_host,
            smtp_port,
            timeout=sock_timeout,
            context=tls_context,
        ) as server:
            if smtp_user and smtp_pass:
                server.login(smtp_user, smtp_pass)
            server.send_message(msg)
        return

    with smtplib.SMTP(smtp_host, smtp_port, timeout=sock_timeout) as server:
        server.ehlo()
        if use_starttls:
            server.starttls(context=tls_context)
            server.ehlo()
        if smtp_user and smtp_pass:
            server.login(smtp_user, smtp_pass)
        server.send_message(msg)


def send_report_email(
    recipient: str,
    report_path: Path,
    chart_paths: list[Path],
    df: pd.DataFrame,
    timeout: float = 25.0,
) -> bool:
    """Send report summary and attachments to configured email recipients."""
    recipients = [
        addr.strip()
        for addr in recipient.replace(";", ",").split(",")
        if addr.strip()
    ]
    if not recipients:
        return False

    smtp_host = os.getenv("SMTP_HOST", "").strip()
    smtp_user = os.getenv("SMTP_USER", "").strip()
    smtp_pass = os.getenv("SMTP_PASSWORD", "").strip()
    smtp_from = os.getenv("SMTP_FROM", smtp_user).strip()
    smtp_port = int(os.getenv("SMTP_PORT", "465"))
    security = os.getenv("SMTP_SECURITY", "").strip().lower()
    use_ssl = security == "ssl" or smtp_port == 465
    use_starttls = (
        not use_ssl
        and security != "none"
        and (
            security == "starttls"
            or os.getenv("SMTP_USE_TLS", "true").strip().lower()
            in ("1", "true", "yes")
        )
    )

    if not smtp_host or not smtp_from:
        LOGGER.warning(
            "Не заданы SMTP_HOST / SMTP_FROM — отправка на %s пропущена",
            ", ".join(recipients),
        )
        print(
            "  [!] E-mail не отправлен: укажите SMTP_HOST, SMTP_PORT, "
            "SMTP_USER, SMTP_PASSWORD и SMTP_FROM в .env"
        )
        return False

    msg = _build_email_message(
        recipients,
        smtp_from,
        report_path,
        chart_paths,
        df,
    )
    attachment_count = sum(
        1
        for candidate in [report_path, *chart_paths]
        if candidate.exists() and candidate.is_file()
    )

    try:
        _deliver_smtp_message(
            msg,
            smtp_host=smtp_host,
            smtp_port=smtp_port,
            smtp_user=smtp_user,
            smtp_pass=smtp_pass,
            use_ssl=use_ssl,
            use_starttls=use_starttls,
            timeout=timeout,
        )
        LOGGER.info(
            "Отчёт и вложения (%d шт.) отправлены на %s через %s:%d",
            attachment_count,
            ", ".join(recipients),
            smtp_host,
            smtp_port,
        )
        print(
            f"  [OK] Отчёт и графики ({attachment_count} файл.) отправлены "
            f"на {', '.join(recipients)}"
        )
        return True
    except (smtplib.SMTPException, OSError) as exc:
        LOGGER.error(
            "Ошибка отправки e-mail на %s: %s",
            ", ".join(recipients),
            exc,
        )
        print(f"  [!] Не удалось отправить e-mail: {exc}")
        return False


def print_fdm_monitor() -> None:
    """Print the FDM ASCII monitor banner."""
    print("")
    print("    +------------------------------------------------------+")
    print("    |  .------------------------------------------------.  |")
    print("    |  |   ______   _____    __  __                     |  |")
    print("    |  |  |  ____| |  __ \\  |  \\/  |                    |  |")
    print("    |  |  | |__    | |  | | | \\  / |                    |  |")
    print("    |  |  |  __|   | |  | | | |\\/| |                    |  |")
    print("    |  |  | |      | |__| | | |  | |                    |  |")
    print("    |  |  |_|      |_____/  |_|  |_|  THREAT MONITOR    |  |")
    print("    |  '------------------------------------------------'  |")
    print("    +--------------------------+--------------------------+")
    print("                               |")
    print("                         [=========]")
    print("                    .---'-----------'---.")
    print("                    '-------------------'")


def print_banner(cfg: dict[str, Any]) -> None:
    """Print active run parameters before log analysis."""
    border = "=" * 62
    mode = "MOCK (тестовый режим)" if cfg["use_mock_apis"] else "LIVE API"
    email_dst = cfg.get("email_to") or "только локально"
    print(f"\n{border}")
    print("  SURICATA THREAT MONITOR — АНАЛИЗ СОБЫТИЙ И РИСКОВ")
    print(border)
    print(f"  Режим:      {mode}")
    print(f"  Файл лога:  {cfg['log_path']}")
    print(f"  Формат:     {str(cfg['report_format']).upper()}")
    print(f"  Мин. CVSS:  {cfg['min_cvss']}")
    print(f"  Доставка:   {email_dst}")
    print(f"  Папка отч.: {cfg['output_dir']}")
    print(f"{border}\n")


def print_summary(
    df: pd.DataFrame,
    out_dir: str,
    report_format: str,
) -> None:
    """Print summary threat statistics and output file locations."""
    border = "-" * 62
    print(f"\n{border}")
    print("  ИТОГОВАЯ СВОДКА ПО УГРОЗАМ")
    print(border)
    if df.empty:
        print("  События для анализа не найдены.")
    else:
        lvl_counts = df["risk_level"].value_counts().to_dict()
        print(f"  Всего уникальных IP: {len(df)}")
        print(
            "  Уровни: "
            f"критический={lvl_counts.get('критический', 0)}, "
            f"высокий={lvl_counts.get('высокий', 0)}, "
            f"средний={lvl_counts.get('средний', 0)}, "
            f"низкий={lvl_counts.get('низкий', 0)}"
        )
        print(f"\n  {'IP-АДРЕС':<17} {'РИСК':<13} {'БАЛЛ':<6} {'ПО'}")
        print(f"  {'-' * 58}")
        for _, row in df.head(5).iterrows():
            ip_addr = str(row["src_ip"])
            level = str(row["risk_level"]).upper()
            score_str = f"{float(row['risk_score']):.2f}"
            software = str(row["software"])
            print(f"  {ip_addr:<17} {level:<13} {score_str:<6} {software}")

    report_filename = (
        "threat_report.csv"
        if report_format.lower() == "csv"
        else "threat_report.json"
    )
    report_file = Path(out_dir) / report_filename
    print(f"\n  Отчёт сохранён: {report_file}")
    print(f"  Графики:        {Path(out_dir)}")
    print(f"{border}\n")


def prompt_delivery_mode(cfg: dict[str, Any]) -> dict[str, Any]:
    """Prompt the user to choose email delivery or local-only output."""
    border = "=" * 62
    print(f"\n{border}")
    print("  ДОСТАВКА ОТЧЁТА С КАРТИНКАМИ")
    print(border)
    print("  1 — E-mail адрес на который отправить отчет")
    print("  2 — Оставить локально")
    print("  q — Выход")
    print(border)

    while True:
        choice = input("\n  Ваш выбор (1 / 2): ").strip().lower()
        if choice in ("q", "exit", "quit"):
            print("  Выход из программы.")
            sys.exit(0)
        if choice == "1":
            current_mail = cfg.get("email_to") or ""
            prompt_text = (
                f"  Введите e-mail [{current_mail}]: "
                if current_mail
                else "  Введите e-mail: "
            )
            entered_mail = input(prompt_text).strip()
            if entered_mail and "@" in entered_mail:
                cfg["email_to"] = entered_mail
                print(
                    f"  [OK] Отчёт с картинками будет отправлен на "
                    f"{cfg['email_to']}"
                )
                return cfg
            print("  [!] Укажите корректный e-mail или выберите 2.")
        elif choice == "2":
            cfg["email_to"] = ""
            print("  [OK] Отчёт и графики останутся локально.")
            return cfg
        else:
            print("  [!] Выберите 1 или 2.")


def _apply_menu_token(token: str, cfg: dict[str, Any]) -> bool:
    """Apply a single numeric flag selection; return False on '0'."""
    if token == "1":
        cfg["use_mock_apis"] = True
        print("  [OK] Включён тестовый режим (--lock).")
    elif token == "2":
        new_path = input(f"  Путь к файлу лога [{cfg['log_path']}]: ").strip()
        if new_path:
            cfg["log_path"] = new_path
            print(f"  [OK] Выбран файл лога: {cfg['log_path']}")
    elif token == "3":
        fmt = (
            input(f"  Формат отчёта (json/csv) [{cfg['report_format']}]: ")
            .strip()
            .lower()
        )
        if fmt in ("json", "csv"):
            cfg["report_format"] = fmt
            print(
                f"  [OK] Выбран формат отчёта: "
                f"{str(cfg['report_format']).upper()}"
            )
        else:
            print("  [!] Некорректный формат, оставлен текущий.")
    elif token == "4":
        raw_cvss = input(
            f"  Минимальный CVSS (0.0–10.0) [{cfg['min_cvss']}]: "
        ).strip()
        if raw_cvss:
            try:
                parsed_cvss = float(raw_cvss.replace(",", "."))
                cfg["min_cvss"] = max(0.0, min(10.0, parsed_cvss))
                print(f"  [OK] Установлен минимальный CVSS: {cfg['min_cvss']}")
            except ValueError:
                print("  [!] Некорректное число, оставлен текущий порог.")
    elif token == "0":
        return False
    return True


def prompt_interactive_flags(cfg: dict[str, Any]) -> dict[str, Any]:
    """Run interactive CLI prompts for delivery mode and run parameters."""
    print_fdm_monitor()
    cfg = prompt_delivery_mode(cfg)

    border = "=" * 62
    print(f"\n{border}")
    print("  ВЫБОР ПАРАМЕТРОВ ЗАПУСКА ПО ЦИФРАМ")
    print(border)
    print("  1 — Запуск в тестовом режиме (--lock, без реальных API)")
    print("  2 — Указать путь к файлу лога Suricata")
    print("  3 — Выбрать формат отчёта (json / csv)")
    print("  4 — Задать минимальный порог CVSS")
    print("  0 — Запустить с текущими настройками")
    print("  q — Выход")
    print(border)
    print("  Введите несколько цифр через пробел или запятую (напр.: 1 2)")

    raw_choice = input("\n  Ваш выбор: ").strip().lower()
    if raw_choice in ("q", "exit", "quit"):
        print("  Выход из программы.")
        sys.exit(0)

    tokens = [
        part.strip()
        for part in raw_choice.replace(",", " ").split()
        if part.strip()
    ]
    for token in tokens:
        if not _apply_menu_token(token, cfg):
            break
    return cfg


def build_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser."""
    parser = argparse.ArgumentParser(
        description="Suricata + VirusTotal + Vulners monitor"
    )
    parser.add_argument(
        "--mock",
        action="store_true",
        help="Запуск без реальных сетевых запросов к API",
    )
    parser.add_argument(
        "--log-path",
        help="Путь к файлу лога Suricata EVE JSON",
    )
    parser.add_argument(
        "--report-format",
        choices=["json", "csv"],
        help="Формат отчёта",
    )
    parser.add_argument(
        "--min-cvss",
        type=float,
        help="Минимальный порог CVSS",
    )
    parser.add_argument(
        "--email",
        help="E-mail адрес для отправки отчёта с графиками",
    )
    parser.add_argument(
        "--menu",
        action="store_true",
        help="Открыть интерактивное меню выбора параметров по цифрам",
    )
    return parser


def _apply_cli_overrides(
    cfg: dict[str, Any],
    args: argparse.Namespace,
) -> dict[str, Any]:
    """Apply explicit CLI arguments onto the configuration dictionary."""
    if args.mock:
        cfg["use_mock_apis"] = True
    if args.log_path:
        cfg["log_path"] = args.log_path
    if args.report_format:
        cfg["report_format"] = args.report_format
    if args.min_cvss is not None:
        cfg["min_cvss"] = args.min_cvss
    if args.email:
        cfg["email_to"] = args.email
    return cfg


def main() -> None:
    """Entry point for log analysis, chart generation, and reporting."""
    load_env()
    parser = build_parser()
    args = parser.parse_args()

    cfg = load_config()
    has_cli_flags = any(
        [
            args.mock,
            bool(args.log_path),
            bool(args.report_format),
            args.min_cvss is not None,
            bool(args.email),
        ]
    )
    if args.menu or (not has_cli_flags and sys.stdin.isatty()):
        cfg = prompt_interactive_flags(cfg)

    cfg = _apply_cli_overrides(cfg, args)

    print_banner(cfg)
    setup_logging(cfg["output_dir"])
    df_logs = parse_suricata_logs(cfg["log_path"])
    analyzed_df = correlate_and_analyze(
        df_logs,
        cfg,
        vt_key=os.getenv("VT_API_KEY") or os.getenv("VIRUS_TOTAL_API"),
        vulners_key=os.getenv("VULNERS_API_KEY") or os.getenv("VULNERS_API"),
    )
    respond_to_threats(analyzed_df)
    report_path = save_report(
        analyzed_df,
        cfg["output_dir"],
        str(cfg["report_format"]),
    )
    chart_paths = generate_charts(analyzed_df, cfg["output_dir"])
    if cfg.get("email_to"):
        send_report_email(
            str(cfg["email_to"]),
            report_path,
            chart_paths,
            analyzed_df,
            timeout=float(cfg.get("request_timeout", 25)),
        )
    print_summary(analyzed_df, cfg["output_dir"], str(cfg["report_format"]))


if __name__ == "__main__":
    main()