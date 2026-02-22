import re
import csv
import sqlite3
import logging
import os
from datetime import datetime
from collections import defaultdict

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.dates as mdates

# ─────────────────────────────────────────────
# Configuration
# ─────────────────────────────────────────────
LOG_FILE              = "risk_assessment.log"
DB_FILE               = "incidents.db"
LOG_CSV               = "system_logs.csv"
REPORT_CSV            = "incident_report.csv"
CHART_FAILED_LOGINS   = "failed_logins_trend.png"
CHART_SUSPICIOUS      = "suspicious_activity.png"
CHART_IP_HEATMAP      = "ip_activity_heatmap.png"

FAILED_LOGIN_THRESHOLD = 5   # alert if an IP has ≥ this many failures

# ─────────────────────────────────────────────
# Logging setup
# ─────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler(LOG_FILE),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

# ─────────────────────────────────────────────
# Regex Patternsa
# ─────────────────────────────────────────────
PATTERNS = {
    "failed_login":        re.compile(r"FAILED_LOGIN",         re.IGNORECASE),
    "unauthorized_access": re.compile(r"UNAUTHORIZED_ACCESS",  re.IGNORECASE),
    "port_scan":           re.compile(r"PORT_SCAN",            re.IGNORECASE),
    "brute_force":         re.compile(r"(brute.?force|repeated.?fail)", re.IGNORECASE),
    "suspicious_ip":       re.compile(r"\b(192\.168\.1\.105|10\.0\.0\.77|172\.16\.0\.22|203\.0\.113\.45)\b"),
}

# ─────────────────────────────────────────────
# Database
# ─────────────────────────────────────────────
def init_db(conn: sqlite3.Connection):
    conn.execute("""
        CREATE TABLE IF NOT EXISTS incidents (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            detected_at   TEXT,
            ip_address    TEXT,
            username      TEXT,
            event_type    TEXT,
            risk_level    TEXT,
            description   TEXT
        )
    """)
    conn.commit()
    logger.info("Database initialised.")

def insert_incident(conn, detected_at, ip, user, event_type, risk, desc):
    conn.execute(
        "INSERT INTO incidents (detected_at, ip_address, username, event_type, risk_level, description) "
        "VALUES (?,?,?,?,?,?)",
        (detected_at, ip, user, event_type, risk, desc)
    )
    conn.commit()

# ─────────────────────────────────────────────
# Log Parsing & Analysis
# ─────────────────────────────────────────────
def parse_logs(csv_path: str):
    """Return list of log dicts from CSV."""
    logs = []
    with open(csv_path, newline="") as f:
        for row in csv.DictReader(f):
            logs.append(row)
    logger.info(f"Parsed {len(logs)} log entries from '{csv_path}'.")
    return logs

def analyse_logs(logs, conn):
    """
    Apply regex filters, track per-IP failure counts,
    detect brute-force attempts, and insert incidents into DB.
    Returns analysis summary dict.
    """
    ip_failures    = defaultdict(int)
    ip_events      = defaultdict(list)
    hourly_fails   = defaultdict(int)   # hour-str → count
    event_counts   = defaultdict(int)
    incidents      = []

    for entry in logs:
        ts        = entry.get("timestamp", "")
        ip        = entry.get("ip_address", "")
        user      = entry.get("username", "")
        etype     = entry.get("event_type", "")
        status    = entry.get("status", "")
        details   = entry.get("details", "")

        event_counts[etype] += 1

        # Track per-hour failed logins
        if PATTERNS["failed_login"].search(etype):
            ip_failures[ip] += 1
            try:
                hour = datetime.strptime(ts, "%Y-%m-%d %H:%M:%S").strftime("%Y-%m-%d %H:00")
                hourly_fails[hour] += 1
            except ValueError:
                pass

        ip_events[ip].append(etype)

    # ── Incident Detection ──────────────────────
    alerted_ips = set()

    for ip, fail_count in ip_failures.items():
        if fail_count >= FAILED_LOGIN_THRESHOLD and ip not in alerted_ips:
            alerted_ips.add(ip)
            risk = "HIGH" if fail_count >= 10 else "MEDIUM"
            desc = f"Brute-force detected: {fail_count} failed logins from {ip}"
            logger.warning(f"[ALERT] {desc}")
            insert_incident(conn, datetime.now().isoformat(), ip, "N/A",
                            "BRUTE_FORCE", risk, desc)
            incidents.append({"ip": ip, "type": "BRUTE_FORCE", "risk": risk, "desc": desc})

    for entry in logs:
        ip    = entry["ip_address"]
        etype = entry["event_type"]
        user  = entry["username"]
        ts    = entry["timestamp"]

        if PATTERNS["unauthorized_access"].search(etype):
            desc = f"Unauthorized access attempt by '{user}' from {ip}"
            logger.warning(f"[ALERT] {desc}")
            insert_incident(conn, ts, ip, user, "UNAUTHORIZED_ACCESS", "HIGH", desc)
            incidents.append({"ip": ip, "type": "UNAUTHORIZED_ACCESS", "risk": "HIGH", "desc": desc})

        if PATTERNS["port_scan"].search(etype):
            desc = f"Port scan detected from {ip}"
            logger.warning(f"[ALERT] {desc}")
            insert_incident(conn, ts, ip, user, "PORT_SCAN", "MEDIUM", desc)
            incidents.append({"ip": ip, "type": "PORT_SCAN", "risk": "MEDIUM", "desc": desc})

        if PATTERNS["suspicious_ip"].search(ip) and etype not in ("BRUTE_FORCE",):
            desc = f"Known suspicious IP {ip} involved in '{etype}'"
            insert_incident(conn, ts, ip, user, "SUSPICIOUS_IP", "MEDIUM", desc)

    logger.info(f"Analysis complete. {len(incidents)} incidents raised.")
    return {
        "ip_failures":   dict(ip_failures),
        "hourly_fails":  dict(hourly_fails),
        "event_counts":  dict(event_counts),
        "incidents":     incidents,
    }

# ─────────────────────────────────────────────
# Report Generation
# ─────────────────────────────────────────────
def export_report(conn, report_path: str):
    rows = conn.execute(
        "SELECT id, detected_at, ip_address, username, event_type, risk_level, description "
        "FROM incidents ORDER BY detected_at"
    ).fetchall()

    with open(report_path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["ID", "Detected At", "IP Address", "Username",
                    "Event Type", "Risk Level", "Description"])
        w.writerows(rows)

    logger.info(f"Incident report saved → '{report_path}' ({len(rows)} records)")

# ─────────────────────────────────────────────
# Visualisations
# ─────────────────────────────────────────────
COLORS = {
    "bg":      "#0f1117",
    "panel":   "#1a1d27",
    "accent":  "#4f8ef7",
    "red":     "#e05c5c",
    "green":   "#4caf7d",
    "yellow":  "#f5a623",
    "text":    "#e8eaf0",
    "subtext": "#8a8fa8",
    "grid":    "#2a2d3e",
}

def _style_axes(ax, title, xlabel, ylabel):
    ax.set_facecolor(COLORS["panel"])
    ax.set_title(title, color=COLORS["text"], fontsize=13, fontweight="bold", pad=12)
    ax.set_xlabel(xlabel, color=COLORS["subtext"], fontsize=9)
    ax.set_ylabel(ylabel, color=COLORS["subtext"], fontsize=9)
    ax.tick_params(colors=COLORS["subtext"], labelsize=8)
    for spine in ax.spines.values():
        spine.set_edgecolor(COLORS["grid"])
    ax.grid(axis="y", color=COLORS["grid"], linestyle="--", linewidth=0.6, alpha=0.7)


def plot_failed_logins_trend(hourly_fails: dict, out_path: str):
    if not hourly_fails:
        logger.warning("No hourly data for failed-login trend chart.")
        return

    sorted_hours = sorted(hourly_fails)
    x = [datetime.strptime(h, "%Y-%m-%d %H:00") for h in sorted_hours]
    y = [hourly_fails[h] for h in sorted_hours]

    fig, ax = plt.subplots(figsize=(11, 4.5))
    fig.patch.set_facecolor(COLORS["bg"])

    ax.fill_between(x, y, alpha=0.25, color=COLORS["red"])
    ax.plot(x, y, color=COLORS["red"], linewidth=2, marker="o", markersize=5, label="Failed Logins / Hour")
    ax.axhline(FAILED_LOGIN_THRESHOLD, color=COLORS["yellow"], linewidth=1.2,
               linestyle="--", label=f"Alert Threshold ({FAILED_LOGIN_THRESHOLD})")

    _style_axes(ax, "Failed Login Attempts — Hourly Trend", "Hour", "Failed Logins")
    ax.xaxis.set_major_formatter(mdates.DateFormatter("%H:%M"))
    ax.legend(facecolor=COLORS["panel"], labelcolor=COLORS["text"], fontsize=9)

    plt.tight_layout()
    plt.savefig(out_path, dpi=130, bbox_inches="tight")
    plt.close()
    logger.info(f"Chart saved → '{out_path}'")


def plot_suspicious_activity(event_counts: dict, out_path: str):
    suspicious_types = ["FAILED_LOGIN", "UNAUTHORIZED_ACCESS", "PORT_SCAN"]
    labels  = [e.replace("_", " ").title() for e in suspicious_types]
    values  = [event_counts.get(e, 0) for e in suspicious_types]
    bar_colors = [COLORS["red"], COLORS["yellow"], COLORS["accent"]]

    fig, axes = plt.subplots(1, 2, figsize=(12, 5))
    fig.patch.set_facecolor(COLORS["bg"])

    # Bar chart
    ax = axes[0]
    bars = ax.bar(labels, values, color=bar_colors, width=0.55, edgecolor=COLORS["bg"], linewidth=1.2)
    _style_axes(ax, "Suspicious Event Counts", "Event Type", "Count")
    for bar, val in zip(bars, values):
        ax.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 0.5,
                str(val), ha="center", va="bottom", color=COLORS["text"], fontsize=10, fontweight="bold")

    # Pie chart
    ax2 = axes[1]
    ax2.set_facecolor(COLORS["panel"])
    wedge_props = {"linewidth": 1.5, "edgecolor": COLORS["bg"]}
    wedges, texts, autotexts = ax2.pie(
        values, labels=labels, colors=bar_colors,
        autopct="%1.1f%%", startangle=140,
        wedgeprops=wedge_props, textprops={"color": COLORS["text"], "fontsize": 9}
    )
    for at in autotexts:
        at.set_color(COLORS["bg"])
        at.set_fontweight("bold")
    ax2.set_title("Suspicious Activity Distribution", color=COLORS["text"], fontsize=13, fontweight="bold")

    plt.tight_layout()
    plt.savefig(out_path, dpi=130, bbox_inches="tight")
    plt.close()
    logger.info(f"Chart saved → '{out_path}'")


def plot_ip_heatmap(ip_failures: dict, out_path: str):
    if not ip_failures:
        return

    sorted_items = sorted(ip_failures.items(), key=lambda x: x[1], reverse=True)[:10]
    ips    = [item[0] for item in sorted_items]
    counts = [item[1] for item in sorted_items]

    fig, ax = plt.subplots(figsize=(10, 5))
    fig.patch.set_facecolor(COLORS["bg"])

    norm   = plt.Normalize(min(counts), max(counts))
    cmap   = plt.cm.RdYlGn_r
    colors = [cmap(norm(c)) for c in counts]

    bars = ax.barh(ips, counts, color=colors, edgecolor=COLORS["bg"], linewidth=1)
    _style_axes(ax, "Top IPs by Failed Login Count", "Failed Logins", "IP Address")
    ax.invert_yaxis()

    for bar, val in zip(bars, counts):
        ax.text(bar.get_width() + 0.3, bar.get_y() + bar.get_height() / 2,
                str(val), va="center", color=COLORS["text"], fontsize=10, fontweight="bold")

    sm = plt.cm.ScalarMappable(cmap=cmap, norm=norm)
    cbar = plt.colorbar(sm, ax=ax)
    cbar.ax.tick_params(colors=COLORS["subtext"])
    cbar.set_label("Risk Intensity", color=COLORS["subtext"])

    plt.tight_layout()
    plt.savefig(out_path, dpi=130, bbox_inches="tight")
    plt.close()
    logger.info(f"Chart saved → '{out_path}'")


# ─────────────────────────────────────────────
# Dashboard Summary Chart
# ─────────────────────────────────────────────
def plot_dashboard(summary: dict, out_path: str = "dashboard.png"):
    hourly    = summary["hourly_fails"]
    ip_fail   = summary["ip_failures"]
    ev_counts = summary["event_counts"]
    incidents = summary["incidents"]

    fig = plt.figure(figsize=(16, 10))
    fig.patch.set_facecolor(COLORS["bg"])
    fig.suptitle("Automated Risk Assessment — Security Dashboard",
                 color=COLORS["text"], fontsize=16, fontweight="bold", y=0.98)

    gs = fig.add_gridspec(2, 3, hspace=0.42, wspace=0.35)

    # ── Top-left: trend line ──────────────────
    ax1 = fig.add_subplot(gs[0, :2])
    if hourly:
        sh = sorted(hourly)
        x  = [datetime.strptime(h, "%Y-%m-%d %H:00") for h in sh]
        y  = [hourly[h] for h in sh]
        ax1.fill_between(x, y, alpha=0.2, color=COLORS["red"])
        ax1.plot(x, y, color=COLORS["red"], linewidth=2, marker="o", markersize=4)
        ax1.axhline(FAILED_LOGIN_THRESHOLD, color=COLORS["yellow"], linewidth=1.1, linestyle="--")
        ax1.xaxis.set_major_formatter(mdates.DateFormatter("%H:%M"))
    _style_axes(ax1, "Failed Login Trend (Hourly)", "Hour", "Count")

    # ── Top-right: risk level pie ─────────────
    ax2 = fig.add_subplot(gs[0, 2])
    risk_counts = defaultdict(int)
    for inc in incidents:
        risk_counts[inc["risk"]] += 1
    if risk_counts:
        rlabels = list(risk_counts.keys())
        rvals   = [risk_counts[r] for r in rlabels]
        rcolors = {"HIGH": COLORS["red"], "MEDIUM": COLORS["yellow"], "LOW": COLORS["green"]}
        pie_colors = [rcolors.get(r, COLORS["accent"]) for r in rlabels]
        ax2.set_facecolor(COLORS["panel"])
        ax2.pie(rvals, labels=rlabels, colors=pie_colors, autopct="%1.0f%%",
                startangle=90,
                wedgeprops={"linewidth": 1.4, "edgecolor": COLORS["bg"]},
                textprops={"color": COLORS["text"], "fontsize": 9})
    _style_axes(ax2, "Incidents by Risk Level", "", "")

    # ── Bottom-left: event counts bar ─────────
    ax3 = fig.add_subplot(gs[1, 0])
    sus_events = {k: ev_counts.get(k, 0) for k in
                  ["FAILED_LOGIN", "UNAUTHORIZED_ACCESS", "PORT_SCAN"]}
    ax3.bar([k.replace("_", "\n") for k in sus_events],
            sus_events.values(),
            color=[COLORS["red"], COLORS["yellow"], COLORS["accent"]],
            edgecolor=COLORS["bg"])
    _style_axes(ax3, "Suspicious Events", "Type", "Count")

    # ── Bottom-mid: top-IP bar ─────────────────
    ax4 = fig.add_subplot(gs[1, 1])
    if ip_fail:
        top_ips = sorted(ip_fail.items(), key=lambda x: x[1], reverse=True)[:5]
        ax4.barh([i[0] for i in top_ips], [i[1] for i in top_ips],
                 color=COLORS["red"], edgecolor=COLORS["bg"])
        ax4.invert_yaxis()
    _style_axes(ax4, "Top Offending IPs", "Failed Logins", "IP")

    # ── Bottom-right: KPI tiles ───────────────
    ax5 = fig.add_subplot(gs[1, 2])
    ax5.set_facecolor(COLORS["panel"])
    ax5.axis("off")
    total_inc   = len(incidents)
    high_inc    = sum(1 for i in incidents if i["risk"] == "HIGH")
    unique_ips  = len(ip_fail)
    total_fails = sum(ip_fail.values())

    kpis = [
        ("Total Incidents", total_inc,   COLORS["red"]),
        ("High Risk",       high_inc,    COLORS["yellow"]),
        ("Unique Bad IPs",  unique_ips,  COLORS["accent"]),
        ("Total Failures",  total_fails, COLORS["subtext"]),
    ]
    for idx, (label, val, color) in enumerate(kpis):
        y_pos = 0.85 - idx * 0.22
        ax5.text(0.5, y_pos,      str(val), transform=ax5.transAxes,
                 ha="center", va="center", fontsize=22, fontweight="bold", color=color)
        ax5.text(0.5, y_pos-0.08, label,   transform=ax5.transAxes,
                 ha="center", va="center", fontsize=9,  color=COLORS["subtext"])
    ax5.set_title("Key Metrics", color=COLORS["text"], fontsize=11, fontweight="bold")

    plt.savefig(out_path, dpi=130, bbox_inches="tight")
    plt.close()
    logger.info(f"Dashboard saved → '{out_path}'")


# ─────────────────────────────────────────────
# Main
# ─────────────────────────────────────────────
def main():
    os.chdir("/home/claude/risk_assessment")

    logger.info("=" * 60)
    logger.info("  Automated Risk Assessment Tool — Starting")
    logger.info("=" * 60)

    # 1. Generate sample logs if needed
    if not os.path.exists(LOG_CSV):
        from log_generator import generate_logs
        generate_logs(LOG_CSV, num_entries=400)

    # 2. Init DB
    conn = sqlite3.connect(DB_FILE)
    init_db(conn)

    # 3. Parse & analyse
    logs    = parse_logs(LOG_CSV)
    summary = analyse_logs(logs, conn)

    # 4. Export incident report
    export_report(conn, REPORT_CSV)

    # 5. Generate charts
    plot_failed_logins_trend(summary["hourly_fails"], CHART_FAILED_LOGINS)
    plot_suspicious_activity(summary["event_counts"], CHART_SUSPICIOUS)
    plot_ip_heatmap(summary["ip_failures"],           CHART_IP_HEATMAP)
    plot_dashboard(summary, "dashboard.png")

    conn.close()

    logger.info("=" * 60)
    logger.info("  Analysis Complete.")
    logger.info(f"  Incidents logged   : {len(summary['incidents'])}")
    logger.info(f"  Unique bad IPs     : {len(summary['ip_failures'])}")
    logger.info(f"  Report             : {REPORT_CSV}")
    logger.info(f"  Charts             : {CHART_FAILED_LOGINS}, {CHART_SUSPICIOUS}, {CHART_IP_HEATMAP}, dashboard.png")
    logger.info("=" * 60)


if __name__ == "__main__":
    main()
