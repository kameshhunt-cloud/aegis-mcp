"""HTML and PDF Report Renderer for Cloudflare Executive Reports.

Generates self-contained HTML reports with embedded high-resolution charts,
matching the corporate layout of the Cloudflare Overview PDF.
"""

from __future__ import annotations

import base64
import io
import os
import tempfile
from datetime import datetime
from typing import Any

# Ensure matplotlib cache directory is writable in all environments
if not os.environ.get("MPLCONFIGDIR"):
    os.environ["MPLCONFIGDIR"] = os.path.join(tempfile.gettempdir(), "matplotlib-aegis")

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt


def _fig_to_base64(fig: plt.Figure) -> str:
    buf = io.BytesIO()
    fig.savefig(buf, format="png", dpi=160, bbox_inches="tight", transparent=False, facecolor="#ffffff")
    plt.close(fig)
    buf.seek(0)
    return "data:image/png;base64," + base64.b64encode(buf.read()).decode("utf-8")


def _format_num(val: int | float) -> str:
    if val >= 1_000_000:
        s = f"{val / 1_000_000:.2f}".rstrip("0").rstrip(".")
        return f"{s}M"
    if val >= 1_000:
        s = f"{val / 1_000:.2f}".rstrip("0").rstrip(".")
        return f"{s}k"
    if isinstance(val, float):
        return f"{val:.2f}".rstrip("0").rstrip(".") or "0"
    return str(val)


def _format_cf_compact(val: int | float) -> str:
    """Format number in Cloudflare Dashboard compact notation (e.g. 574.42k, 4.36k, 780)."""
    return _format_num(val)


def _format_exact(val: int | float) -> str:
    """Format exact integer count with thousands comma separator (e.g. 842,277)."""
    if isinstance(val, (int, float)):
        return f"{int(round(val)):,}"
    return str(val)


def _format_date_label(date_str: str, short: bool = False) -> str:
    """Format date string YYYY-MM-DD into clean, readable label."""
    if not date_str:
        return ""
    try:
        dt = datetime.strptime(date_str, "%Y-%m-%d")
        if short:
            # Sparkline: e.g. "10/5", "11/4"
            return f"{dt.month}/{dt.day}"
        # Large charts: e.g. "Oct 05", "Oct 09", "Nov 04"
        return dt.strftime("%b %d")
    except Exception:
        return date_str[-5:] if len(date_str) >= 5 else date_str


def _get_clean_ticks(total_points: int, max_ticks: int = 8) -> list[int]:
    """Calculate evenly spaced tick indices spanning from 0 to total_points - 1."""
    if total_points <= 1:
        return [0]
    if total_points <= max_ticks:
        return list(range(total_points))
    step = (total_points - 1) / (max_ticks - 1)
    raw_ticks = [int(round(i * step)) for i in range(max_ticks)]
    # Deduplicate while preserving monotonic order
    clean: list[int] = []
    for t in raw_ticks:
        if not clean or t > clean[-1]:
            clean.append(t)
    return clean


def _generate_sparkline(x_vals: list[str], y_vals: list[float | int], color: str = "#2b7bb9") -> str:
    fig, ax = plt.subplots(figsize=(5.5, 1.1), dpi=150)
    if not y_vals or all(v == 0 for v in y_vals):
        y_vals = [0] * max(len(x_vals), 5)
        x_vals = x_vals or ["D1", "D2", "D3", "D4", "D5"]

    indices = list(range(len(y_vals)))
    ax.plot(indices, y_vals, color=color, linewidth=1.5)
    ax.fill_between(indices, y_vals, color=color, alpha=0.12)
    ax.set_facecolor("#ffffff")
    fig.patch.set_facecolor("#ffffff")

    # Clean borders
    for spine in ax.spines.values():
        spine.set_color("#e2e8f0")
        spine.set_linewidth(0.6)

    ax.grid(True, linestyle="--", alpha=0.35, color="#f1f5f9")
    ax.tick_params(colors="#64748b", labelsize=7.5, length=2)

    # Subsample x ticks with clean formatting
    ticks = _get_clean_ticks(len(x_vals), max_ticks=6)
    labels = [_format_date_label(x_vals[i], short=True) for i in ticks]
    ax.set_xticks(ticks)
    ax.set_xticklabels(labels, rotation=0, ha="center")
    ax.set_xlim(0, max(1, len(x_vals) - 1))
    ax.yaxis.set_major_formatter(plt.FuncFormatter(lambda val, pos: _format_num(val)))

    return _fig_to_base64(fig)


def _place_legend_above(ax: plt.Axes, labels: list[str]) -> None:
    """Place legend cleanly above the plot axes so it never overlaps data peaks or bars."""
    if not labels:
        return
    max_len = max(len(str(lbl)) for lbl in labels)
    if max_len > 28:
        ncol = 2
    elif max_len > 18:
        ncol = min(len(labels), 3)
    else:
        ncol = min(len(labels), 5)
    ax.legend(
        loc="lower left",
        bbox_to_anchor=(0.0, 1.03),
        borderaxespad=0.0,
        frameon=False,
        fontsize=7.5,
        ncol=ncol,
        columnspacing=1.2,
        handlelength=1.4,
    )


def _generate_stacked_bar_chart(
    x_vals: list[str],
    series_dict: dict[str, list[float | int]],
    title: str,
    ylabel: str,
    colors: list[str] | None = None,
    xlabel: str = "Time (SGT)",
) -> str:
    """Generate stacked bar chart matching Cloudflare Dashboard views."""
    if not series_dict or not x_vals:
        return ""

    active = [(lbl, vals) for lbl, vals in series_dict.items() if any(v > 0 for v in vals)]
    if not active:
        return ""

    fig, ax = plt.subplots(figsize=(8.5, 2.6), dpi=160)
    if colors is None:
        colors = ["#3b82f6", "#ec4899", "#f59e0b", "#10b981", "#8b5cf6", "#64748b"]

    indices = list(range(len(x_vals)))
    bottom = [0.0] * len(x_vals)
    for i, (label, vals) in enumerate(active):
        color = colors[i % len(colors)]
        total_lbl = _format_cf_compact(sum(vals))
        ax.bar(indices, vals, bottom=bottom, color=color, width=0.68, label=f"{label}  {total_lbl}")
        bottom = [b + v for b, v in zip(bottom, vals)]

    ax.set_facecolor("#ffffff")
    fig.patch.set_facecolor("#ffffff")
    for spine in ax.spines.values():
        spine.set_color("#cbd5e1")
        spine.set_linewidth(0.7)

    ax.grid(True, axis="y", linestyle="--", alpha=0.4, color="#e2e8f0")
    ax.tick_params(colors="#475569", labelsize=8, length=3)
    ax.set_ylabel(ylabel, fontsize=8, color="#475569", fontweight="500")
    if xlabel:
        ax.set_xlabel(xlabel, fontsize=7.5, color="#64748b", labelpad=3)

    ticks = _get_clean_ticks(len(x_vals), max_ticks=8)
    tick_labels = [_format_date_label(x_vals[i], short=False) for i in ticks]
    ax.set_xticks(ticks)
    ax.set_xticklabels(tick_labels, rotation=0, ha="center")
    ax.yaxis.set_major_formatter(plt.FuncFormatter(lambda val, pos: _format_num(val)))
    ax.margins(y=0.08)
    ax.set_ylim(bottom=0)
    _place_legend_above(ax, [lbl for lbl, _ in active])
    return _fig_to_base64(fig)


def _render_distribution_bar(items: list[tuple[str, int | float, str]]) -> str:
    """Render a Cloudflare-style horizontal distribution bar with legend."""
    total = sum(v for _, v, _ in items)
    if total <= 0:
        return ""
    segments = "".join(
        f'<div style="width:{v / total * 100:.2f}%;background:{color};height:100%;" title="{lbl}: {_format_cf_compact(v)}"></div>'
        for lbl, v, color in items if v > 0
    )
    legend = "".join(
        f'<span style="display:inline-flex;align-items:center;gap:4px;margin-right:12px;font-size:9px;color:#334155;">'
        f'<span style="width:7px;height:7px;border-radius:50%;background:{color};display:inline-block;"></span>'
        f'{lbl}: <b>{_format_cf_compact(v)}</b></span>'
        for lbl, v, color in items if v > 0
    )
    return (
        f'<div style="margin:6px 0 10px 0;">'
        f'<div style="display:flex;height:10px;border-radius:4px;overflow:hidden;background:#f1f5f9;">{segments}</div>'
        f'<div style="margin-top:5px;flex-wrap:wrap;display:flex;">{legend}</div>'
        f'</div>'
    )


def _render_proportion_table(
    rows: list[dict[str, Any]],
    name_key: str,
    count_key: str = "count",
    name_header: str = "Name",
    max_rows: int = 20,
) -> str:
    """Render Cloudflare-style ranked table with horizontal proportion bar and compact value."""
    subset = rows[:max_rows]
    if not subset:
        return '<div style="font-size:10px;color:#64748b;padding:8px 0;">No data recorded in this period.</div>'
    max_val = max((r.get(count_key, 0) or 0) for r in subset) or 1
    body = ""
    for r in subset:
        name = str(r.get(name_key, "Unknown"))
        if len(name) > 58:
            name = name[:55] + "..."
        cnt = r.get(count_key, 0) or 0
        pct = min(100.0, (cnt / max_val) * 100.0)
        body += (
            f"<tr>"
            f"<td style='width:58%;word-break:break-all;'>{name}</td>"
            f"<td style='width:28%;'>"
            f"<div style='background:#e2e8f0;height:6px;border-radius:3px;overflow:hidden;'>"
            f"<div style='background:#2563eb;height:100%;width:{pct:.1f}%;'></div>"
            f"</div></td>"
            f"<td style='width:14%;text-align:right;font-weight:600;'>{_format_cf_compact(cnt)}</td>"
            f"</tr>"
        )
    return (
        f'<table class="data-table">'
        f'<thead><tr><th>{name_header}</th><th>Proportion</th><th style="text-align:right;">Value</th></tr></thead>'
        f'<tbody>{body}</tbody></table>'
    )


def _generate_stacked_area_chart(
    x_vals: list[str],
    series_dict: dict[str, list[float | int]],
    title: str,
    ylabel: str,
    colors: list[str] | None = None,
    xlabel: str = "Time (SGT)",
) -> str:
    """Generate stacked area chart for multi-series data (WAF actions, attack types, bot classes)."""
    if not series_dict or not x_vals:
        return ""

    fig, ax = plt.subplots(figsize=(8.5, 2.8), dpi=160)

    # Default color palette
    if colors is None:
        colors = ["#dc2626", "#f59e0b", "#10b981", "#3b82f6", "#8b5cf6", "#ec4899", "#64748b"]

    # Stack the series
    stacked_data = []
    labels = []
    for i, (label, vals) in enumerate(series_dict.items()):
        if any(v > 0 for v in vals):
            stacked_data.append(vals)
            labels.append(label)

    if not stacked_data:
        return ""

    indices = list(range(len(x_vals)))
    bottom = [0] * len(x_vals)

    for i, (vals, label) in enumerate(zip(stacked_data, labels)):
        color = colors[i % len(colors)]
        ax.fill_between(indices, bottom, [b + v for b, v in zip(bottom, vals)],
                       color=color, alpha=0.7, label=label)
        bottom = [b + v for b, v in zip(bottom, vals)]

    ax.set_facecolor("#ffffff")
    fig.patch.set_facecolor("#ffffff")

    for spine in ax.spines.values():
        spine.set_color("#cbd5e1")
        spine.set_linewidth(0.7)

    ax.grid(True, linestyle="--", alpha=0.4, color="#e2e8f0")
    ax.tick_params(colors="#475569", labelsize=8.5, length=3)
    ax.set_ylabel(ylabel, fontsize=8.5, color="#475569", fontweight="500")
    if xlabel:
        ax.set_xlabel(xlabel, fontsize=7.5, color="#64748b", labelpad=4)

    ticks = _get_clean_ticks(len(x_vals), max_ticks=8)
    tick_labels = [_format_date_label(x_vals[i], short=False) for i in ticks]
    ax.set_xticks(ticks)
    ax.set_xticklabels(tick_labels, rotation=0, ha="center")
    ax.set_xlim(0, max(1, len(x_vals) - 1))
    ax.yaxis.set_major_formatter(plt.FuncFormatter(lambda val, pos: _format_num(val)))
    ax.margins(y=0.08)
    ax.set_ylim(bottom=0)

    # Legend placed above plot so it never overlaps data
    _place_legend_above(ax, labels)

    return _fig_to_base64(fig)


def _generate_multi_line_chart(
    x_vals: list[str],
    series_dict: dict[str, list[float | int]],
    title: str,
    ylabel: str,
    colors: list[str] | None = None,
    xlabel: str = "Time (SGT)",
) -> str:
    """Generate multi-line chart for DNS response codes, record types."""
    if not series_dict or not x_vals:
        return ""

    fig, ax = plt.subplots(figsize=(8.5, 2.8), dpi=160)

    if colors is None:
        colors = ["#10b981", "#dc2626", "#3b82f6", "#f59e0b", "#8b5cf6", "#ec4899", "#64748b"]

    indices = list(range(len(x_vals)))

    for i, (label, vals) in enumerate(series_dict.items()):
        if any(v > 0 for v in vals):
            color = colors[i % len(colors)]
            ax.plot(indices, vals, color=color, linewidth=1.5, label=label, marker='o', markersize=2)

    ax.set_facecolor("#ffffff")
    fig.patch.set_facecolor("#ffffff")

    for spine in ax.spines.values():
        spine.set_color("#cbd5e1")
        spine.set_linewidth(0.7)

    ax.grid(True, linestyle="--", alpha=0.4, color="#e2e8f0")
    ax.tick_params(colors="#475569", labelsize=8.5, length=3)
    ax.set_ylabel(ylabel, fontsize=8.5, color="#475569", fontweight="500")
    if xlabel:
        ax.set_xlabel(xlabel, fontsize=7.5, color="#64748b", labelpad=4)

    ticks = _get_clean_ticks(len(x_vals), max_ticks=8)
    tick_labels = [_format_date_label(x_vals[i], short=False) for i in ticks]
    ax.set_xticks(ticks)
    ax.set_xticklabels(tick_labels, rotation=0, ha="center")
    ax.set_xlim(0, max(1, len(x_vals) - 1))
    ax.yaxis.set_major_formatter(plt.FuncFormatter(lambda val, pos: _format_num(val)))
    ax.margins(y=0.08)
    ax.set_ylim(bottom=0)

    active_labels = [lbl for lbl, vals in series_dict.items() if any(v > 0 for v in vals)]
    _place_legend_above(ax, active_labels)

    return _fig_to_base64(fig)


def _generate_timeseries_chart(
    x_vals: list[str],
    y_vals: list[float | int],
    title: str,
    ylabel: str,
    color: str = "#2563eb",
    xlabel: str = "Time (SGT)",
) -> str:
    fig, ax = plt.subplots(figsize=(8.5, 2.5), dpi=160)
    indices = list(range(len(y_vals)))
    ax.plot(indices, y_vals, color=color, linewidth=1.8)
    ax.fill_between(indices, y_vals, color=color, alpha=0.10)
    ax.set_facecolor("#ffffff")
    fig.patch.set_facecolor("#ffffff")

    for spine in ax.spines.values():
        spine.set_color("#cbd5e1")
        spine.set_linewidth(0.7)

    ax.grid(True, linestyle="--", alpha=0.4, color="#e2e8f0")
    ax.tick_params(colors="#475569", labelsize=8.5, length=3)
    ax.set_ylabel(ylabel, fontsize=8.5, color="#475569", fontweight="500")
    if xlabel:
        ax.set_xlabel(xlabel, fontsize=7.5, color="#64748b", labelpad=4)

    ticks = _get_clean_ticks(len(x_vals), max_ticks=8)
    labels = [_format_date_label(x_vals[i], short=False) for i in ticks]
    ax.set_xticks(ticks)
    ax.set_xticklabels(labels, rotation=0, ha="center")
    ax.set_xlim(0, max(1, len(x_vals) - 1))
    ax.yaxis.set_major_formatter(plt.FuncFormatter(lambda val, pos: _format_num(val)))

    return _fig_to_base64(fig)


def render_html_report(data: dict[str, Any]) -> str:
    """Render full 8-page corporate report matching the SGeBIZ Cloudflare Overview style."""
    summary = data["summary"]
    series = data["series"]
    breakdowns = data["breakdowns"]
    zone_name = data["zone_name"]
    dates = series.get("dates", [])
    tz_label = data.get("timezone", "SGT (UTC+8)")
    chart_xlabel = f"Time ({tz_label})"

    # Generate charts
    chart_uniques = _generate_sparkline(dates, series.get("uniques", []), "#0ea5e9")
    chart_requests = _generate_sparkline(dates, series.get("requests", []), "#2563eb")
    chart_cache_pct = _generate_sparkline(dates, series.get("cache_pct", []), "#10b981")
    chart_bytes = _generate_sparkline(dates, series.get("bytes_mb", []), "#6366f1")
    chart_cached_bytes = _generate_sparkline(dates, series.get("cached_bytes_mb", []), "#8b5cf6")

    chart_visits_large = _generate_timeseries_chart(dates, series.get("visits", series.get("uniques", [])), "Visits over time", "Visits", "#2563eb", xlabel=chart_xlabel)
    chart_data_transfer = _generate_timeseries_chart(dates, series.get("bytes_mb", []), "Data transfer over time", "MB", "#0284c7", xlabel=chart_xlabel)
    chart_pageviews = _generate_timeseries_chart(dates, series.get("pageviews", []), "Page views over time", "Page views", "#059669", xlabel=chart_xlabel)
    chart_api_reqs = _generate_timeseries_chart(
        dates,
        [max(0, r - pv) for r, pv in zip(series.get("requests", []), series.get("pageviews", []))],
        "API requests over time",
        "API Requests",
        "#7c3aed",
        xlabel=chart_xlabel,
    )

    chart_requests_large = _generate_timeseries_chart(dates, series.get("requests", []), "Requests over time", "Requests", "#2563eb", xlabel=chart_xlabel)

    # === Reference Report Charts ===
    # Top 5 Request Paths multi-line (HTTP Traffic - Page 4)
    chart_top_paths = _generate_multi_line_chart(
        series.get("top_paths_dates", dates),
        series.get("top_paths_series", {}),
        "Requests over time (Top 5 Paths)",
        "Requests",
        colors=["#2563eb", "#0f766e", "#dc2626", "#7c3aed", "#059669"],
        xlabel=chart_xlabel,
    )

    # Top 5 Hostnames multi-line (HTTP Traffic - Page 5)
    chart_top_hosts = _generate_multi_line_chart(
        series.get("top_hosts_dates", dates),
        series.get("top_hosts_series", {}),
        "Requests over time (Top 5 Hostnames)",
        "Requests",
        colors=["#f59e0b", "#0f766e", "#eab308", "#3b82f6", "#ef4444"],
        xlabel=chart_xlabel,
    )

    # 3-way Security Traffic Split (Mitigated by Cloudflare, Served by Cloudflare, Served by origin)
    ts_dates = series.get("traffic_split_dates", dates)
    ts_series = series.get("traffic_split_series", {})
    chart_traffic_split = _generate_stacked_area_chart(
        ts_dates,
        ts_series,
        "Requests Mitigated and Served by Cloudflare",
        "Requests",
        colors=["#dc2626", "#f59e0b", "#2563eb"],
        xlabel=chart_xlabel,
    )

    # WAF Actions stacked area
    waf_dates = series.get("waf_actions_dates", dates)
    waf_series = series.get("waf_action_series", {})
    waf_combined = {}
    if waf_series:
        waf_combined["Blocked"] = [sum(x) for x in zip(
            waf_series.get("block", [0]*len(waf_dates)),
            waf_series.get("drop", [0]*len(waf_dates)),
        )] if any(waf_series.get(k, [0]*len(waf_dates)) for k in ["block", "drop"]) else [0]*len(waf_dates)
        waf_combined["Challenged"] = [sum(x) for x in zip(
            waf_series.get("challenge", [0]*len(waf_dates)),
            waf_series.get("jschallenge", [0]*len(waf_dates)),
            waf_series.get("managed_challenge", [0]*len(waf_dates)),
            waf_series.get("bic", [0]*len(waf_dates)),
        )] if any(waf_series.get(k, [0]*len(waf_dates)) for k in ["challenge", "jschallenge", "managed_challenge", "bic"]) else [0]*len(waf_dates)
        waf_combined["Allowed / Skipped"] = [sum(x) for x in zip(
            waf_series.get("allow", [0]*len(waf_dates)),
            waf_series.get("skip", [0]*len(waf_dates)),
        )] if any(waf_series.get(k, [0]*len(waf_dates)) for k in ["allow", "skip"]) else [0]*len(waf_dates)
        waf_combined["Logged"] = waf_series.get("log", [0]*len(waf_dates))
    chart_waf_actions = _generate_stacked_area_chart(waf_dates, waf_combined, "WAF Actions Over Time", "Requests",
                                                     colors=["#dc2626", "#f59e0b", "#10b981", "#3b82f6"], xlabel=chart_xlabel)

    # WAF Attack Score stacked bar (Page 8 - Top Attack Types)
    bot_dates = series.get("bot_dates", dates)
    bot_series = series.get("bot_series", {})
    waf_score_bar_dict = {
        "Not an exploit": bot_series.get("clean", []),
        "Exploit": bot_series.get("attack", []),
        "Unlikely an exploit": bot_series.get("likely_clean", []),
        "Likely an exploit": bot_series.get("likely_attack", []),
    }
    chart_waf_attack_score = _generate_stacked_bar_chart(
        bot_dates,
        waf_score_bar_dict,
        "WAF Attack Score Over Time",
        "Requests",
        colors=["#ec4899", "#3b82f6", "#10b981", "#f59e0b"],
        xlabel=chart_xlabel,
    )
    waf_score_dist_bar = _render_distribution_bar([
        ("Exploit", sum(bot_series.get("attack", [])), "#3b82f6"),
        ("Not an exploit", sum(bot_series.get("clean", [])), "#ec4899"),
        ("Likely an exploit", sum(bot_series.get("likely_attack", [])), "#f59e0b"),
        ("Unlikely an exploit", sum(bot_series.get("likely_clean", [])), "#10b981"),
    ])

    # Bot Management stacked bar (Page 9 - Bot Analysis; falls back to WAF Attack Score if unavailable)
    bm_dates = series.get("bm_dates", [])
    bm_series = series.get("bm_series", {})
    if bm_dates and any(any(v > 0 for v in vals) for vals in bm_series.values()):
        chart_bot_traffic = _generate_stacked_bar_chart(
            bm_dates,
            bm_series,
            "Number of requests made by bots and humans",
            "Requests",
            colors=["#f59e0b", "#ec4899", "#8b5cf6", "#3b82f6"],
            xlabel=chart_xlabel,
        )
    else:
        chart_bot_traffic = chart_waf_attack_score

    bot_sources_list = breakdowns.get("bot_sources", [])
    bot_src_colors = ["#ec4899", "#f59e0b", "#10b981", "#8b5cf6", "#3b82f6"]
    bot_src_bar = _render_distribution_bar([
        (b["source"], b["count"], bot_src_colors[i % len(bot_src_colors)])
        for i, b in enumerate(bot_sources_list[:5])
    ])

    # Edge TTFB Percentiles multi-line (p50, p95, p99)
    ttfb_dates = series.get("ttfb_dates", dates)
    ttfb_dict = {}
    if any(series.get("ttfb_p50", [])):
        ttfb_dict[f"p50 ({summary.get('p50_edge_ms', 0)} ms)"] = series.get("ttfb_p50", [])
    if any(series.get("ttfb_p95", [])):
        ttfb_dict[f"p95 ({summary.get('p95_edge_ms', 0)} ms)"] = series.get("ttfb_p95", [])
    if any(series.get("ttfb_p99", [])):
        ttfb_dict[f"p99 ({summary.get('p99_edge_ms', 0)} ms)"] = series.get("ttfb_p99", [])
    chart_ttfb = _generate_multi_line_chart(
        ttfb_dates,
        ttfb_dict,
        "Edge TTFB percentiles",
        "Latency (ms)",
        colors=["#3b82f6", "#f59e0b", "#ec4899"],
        xlabel=chart_xlabel,
    )

    # Requests by Status Code stacked bar (1xx, 2xx, 3xx, 4xx, 5xx)
    chart_status_codes = _generate_stacked_bar_chart(
        series.get("status_dates", dates),
        series.get("status_class_series", {}),
        "Requests by status code",
        "Requests",
        colors=["#3b82f6", "#f59e0b", "#ec4899", "#8b5cf6", "#10b981"],
        xlabel=chart_xlabel,
    )

    # Requests by Cache Status stacked bar (None, Dynamic, Hit, Revalidated, Miss)
    chart_cache_status = _generate_stacked_bar_chart(
        series.get("cache_dates", dates),
        series.get("cache_status_series", {}),
        "Requests by cache status",
        "Requests",
        colors=["#10b981", "#3b82f6", "#ec4899", "#f59e0b", "#8b5cf6"],
        xlabel=chart_xlabel,
    )

    # DNS Queries Total line chart & NOERROR/NXDOMAIN stacked bar
    chart_dns_total = _generate_timeseries_chart(
        series.get("dns_total_dates", dates),
        series.get("dns_total_series", []),
        "DNS queries over time",
        "Queries",
        "#2563eb",
        xlabel=chart_xlabel,
    )

    dns_codes_dates = series.get("dns_codes_dates", dates)
    dns_codes_series = series.get("dns_codes_series", {})
    dns_main_codes = {k: v for k, v in dns_codes_series.items() if k in ["NOERROR", "NXDOMAIN", "SERVFAIL", "REFUSED", "FORMERR"]}
    chart_dns_codes_bar = _generate_stacked_bar_chart(
        dns_codes_dates,
        dns_main_codes,
        "Queries by response code",
        "Queries",
        colors=["#3b82f6", "#f59e0b", "#dc2626", "#8b5cf6", "#64748b"],
        xlabel=chart_xlabel,
    )

    # Top 5 DNS Query Names multi-line (Page 12)
    chart_dns_top_names = _generate_multi_line_chart(
        series.get("dns_top_names_dates", dates),
        series.get("dns_top_names_series", {}),
        "DNS Query Overview (Top 5 Names)",
        "Queries",
        colors=["#2563eb", "#f59e0b", "#10b981", "#ec4899", "#8b5cf6"],
        xlabel=chart_xlabel,
    )

    # Traffic Served Over TLS horizontal distribution bar
    ssl_protos = breakdowns.get("ssl_protocols", [])
    ssl_proto_colors = {"TLSv1.3": "#3b82f6", "TLSv1.2": "#ec4899", "none": "#94a3b8", "TLSv1.1": "#f59e0b", "TLSv1": "#dc2626"}
    ssl_bar_html = _render_distribution_bar([
        (
            "None (not secure)" if str(p.get("protocol", "")).lower() in ("none", "unknown", "") else str(p.get("protocol")),
            p.get("count", 0),
            ssl_proto_colors.get(str(p.get("protocol", "")), "#64748b"),
        )
        for p in ssl_protos
    ])

    # Corporate report metadata & helpers
    report_month_yr = datetime.now().strftime("%b-%Y")
    report_date_str = datetime.now().strftime("%b-%d-%Y")
    client_label = zone_name.split(".")[0].capitalize() if zone_name else "Client"
    total_pages = 12

    def _page_header(right_label: str = "") -> str:
        return f"""<div class="header">
      <div class="logo-container">
        <div class="logo-icon">SG</div>
        <div class="logo-text">
          <span class="logo-title">SGeBIZ</span>
          <span class="logo-subtitle">EMPOWER BUSINESSES GLOBALLY</span>
        </div>
      </div>
      <div style="font-size: 11px; font-weight: 700; color: #1e293b;">{client_label} CloudFlare Report {report_month_yr}</div>
      <div style="font-size: 10px; font-weight: 700; color: #0284c7; text-align: right;">LogusIMS<br><span style="font-weight:400;color:#64748b;">{right_label}</span></div>
    </div>"""

    def _page_footer(page_num: int) -> str:
        return f"""<div class="footer">
      <span>{zone_name} · {data['date_start']} to {data['date_end']} ({tz_label})</span>
      <span>Page {page_num} of {total_pages}</span>
    </div>"""

    # Overview rounded Data Cached matching reference ("1 GB" when >= 1 GB)
    data_cached_gb_raw = summary.get("data_cached_gb", 0)
    data_cached_overview = (
        f"{int(round(data_cached_gb_raw))} GB" if data_cached_gb_raw >= 1.0 else summary.get("data_cached_str", "0 MB")
    )

    # HTML / CSS Template
    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>Cloudflare Overview - {zone_name}</title>
  <style>
    @page {{
      size: A4 portrait;
      margin: 0;
    }}
    * {{
      box-sizing: border-box;
      -webkit-print-color-adjust: exact;
      print-color-adjust: exact;
    }}
    html, body {{
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
      color: #1e293b;
      margin: 0;
      padding: 0;
      background: #f8fafc;
    }}
    .page {{
      background: #ffffff;
      width: 210mm;
      height: 297mm;
      max-height: 297mm;
      padding: 14mm 16mm 14mm 16mm;
      margin: 0 auto 10mm auto;
      box-sizing: border-box;
      box-shadow: 0 4px 6px -1px rgba(0,0,0,0.07);
      page-break-after: always;
      break-after: page;
      position: relative;
      overflow: hidden;
    }}
    .page:last-child {{
      page-break-after: avoid;
      break-after: avoid;
    }}
    @media print {{
      html, body {{
        background: #ffffff;
        margin: 0;
        padding: 0;
      }}
      .page {{
        margin: 0;
        box-shadow: none;
        height: 297mm;
        max-height: 297mm;
        page-break-after: always;
        break-after: page;
      }}
      .page:last-child {{
        page-break-after: avoid;
        break-after: avoid;
      }}
    }}
    .header {{
      display: flex;
      justify-content: space-between;
      align-items: center;
      border-bottom: 2px solid #e2e8f0;
      padding-bottom: 10px;
      margin-bottom: 16px;
    }}
    .logo-container {{
      display: flex;
      align-items: center;
      gap: 10px;
    }}
    .logo-icon {{
      width: 36px;
      height: 36px;
      background: linear-gradient(135deg, #dc2626, #b91c1c);
      border-radius: 8px;
      display: flex;
      align-items: center;
      justify-content: center;
      color: white;
      font-weight: 800;
      font-size: 16px;
    }}
    .logo-text {{
      display: flex;
      flex-direction: column;
    }}
    .logo-title {{
      font-size: 20px;
      font-weight: 800;
      color: #0f172a;
      letter-spacing: -0.5px;
    }}
    .logo-subtitle {{
      font-size: 10px;
      color: #64748b;
      font-weight: 600;
      letter-spacing: 0.5px;
    }}
    .report-title {{
      font-size: 17px;
      font-weight: 700;
      color: #0f172a;
      text-align: center;
      margin: 10px 0 18px 0;
    }}
    .section-title {{
      font-size: 14px;
      font-weight: 700;
      color: #0f172a;
      margin: 14px 0 8px 0;
    }}
    .metric-card {{
      background: #ffffff;
      border: 1px solid #e2e8f0;
      border-radius: 8px;
      padding: 10px 14px;
      margin-bottom: 10px;
      display: flex;
      align-items: center;
      justify-content: space-between;
    }}
    .metric-meta {{
      width: 140px;
    }}
    .metric-label {{
      font-size: 11px;
      color: #64748b;
      font-weight: 600;
      margin-bottom: 2px;
    }}
    .metric-val {{
      font-size: 20px;
      font-weight: 800;
      color: #0f172a;
    }}
    .metric-chart {{
      flex: 1;
      display: flex;
      justify-content: flex-end;
    }}
    .metric-chart img {{
      height: 48px;
      max-width: 100%;
    }}
    .large-chart {{
      border: 1px solid #e2e8f0;
      border-radius: 8px;
      padding: 10px 12px;
      margin-bottom: 14px;
      background: #ffffff;
    }}
    .large-chart img {{
      width: 100%;
      height: auto;
      display: block;
    }}
    .toc {{
      background: #f8fafc;
      border: 1px solid #e2e8f0;
      border-radius: 8px;
      padding: 10px 18px;
      margin-bottom: 16px;
    }}
    .toc ol {{
      margin: 0;
      padding-left: 20px;
      font-weight: 600;
      color: #1e293b;
      font-size: 11px;
    }}
    .toc li {{
      margin: 4px 0;
    }}
    .toc ol ol {{
      font-weight: 400;
      color: #475569;
    }}
    .kpi-grid {{
      display: grid;
      grid-template-columns: repeat(4, 1fr);
      gap: 10px;
      margin-bottom: 14px;
    }}
    .kpi-box {{
      background: #f8fafc;
      border: 1px solid #e2e8f0;
      border-radius: 8px;
      padding: 9px;
      text-align: center;
    }}
    .kpi-box-val {{
      font-size: 16px;
      font-weight: 800;
      color: #0f172a;
    }}
    .kpi-box-lbl {{
      font-size: 9.5px;
      font-weight: 600;
      color: #64748b;
      margin-top: 3px;
    }}
    table.data-table {{
      width: 100%;
      border-collapse: collapse;
      margin-top: 6px;
      margin-bottom: 10px;
      font-size: 10px;
    }}
    table.data-table th {{
      background: #f1f5f9;
      color: #334155;
      font-weight: 700;
      text-align: left;
      padding: 6px 10px;
      border: 1px solid #e2e8f0;
    }}
    table.data-table td {{
      padding: 5.5px 10px;
      border: 1px solid #e2e8f0;
      color: #1e293b;
    }}
    table.data-table tr:nth-child(even) td {{
      background: #f8fafc;
    }}
    .badge {{
      display: inline-block;
      padding: 2px 6px;
      font-size: 9.5px;
      font-weight: 700;
      border-radius: 4px;
    }}
    .badge-green {{ background: #dcfce7; color: #15803d; }}
    .badge-red {{ background: #fee2e2; color: #b91c1c; }}
    .badge-blue {{ background: #dbeafe; color: #1d4ed8; }}
    .badge-amber {{ background: #fef3c7; color: #b45309; }}
    .footer {{
      position: absolute;
      bottom: 8mm;
      left: 16mm;
      right: 16mm;
      display: flex;
      justify-content: space-between;
      border-top: 1px solid #e2e8f0;
      padding-top: 6px;
      font-size: 9.5px;
      color: #94a3b8;
    }}
    .section-banner {{
      background: #2589e6;
      color: #ffffff;
      font-size: 13px;
      font-weight: 700;
      padding: 7px 12px;
      border-radius: 3px;
      margin: 6px 0 12px 0;
    }}
    .cover-box {{
      border-top: 2px solid #0f172a;
      border-bottom: 2px solid #0f172a;
      padding: 28px 0;
      margin: 90px 0 60px 0;
      text-align: center;
    }}
    .cover-meta {{
      width: 280px;
      margin: 0 auto;
      font-size: 11.5px;
      line-height: 1.9;
      color: #1e293b;
    }}
    .cover-meta td:first-child {{
      font-weight: 700;
      text-align: right;
      padding-right: 14px;
      width: 120px;
    }}
    .toc-row {{
      display: flex;
      justify-content: space-between;
      font-size: 11px;
      padding: 5px 0;
      border-bottom: 1px dotted #cbd5e1;
      font-weight: 600;
      color: #1e293b;
    }}
  </style>
</head>
<body>

  <!-- ==================== PAGE 1: COVER PAGE ==================== -->
  <div class="page">
    {_page_header()}
    <div class="cover-box">
      <div style="font-size: 24px; font-weight: 800; color: #0f172a; margin-bottom: 10px;">{client_label} CloudFlare Report</div>
      <div style="font-size: 20px; font-weight: 700; color: #1e293b;">{report_month_yr}</div>
    </div>
    <table class="cover-meta">
      <tr><td>Prepared By:</td><td>Aegis MCP Automation</td></tr>
      <tr><td>Version:</td><td>1.0</td></tr>
      <tr><td>Date Created:</td><td>{report_date_str}</td></tr>
      <tr><td>Last Updated:</td><td>{report_date_str}</td></tr>
      <tr><td>Client/Project:</td><td>{client_label} ({zone_name})</td></tr>
      <tr><td>Reporting Period:</td><td>{data['date_start']} to {data['date_end']} ({tz_label})</td></tr>
    </table>
    {_page_footer(1)}
  </div>

  <!-- ==================== PAGE 2: REVISION HISTORY & TOC ==================== -->
  <div class="page">
    {_page_header()}
    <div class="section-title" style="text-align: center; margin-top: 10px;">REVISION HISTORY</div>
    <table class="data-table" style="margin-bottom: 24px;">
      <thead>
        <tr><th>Version</th><th>Author Name</th><th>Reviewer</th><th>Change Description</th><th>Date</th></tr>
      </thead>
      <tbody>
        <tr><td>0.1</td><td>Aegis MCP</td><td>-</td><td>Draft created from Cloudflare GraphQL &amp; REST APIs</td><td>{report_date_str}</td></tr>
        <tr><td>1.0</td><td>Aegis MCP</td><td>Automated</td><td>Baseline version ({data['days']} days, {tz_label})</td><td>{report_date_str}</td></tr>
      </tbody>
    </table>

    <div class="section-title" style="text-align: center; margin-top: 14px; margin-bottom: 12px;">TABLE OF CONTENTS</div>
    <div style="padding: 0 8px;">
      <div class="toc-row"><span>1. Overview Dashboard &#8211; {zone_name}</span><span>3</span></div>
      <div class="toc-row"><span>2. HTTP Traffic &#8211; Requests &amp; Visits</span><span>4</span></div>
      <div class="toc-row"><span>3. HTTP Traffic &#8211; Bandwidth &amp; Data Transfer</span><span>5</span></div>
      <div class="toc-row"><span>4. HTTP Traffic &#8211; API Requests &amp; Hostnames</span><span>5</span></div>
      <div class="toc-row"><span>5. Security Analytics &amp; WAF Protection</span><span>6</span></div>
      <div class="toc-row"><span>6. Threats, Geolocation &amp; Performance</span><span>9</span></div>
      <div class="toc-row"><span>7. DNS Queries Analytics</span><span>11</span></div>
      <div class="toc-row"><span>8. DNS Records &amp; SSL/TLS Posture</span><span>12</span></div>
    </div>
    {_page_footer(2)}
  </div>

  <!-- ==================== PAGE 3: OVERVIEW DASHBOARD ==================== -->
  <div class="page">
    {_page_header()}
    <div class="report-title" style="text-decoration: underline; margin-bottom: 10px;">Cloudflare Overview: {report_month_yr}</div>
    <div class="section-banner">Overview Dashboard &#8211; {zone_name}</div>

    <div class="metric-card">
      <div class="metric-meta">
        <div class="metric-label">Unique Visitors</div>
        <div class="metric-val">{_format_cf_compact(summary.get('distinct_visitors', summary['total_visits']))}</div>
        <div style="font-size:9px;color:#64748b;margin-top:2px;">{_format_exact(summary.get('distinct_visitors', summary['total_visits']))} distinct (30d HLL)</div>
      </div>
      <div class="metric-chart"><img src="{chart_uniques}" alt="Unique Visitors"></div>
    </div>

    <div class="metric-card">
      <div class="metric-meta">
        <div class="metric-label">Total Requests</div>
        <div class="metric-val">{_format_cf_compact(summary['total_requests'])}</div>
        <div style="font-size:9px;color:#64748b;margin-top:2px;">{_format_exact(summary['total_requests'])} requests</div>
      </div>
      <div class="metric-chart"><img src="{chart_requests}" alt="Total Requests"></div>
    </div>

    <div class="metric-card">
      <div class="metric-meta">
        <div class="metric-label">Percent Cached</div>
        <div class="metric-val">{summary.get('percent_cached_bytes', summary['cache_hit_ratio'])}%</div>
        <div style="font-size:9px;color:#64748b;margin-top:2px;">bandwidth saved</div>
      </div>
      <div class="metric-chart"><img src="{chart_cache_pct}" alt="Percent Cached"></div>
    </div>

    <div class="metric-card">
      <div class="metric-meta">
        <div class="metric-label">Total Data Served</div>
        <div class="metric-val">{summary.get('data_transfer_rounded', f"{summary['data_transfer_gb']} GB")}</div>
        <div style="font-size:9px;color:#64748b;margin-top:2px;">{summary['data_transfer_gb']} GB exact</div>
      </div>
      <div class="metric-chart"><img src="{chart_bytes}" alt="Total Data Served"></div>
    </div>

    <div class="metric-card">
      <div class="metric-meta">
        <div class="metric-label">Data Cached</div>
        <div class="metric-val">{data_cached_overview}</div>
        <div style="font-size:9px;color:#64748b;margin-top:2px;">{summary.get('data_cached_str', '')} exact</div>
      </div>
      <div class="metric-chart"><img src="{chart_cached_bytes}" alt="Data Cached"></div>
    </div>

    {_page_footer(3)}
  </div>

  <!-- ==================== PAGE 4: HTTP TRAFFIC - REQUESTS & PATHS ==================== -->
  <div class="page">
    {_page_header()}
    <div class="section-banner">HTTP Traffic &#8211; Requests &amp; Visits</div>

    <div class="section-title">Total Requests ({_format_cf_compact(summary['total_requests'])})</div>
    <div class="large-chart">
      <img src="{chart_requests_large}" alt="Requests over time">
    </div>

    <div class="section-title">API Requests &#8211; Top 5 Request Paths Over Time</div>
    <div class="large-chart">
      {f'<img src="{chart_top_paths}" alt="Top 5 Request Paths">' if chart_top_paths else '<div style="font-size:10px;color:#64748b;padding:12px;">No path time-series available.</div>'}
    </div>

    <div class="kpi-grid">
      <div class="kpi-box">
        <div class="kpi-box-val">{_format_cf_compact(summary['total_requests'])}</div>
        <div class="kpi-box-lbl">Total Requests</div>
      </div>
      <div class="kpi-box">
        <div class="kpi-box-val">{_format_cf_compact(summary['total_visits'])}</div>
        <div class="kpi-box-lbl">Total Visits</div>
      </div>
      <div class="kpi-box">
        <div class="kpi-box-val">{_format_cf_compact(summary['page_views'])}</div>
        <div class="kpi-box-lbl">Page Views</div>
      </div>
      <div class="kpi-box">
        <div class="kpi-box-val">{_format_cf_compact(summary['distinct_visitors'])}</div>
        <div class="kpi-box-lbl">Unique Visitors</div>
      </div>
    </div>

    {_page_footer(4)}
  </div>

  <!-- ==================== PAGE 5: BANDWIDTH & HOSTNAMES ==================== -->
  <div class="page">
    {_page_header()}
    <div class="section-banner">HTTP Traffic &#8211; Bandwidth &amp; Data Transfer</div>

    <div class="section-title">Data Transfer ({summary['data_transfer_gb']} GB)</div>
    <div class="large-chart">
      <img src="{chart_data_transfer}" alt="Data transfer over time">
    </div>

    <div class="section-banner" style="margin-top: 14px;">HTTP Traffic &#8211; API Requests &amp; Hostnames</div>
    <div class="section-title">API Requests &#8211; Endpoint / Hostname Traffic View</div>
    <div class="large-chart">
      {f'<img src="{chart_top_hosts}" alt="Top 5 Hostnames">' if chart_top_hosts else '<div style="font-size:10px;color:#64748b;padding:12px;">No hostname time-series available.</div>'}
    </div>

    <table class="data-table">
      <thead><tr><th>Hostname / FQDN</th><th>Proportion</th><th style="text-align:right;">Requests</th></tr></thead>
      <tbody>
        {"".join(f"<tr><td><b>{h['host']}</b></td><td><div style='background:#e2e8f0;height:6px;border-radius:3px;overflow:hidden;'><div style='background:#2563eb;height:100%;width:{min(100.0, h['count'] / (breakdowns.get('top_hosts', [{}])[0].get('count', 1) or 1) * 100):.1f}%;'></div></div></td><td style='text-align:right;font-weight:600;'>{_format_cf_compact(h['count'])}</td></tr>" for h in breakdowns.get("top_hosts", [])[:5])}
      </tbody>
    </table>

    {_page_footer(5)}
  </div>

  <!-- ==================== PAGE 6: SECURITY TRAFFIC ANALYSIS ==================== -->
  <div class="page">
    {_page_header()}
    <div class="section-banner">Security Analytics &amp; WAF Protection</div>

    <div class="section-title">WAF Action Breakdown &#8211; Mitigated / Served by Cloudflare / Served by Origin</div>
    <div class="kpi-grid">
      <div class="kpi-box">
        <div class="kpi-box-val">{_format_cf_compact(summary.get('adaptive_total', summary['total_requests']))}</div>
        <div class="kpi-box-lbl">Total Analyzed</div>
      </div>
      <div class="kpi-box">
        <div class="kpi-box-val" style="color: #dc2626;">{_format_cf_compact(summary.get('total_mitigated_cf', summary['waf_blocked_requests'] + summary['waf_challenged_requests']))}</div>
        <div class="kpi-box-lbl">Mitigated by Cloudflare</div>
      </div>
      <div class="kpi-box">
        <div class="kpi-box-val" style="color: #d97706;">{_format_cf_compact(summary.get('total_served_cf', 0))}</div>
        <div class="kpi-box-lbl">Served by Cloudflare</div>
      </div>
      <div class="kpi-box">
        <div class="kpi-box-val" style="color: #2563eb;">{_format_cf_compact(summary.get('total_served_origin', 0))}</div>
        <div class="kpi-box-lbl">Served by Origin</div>
      </div>
    </div>

    <div class="section-title">Allowed &amp; Mitigated Requests Over Time</div>
    <div class="large-chart">
      {f'<img src="{chart_traffic_split}" alt="Traffic Analysis Split">' if chart_traffic_split else f'<img src="{chart_waf_actions}" alt="WAF Actions Over Time">'}
    </div>

    <div class="section-title">WAF Action Totals</div>
    <div class="kpi-grid">
      <div class="kpi-box">
        <div class="kpi-box-val" style="color: #b91c1c;">{_format_cf_compact(summary['waf_blocked_requests'])}</div>
        <div class="kpi-box-lbl">WAF Blocked</div>
      </div>
      <div class="kpi-box">
        <div class="kpi-box-val" style="color: #b45309;">{_format_cf_compact(summary['waf_challenged_requests'])}</div>
        <div class="kpi-box-lbl">WAF Challenged</div>
      </div>
      <div class="kpi-box">
        <div class="kpi-box-val" style="color: #15803d;">{_format_cf_compact(summary['waf_allowed_requests'])}</div>
        <div class="kpi-box-lbl">Clean / Allowed</div>
      </div>
      <div class="kpi-box">
        <div class="kpi-box-val" style="color: #2563eb;">{_format_cf_compact(summary['waf_logged_requests'])}</div>
        <div class="kpi-box-lbl">Logged / Monitored</div>
      </div>
    </div>

    {_page_footer(6)}
  </div>

  <!-- ==================== PAGE 7: BLOCKED REQUESTS BY COUNTRY ==================== -->
  <div class="page">
    {_page_header()}
    <div class="section-title">Blocked Requests by Country</div>
    {_render_proportion_table(breakdowns.get("blocked_countries", []), name_key="country", count_key="count", name_header="Country", max_rows=25)}
    {_page_footer(7)}
  </div>

  <!-- ==================== PAGE 8: TOP ATTACK TYPES & ATTACKED URLS ==================== -->
  <div class="page">
    {_page_header()}
    <div class="section-title">Top Attack Types (WAF Attack Score)</div>
    <div class="large-chart">
      {f'<img src="{chart_waf_attack_score}" alt="WAF Attack Score Over Time">' if chart_waf_attack_score else '<div style="font-size:10px;color:#64748b;padding:10px;">WAF Attack Score requires Enterprise plan.</div>'}
      {waf_score_dist_bar}
    </div>

    <div class="section-title">Top Attacked URLs / APIs</div>
    {_render_proportion_table(breakdowns.get("top_attacked_paths", []), name_key="path", count_key="count", name_header="Target Path / URL", max_rows=16)}
    {_page_footer(8)}
  </div>

  <!-- ==================== PAGE 9: BOT ANALYSIS & TOP BOT IPS ==================== -->
  <div class="page">
    {_page_header()}
    <div class="section-banner">Threats, Geolocation &amp; Performance</div>

    <div class="section-title">Bot Analysis &#8211; Requests Made by Bots &amp; Humans</div>
    <div class="large-chart">
      {f'<img src="{chart_bot_traffic}" alt="Bot Analysis Over Time">' if chart_bot_traffic else '<div style="font-size:10px;color:#64748b;padding:10px;">No bot classification data available.</div>'}
      {bot_src_bar}
    </div>

    <div class="section-title">Top Bot / Attacking Source IPs</div>
    {_render_proportion_table(breakdowns.get("top_bot_ips", []), name_key="ip", count_key="count", name_header="Source IP", max_rows=16)}
    {_page_footer(9)}
  </div>

  <!-- ==================== PAGE 10: TOP COUNTRIES, TTFB & STATUS CODES ==================== -->
  <div class="page">
    {_page_header()}
    <div class="section-title">Top Traffic Countries</div>
    {_render_proportion_table(breakdowns.get("top_countries", []), name_key="country", count_key="count", name_header="Country", max_rows=10)}

    <div class="section-title">Edge TTFB Percentiles (p50: {summary.get('p50_edge_ms', 0)} ms · p95: {summary['p95_edge_ms']} ms · p99: {summary.get('p99_edge_ms', 0)} ms)</div>
    <div class="large-chart" style="margin-bottom: 8px;">
      {f'<img src="{chart_ttfb}" alt="Edge TTFB percentiles">' if chart_ttfb else '<div style="font-size:10px;color:#64748b;padding:10px;">No TTFB series available.</div>'}
    </div>

    <div class="section-title">Requests by Status Code</div>
    <div class="large-chart" style="margin-bottom: 4px;">
      {f'<img src="{chart_status_codes}" alt="Requests by status code">' if chart_status_codes else '<div style="font-size:10px;color:#64748b;padding:10px;">No status code series available.</div>'}
    </div>
    {_page_footer(10)}
  </div>

  <!-- ==================== PAGE 11: CACHE STATUS & DNS ANALYTICS ==================== -->
  <div class="page">
    {_page_header()}
    <div class="section-title">Requests by Cache Status</div>
    <div class="large-chart" style="margin-bottom: 8px;">
      {f'<img src="{chart_cache_status}" alt="Requests by cache status">' if chart_cache_status else '<div style="font-size:10px;color:#64748b;padding:10px;">No cache status series available.</div>'}
    </div>

    <div class="section-banner">DNS Queries Analytics</div>
    <div class="section-title">DNS Queries Over Time ({_format_cf_compact(summary['total_dns_queries'])})</div>
    <div class="large-chart" style="margin-bottom: 8px;">
      <img src="{chart_dns_total}" alt="DNS queries over time">
    </div>

    <div class="section-title">DNS NOERROR &amp; NXDOMAIN Rate ({_format_cf_compact(summary['count_noerror'])} NOERROR · {_format_cf_compact(summary['count_nxdomain'])} NXDOMAIN)</div>
    <div class="large-chart" style="margin-bottom: 4px;">
      <img src="{chart_dns_codes_bar}" alt="DNS Queries by Response Code">
    </div>
    {_page_footer(11)}
  </div>

  <!-- ==================== PAGE 12: TOP DNS NAMES & SSL/TLS POSTURE ==================== -->
  <div class="page">
    {_page_header()}
    <div class="section-banner">DNS Records &amp; SSL/TLS Posture</div>

    <div class="section-title">Top Queried Domains / DNS Names</div>
    {_render_proportion_table(breakdowns.get("dns_by_name", []), name_key="name", count_key="count", name_header="Query Name", max_rows=10)}

    <div class="section-title">DNS Query Overview (Top 5 Names)</div>
    <div class="large-chart" style="margin-bottom: 8px;">
      {f'<img src="{chart_dns_top_names}" alt="DNS Query Overview">' if chart_dns_top_names else '<div style="font-size:10px;color:#64748b;padding:10px;">No DNS query name series available.</div>'}
    </div>

    <div class="section-title">SSL/TLS Version &amp; Protocol Configuration (Traffic Served Over TLS)</div>
    <div class="large-chart" style="padding: 8px 12px; margin-bottom: 8px;">
      {ssl_bar_html or '<div style="font-size:10px;color:#64748b;">No TLS protocol data available.</div>'}
    </div>

    <div class="kpi-grid">
      <div class="kpi-box">
        <div class="kpi-box-val">{summary['min_tls_version']}</div>
        <div class="kpi-box-lbl">Minimum TLS</div>
      </div>
      <div class="kpi-box">
        <div class="kpi-box-val" style="color: #15803d;">{summary['tls_1_3'].upper()}</div>
        <div class="kpi-box-lbl">TLS 1.3</div>
      </div>
      <div class="kpi-box">
        <div class="kpi-box-val">{summary.get('ssl_mode', 'N/A')}</div>
        <div class="kpi-box-lbl">SSL Mode</div>
      </div>
      <div class="kpi-box">
        <div class="kpi-box-val" style="color: #15803d;">{summary.get('automatic_https', 'N/A')}</div>
        <div class="kpi-box-lbl">Automatic HTTPS</div>
      </div>
    </div>
    {_page_footer(12)}
  </div>

</body>
</html>
"""
    return html
