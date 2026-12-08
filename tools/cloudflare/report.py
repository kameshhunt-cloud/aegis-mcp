"""Cloudflare Executive Report Generator.

Orchestrates data fetching, HTML rendering, and PDF compilation for Cloudflare zones.
Can be invoked as a library, an MCP tool, or via command-line interface.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

from tools.cloudflare.analytics import fetch_zone_report_data
from tools.cloudflare.renderer import render_html_report


def _find_browser_executable() -> str | None:
    """Find a headless-capable browser binary (Chrome or Edge)."""
    candidates = [
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Google\Chrome Beta\Application\chrome.exe",
    ]
    for c in candidates:
        if os.path.isfile(c):
            return c

    for cmd in ["chrome", "google-chrome", "chromium", "msedge", "edge"]:
        path = shutil.which(cmd)
        if path:
            return path
    return None


def generate_cloudflare_report(
    zone_identifier: str,
    days: int = 30,
    output_pdf: str = "",
    output_html: str = "",
    token: str = "",
    timezone: str = "SGT",
    use_cache: bool = True,
    cache_ttl: int = 3600,
) -> dict[str, Any]:
    """Generate a comprehensive executive PDF & HTML report for a Cloudflare zone."""
    # 1. Fetch data
    report_data = fetch_zone_report_data(
        zone_identifier,
        token=token,
        days=days,
        tz_name=timezone,
        use_cache=use_cache,
        cache_ttl=cache_ttl,
    )
    zone_name = report_data["zone_name"]

    # 2. Render HTML
    html_content = render_html_report(report_data)

    # 3. Determine file paths
    reports_dir = Path("reports")
    reports_dir.mkdir(parents=True, exist_ok=True)

    timestamp = report_data["date_end"].replace("-", "")
    html_file = Path(output_html) if output_html else reports_dir / f"{zone_name}_cloudflare_overview_{timestamp}.html"
    pdf_file = Path(output_pdf) if output_pdf else reports_dir / f"{zone_name}_cloudflare_overview_{timestamp}.pdf"

    html_file.write_text(html_content, encoding="utf-8")

    # 4. Compile PDF via headless browser
    pdf_generated = False
    browser_exe = _find_browser_executable()
    if browser_exe:
        abs_html = os.path.abspath(str(html_file))
        abs_pdf = os.path.abspath(str(pdf_file))
        cmd = [
            browser_exe,
            "--headless=new",
            "--disable-gpu",
            "--no-sandbox",
            "--no-pdf-header-footer",
            "--run-all-compositor-stages-before-draw",
            f"--print-to-pdf={abs_pdf}",
            abs_html,
        ]
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=90)
            if res.returncode == 0 and os.path.isfile(abs_pdf):
                pdf_generated = True
        except Exception:
            pdf_generated = False

    return {
        "status": "success",
        "zone_name": zone_name,
        "zone_id": report_data["zone_id"],
        "period": f"{report_data['date_start']} to {report_data['date_end']} ({days} days)",
        "html_report": str(html_file.resolve()),
        "pdf_report": str(pdf_file.resolve()) if pdf_generated else None,
        "pdf_generated": pdf_generated,
        "summary": report_data["summary"],
    }


def generate_multi_zone_report(
    zone_identifiers: list[str],
    days: int = 30,
    output_pdf: str = "",
    output_html: str = "",
    token: str = "",
    timezone: str = "SGT",
    use_cache: bool = True,
    cache_ttl: int = 3600,
) -> dict[str, Any]:
    """Generate a combined executive report for multiple Cloudflare zones.

    Args:
        zone_identifiers: List of zone names or IDs
        days: Lookback window in days
        output_pdf: Custom PDF output path (optional)
        output_html: Custom HTML output path (optional)
        token: Cloudflare API token (or use CLOUDFLARE_API_TOKEN env var)
        timezone: Timezone label (default: SGT)
        use_cache: Enable query caching (default: True)
        cache_ttl: Cache TTL in seconds (default: 3600)

    Returns:
        Dict with combined report paths and per-zone summaries
    """
    all_reports = []
    for zone in zone_identifiers:
        try:
            result = generate_cloudflare_report(
                zone_identifier=zone,
                days=days,
                output_pdf="",
                output_html="",
                token=token,
                timezone=timezone,
                use_cache=use_cache,
                cache_ttl=cache_ttl,
            )
            all_reports.append(result)
        except Exception as e:
            all_reports.append({"zone": zone, "error": str(e), "status": "failed"})

    # Generate combined summary HTML
    reports_dir = Path("reports")
    reports_dir.mkdir(parents=True, exist_ok=True)

    timestamp = all_reports[0].get("period", "").split(" to ")[1].split(" ")[0].replace("-", "") if all_reports else "multi"
    html_file = Path(output_html) if output_html else reports_dir / f"multi_zone_cloudflare_overview_{timestamp}.html"
    pdf_file = Path(output_pdf) if output_pdf else reports_dir / f"multi_zone_cloudflare_overview_{timestamp}.pdf"

    combined_html = _render_multi_zone_html(all_reports, days, timezone)
    html_file.write_text(combined_html, encoding="utf-8")

    # Generate combined PDF
    pdf_generated = False
    browser_exe = _find_browser_executable()
    if browser_exe:
        abs_html = os.path.abspath(str(html_file))
        abs_pdf = os.path.abspath(str(pdf_file))
        cmd = [
            browser_exe,
            "--headless=new",
            "--disable-gpu",
            "--no-sandbox",
            "--no-pdf-header-footer",
            "--run-all-compositor-stages-before-draw",
            f"--print-to-pdf={abs_pdf}",
            abs_html,
        ]
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            if res.returncode == 0 and os.path.isfile(abs_pdf):
                pdf_generated = True
        except Exception:
            pdf_generated = False

    return {
        "status": "success",
        "zones": all_reports,
        "html_report": str(html_file.resolve()),
        "pdf_report": str(pdf_file.resolve()) if pdf_generated else None,
        "pdf_generated": pdf_generated,
    }


def _render_multi_zone_html(reports: list[dict], days: int, timezone: str) -> str:
    """Render combined HTML for multi-zone report."""
    successful = [r for r in reports if r.get("status") == "success"]
    failed = [r for r in reports if r.get("status") == "failed"]

    total_requests = sum(r.get("summary", {}).get("total_requests", 0) for r in successful)
    total_bytes = sum(r.get("summary", {}).get("data_transfer_gb", 0) for r in successful)
    total_visitors = sum(r.get("summary", {}).get("distinct_visitors", 0) for r in successful)
    total_waf_blocked = sum(r.get("summary", {}).get("waf_blocked_requests", 0) for r in successful)

    zone_cards = ""
    for r in successful:
        s = r.get("summary", {})
        zone_cards += f"""
        <div class="zone-card">
            <h3>{r['zone_name']} ({r['zone_id'][:8]}...)</h3>
            <div class="metrics-grid">
                <div class="metric"><span class="label">Requests</span><span class="value">{s.get('total_requests', 0):,}</span></div>
                <div class="metric"><span class="label">Data Transfer</span><span class="value">{s.get('data_transfer_rounded', '0 GB')}</span></div>
                <div class="metric"><span class="label">Visitors</span><span class="value">{s.get('distinct_visitors', 0):,}</span></div>
                <div class="metric"><span class="label">WAF Blocked</span><span class="value">{s.get('waf_blocked_requests', 0):,}</span></div>
                <div class="metric"><span class="label">Cache %</span><span class="value">{s.get('percent_cached_bytes', 0):.1f}%</span></div>
                <div class="metric"><span class="label">P95 Latency</span><span class="value">{s.get('p95_edge_ms', 0)} ms</span></div>
            </div>
            <p><a href="{r.get('html_report', '#')}" target="_blank">View Full Zone Report</a></p>
        </div>
        """

    failed_html = ""
    if failed:
        failed_html = "<div class='failed-zones'><h3>Failed Zones</h3><ul>" + "".join(
            f"<li>{r.get('zone', 'Unknown')}: {r.get('error', 'Unknown error')}</li>" for r in failed
        ) + "</ul></div>"

    return f"""
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>Multi-Zone Cloudflare Executive Overview</title>
        <style>
            body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; margin: 0; padding: 20px; background: #f5f5f5; }}
            .container {{ max-width: 1200px; margin: 0 auto; }}
            .header {{ background: #fff; padding: 30px; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); margin-bottom: 20px; }}
            .header h1 {{ margin: 0; color: #1a1a1a; }}
            .header .subtitle {{ color: #666; margin-top: 8px; }}
            .summary-cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 20px; margin-bottom: 30px; }}
            .card {{ background: #fff; padding: 20px; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }}
            .card .label {{ font-size: 14px; color: #666; text-transform: uppercase; letter-spacing: 0.5px; }}
            .card .value {{ font-size: 32px; font-weight: 600; color: #1a1a1a; margin-top: 8px; }}
            .zones-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(400px, 1fr)); gap: 20px; }}
            .zone-card {{ background: #fff; padding: 20px; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }}
            .zone-card h3 {{ margin-top: 0; color: #1a1a1a; border-bottom: 1px solid #eee; padding-bottom: 10px; }}
            .metrics-grid {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 15px; margin-top: 15px; }}
            .metric {{ text-align: center; }}
            .metric .label {{ display: block; font-size: 11px; color: #666; text-transform: uppercase; }}
            .metric .value {{ display: block; font-size: 18px; font-weight: 600; color: #1a1a1a; }}
            .failed-zones {{ background: #fff; padding: 20px; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); margin-top: 20px; border-left: 4px solid #dc3545; }}
            .failed-zones h3 {{ color: #dc3545; }}
            a {{ color: #0066cc; text-decoration: none; }}
            a:hover {{ text-decoration: underline; }}
        </style>
    </head>
    <body>
        <div class="container">
            <div class="header">
                <h1>Multi-Zone Cloudflare Executive Overview</h1>
                <div class="subtitle">{len(successful)} zones · {days} days · {timezone}</div>
            </div>

            <div class="summary-cards">
                <div class="card"><div class="label">Total Requests</div><div class="value">{total_requests:,}</div></div>
                <div class="card"><div class="label">Total Data Transfer</div><div class="value">{total_bytes:.1f} GB</div></div>
                <div class="card"><div class="label">Total Visitors</div><div class="value">{total_visitors:,}</div></div>
                <div class="card"><div class="label">WAF Requests Blocked</div><div class="value">{total_waf_blocked:,}</div></div>
            </div>

            <div class="zones-grid">
                {zone_cards}
            </div>

            {failed_html}
        </div>
    </body>
    </html>
    """


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate Cloudflare Executive Overview Report")
    parser.add_argument("--zone", required=False, help="Zone name (e.g. sgebiz.com) or Zone ID (single zone mode)")
    parser.add_argument("--zones", nargs="+", help="Multiple zone names/IDs for multi-zone report")
    parser.add_argument("--days", type=int, default=30, help="Lookback window in days (default: 30)")
    parser.add_argument("--output-pdf", default="", help="Custom PDF output path")
    parser.add_argument("--output-html", default="", help="Custom HTML output path")
    parser.add_argument("--token", default="", help="Cloudflare API token (or set CLOUDFLARE_API_TOKEN)")
    parser.add_argument("--tz", "--timezone", default="SGT", help="Timezone label (default: SGT)")
    parser.add_argument("--no-cache", action="store_true", help="Disable query caching")
    parser.add_argument("--cache-ttl", type=int, default=3600, help="Cache TTL in seconds (default: 3600)")

    args = parser.parse_args()

    # Load .env if present
    env_file = ".env"
    if os.path.isfile(env_file):
        with open(env_file, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                os.environ.setdefault(k.strip(), v.strip().strip("'\""))

    use_cache = not args.no_cache

    if args.zones:
        # Multi-zone mode
        result = generate_multi_zone_report(
            zone_identifiers=args.zones,
            days=args.days,
            output_pdf=args.output_pdf,
            output_html=args.output_html,
            token=args.token,
            timezone=args.tz,
            use_cache=use_cache,
            cache_ttl=args.cache_ttl,
        )

        print(f"\nMulti-Zone Report Generated Successfully!")
        print(f"Zones: {len(result['zones'])} total ({len([z for z in result['zones'] if z.get('status') == 'success'])} successful)")
        print(f"Period: {args.days} days")
        print(f"HTML Report: {result['html_report']}")
        if result["pdf_report"]:
            print(f"PDF Report:  {result['pdf_report']}")
        else:
            print("PDF generation: browser not available or skipped.")
    else:
        # Single zone mode
        if not args.zone:
            parser.error("--zone is required for single-zone mode (or use --zones for multi-zone)")

        result = generate_cloudflare_report(
            zone_identifier=args.zone,
            days=args.days,
            output_pdf=args.output_pdf,
            output_html=args.output_html,
            token=args.token,
            timezone=args.tz,
            use_cache=use_cache,
            cache_ttl=args.cache_ttl,
        )

        print(f"\nReport Generated Successfully!")
        print(f"Zone: {result['zone_name']} ({result['zone_id']})")
        print(f"Period: {result['period']}")
        print(f"HTML Report: {result['html_report']}")
        if result["pdf_report"]:
            print(f"PDF Report:  {result['pdf_report']}")
        else:
            print("PDF generation: browser not available or skipped.")


if __name__ == "__main__":
    main()

