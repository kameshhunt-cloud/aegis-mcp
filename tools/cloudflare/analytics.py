"""Cloudflare Analytics extraction engine for Executive Reports.

Queries Cloudflare GraphQL Analytics API and REST endpoints to compile
comprehensive traffic, security, performance, DNS, and SSL metrics.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import os
import pickle
import time
from pathlib import Path
from typing import Any
import requests


class QueryCache:
    """Simple disk-based cache for GraphQL/REST queries with TTL."""

    def __init__(self, cache_dir: Path | None = None, ttl_seconds: int = 3600):
        self.cache_dir = cache_dir or Path.cwd() / ".cache" / "cloudflare_analytics"
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.ttl_seconds = ttl_seconds

    def _key(self, zone_id: str, query_name: str, variables: dict) -> str:
        """Generate deterministic cache key."""
        content = f"{zone_id}:{query_name}:{json.dumps(variables, sort_keys=True)}"
        return hashlib.sha256(content.encode()).hexdigest()[:32]

    def get(self, zone_id: str, query_name: str, variables: dict) -> Any | None:
        """Retrieve cached result if valid."""
        key = self._key(zone_id, query_name, variables)
        cache_file = self.cache_dir / f"{key}.pkl"
        if not cache_file.exists():
            return None
        try:
            with open(cache_file, "rb") as f:
                cached = pickle.load(f)
            if time.time() - cached["timestamp"] > self.ttl_seconds:
                cache_file.unlink(missing_ok=True)
                return None
            return cached["data"]
        except Exception:
            cache_file.unlink(missing_ok=True)
            return None

    def set(self, zone_id: str, query_name: str, variables: dict, data: Any) -> None:
        """Store result in cache."""
        key = self._key(zone_id, query_name, variables)
        cache_file = self.cache_dir / f"{key}.pkl"
        try:
            with open(cache_file, "wb") as f:
                pickle.dump({"timestamp": time.time(), "data": data}, f)
        except Exception:
            pass

    def clear(self) -> None:
        """Clear all cache entries."""
        for f in self.cache_dir.glob("*.pkl"):
            f.unlink(missing_ok=True)


GRAPHQL_ENDPOINT = "https://api.cloudflare.com/client/v4/graphql"
API_BASE = "https://api.cloudflare.com/client/v4"


class CloudflareAnalyticsError(RuntimeError):
    """Raised when Cloudflare analytics extraction fails."""


def resolve_zone(zone_identifier: str, token: str) -> dict[str, str]:
    """Resolve zone name or ID to a dictionary with id and name."""
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    clean_id = zone_identifier.strip()

    # If it looks like a 32-char hex zone ID, fetch by ID
    if len(clean_id) == 32 and all(c in "0123456789abcdefABCDEF" for c in clean_id):
        resp = requests.get(f"{API_BASE}/zones/{clean_id}", headers=headers, timeout=20)
        if resp.status_code == 200:
            data = resp.json().get("result", {})
            return {"id": data.get("id", clean_id), "name": data.get("name", clean_id)}

    # Otherwise query by name
    resp = requests.get(f"{API_BASE}/zones?name={clean_id}", headers=headers, timeout=20)
    if resp.status_code == 200:
        results = resp.json().get("result", [])
        if results:
            return {"id": results[0]["id"], "name": results[0]["name"]}

    # Fallback to listing all zones to match
    resp = requests.get(f"{API_BASE}/zones", headers=headers, timeout=20)
    if resp.status_code == 200:
        for z in resp.json().get("result", []):
            if z["name"].lower() == clean_id.lower() or z["id"] == clean_id:
                return {"id": z["id"], "name": z["name"]}

    raise CloudflareAnalyticsError(f"Could not resolve Cloudflare zone '{zone_identifier}'")


def fetch_zone_report_data(
    zone_identifier: str,
    token: str = "",
    days: int = 30,
    tz_name: str = "SGT",
    use_cache: bool = True,
    cache_ttl: int = 3600,
) -> dict[str, Any]:
    """Fetch complete analytics dataset for a zone over the specified lookback days in the given timezone.

    Args:
        zone_identifier: Zone name or ID
        token: Cloudflare API token (or use CLOUDFLARE_API_TOKEN env var)
        days: Lookback window in days
        tz_name: Timezone for report (default: SGT)
        use_cache: Enable query caching (default: True)
        cache_ttl: Cache TTL in seconds (default: 3600)
    """
    api_token = (token or "").strip() or os.getenv("CLOUDFLARE_API_TOKEN", "").strip().strip("'\"")
    if not api_token:
        env_file = os.path.join(os.getcwd(), ".env")
        if os.path.isfile(env_file):
            try:
                with open(env_file, "r", encoding="utf-8") as f:
                    for line in f:
                        if line.startswith("CLOUDFLARE_API_TOKEN=") and not line.startswith("#"):
                            api_token = line.split("=", 1)[1].strip().strip("'\"")
                            break
            except Exception:
                pass
    if not api_token:
        raise CloudflareAnalyticsError("Cloudflare API token is required")

    zone_info = resolve_zone(zone_identifier, api_token)
    zone_id = zone_info["id"]
    zone_name = zone_info["name"]

    # Initialize cache if enabled
    cache = QueryCache(ttl_seconds=cache_ttl) if use_cache else None

    now_utc = datetime.datetime.now(datetime.timezone.utc)
    if tz_name.upper() in ("SGT", "SINGAPORE", "UTC+8", "GMT+8"):
        tz = datetime.timezone(datetime.timedelta(hours=8), name="SGT")
        tz_label = "SGT (UTC+8)"
    else:
        tz = datetime.timezone.utc
        tz_label = "UTC"

    # Align with Cloudflare Dashboard "Last N days" rolling window up to now,
    # using the requested timezone for display date boundaries.
    dt_end_utc = now_utc
    dt_start_utc = now_utc - datetime.timedelta(days=days)

    datetime_start = dt_start_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
    datetime_end = dt_end_utc.strftime("%Y-%m-%dT%H:%M:%SZ")

    date_start = dt_start_utc.astimezone(tz).strftime("%Y-%m-%d")
    date_end = dt_end_utc.astimezone(tz).strftime("%Y-%m-%d")

    # DNS analytics dataset only supports date_geq/date_leq (UTC calendar dates),
    # so include today's UTC date to cover up to now.
    dns_date_start = dt_start_utc.strftime("%Y-%m-%d")
    dns_date_end = dt_end_utc.strftime("%Y-%m-%d")

    headers = {"Authorization": f"Bearer {api_token}", "Content-Type": "application/json"}

    def _to_local_date(ts_str: str) -> str:
        if not ts_str:
            return ""
        try:
            dt = datetime.datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
            return dt.astimezone(tz).strftime("%Y-%m-%d")
        except Exception:
            return ts_str[:10]

    # 1. Query GraphQL for Hourly Traffic Trends + Period Total (unsampled, exact rolling window)
    hourly_query = """
    query GetHourly($zoneTag: string, $dtStart: Time, $dtEnd: Time) {
      viewer {
        zones(filter: {zoneTag: $zoneTag}) {
          httpRequests1hGroups(
            limit: 1000
            filter: {datetime_geq: $dtStart, datetime_leq: $dtEnd}
            orderBy: [datetime_ASC]
          ) {
            dimensions {
              datetime
            }
            sum {
              requests
              bytes
              cachedRequests
              cachedBytes
              pageViews
              threats
            }
            uniq {
              uniques
            }
          }
          periodTotal: httpRequests1hGroups(
            limit: 1
            filter: {datetime_geq: $dtStart, datetime_leq: $dtEnd}
          ) {
            sum {
              requests
              bytes
              cachedRequests
              cachedBytes
              pageViews
              threats
            }
            uniq {
              uniques
            }
          }
        }
      }
    }
    """
    daily_fallback_query = """
    query GetDaily($zoneTag: string, $dateStart: string, $dateEnd: string) {
      viewer {
        zones(filter: {zoneTag: $zoneTag}) {
          httpRequests1dGroups(
            limit: 90
            filter: {date_geq: $dateStart, date_leq: $dateEnd}
            orderBy: [date_ASC]
          ) {
            dimensions {
              date
            }
            sum {
              requests
              bytes
              cachedRequests
              cachedBytes
              pageViews
              threats
            }
            uniq {
              uniques
            }
          }
          periodTotal: httpRequests1dGroups(
            limit: 1
            filter: {date_geq: $dateStart, date_leq: $dateEnd}
          ) {
            sum {
              requests
              bytes
              cachedRequests
              cachedBytes
              pageViews
              threats
            }
            uniq {
              uniques
            }
          }
        }
      }
    }
    """

    def _aggregate_hourly_to_local_days(hourly_groups: list[dict[str, Any]]) -> list[dict[str, Any]]:
        buckets: dict[str, dict[str, Any]] = {}
        for g in hourly_groups:
            d_local = _to_local_date(g.get("dimensions", {}).get("datetime", ""))
            if not d_local:
                continue
            b = buckets.setdefault(
                d_local,
                {
                    "dimensions": {"date": d_local},
                    "sum": {
                        "requests": 0,
                        "bytes": 0,
                        "cachedRequests": 0,
                        "cachedBytes": 0,
                        "pageViews": 0,
                        "threats": 0,
                    },
                    "uniq": {"uniques": 0},
                },
            )
            s = g.get("sum", {})
            for k in b["sum"]:
                b["sum"][k] += s.get(k, 0) or 0
            b["uniq"]["uniques"] += g.get("uniq", {}).get("uniques", 0) or 0
        return [buckets[d] for d in sorted(buckets)]

    daily_variables = {
        "zoneTag": zone_id,
        "dtStart": datetime_start,
        "dtEnd": datetime_end,
        "tz": tz_label,
    }
    cached_daily = cache.get(zone_id, "daily", daily_variables) if cache else None
    if cached_daily:
        daily_groups = cached_daily.get("daily_groups", [])
        period_total = cached_daily.get("period_total", {})
    else:
        daily_groups = []
        period_total = {}
        if days <= 30:
            resp_hourly = requests.post(
                GRAPHQL_ENDPOINT,
                headers=headers,
                json={"query": hourly_query, "variables": {"zoneTag": zone_id, "dtStart": datetime_start, "dtEnd": datetime_end}},
                timeout=45,
            )
            if resp_hourly.status_code == 200:
                raw_hourly = resp_hourly.json().get("data") or {}
                zones_data = raw_hourly.get("viewer", {}).get("zones", [])
                if zones_data:
                    hourly_groups = zones_data[0].get("httpRequests1hGroups", [])
                    if hourly_groups:
                        daily_groups = _aggregate_hourly_to_local_days(hourly_groups)
                    p_tot = zones_data[0].get("periodTotal", [])
                    if p_tot:
                        period_total = p_tot[0]
        if not daily_groups:
            resp_daily = requests.post(
                GRAPHQL_ENDPOINT,
                headers=headers,
                json={"query": daily_fallback_query, "variables": {"zoneTag": zone_id, "dateStart": dns_date_start, "dateEnd": dns_date_end}},
                timeout=45,
            )
            if resp_daily.status_code == 200:
                raw_daily = resp_daily.json().get("data") or {}
                zones_data = raw_daily.get("viewer", {}).get("zones", [])
                if zones_data:
                    daily_groups = zones_data[0].get("httpRequests1dGroups", [])
                    p_tot = zones_data[0].get("periodTotal", [])
                    if p_tot:
                        period_total = p_tot[0]
        if cache and daily_groups:
            cache.set(zone_id, "daily", daily_variables, {
                "daily_groups": daily_groups,
                "period_total": period_total,
            })

    # 2. Query GraphQL for Adaptive Telemetry, Performance, Security & Top Stats
    # Use datetime_geq/datetime_leq to match the exact rolling window
    adaptive_query = """
    query GetAdaptive($zoneTag: string, $dtStart: Time, $dtEnd: Time) {
      viewer {
        zones(filter: {zoneTag: $zoneTag}) {
          overviewTotals: httpRequestsAdaptiveGroups(
            limit: 1
            filter: {datetime_geq: $dtStart, datetime_leq: $dtEnd}
          ) {
            count
            sum {
              edgeResponseBytes
              visits
            }
          }
          visitsDaily: httpRequestsAdaptiveGroups(
            limit: 90
            filter: {datetime_geq: $dtStart, datetime_leq: $dtEnd}
            orderBy: [date_ASC]
          ) {
            sum {
              visits
            }
            dimensions {
              date
            }
          }
          quantiles: httpRequestsAdaptiveGroups(
            limit: 1
            filter: {datetime_geq: $dtStart, datetime_leq: $dtEnd}
          ) {
            quantiles {
              edgeTimeToFirstByteMsP50
              edgeTimeToFirstByteMsP95
              edgeTimeToFirstByteMsP99
              originResponseDurationMsP95
            }
          }
          ttfbDaily: httpRequestsAdaptiveGroups(
            limit: 45
            filter: {datetime_geq: $dtStart, datetime_leq: $dtEnd}
            orderBy: [date_ASC]
          ) {
            dimensions {
              date
            }
            quantiles {
              edgeTimeToFirstByteMsP50
              edgeTimeToFirstByteMsP95
              edgeTimeToFirstByteMsP99
            }
          }
          statusCodes: httpRequestsAdaptiveGroups(
            limit: 50
            filter: {datetime_geq: $dtStart, datetime_leq: $dtEnd}
            orderBy: [count_DESC]
          ) {
            count
            dimensions {
              edgeResponseStatus
            }
          }
          statusDaily: httpRequestsAdaptiveGroups(
            limit: 1000
            filter: {datetime_geq: $dtStart, datetime_leq: $dtEnd}
            orderBy: [date_ASC]
          ) {
            count
            dimensions {
              date
              edgeResponseStatus
            }
          }
          cacheDaily: httpRequestsAdaptiveGroups(
            limit: 500
            filter: {datetime_geq: $dtStart, datetime_leq: $dtEnd}
            orderBy: [date_ASC]
          ) {
            count
            dimensions {
              date
              cacheStatus
            }
          }
          mitigatedDaily: httpRequestsAdaptiveGroups(
            limit: 45
            filter: {datetime_geq: $dtStart, datetime_leq: $dtEnd, securityAction_in: ["block", "drop", "challenge", "jschallenge", "managed_challenge", "bic"]}
            orderBy: [date_ASC]
          ) {
            count
            dimensions {
              date
            }
          }
          originDaily: httpRequestsAdaptiveGroups(
            limit: 45
            filter: {datetime_geq: $dtStart, datetime_leq: $dtEnd, securityAction_notin: ["block", "drop", "challenge", "jschallenge", "managed_challenge", "bic"], originResponseStatus_neq: 0}
            orderBy: [date_ASC]
          ) {
            count
            dimensions {
              date
            }
          }
          adaptiveTotalDaily: httpRequestsAdaptiveGroups(
            limit: 45
            filter: {datetime_geq: $dtStart, datetime_leq: $dtEnd}
            orderBy: [date_ASC]
          ) {
            count
            dimensions {
              date
            }
          }
          securityActions: httpRequestsAdaptiveGroups(
            limit: 15
            filter: {datetime_geq: $dtStart, datetime_leq: $dtEnd}
            orderBy: [count_DESC]
          ) {
            count
            dimensions {
              securityAction
            }
          }
          securitySources: httpRequestsAdaptiveGroups(
            limit: 15
            filter: {datetime_geq: $dtStart, datetime_leq: $dtEnd, securityAction_neq: "unknown"}
            orderBy: [count_DESC]
          ) {
            count
            dimensions {
              securitySource
            }
          }
          topAttackedPaths: httpRequestsAdaptiveGroups(
            limit: 10
            filter: {datetime_geq: $dtStart, datetime_leq: $dtEnd, securityAction_neq: "unknown"}
            orderBy: [count_DESC]
          ) {
            count
            dimensions {
              clientRequestPath
            }
          }
          topAttackingIPs: httpRequestsAdaptiveGroups(
            limit: 10
            filter: {datetime_geq: $dtStart, datetime_leq: $dtEnd, securityAction_neq: "unknown"}
            orderBy: [count_DESC]
          ) {
            count
            dimensions {
              clientIP
              clientCountryName
            }
          }
          cacheBreakdown: httpRequestsAdaptiveGroups(
            limit: 15
            filter: {datetime_geq: $dtStart, datetime_leq: $dtEnd}
            orderBy: [count_DESC]
          ) {
            count
            dimensions {
              cacheStatus
            }
          }
          sslProtocols: httpRequestsAdaptiveGroups(
            limit: 10
            filter: {datetime_geq: $dtStart, datetime_leq: $dtEnd}
            orderBy: [count_DESC]
          ) {
            count
            dimensions {
              clientSSLProtocol
            }
          }
          topCountries: httpRequestsAdaptiveGroups(
            limit: 25
            filter: {datetime_geq: $dtStart, datetime_leq: $dtEnd}
            orderBy: [count_DESC]
          ) {
            count
            dimensions {
              clientCountryName
            }
          }
          blockedCountries: httpRequestsAdaptiveGroups(
            limit: 50
            filter: {datetime_geq: $dtStart, datetime_leq: $dtEnd, securityAction_in: ["block", "drop", "challenge", "jschallenge", "managed_challenge", "bic"]}
            orderBy: [count_DESC]
          ) {
            count
            dimensions {
              clientCountryName
            }
          }
          topPaths: httpRequestsAdaptiveGroups(
            limit: 5
            filter: {datetime_geq: $dtStart, datetime_leq: $dtEnd}
            orderBy: [count_DESC]
          ) {
            count
            dimensions {
              clientRequestPath
            }
          }
          topHosts: httpRequestsAdaptiveGroups(
            limit: 10
            filter: {datetime_geq: $dtStart, datetime_leq: $dtEnd}
            orderBy: [count_DESC]
          ) {
            count
            dimensions {
              clientRequestHTTPHost
            }
          }
        }
      }
    }
    """
    adaptive_variables = {"zoneTag": zone_id, "dtStart": datetime_start, "dtEnd": datetime_end}
    if cache:
        cached_adaptive = cache.get(zone_id, "adaptive", adaptive_variables)
        if cached_adaptive:
            adaptive_data = cached_adaptive
        else:
            resp_adaptive = requests.post(
                GRAPHQL_ENDPOINT,
                headers=headers,
                json={"query": adaptive_query, "variables": adaptive_variables},
                timeout=60,
            )
            adaptive_data = {}
            if resp_adaptive.status_code == 200:
                raw_adaptive = resp_adaptive.json().get("data") or {}
                z_adaptive = raw_adaptive.get("viewer", {}).get("zones", [])
                if z_adaptive:
                    adaptive_data = z_adaptive[0]
            if cache and adaptive_data:
                cache.set(zone_id, "adaptive", adaptive_variables, adaptive_data)
    else:
        resp_adaptive = requests.post(
            GRAPHQL_ENDPOINT,
            headers=headers,
            json={"query": adaptive_query, "variables": adaptive_variables},
            timeout=60,
        )
        adaptive_data = {}
        if resp_adaptive.status_code == 200:
            raw_adaptive = resp_adaptive.json().get("data") or {}
            z_adaptive = raw_adaptive.get("viewer", {}).get("zones", [])
            if z_adaptive:
                adaptive_data = z_adaptive[0]

    # 2b. Optional: Query Advanced WAF Attack Score (Enterprise ML feature, gracefully ignored if plan does not license it)
    waf_score_query = """
    query GetWafScores($zoneTag: string, $dtStart: Time, $dtEnd: Time) {
      viewer {
        zones(filter: {zoneTag: $zoneTag}) {
          wafScoreClasses: httpRequestsAdaptiveGroups(
            limit: 10
            filter: {datetime_geq: $dtStart, datetime_leq: $dtEnd}
            orderBy: [count_DESC]
          ) {
            count
            dimensions {
              wafAttackScoreClass
            }
          }
          topExploitPaths: httpRequestsAdaptiveGroups(
            limit: 40
            filter: {datetime_geq: $dtStart, datetime_leq: $dtEnd, wafAttackScoreClass: "attack"}
            orderBy: [count_DESC]
          ) {
            count
            dimensions {
              clientRequestPath
            }
          }
        }
      }
    }
    """
    waf_variables = {"zoneTag": zone_id, "dtStart": datetime_start, "dtEnd": datetime_end}
    if cache:
        cached_waf = cache.get(zone_id, "waf_scores", waf_variables)
        if cached_waf and cached_waf.get("wafScoreClasses"):
            adaptive_data["wafScoreClasses"] = cached_waf["wafScoreClasses"]
            adaptive_data["topExploitPaths"] = cached_waf.get("topExploitPaths", [])
        else:
            try:
                resp_waf = requests.post(
                    GRAPHQL_ENDPOINT,
                    headers=headers,
                    json={"query": waf_score_query, "variables": waf_variables},
                    timeout=20,
                )
                if resp_waf.status_code == 200:
                    raw_waf = resp_waf.json().get("data") or {}
                    z_waf = raw_waf.get("viewer", {}).get("zones", [])
                    if z_waf and z_waf[0].get("wafScoreClasses"):
                        adaptive_data["wafScoreClasses"] = z_waf[0]["wafScoreClasses"]
                        adaptive_data["topExploitPaths"] = z_waf[0].get("topExploitPaths", [])
                        if cache:
                            cache.set(zone_id, "waf_scores", waf_variables, {
                                "wafScoreClasses": z_waf[0]["wafScoreClasses"],
                                "topExploitPaths": z_waf[0].get("topExploitPaths", []),
                            })
            except Exception:
                pass
    else:
        try:
            resp_waf = requests.post(
                GRAPHQL_ENDPOINT,
                headers=headers,
                json={"query": waf_score_query, "variables": waf_variables},
                timeout=20,
            )
            if resp_waf.status_code == 200:
                raw_waf = resp_waf.json().get("data") or {}
                z_waf = raw_waf.get("viewer", {}).get("zones", [])
                if z_waf and z_waf[0].get("wafScoreClasses"):
                    adaptive_data["wafScoreClasses"] = z_waf[0]["wafScoreClasses"]
                    adaptive_data["topExploitPaths"] = z_waf[0].get("topExploitPaths", [])
        except Exception:
            pass

    # 2c. Optional: Query Bot Management & Top Bot IPs (gracefully ignored if not licensed)
    bot_mgmt_data: dict[str, Any] = {}
    bot_mgmt_query = """
    query GetBotMgmt($zoneTag: string, $dtStart: Time, $dtEnd: Time) {
      viewer {
        zones(filter: {zoneTag: $zoneTag}) {
          botDecisionsDaily: httpRequestsAdaptiveGroups(
            limit: 500
            filter: {datetime_geq: $dtStart, datetime_leq: $dtEnd}
            orderBy: [date_ASC]
          ) {
            count
            dimensions {
              date
              botManagementDecision
            }
          }
          botSources: httpRequestsAdaptiveGroups(
            limit: 15
            filter: {datetime_geq: $dtStart, datetime_leq: $dtEnd}
            orderBy: [count_DESC]
          ) {
            count
            dimensions {
              botScoreSrcName
            }
          }
          topBotIPs: httpRequestsAdaptiveGroups(
            limit: 25
            filter: {datetime_geq: $dtStart, datetime_leq: $dtEnd, botManagementDecision_in: ["automated", "likely_automated"]}
            orderBy: [count_DESC]
          ) {
            count
            dimensions {
              clientIP
              clientCountryName
            }
          }
        }
      }
    }
    """
    try:
        cached_bm = cache.get(zone_id, "bot_mgmt", waf_variables) if cache else None
        if cached_bm:
            bot_mgmt_data = cached_bm
        else:
            resp_bm = requests.post(
                GRAPHQL_ENDPOINT,
                headers=headers,
                json={"query": bot_mgmt_query, "variables": waf_variables},
                timeout=25,
            )
            if resp_bm.status_code == 200:
                raw_bm = resp_bm.json().get("data") or {}
                z_bm = raw_bm.get("viewer", {}).get("zones", [])
                if z_bm and z_bm[0].get("botDecisionsDaily"):
                    bot_mgmt_data = z_bm[0]
                    if cache:
                        cache.set(zone_id, "bot_mgmt", waf_variables, bot_mgmt_data)
    except Exception:
        pass

    # 2d. Top 5 Paths & Top 5 Hosts time-series
    top5_paths = [p.get("dimensions", {}).get("clientRequestPath") for p in adaptive_data.get("topPaths", [])[:5] if p.get("dimensions", {}).get("clientRequestPath")]
    top_paths_ts: list[dict[str, Any]] = []
    if top5_paths:
        paths_ts_query = """
        query GetTopPathsTS($zoneTag: string, $dtStart: Time, $dtEnd: Time, $paths: [string!]) {
          viewer {
            zones(filter: {zoneTag: $zoneTag}) {
              pathsDaily: httpRequestsAdaptiveGroups(
                limit: 300
                filter: {datetime_geq: $dtStart, datetime_leq: $dtEnd, clientRequestPath_in: $paths}
                orderBy: [date_ASC]
              ) {
                count
                dimensions {
                  date
                  clientRequestPath
                }
              }
            }
          }
        }
        """
        try:
            resp_pts = requests.post(
                GRAPHQL_ENDPOINT,
                headers=headers,
                json={"query": paths_ts_query, "variables": {"zoneTag": zone_id, "dtStart": datetime_start, "dtEnd": datetime_end, "paths": top5_paths}},
                timeout=25,
            )
            if resp_pts.status_code == 200:
                z_pts = (resp_pts.json().get("data") or {}).get("viewer", {}).get("zones", [])
                if z_pts:
                    top_paths_ts = z_pts[0].get("pathsDaily", [])
        except Exception:
            pass

    top5_hosts = [h.get("dimensions", {}).get("clientRequestHTTPHost") for h in adaptive_data.get("topHosts", [])[:5] if h.get("dimensions", {}).get("clientRequestHTTPHost")]
    top_hosts_ts: list[dict[str, Any]] = []
    if top5_hosts:
        hosts_ts_query = """
        query GetTopHostsTS($zoneTag: string, $dtStart: Time, $dtEnd: Time, $hosts: [string!]) {
          viewer {
            zones(filter: {zoneTag: $zoneTag}) {
              hostsDaily: httpRequestsAdaptiveGroups(
                limit: 300
                filter: {datetime_geq: $dtStart, datetime_leq: $dtEnd, clientRequestHTTPHost_in: $hosts}
                orderBy: [date_ASC]
              ) {
                count
                dimensions {
                  date
                  clientRequestHTTPHost
                }
              }
            }
          }
        }
        """
        try:
            resp_hts = requests.post(
                GRAPHQL_ENDPOINT,
                headers=headers,
                json={"query": hosts_ts_query, "variables": {"zoneTag": zone_id, "dtStart": datetime_start, "dtEnd": datetime_end, "hosts": top5_hosts}},
                timeout=25,
            )
            if resp_hts.status_code == 200:
                z_hts = (resp_hts.json().get("data") or {}).get("viewer", {}).get("zones", [])
                if z_hts:
                    top_hosts_ts = z_hts[0].get("hostsDaily", [])
        except Exception:
            pass

    # 3. Query DNS Analytics (use date_geq/leq — dnsAnalyticsAdaptiveGroups only supports date filters)
    dns_query = """
    query GetDns($zoneTag: string, $dateStart: string, $dateEnd: string) {
      viewer {
        zones(filter: {zoneTag: $zoneTag}) {
          dnsByCode: dnsAnalyticsAdaptiveGroups(
            limit: 10
            filter: {date_geq: $dateStart, date_leq: $dateEnd}
            orderBy: [count_DESC]
          ) {
            count
            dimensions {
              responseCode
            }
          }
          dnsByType: dnsAnalyticsAdaptiveGroups(
            limit: 15
            filter: {date_geq: $dateStart, date_leq: $dateEnd}
            orderBy: [count_DESC]
          ) {
            count
            dimensions {
              queryType
            }
          }
          dnsByName: dnsAnalyticsAdaptiveGroups(
            limit: 50
            filter: {date_geq: $dateStart, date_leq: $dateEnd}
            orderBy: [count_DESC]
          ) {
            count
            dimensions {
              queryName
            }
          }
          dnsTotalDaily: dnsAnalyticsAdaptiveGroups(
            limit: 45
            filter: {date_geq: $dateStart, date_leq: $dateEnd}
            orderBy: [date_ASC]
          ) {
            count
            dimensions {
              date
            }
          }
        }
      }
    }
    """
    dns_variables = {"zoneTag": zone_id, "dateStart": dns_date_start, "dateEnd": dns_date_end}
    if cache:
        cached_dns = cache.get(zone_id, "dns", dns_variables)
        if cached_dns:
            dns_data = cached_dns
        else:
            resp_dns = requests.post(
                GRAPHQL_ENDPOINT,
                headers=headers,
                json={"query": dns_query, "variables": dns_variables},
                timeout=45,
            )
            dns_data = {}
            if resp_dns.status_code == 200:
                raw_dns = resp_dns.json().get("data") or {}
                z_dns = raw_dns.get("viewer", {}).get("zones", [])
                if z_dns:
                    dns_data = z_dns[0]
            if cache:
                cache.set(zone_id, "dns", dns_variables, dns_data)
    else:
        resp_dns = requests.post(
            GRAPHQL_ENDPOINT,
            headers=headers,
            json={"query": dns_query, "variables": dns_variables},
            timeout=45,
        )
        dns_data = {}
        if resp_dns.status_code == 200:
            raw_dns = resp_dns.json().get("data") or {}
            z_dns = raw_dns.get("viewer", {}).get("zones", [])
            if z_dns:
                dns_data = z_dns[0]

    # 5. Query Time-Series for Security & DNS Charts (matching template)
    # 5a. Daily WAF Actions (block, challenge, allow, log, skip) - for "Traffic analysis" chart
    waf_actions_ts_query = """
    query GetWafActionsTS($zoneTag: string, $dtStart: Time, $dtEnd: Time) {
      viewer {
        zones(filter: {zoneTag: $zoneTag}) {
          wafActionsDaily: httpRequestsAdaptiveGroups(
            limit: 1000
            filter: {datetime_geq: $dtStart, datetime_leq: $dtEnd, securityAction_neq: "unknown"}
            orderBy: [date_ASC]
          ) {
            count
            dimensions {
              date
              securityAction
            }
          }
        }
      }
    }
    """
    waf_ts_variables = {"zoneTag": zone_id, "dtStart": datetime_start, "dtEnd": datetime_end}
    if cache:
        cached_waf_ts = cache.get(zone_id, "waf_actions_ts", waf_ts_variables)
        if cached_waf_ts:
            waf_actions_ts = cached_waf_ts
        else:
            resp_waf_ts = requests.post(
                GRAPHQL_ENDPOINT,
                headers=headers,
                json={"query": waf_actions_ts_query, "variables": waf_ts_variables},
                timeout=45,
            )
            waf_actions_ts = {}
            if resp_waf_ts.status_code == 200:
                raw = resp_waf_ts.json().get("data") or {}
                z = raw.get("viewer", {}).get("zones", [])
                if z:
                    waf_actions_ts = z[0].get("wafActionsDaily", [])
            if cache:
                cache.set(zone_id, "waf_actions_ts", waf_ts_variables, waf_actions_ts)
    else:
        resp_waf_ts = requests.post(
            GRAPHQL_ENDPOINT,
            headers=headers,
            json={"query": waf_actions_ts_query, "variables": waf_ts_variables},
            timeout=45,
        )
        waf_actions_ts = {}
        if resp_waf_ts.status_code == 200:
            raw = resp_waf_ts.json().get("data") or {}
            z = raw.get("viewer", {}).get("zones", [])
            if z:
                waf_actions_ts = z[0].get("wafActionsDaily", [])

    # 5b. Daily Attack Types (Security Sources) - for "Attack analysis" chart
    attack_types_ts_query = """
    query GetAttackTypesTS($zoneTag: string, $dtStart: Time, $dtEnd: Time) {
      viewer {
        zones(filter: {zoneTag: $zoneTag}) {
          attackTypesDaily: httpRequestsAdaptiveGroups(
            limit: 1000
            filter: {datetime_geq: $dtStart, datetime_leq: $dtEnd, securityAction_neq: "unknown"}
            orderBy: [date_ASC]
          ) {
            count
            dimensions {
              date
              securitySource
            }
          }
        }
      }
    }
    """
    attack_ts_variables = {"zoneTag": zone_id, "dtStart": datetime_start, "dtEnd": datetime_end}
    if cache:
        cached_attack_ts = cache.get(zone_id, "attack_types_ts", attack_ts_variables)
        if cached_attack_ts:
            attack_types_ts = cached_attack_ts
        else:
            resp_attack_ts = requests.post(
                GRAPHQL_ENDPOINT,
                headers=headers,
                json={"query": attack_types_ts_query, "variables": attack_ts_variables},
                timeout=45,
            )
            attack_types_ts = {}
            if resp_attack_ts.status_code == 200:
                raw = resp_attack_ts.json().get("data") or {}
                z = raw.get("viewer", {}).get("zones", [])
                if z:
                    attack_types_ts = z[0].get("attackTypesDaily", [])
            if cache:
                cache.set(zone_id, "attack_types_ts", attack_ts_variables, attack_types_ts)
    else:
        resp_attack_ts = requests.post(
            GRAPHQL_ENDPOINT,
            headers=headers,
            json={"query": attack_types_ts_query, "variables": attack_ts_variables},
            timeout=45,
        )
        attack_types_ts = {}
        if resp_attack_ts.status_code == 200:
            raw = resp_attack_ts.json().get("data") or {}
            z = raw.get("viewer", {}).get("zones", [])
            if z:
                attack_types_ts = z[0].get("attackTypesDaily", [])

    # 5c. Daily WAF Attack Score Classification - for "Bot / Attack analysis" chart
    bot_ts_query = """
    query GetBotTS($zoneTag: string, $dtStart: Time, $dtEnd: Time) {
      viewer {
        zones(filter: {zoneTag: $zoneTag}) {
          botDaily: httpRequestsAdaptiveGroups(
            limit: 1000
            filter: {datetime_geq: $dtStart, datetime_leq: $dtEnd}
            orderBy: [date_ASC]
          ) {
            count
            dimensions {
              date
              wafAttackScoreClass
            }
          }
        }
      }
    }
    """
    bot_ts_variables = {"zoneTag": zone_id, "dtStart": datetime_start, "dtEnd": datetime_end}
    if cache:
        cached_bot_ts = cache.get(zone_id, "bot_ts", bot_ts_variables)
        if cached_bot_ts:
            bot_ts = cached_bot_ts
        else:
            resp_bot_ts = requests.post(
                GRAPHQL_ENDPOINT,
                headers=headers,
                json={"query": bot_ts_query, "variables": bot_ts_variables},
                timeout=30,
            )
            bot_ts = {}
            if resp_bot_ts.status_code == 200:
                raw = resp_bot_ts.json().get("data") or {}
                z = raw.get("viewer", {}).get("zones", [])
                if z:
                    bot_ts = z[0].get("botDaily", [])
            if cache:
                cache.set(zone_id, "bot_ts", bot_ts_variables, bot_ts)
    else:
        resp_bot_ts = requests.post(
            GRAPHQL_ENDPOINT,
            headers=headers,
            json={"query": bot_ts_query, "variables": bot_ts_variables},
            timeout=30,
        )
        bot_ts = {}
        if resp_bot_ts.status_code == 200:
            raw = resp_bot_ts.json().get("data") or {}
            z = raw.get("viewer", {}).get("zones", [])
            if z:
                bot_ts = z[0].get("botDaily", [])

    # 5d. Daily DNS Response Codes (NOERROR, NXDOMAIN, etc.) - for DNS charts
    dns_codes_ts_query = """
    query GetDnsCodesTS($zoneTag: string, $dateStart: string, $dateEnd: string) {
      viewer {
        zones(filter: {zoneTag: $zoneTag}) {
          dnsCodesDaily: dnsAnalyticsAdaptiveGroups(
            limit: 1000
            filter: {date_geq: $dateStart, date_leq: $dateEnd}
            orderBy: [date_ASC]
          ) {
            count
            dimensions {
              date
              responseCode
            }
          }
        }
      }
    }
    """
    dns_codes_ts_variables = {"zoneTag": zone_id, "dateStart": dns_date_start, "dateEnd": dns_date_end}
    if cache:
        cached_dns_codes_ts = cache.get(zone_id, "dns_codes_ts", dns_codes_ts_variables)
        if cached_dns_codes_ts:
            dns_codes_ts = cached_dns_codes_ts
        else:
            resp_dns_codes_ts = requests.post(
                GRAPHQL_ENDPOINT,
                headers=headers,
                json={"query": dns_codes_ts_query, "variables": dns_codes_ts_variables},
                timeout=45,
            )
            dns_codes_ts = {}
            if resp_dns_codes_ts.status_code == 200:
                raw = resp_dns_codes_ts.json().get("data") or {}
                z = raw.get("viewer", {}).get("zones", [])
                if z:
                    dns_codes_ts = z[0].get("dnsCodesDaily", [])
            if cache:
                cache.set(zone_id, "dns_codes_ts", dns_codes_ts_variables, dns_codes_ts)
    else:
        resp_dns_codes_ts = requests.post(
            GRAPHQL_ENDPOINT,
            headers=headers,
            json={"query": dns_codes_ts_query, "variables": dns_codes_ts_variables},
            timeout=45,
        )
        dns_codes_ts = {}
        if resp_dns_codes_ts.status_code == 200:
            raw = resp_dns_codes_ts.json().get("data") or {}
            z = raw.get("viewer", {}).get("zones", [])
            if z:
                dns_codes_ts = z[0].get("dnsCodesDaily", [])

    # 5e. Daily DNS Record Types (A, AAAA, MX, TXT, etc.) - for DNS record type chart
    dns_types_ts_query = """
    query GetDnsTypesTS($zoneTag: string, $dateStart: string, $dateEnd: string) {
      viewer {
        zones(filter: {zoneTag: $zoneTag}) {
          dnsTypesDaily: dnsAnalyticsAdaptiveGroups(
            limit: 1000
            filter: {date_geq: $dateStart, date_leq: $dateEnd}
            orderBy: [date_ASC]
          ) {
            count
            dimensions {
              date
              queryType
            }
          }
        }
      }
    }
    """
    dns_types_ts_variables = {"zoneTag": zone_id, "dateStart": dns_date_start, "dateEnd": dns_date_end}
    if cache:
        cached_dns_types_ts = cache.get(zone_id, "dns_types_ts", dns_types_ts_variables)
        if cached_dns_types_ts:
            dns_types_ts = cached_dns_types_ts
        else:
            resp_dns_types_ts = requests.post(
                GRAPHQL_ENDPOINT,
                headers=headers,
                json={"query": dns_types_ts_query, "variables": dns_types_ts_variables},
                timeout=45,
            )
            dns_types_ts = {}
            if resp_dns_types_ts.status_code == 200:
                raw = resp_dns_types_ts.json().get("data") or {}
                z = raw.get("viewer", {}).get("zones", [])
                if z:
                    dns_types_ts = z[0].get("dnsTypesDaily", [])
            if cache:
                cache.set(zone_id, "dns_types_ts", dns_types_ts_variables, dns_types_ts)
    else:
        resp_dns_types_ts = requests.post(
            GRAPHQL_ENDPOINT,
            headers=headers,
            json={"query": dns_types_ts_query, "variables": dns_types_ts_variables},
            timeout=45,
        )
        dns_types_ts = {}
        if resp_dns_types_ts.status_code == 200:
            raw = resp_dns_types_ts.json().get("data") or {}
            z = raw.get("viewer", {}).get("zones", [])
            if z:
                dns_types_ts = z[0].get("dnsTypesDaily", [])

    # 5f. Top 5 DNS Query Names Time-Series (for DNS Query Overview chart)
    top5_dns_names = [n.get("dimensions", {}).get("queryName") for n in dns_data.get("dnsByName", [])[:5] if n.get("dimensions", {}).get("queryName")]
    dns_top_names_ts: list[dict[str, Any]] = []
    if top5_dns_names:
        dns_names_ts_query = """
        query GetDnsNamesTS($zoneTag: string, $dateStart: string, $dateEnd: string, $names: [string!]) {
          viewer {
            zones(filter: {zoneTag: $zoneTag}) {
              dnsNamesDaily: dnsAnalyticsAdaptiveGroups(
                limit: 300
                filter: {date_geq: $dateStart, date_leq: $dateEnd, queryName_in: $names}
                orderBy: [date_ASC]
              ) {
                count
                dimensions {
                  date
                  queryName
                }
              }
            }
          }
        }
        """
        try:
            resp_dnts = requests.post(
                GRAPHQL_ENDPOINT,
                headers=headers,
                json={"query": dns_names_ts_query, "variables": {"zoneTag": zone_id, "dateStart": dns_date_start, "dateEnd": dns_date_end, "names": top5_dns_names}},
                timeout=30,
            )
            if resp_dnts.status_code == 200:
                z_dnts = (resp_dnts.json().get("data") or {}).get("viewer", {}).get("zones", [])
                if z_dnts:
                    dns_top_names_ts = z_dnts[0].get("dnsNamesDaily", [])
        except Exception:
            pass

    # 6. Query SSL & TLS Settings
    min_tls = "1.2"
    tls13 = "on"
    ssl_mode = "N/A"
    automatic_https = "N/A"
    try:
        r_min = requests.get(f"{API_BASE}/zones/{zone_id}/settings/min_tls_version", headers=headers, timeout=15)
        if r_min.status_code == 200:
            min_tls = r_min.json().get("result", {}).get("value", "1.2")
        r_13 = requests.get(f"{API_BASE}/zones/{zone_id}/settings/tls_1_3", headers=headers, timeout=15)
        if r_13.status_code == 200:
            tls13 = r_13.json().get("result", {}).get("value", "on")
        r_ssl = requests.get(f"{API_BASE}/zones/{zone_id}/settings/ssl", headers=headers, timeout=15)
        if r_ssl.status_code == 200:
            ssl_val = r_ssl.json().get("result", {}).get("value", "")
            if ssl_val:
                ssl_mode = str(ssl_val).replace("_", " ").title()
        r_ahttps = requests.get(f"{API_BASE}/zones/{zone_id}/settings/automatic_https_rewrites", headers=headers, timeout=15)
        if r_ahttps.status_code == 200:
            ah_val = r_ahttps.json().get("result", {}).get("value", "")
            if ah_val:
                automatic_https = "Enabled" if str(ah_val).lower() == "on" else "Disabled"
    except Exception:
        pass

    certificates = []
    try:
        r_cert = requests.get(f"{API_BASE}/zones/{zone_id}/ssl/certificate_packs", headers=headers, timeout=15)
        if r_cert.status_code == 200:
            for pack in r_cert.json().get("result", []):
                for cert in pack.get("certificates", []):
                    certificates.append({
                        "hosts": cert.get("hosts", []),
                        "issuer": cert.get("issuer", "Unknown"),
                        "expires_on": cert.get("expires_on", "N/A"),
                    })
    except Exception:
        pass

    # Aggregate & Calculate Metrics
    return _compute_aggregated_metrics(
        zone_id=zone_id,
        zone_name=zone_name,
        date_start=date_start,
        date_end=date_end,
        days=days,
        daily_groups=daily_groups,
        adaptive_data=adaptive_data,
        dns_data=dns_data,
        min_tls=min_tls,
        tls13=tls13,
        ssl_mode=ssl_mode,
        automatic_https=automatic_https,
        certificates=certificates,
        timezone=tz_label,
        period_total=period_total,
        waf_actions_ts=waf_actions_ts,
        attack_types_ts=attack_types_ts,
        bot_ts=bot_ts,
        dns_codes_ts=dns_codes_ts,
        dns_types_ts=dns_types_ts,
        bot_mgmt_data=bot_mgmt_data,
        top_paths_ts=top_paths_ts,
        top_hosts_ts=top_hosts_ts,
        dns_top_names_ts=dns_top_names_ts,
    )


def _compute_aggregated_metrics(
    zone_id: str,
    zone_name: str,
    date_start: str,
    date_end: str,
    days: int,
    daily_groups: list[dict[str, Any]],
    adaptive_data: dict[str, Any],
    dns_data: dict[str, Any],
    min_tls: str,
    tls13: str,
    certificates: list[dict[str, Any]],
    ssl_mode: str = "N/A",
    automatic_https: str = "N/A",
    timezone: str = "SGT (UTC+8)",
    period_total: dict[str, Any] | None = None,
    waf_actions_ts: list[dict[str, Any]] | None = None,
    attack_types_ts: list[dict[str, Any]] | None = None,
    bot_ts: list[dict[str, Any]] | None = None,
    dns_codes_ts: list[dict[str, Any]] | None = None,
    dns_types_ts: list[dict[str, Any]] | None = None,
    bot_mgmt_data: dict[str, Any] | None = None,
    top_paths_ts: list[dict[str, Any]] | None = None,
    top_hosts_ts: list[dict[str, Any]] | None = None,
    dns_top_names_ts: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Compute aggregated metrics from Cloudflare GraphQL datasets.

    Headline traffic metrics come from unsampled periodTotal (httpRequests1hGroups / 1dGroups).
    Breakdowns (security, cache, quantiles, status codes, top lists) come from httpRequestsAdaptiveGroups
    and use the adaptive dataset's own total as denominator to avoid cross-dataset sampling drift.
    """

    # Build series data from daily groups (for charts)
    dates: list[str] = []
    req_series: list[int] = []
    bytes_series: list[float] = []
    cached_bytes_series: list[float] = []
    cache_pct_series: list[float] = []
    uniques_series: list[int] = []
    pageviews_series: list[int] = []

    for group in daily_groups:
        d = group.get("dimensions", {}).get("date", "")
        s = group.get("sum", {})
        u = group.get("uniq", {}).get("uniques", 0)

        reqs = s.get("requests", 0)
        b = s.get("bytes", 0)
        cb = s.get("cachedBytes", 0)
        cr = s.get("cachedRequests", 0)
        pv = s.get("pageViews", 0)

        dates.append(d)
        req_series.append(reqs)
        bytes_series.append(round(b / (1000 ** 2), 2))
        cached_bytes_series.append(round(cb / (1000 ** 2), 2))
        cache_pct_series.append(round((cr / reqs * 100), 1) if reqs > 0 else 0.0)
        uniques_series.append(u)
        pageviews_series.append(pv)

    # Use periodTotal as the SINGLE SOURCE OF TRUTH for all headline metrics
    p_tot = period_total or {}
    p_sum = p_tot.get("sum", {})
    p_uniq = p_tot.get("uniq", {})

    total_requests = p_sum.get("requests", 0)
    total_bytes = p_sum.get("bytes", 0)
    total_cached_bytes = p_sum.get("cachedBytes", 0)
    total_cached_requests = p_sum.get("cachedRequests", 0)
    total_pageviews = p_sum.get("pageViews", 0)
    total_threats = p_sum.get("threats", 0)
    distinct_uniques = p_uniq.get("uniques", 0)

    # Dashboard "Visits" metric and adaptive total from overviewTotals
    overview_totals = (adaptive_data.get("overviewTotals") or [{}])[0]
    adaptive_total = overview_totals.get("count", 0) or total_requests
    total_visits = overview_totals.get("sum", {}).get("visits", 0) or distinct_uniques

    # Visits time-series aligned to dates
    visits_by_date = {
        item.get("dimensions", {}).get("date", ""): item.get("sum", {}).get("visits", 0)
        for item in (adaptive_data.get("visitsDaily") or [])
        if item.get("dimensions", {}).get("date")
    }
    visits_series = [visits_by_date.get(d, 0) for d in dates] if visits_by_date else list(uniques_series)

    # Dashboard Overview "Percent Cached" (Bandwidth saved = cachedBytes / totalBytes)
    percent_cached_bytes = round((total_cached_bytes / total_bytes * 100), 2) if total_bytes > 0 else 0.0

    # Decimal data units matching Cloudflare Dashboard Overview cards ("5 GB" and "902 MB")
    data_transfer_gb = round(total_bytes / (1000 ** 3), 2)
    data_transfer_rounded = f"{int(round(total_bytes / (1000 ** 3)))} GB"
    data_cached_mb = int(round(total_cached_bytes / (1000 ** 2)))
    if total_cached_bytes >= 1000 ** 3:
        data_cached_str = f"{round(total_cached_bytes / (1000 ** 3), 2)} GB"
    else:
        data_cached_str = f"{data_cached_mb} MB"

    # Cache hit ratios from adaptive cacheBreakdown (same time window due to date filter fix)
    cache_breakdown = adaptive_data.get("cacheBreakdown", [])
    count_hit = sum(item.get("count", 0) for item in cache_breakdown if item.get("dimensions", {}).get("cacheStatus") == "hit")
    count_reval = sum(item.get("count", 0) for item in cache_breakdown if item.get("dimensions", {}).get("cacheStatus") == "revalidated")
    count_miss = sum(item.get("count", 0) for item in cache_breakdown if item.get("dimensions", {}).get("cacheStatus") == "miss")
    count_expired = sum(item.get("count", 0) for item in cache_breakdown if item.get("dimensions", {}).get("cacheStatus") == "expired")
    cache_eligible_total = count_hit + count_reval + count_miss + count_expired
    cache_served_total = sum(item.get("count", 0) for item in cache_breakdown)  # all adaptive requests

    # cache_hit_ratio: hit+reval vs ALL adaptive requests (matches dashboard "Cached" % in traffic tab)
    cache_hit_ratio = round(((count_hit + count_reval) / cache_served_total * 100), 1) if cache_served_total > 0 else 0.0
    # cache_hit_ratio_eligible: hit+reval vs cacheable only (matches dashboard Cache analytics)
    cache_hit_ratio_eligible = round(((count_hit + count_reval) / cache_eligible_total * 100), 1) if cache_eligible_total > 0 else cache_hit_ratio

    # Status codes (4xx, 5xx rate) — use adaptive_total as denominator to match sampled statusCodes
    status_codes = adaptive_data.get("statusCodes", [])
    count_4xx = sum(item.get("count", 0) for item in status_codes if 400 <= item.get("dimensions", {}).get("edgeResponseStatus", 0) < 500)
    count_5xx = sum(item.get("count", 0) for item in status_codes if 500 <= item.get("dimensions", {}).get("edgeResponseStatus", 0) < 600)
    rate_4xx = round((count_4xx / adaptive_total * 100), 2) if adaptive_total > 0 else 0.0
    rate_5xx = round((count_5xx / adaptive_total * 100), 2) if adaptive_total > 0 else 0.0

    # Quantiles (p50, p95, p99)
    quantiles_data = (adaptive_data.get("quantiles", []) or [{}])[0].get("quantiles", {})
    p50_edge_ms = quantiles_data.get("edgeTimeToFirstByteMsP50", 0)
    p95_edge_ms = quantiles_data.get("edgeTimeToFirstByteMsP95", 0)
    p99_edge_ms = quantiles_data.get("edgeTimeToFirstByteMsP99", 0)
    p95_origin_ms = quantiles_data.get("originResponseDurationMsP95", 0)

    # Edge TTFB percentiles daily series
    ttfb_daily = adaptive_data.get("ttfbDaily", [])
    ttfb_dates = [item.get("dimensions", {}).get("date", "") for item in ttfb_daily if item.get("dimensions", {}).get("date")]
    ttfb_p50_series = [item.get("quantiles", {}).get("edgeTimeToFirstByteMsP50", 0) for item in ttfb_daily if item.get("dimensions", {}).get("date")]
    ttfb_p95_series = [item.get("quantiles", {}).get("edgeTimeToFirstByteMsP95", 0) for item in ttfb_daily if item.get("dimensions", {}).get("date")]
    ttfb_p99_series = [item.get("quantiles", {}).get("edgeTimeToFirstByteMsP99", 0) for item in ttfb_daily if item.get("dimensions", {}).get("date")]

    # Status code classes daily series (1xx, 2xx, 3xx, 4xx, 5xx)
    status_daily = adaptive_data.get("statusDaily", [])
    status_dates = sorted(set(item.get("dimensions", {}).get("date", "") for item in status_daily if item.get("dimensions", {}).get("date")))
    status_class_series: dict[str, list[int]] = {"1xx": [], "2xx": [], "3xx": [], "4xx": [], "5xx": []}
    for d in status_dates:
        buckets = {"1xx": 0, "2xx": 0, "3xx": 0, "4xx": 0, "5xx": 0}
        for item in status_daily:
            if item.get("dimensions", {}).get("date") != d:
                continue
            code = item.get("dimensions", {}).get("edgeResponseStatus", 0) or 0
            cnt = item.get("count", 0) or 0
            if 100 <= code < 200:
                buckets["1xx"] += cnt
            elif 200 <= code < 300:
                buckets["2xx"] += cnt
            elif 300 <= code < 400:
                buckets["3xx"] += cnt
            elif 400 <= code < 500:
                buckets["4xx"] += cnt
            elif 500 <= code < 600:
                buckets["5xx"] += cnt
        for k in status_class_series:
            status_class_series[k].append(buckets[k])

    # Cache status daily series (None, Dynamic, Hit, Revalidated, Miss)
    cache_daily = adaptive_data.get("cacheDaily", [])
    cache_dates = sorted(set(item.get("dimensions", {}).get("date", "") for item in cache_daily if item.get("dimensions", {}).get("date")))
    cache_status_series: dict[str, list[int]] = {"None": [], "Dynamic": [], "Hit": [], "Revalidated": [], "Miss": []}
    for d in cache_dates:
        cb_map = {"none": 0, "dynamic": 0, "hit": 0, "revalidated": 0, "miss": 0}
        for item in cache_daily:
            if item.get("dimensions", {}).get("date") != d:
                continue
            st = str(item.get("dimensions", {}).get("cacheStatus", "")).lower()
            if st in cb_map:
                cb_map[st] += item.get("count", 0) or 0
        cache_status_series["None"].append(cb_map["none"])
        cache_status_series["Dynamic"].append(cb_map["dynamic"])
        cache_status_series["Hit"].append(cb_map["hit"])
        cache_status_series["Revalidated"].append(cb_map["revalidated"])
        cache_status_series["Miss"].append(cb_map["miss"])

    # 3-way Security Traffic Analysis (Mitigated by Cloudflare, Served by Cloudflare, Served by origin)
    mitigated_by_date = {
        item.get("dimensions", {}).get("date", ""): item.get("count", 0) or 0
        for item in adaptive_data.get("mitigatedDaily", [])
        if item.get("dimensions", {}).get("date")
    }
    origin_by_date = {
        item.get("dimensions", {}).get("date", ""): item.get("count", 0) or 0
        for item in adaptive_data.get("originDaily", [])
        if item.get("dimensions", {}).get("date")
    }
    total_by_date = {
        item.get("dimensions", {}).get("date", ""): item.get("count", 0) or 0
        for item in adaptive_data.get("adaptiveTotalDaily", [])
        if item.get("dimensions", {}).get("date")
    }
    traffic_split_dates = sorted(set(total_by_date) | set(mitigated_by_date) | set(origin_by_date))
    traffic_split_series: dict[str, list[int]] = {
        "Mitigated by Cloudflare": [],
        "Served by Cloudflare": [],
        "Served by origin": [],
    }
    for d in traffic_split_dates:
        m_cnt = mitigated_by_date.get(d, 0)
        orig_cnt = origin_by_date.get(d, 0)
        tot_cnt = total_by_date.get(d, m_cnt + orig_cnt)
        cf_cnt = max(0, tot_cnt - m_cnt - orig_cnt)
        traffic_split_series["Mitigated by Cloudflare"].append(m_cnt)
        traffic_split_series["Served by Cloudflare"].append(cf_cnt)
        traffic_split_series["Served by origin"].append(orig_cnt)
    total_mitigated_cf = sum(traffic_split_series["Mitigated by Cloudflare"])
    total_served_cf = sum(traffic_split_series["Served by Cloudflare"])
    total_served_origin = sum(traffic_split_series["Served by origin"])

    # Security actions (all from httpRequestsAdaptiveGroups)
    security_actions = adaptive_data.get("securityActions", [])
    waf_blocked = sum(item.get("count", 0) for item in security_actions if item.get("dimensions", {}).get("securityAction") in ("block", "drop"))
    waf_challenged = sum(item.get("count", 0) for item in security_actions if "challenge" in str(item.get("dimensions", {}).get("securityAction", "")))
    waf_logged = sum(item.get("count", 0) for item in security_actions if item.get("dimensions", {}).get("securityAction") == "log")
    waf_allowed_explicit = sum(item.get("count", 0) for item in security_actions if item.get("dimensions", {}).get("securityAction") in ("allow", "unknown", "skip"))
    waf_allowed = waf_allowed_explicit if security_actions else max(0, adaptive_total - waf_blocked - waf_challenged - waf_logged)

    # WAF Scores & Threat %
    waf_score_classes = adaptive_data.get("wafScoreClasses", [])
    if waf_score_classes:
        # Enterprise: use WAF Attack Score (ML-based) against adaptive_total
        waf_attack_count = sum(item.get("count", 0) for item in waf_score_classes if item.get("dimensions", {}).get("wafAttackScoreClass") in ("attack", "likely_attack"))
        bot_traffic_pct = round((waf_attack_count / adaptive_total * 100), 2) if adaptive_total > 0 else 0.0
    else:
        # Non-Enterprise: Dashboard "Threats" metric = daily threats from periodTotal
        bot_traffic_pct = round((total_threats / total_requests * 100), 2) if total_requests > 0 else 0.0

    # DNS Stats
    dns_by_code = dns_data.get("dnsByCode", [])
    total_dns = sum(item.get("count", 0) for item in dns_by_code)
    count_noerror = sum(item.get("count", 0) for item in dns_by_code if item.get("dimensions", {}).get("responseCode") == "NOERROR")
    count_nxdomain = sum(item.get("count", 0) for item in dns_by_code if item.get("dimensions", {}).get("responseCode") == "NXDOMAIN")
    nxdomain_rate = round((count_nxdomain / total_dns * 100), 2) if total_dns > 0 else 0.0

    # Attack Types from Security Sources (exclude unmitigated 'unknown')
    source_map = {
        "firewallManaged": "Cloudflare Managed Rulesets (CVE & OWASP)",
        "firewallCustom": "Custom WAF & IP Access Rules",
        "rateLimit": "Rate Limiting & Volumetric Protection",
        "ratelimit": "Rate Limiting & Volumetric Protection",
        "waf": "Web Application Firewall (WAF)",
    }
    raw_sources = [
        s for s in adaptive_data.get("securitySources", [])
        if str(s.get("dimensions", {}).get("securitySource", "")).lower() not in ("unknown", "none", "")
    ]
    total_mitigated = sum(item.get("count", 0) for item in raw_sources) or 1
    top_attack_types = []
    for s in raw_sources:
        sec_name = s.get("dimensions", {}).get("securitySource", "")
        readable_name = source_map.get(sec_name, sec_name.capitalize())
        cnt = s.get("count", 0)
        top_attack_types.append({
            "type": readable_name,
            "count": cnt,
            "share": f"{round(cnt / total_mitigated * 100, 1)}%",
            "action": "Blocked / Challenged",
        })

    # API Requests: Dashboard doesn't show this directly; estimate as non-pageview requests
    api_requests = max(0, total_requests - total_pageviews)

    # Process WAF Actions Time-Series (for "Traffic analysis" chart)
    waf_actions_dates = sorted(set(item.get("dimensions", {}).get("date", "") for item in (waf_actions_ts or [])))
    waf_action_series = {}
    for action in ["block", "challenge", "jschallenge", "bic", "managed_challenge", "allow", "log", "drop", "skip"]:
        waf_action_series[action] = []
    for d in waf_actions_dates:
        for action in waf_action_series:
            count = sum(item.get("count", 0) for item in (waf_actions_ts or [])
                       if item.get("dimensions", {}).get("date") == d
                       and item.get("dimensions", {}).get("securityAction", "").lower() == action)
            waf_action_series[action].append(count)

    # Process Attack Types Time-Series (for "Attack analysis" chart)
    filtered_attack_ts = [
        item for item in (attack_types_ts or [])
        if str(item.get("dimensions", {}).get("securitySource", "")).lower() not in ("unknown", "none", "")
    ]
    attack_types_dates = sorted(set(item.get("dimensions", {}).get("date", "") for item in filtered_attack_ts))
    source_map = {
        "firewallManaged": "Managed Rulesets",
        "firewallCustom": "Custom Rules",
        "rateLimit": "Rate Limiting",
        "ratelimit": "Rate Limiting",
        "waf": "WAF",
    }
    attack_types_series = {}
    for item in filtered_attack_ts:
        src = item.get("dimensions", {}).get("securitySource", "")
        readable = source_map.get(src, src.capitalize())
        if readable not in attack_types_series:
            attack_types_series[readable] = []
    for d in attack_types_dates:
        for atype in attack_types_series:
            matching_keys = [k for k, v in source_map.items() if v == atype] or [atype.lower()]
            count = sum(item.get("count", 0) for item in filtered_attack_ts
                       if item.get("dimensions", {}).get("date") == d
                       and item.get("dimensions", {}).get("securitySource", "") in matching_keys)
            attack_types_series[atype].append(count)

    # Process Bot Traffic Time-Series (for "Bot analysis" chart)
    bot_dates = sorted(set(item.get("dimensions", {}).get("date", "") for item in (bot_ts or [])))
    bot_series = {"attack": [], "likely_attack": [], "likely_clean": [], "clean": [], "unknown": []}
    for d in bot_dates:
        for btype in bot_series:
            count = sum(item.get("count", 0) for item in (bot_ts or [])
                       if item.get("dimensions", {}).get("date") == d
                       and item.get("dimensions", {}).get("wafAttackScoreClass", "").lower() == btype)
            bot_series[btype].append(count)

    # Bot Management (decisions + detection sources + top bot IPs)
    bm = bot_mgmt_data or {}
    bm_decisions_raw = bm.get("botDecisionsDaily", [])
    bm_dates = sorted(set(item.get("dimensions", {}).get("date", "") for item in bm_decisions_raw if item.get("dimensions", {}).get("date")))
    bm_series: dict[str, list[int]] = {"Likely automated": [], "Likely human": [], "Automated": [], "Verified bot": []}
    bm_key_map = {"likely_automated": "Likely automated", "likely_human": "Likely human", "automated": "Automated", "verified_bot": "Verified bot"}
    for d in bm_dates:
        day_counts = {v: 0 for v in bm_key_map.values()}
        for item in bm_decisions_raw:
            if item.get("dimensions", {}).get("date") != d:
                continue
            dec = str(item.get("dimensions", {}).get("botManagementDecision", "")).lower()
            if dec in bm_key_map:
                day_counts[bm_key_map[dec]] += item.get("count", 0) or 0
        for label in bm_series:
            bm_series[label].append(day_counts[label])
    bot_sources = [
        {"source": str(item.get("dimensions", {}).get("botScoreSrcName", "Unknown")).replace("_", " ").title(), "count": item.get("count", 0)}
        for item in bm.get("botSources", [])
    ]

    # Top 5 Paths & Top 5 Hosts multi-line series
    def _pivot_ts(rows: list[dict[str, Any]], dim_key: str, max_items: int = 5) -> tuple[list[str], dict[str, list[int]]]:
        if not rows:
            return [], {}
        p_dates = sorted(set(r.get("dimensions", {}).get("date", "") for r in rows if r.get("dimensions", {}).get("date")))
        totals: dict[str, int] = {}
        for r in rows:
            k = r.get("dimensions", {}).get(dim_key, "")
            if k:
                totals[k] = totals.get(k, 0) + (r.get("count", 0) or 0)
        top_keys = [k for k, _ in sorted(totals.items(), key=lambda x: x[1], reverse=True)[:max_items]]
        series_out: dict[str, list[int]] = {k: [] for k in top_keys}
        for d in p_dates:
            for k in top_keys:
                cnt = sum(r.get("count", 0) or 0 for r in rows if r.get("dimensions", {}).get("date") == d and r.get("dimensions", {}).get(dim_key) == k)
                series_out[k].append(cnt)
        return p_dates, series_out

    top_paths_dates, top_paths_series = _pivot_ts(top_paths_ts or [], "clientRequestPath", 5)
    top_hosts_dates, top_hosts_series = _pivot_ts(top_hosts_ts or [], "clientRequestHTTPHost", 5)
    dns_top_names_dates, dns_top_names_series = _pivot_ts(dns_top_names_ts or [], "queryName", 5)

    dns_total_daily = dns_data.get("dnsTotalDaily", [])
    dns_total_dates = [item.get("dimensions", {}).get("date", "") for item in dns_total_daily if item.get("dimensions", {}).get("date")]
    dns_total_series = [item.get("count", 0) for item in dns_total_daily if item.get("dimensions", {}).get("date")]

    # Process DNS Response Codes Time-Series (for NOERROR/NXDOMAIN charts)
    dns_codes_dates = sorted(set(item.get("dimensions", {}).get("date", "") for item in (dns_codes_ts or [])))
    dns_codes_series = {}
    for item in (dns_codes_ts or []):
        code = item.get("dimensions", {}).get("responseCode", "UNKNOWN")
        if code not in dns_codes_series:
            dns_codes_series[code] = []
    for d in dns_codes_dates:
        for code in dns_codes_series:
            count = sum(item.get("count", 0) for item in (dns_codes_ts or [])
                       if item.get("dimensions", {}).get("date") == d
                       and item.get("dimensions", {}).get("responseCode", "") == code)
            dns_codes_series[code].append(count)

    # Process DNS Record Types Time-Series (for Record Type chart)
    dns_types_dates = sorted(set(item.get("dimensions", {}).get("date", "") for item in (dns_types_ts or [])))
    dns_types_series = {}
    for item in (dns_types_ts or []):
        qtype = item.get("dimensions", {}).get("queryType", "UNKNOWN")
        if qtype not in dns_types_series:
            dns_types_series[qtype] = []
    for d in dns_types_dates:
        for qtype in dns_types_series:
            count = sum(item.get("count", 0) for item in (dns_types_ts or [])
                       if item.get("dimensions", {}).get("date") == d
                       and item.get("dimensions", {}).get("queryType", "") == qtype)
            dns_types_series[qtype].append(count)

    return {
        "zone_id": zone_id,
        "zone_name": zone_name,
        "date_start": date_start,
        "date_end": date_end,
        "days": days,
        "timezone": timezone,
        "summary": {
            "total_requests": total_requests,
            "adaptive_total": adaptive_total,
            "api_requests": api_requests,
            "page_views": total_pageviews,
            "total_visits": total_visits,
            "distinct_visitors": distinct_uniques,
            "data_transfer_gb": data_transfer_gb,
            "data_transfer_rounded": data_transfer_rounded,
            "data_cached_gb": round(total_cached_bytes / (1000 ** 3), 2),
            "data_cached_mb": data_cached_mb,
            "data_cached_str": data_cached_str,
            "percent_cached_bytes": percent_cached_bytes,
            "cache_hit_ratio": cache_hit_ratio,
            "cache_hit_ratio_eligible": cache_hit_ratio_eligible,
            "waf_blocked_requests": waf_blocked,
            "waf_challenged_requests": waf_challenged,
            "waf_allowed_requests": waf_allowed,
            "waf_logged_requests": waf_logged,
            "bot_traffic_pct": bot_traffic_pct,
            "rate_4xx": rate_4xx,
            "rate_5xx": rate_5xx,
            "p50_edge_ms": p50_edge_ms,
            "p95_edge_ms": p95_edge_ms,
            "p99_edge_ms": p99_edge_ms,
            "p95_origin_ms": p95_origin_ms,
            "total_mitigated_cf": total_mitigated_cf,
            "total_served_cf": total_served_cf,
            "total_served_origin": total_served_origin,
            "total_dns_queries": total_dns,
            "count_noerror": count_noerror,
            "count_nxdomain": count_nxdomain,
            "nxdomain_rate": nxdomain_rate,
            "min_tls_version": min_tls,
            "tls_1_3": tls13,
            "ssl_mode": ssl_mode,
            "automatic_https": automatic_https,
            "certificates": certificates,
        },
        "series": {
            "dates": dates,
            "requests": req_series,
            "bytes_mb": bytes_series,
            "cached_bytes_mb": cached_bytes_series,
            "cache_pct": cache_pct_series,
            "uniques": uniques_series,
            "visits": visits_series,
            "pageviews": pageviews_series,
            # New time-series for template charts
            "waf_actions_dates": waf_actions_dates,
            "waf_action_series": waf_action_series,
            "attack_types_dates": attack_types_dates,
            "attack_types_series": attack_types_series,
            "bot_dates": bot_dates,
            "bot_series": bot_series,
            "dns_codes_dates": dns_codes_dates,
            "dns_codes_series": dns_codes_series,
            "dns_types_dates": dns_types_dates,
            "dns_types_series": dns_types_series,
            "ttfb_dates": ttfb_dates,
            "ttfb_p50": ttfb_p50_series,
            "ttfb_p95": ttfb_p95_series,
            "ttfb_p99": ttfb_p99_series,
            "status_dates": status_dates,
            "status_class_series": status_class_series,
            "cache_dates": cache_dates,
            "cache_status_series": cache_status_series,
            "traffic_split_dates": traffic_split_dates,
            "traffic_split_series": traffic_split_series,
            "bm_dates": bm_dates,
            "bm_series": bm_series,
            "top_paths_dates": top_paths_dates,
            "top_paths_series": top_paths_series,
            "top_hosts_dates": top_hosts_dates,
            "top_hosts_series": top_hosts_series,
            "dns_total_dates": dns_total_dates,
            "dns_total_series": dns_total_series,
            "dns_top_names_dates": dns_top_names_dates,
            "dns_top_names_series": dns_top_names_series,
        },
        "breakdowns": {
            "top_countries": [
                {"country": item.get("dimensions", {}).get("clientCountryName", "Unknown"), "count": item.get("count", 0)}
                for item in adaptive_data.get("topCountries", [])
            ],
            "blocked_countries": [
                {"country": item.get("dimensions", {}).get("clientCountryName", "Unknown"), "count": item.get("count", 0)}
                for item in adaptive_data.get("blockedCountries", [])
            ],
            "top_hosts": [
                {"host": item.get("dimensions", {}).get("clientRequestHTTPHost", "Unknown"), "count": item.get("count", 0)}
                for item in adaptive_data.get("topHosts", [])
            ],
            "top_attacked_paths": [
                {"path": item.get("dimensions", {}).get("clientRequestPath", "Unknown"), "count": item.get("count", 0)}
                for item in (adaptive_data.get("topExploitPaths") or adaptive_data.get("topAttackedPaths", []))
            ],
            "top_attacking_ips": [
                {
                    "ip": item.get("dimensions", {}).get("clientIP", "Unknown"),
                    "country": item.get("dimensions", {}).get("clientCountryName", "Unknown"),
                    "count": item.get("count", 0),
                }
                for item in adaptive_data.get("topAttackingIPs", [])
            ],
            "top_bot_ips": [
                {
                    "ip": item.get("dimensions", {}).get("clientIP", "Unknown"),
                    "country": item.get("dimensions", {}).get("clientCountryName", "Unknown"),
                    "count": item.get("count", 0),
                }
                for item in (bm.get("topBotIPs") or adaptive_data.get("topAttackingIPs", []))
            ],
            "bot_sources": bot_sources,
            "top_attack_types": top_attack_types,
            "dns_by_type": [
                {"type": item.get("dimensions", {}).get("queryType", "Unknown"), "count": item.get("count", 0)}
                for item in dns_data.get("dnsByType", [])
            ],
            "dns_by_name": [
                {"name": item.get("dimensions", {}).get("queryName", "Unknown"), "count": item.get("count", 0)}
                for item in dns_data.get("dnsByName", [])
            ],
            "ssl_protocols": [
                {"protocol": item.get("dimensions", {}).get("clientSSLProtocol", "Unknown"), "count": item.get("count", 0)}
                for item in adaptive_data.get("sslProtocols", [])
            ],
        },
    }
