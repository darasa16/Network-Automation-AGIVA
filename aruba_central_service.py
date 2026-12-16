import hashlib
import json
import os
import threading
import time
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

import requests
from dotenv import load_dotenv

from database import db_session
from logger_config import get_configured_logger
from models import ArubaCentralSnapshot, ArubaCentralToken

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
ENV_PATH = os.path.join(BASE_DIR, ".env")
load_dotenv(ENV_PATH, override=True)

logger = get_configured_logger("ArubaCentral")

DEFAULT_BASE_URL = "https://api-ap.central.arubanetworks.com"
TOKEN_REFRESH_BUFFER_SEC = 300
HTTP_TIMEOUT_SEC = 18

FAST_INTERVAL_SEC = 120
MEDIUM_INTERVAL_SEC = 600
SLOW_INTERVAL_SEC = 1800

_TOKEN_LOCK = threading.Lock()
_SYNC_LOCK = threading.Lock()


def _load_env_config() -> Dict[str, Any]:
    """Read Aruba Central configuration values from .env without caching stale state."""
    load_dotenv(ENV_PATH, override=True)
    base_url = (os.getenv("ARUBA_CENTRAL_BASE_URL") or DEFAULT_BASE_URL).strip().rstrip("/")
    client_id = (os.getenv("ARUBA_CENTRAL_CLIENT_ID") or "").strip()
    client_secret = (os.getenv("ARUBA_CENTRAL_CLIENT_SECRET") or "").strip()
    access_token = (os.getenv("ARUBA_CENTRAL_ACCESS_TOKEN") or "").strip()
    refresh_token = (os.getenv("ARUBA_CENTRAL_REFRESH_TOKEN") or "").strip()

    raw_exp = (os.getenv("ARUBA_CENTRAL_TOKEN_EXPIRES_AT") or "").strip()
    expires_at = 0.0
    if raw_exp:
        try:
            expires_at = float(raw_exp)
            if expires_at > 1e12:
                expires_at /= 1000.0
        except ValueError:
            expires_at = 0.0
    if expires_at <= 0.0 and access_token:
        expires_at = time.time() + 7200.0

    return {
        "base_url": base_url or DEFAULT_BASE_URL,
        "client_id": client_id,
        "client_secret": client_secret,
        "access_token": access_token,
        "refresh_token": refresh_token,
        "expires_at": expires_at,
    }


def _env_fingerprint(env_cfg: Dict[str, Any]) -> str:
    raw = "|".join([
        env_cfg.get("base_url", ""),
        env_cfg.get("client_id", ""),
        env_cfg.get("client_secret", ""),
        env_cfg.get("access_token", ""),
        env_cfg.get("refresh_token", ""),
    ])
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _get_or_seed_token_row(session) -> Optional[ArubaCentralToken]:
    """Return the persisted token row, seeding or re-seeding whenever .env credentials change."""
    env_cfg = _load_env_config()
    has_env_creds = bool(
        env_cfg["access_token"]
        or (env_cfg["client_id"] and env_cfg["client_secret"] and env_cfg["refresh_token"])
    )
    row = session.query(ArubaCentralToken).order_by(ArubaCentralToken.id.asc()).first()
    env_fp = _env_fingerprint(env_cfg)
    meta_snap = session.query(ArubaCentralSnapshot).filter_by(category="__env_seed_meta").first()
    prev_fp = meta_snap.payload_json if meta_snap else None

    if row is None:
        if not has_env_creds:
            return None
        row = ArubaCentralToken(
            base_url=env_cfg["base_url"],
            client_id=env_cfg["client_id"] or None,
            client_secret=env_cfg["client_secret"] or None,
            access_token=env_cfg["access_token"] or "",
            refresh_token=env_cfg["refresh_token"] or None,
            expires_at=env_cfg["expires_at"],
            updated_at=datetime.now(),
        )
        session.add(row)
        if meta_snap is None:
            session.add(ArubaCentralSnapshot(category="__env_seed_meta", payload_json=env_fp, fetched_at=datetime.now()))
        else:
            meta_snap.payload_json = env_fp
            meta_snap.fetched_at = datetime.now()
        session.commit()
        return row

    if has_env_creds and prev_fp != env_fp:
        # User updated Aruba credentials in .env; re-seed persisted token state cleanly.
        row.base_url = env_cfg["base_url"]
        if env_cfg["client_id"]:
            row.client_id = env_cfg["client_id"]
        if env_cfg["client_secret"]:
            row.client_secret = env_cfg["client_secret"]
        if env_cfg["access_token"]:
            row.access_token = env_cfg["access_token"]
            row.expires_at = env_cfg["expires_at"]
        if env_cfg["refresh_token"]:
            row.refresh_token = env_cfg["refresh_token"]
        row.updated_at = datetime.now()
        if meta_snap is None:
            session.add(ArubaCentralSnapshot(category="__env_seed_meta", payload_json=env_fp, fetched_at=datetime.now()))
        else:
            meta_snap.payload_json = env_fp
            meta_snap.fetched_at = datetime.now()
        session.commit()
    return row


def get_token_status() -> Dict[str, Any]:
    """Return safe, non-secret Aruba Central configuration & token status metadata."""
    session = db_session()
    try:
        row = _get_or_seed_token_row(session)
        if row is None:
            return {
                "configured": False,
                "base_url": _load_env_config()["base_url"],
                "auto_refresh_ready": False,
                "expires_in_sec": 0,
                "expires_at_str": "-",
                "updated_at": "-",
            }
        now = time.time()
        remaining = max(0, int((row.expires_at or 0) - now))
        exp_str = datetime.fromtimestamp(row.expires_at).strftime("%Y-%m-%d %H:%M:%S") if row.expires_at else "-"
        return {
            "configured": bool(row.access_token or (row.client_id and row.client_secret and row.refresh_token)),
            "base_url": row.base_url,
            "auto_refresh_ready": bool(row.client_id and row.client_secret and row.refresh_token),
            "expires_in_sec": remaining,
            "expires_at_str": exp_str,
            "updated_at": row.updated_at.strftime("%Y-%m-%d %H:%M:%S") if row.updated_at else "-",
        }
    except Exception as exc:
        logger.warning(f"Failed to read Aruba token status: {exc}")
        return {
            "configured": False,
            "base_url": DEFAULT_BASE_URL,
            "auto_refresh_ready": False,
            "expires_in_sec": 0,
            "expires_at_str": "-",
            "updated_at": "-",
        }
    finally:
        session.close()


def _request_oauth_refresh(base_url: str, client_id: str, client_secret: str, refresh_token: str) -> Dict[str, Any]:
    """Exchange a Classic Aruba Central refresh_token for a new token pair."""
    url = f"{base_url.rstrip('/')}/oauth2/token"
    payload = {
        "client_id": client_id,
        "client_secret": client_secret,
        "grant_type": "refresh_token",
        "refresh_token": refresh_token,
    }
    resp = requests.post(url, params=payload, timeout=HTTP_TIMEOUT_SEC)
    if resp.status_code == 400:
        resp = requests.post(url, data=payload, timeout=HTTP_TIMEOUT_SEC)
    if resp.status_code != 200:
        raise RuntimeError(f"Token refresh failed (HTTP {resp.status_code}): {resp.text[:220]}")
    data = resp.json()
    if not data.get("access_token"):
        raise RuntimeError("Token refresh response did not contain access_token.")
    return data


def refresh_access_token(force: bool = False) -> Tuple[str, str]:
    """Thread-safely refresh the Classic Aruba Central token and persist the rotated refresh_token."""
    with _TOKEN_LOCK:
        session = db_session()
        try:
            row = _get_or_seed_token_row(session)
            if row is None:
                raise RuntimeError("Aruba Central credentials are not configured in .env.")

            now = time.time()
            if not force and row.access_token and now < (row.expires_at or 0) - TOKEN_REFRESH_BUFFER_SEC:
                return row.base_url, row.access_token

            if not (row.client_id and row.client_secret and row.refresh_token):
                if row.access_token and now < (row.expires_at or 0):
                    return row.base_url, row.access_token
                raise RuntimeError(
                    "Aruba Central access_token expired and Client ID/Secret/Refresh Token are incomplete."
                )

            data = _request_oauth_refresh(
                row.base_url,
                row.client_id,
                row.client_secret,
                row.refresh_token,
            )
            expires_in = int(data.get("expires_in") or 7200)
            row.access_token = data["access_token"]
            if data.get("refresh_token"):
                row.refresh_token = data["refresh_token"]
            row.expires_at = time.time() + expires_in
            row.updated_at = datetime.now()
            session.commit()
            logger.info(f"Aruba Central access_token refreshed successfully (expires in {expires_in}s).")
            return row.base_url, row.access_token
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()


def get_valid_credentials() -> Tuple[str, str]:
    """Return (base_url, valid_access_token), refreshing automatically if near expiry."""
    return refresh_access_token(force=False)


def aruba_get(path: str, params: Optional[Dict[str, Any]] = None) -> Tuple[int, Any]:
    """Execute a GET request against Aruba Central with automatic single retry after 401 refresh."""
    base_url, token = get_valid_credentials()
    url = f"{base_url.rstrip('/')}/{path.lstrip('/')}"
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}

    resp = requests.get(url, headers=headers, params=params or None, timeout=HTTP_TIMEOUT_SEC)
    if resp.status_code == 401:
        logger.warning(f"Aruba Central returned 401 on {path}; attempting automatic token refresh.")
        base_url, token = refresh_access_token(force=True)
        headers["Authorization"] = f"Bearer {token}"
        resp = requests.get(url, headers=headers, params=params or None, timeout=HTTP_TIMEOUT_SEC)

    try:
        body = resp.json() if resp.text else {}
    except Exception:
        body = {"raw": resp.text[:300]}
    return resp.status_code, body


def _aruba_get_offset_list(
    path: str,
    list_key: str,
    base_params: Optional[Dict[str, Any]] = None,
    limit: int = 100,
    max_pages: int = 5,
) -> Tuple[int, Dict[str, Any]]:
    """Paginate offset/limit endpoints cleanly while keeping API call counts bounded."""
    items: List[Any] = []
    last_payload: Dict[str, Any] = {}
    offset = 0
    for _ in range(max_pages):
        params = dict(base_params or {})
        params["limit"] = limit
        params["offset"] = offset
        status, data = aruba_get(path, params=params)
        if status != 200:
            return status, data if isinstance(data, dict) else {"raw": str(data)}
        if not isinstance(data, dict):
            return status, {"items": data}
        last_payload = data
        batch = data.get(list_key) or []
        items.extend(batch)
        total = data.get("total")
        if len(batch) < limit or (isinstance(total, int) and len(items) >= total):
            break
        offset += limit

    merged = dict(last_payload)
    merged[list_key] = items
    merged["count"] = len(items)
    return 200, merged


def _aruba_get_clients_paginated(path: str, limit: int = 100, max_pages: int = 10) -> Tuple[int, Dict[str, Any]]:
    """Paginate Classic Central v1 wireless/wired client endpoints via last_client_mac."""
    all_clients: List[Dict[str, Any]] = []
    seen_macs = set()
    last_mac: Optional[str] = None

    for _ in range(max_pages):
        params: Dict[str, Any] = {"limit": limit}
        if last_mac:
            params["last_client_mac"] = last_mac
        status, data = aruba_get(path, params=params)
        if status != 200:
            return status, data if isinstance(data, dict) else {"raw": str(data)}
        batch = (data.get("clients") or []) if isinstance(data, dict) else []
        if not batch:
            break
        new_added = 0
        for item in batch:
            mac = (item.get("macaddr") or "").lower()
            if mac and mac in seen_macs:
                continue
            if mac:
                seen_macs.add(mac)
            all_clients.append(item)
            new_added += 1
        next_mac = data.get("last_client_mac") if isinstance(data, dict) else None
        if len(batch) < limit or not next_mac or next_mac == last_mac or new_added == 0:
            break
        last_mac = next_mac

    return 200, {"clients": all_clients, "count": len(all_clients)}


def _save_snapshot(category: str, payload: Any, status_code: int = 200, error_message: Optional[str] = None) -> None:
    """Upsert a snapshot record in PostgreSQL without losing previous valid data on transient error."""
    record_count = 0
    if isinstance(payload, list):
        record_count = len(payload)
    elif isinstance(payload, dict):
        for key in ("aps", "switches", "clients", "sites", "ports", "devices", "subscriptions", "notifications", "rogue_aps", "interfering_aps", "suspect_aps", "wids_aps_info_list"):
            if isinstance(payload.get(key), list):
                record_count = len(payload[key])
                break
        if record_count == 0 and isinstance(payload.get("count"), int):
            record_count = payload["count"]

    session = db_session()
    try:
        row = session.query(ArubaCentralSnapshot).filter_by(category=category).first()
        if row is None:
            row = ArubaCentralSnapshot(
                category=category,
                payload_json=json.dumps(payload, ensure_ascii=False),
                record_count=record_count,
                status_code=status_code,
                error_message=error_message,
                fetched_at=datetime.now(),
            )
            session.add(row)
        else:
            if status_code == 200 or not row.payload_json or row.payload_json == "{}":
                row.payload_json = json.dumps(payload, ensure_ascii=False)
                row.record_count = record_count
            row.status_code = status_code
            row.error_message = error_message
            row.fetched_at = datetime.now()
        session.commit()
    except Exception as exc:
        session.rollback()
        logger.error(f"Failed to save Aruba snapshot '{category}': {exc}")
    finally:
        session.close()


def _load_snapshots() -> Dict[str, Dict[str, Any]]:
    """Load all cached Aruba Central snapshots keyed by category."""
    session = db_session()
    try:
        rows = session.query(ArubaCentralSnapshot).all()
        out: Dict[str, Dict[str, Any]] = {}
        for r in rows:
            try:
                parsed = json.loads(r.payload_json) if r.payload_json else {}
            except Exception:
                parsed = {}
            out[r.category] = {
                "data": parsed,
                "record_count": r.record_count or 0,
                "status_code": r.status_code or 200,
                "error_message": r.error_message,
                "fetched_at": r.fetched_at,
                "fetched_at_str": r.fetched_at.strftime("%Y-%m-%d %H:%M:%S") if r.fetched_at else "-",
            }
        return out
    except Exception as exc:
        logger.warning(f"Failed to load Aruba snapshots: {exc}")
        return {}
    finally:
        session.close()


def _is_tier_due(snapshots: Dict[str, Dict[str, Any]], categories: List[str], interval_sec: int) -> bool:
    """Return True if any category in the tier is missing or older than interval_sec."""
    now = datetime.now()
    for cat in categories:
        snap = snapshots.get(cat)
        if not snap or not snap.get("fetched_at"):
            return True
        age = (now - snap["fetched_at"]).total_seconds()
        if age >= interval_sec:
            return True
    return False


def _extract_error(data: Any, status: int) -> Optional[str]:
    if status == 200:
        return None
    if isinstance(data, dict):
        return str(data.get("description") or data.get("detail") or data.get("message") or data.get("error") or f"HTTP {status}")[:220]
    return f"HTTP {status}"


def sync_aruba_central_data(force_all: bool = False) -> Dict[str, Any]:
    """
    Poll verified Classic Aruba Central REST API endpoints in tiered intervals
    and persist snapshots into PostgreSQL.
    """
    status_info = get_token_status()
    if not status_info["configured"]:
        return {"success": False, "skipped": True, "reason": "Aruba Central credentials not configured in .env"}

    if not _SYNC_LOCK.acquire(blocking=False):
        return {"success": False, "skipped": True, "reason": "Aruba Central sync already in progress"}

    try:
        snapshots = _load_snapshots()
        synced: List[str] = []
        errors: Dict[str, str] = {}

        def record(cat: str, st: int, data: Any):
            err = _extract_error(data, st)
            _save_snapshot(cat, data if st == 200 else {}, status_code=st, error_message=err)
            synced.append(cat)
            if err:
                errors[cat] = err

        # --- Fast Tier (every cycle: APs, Switches + Ports, Wireless/Wired Clients, Notifications) ---
        if force_all or _is_tier_due(snapshots, ["aps", "switches", "clients_wireless", "clients_wired"], FAST_INTERVAL_SEC):
            st_aps, d_aps = _aruba_get_offset_list(
                "/monitoring/v2/aps",
                "aps",
                base_params={"show_resource_details": "true"},
            )
            record("aps", st_aps, d_aps)

            st_sw, d_sw = _aruba_get_offset_list(
                "/monitoring/v1/switches",
                "switches",
                base_params={"show_resource_details": "true"},
            )
            record("switches", st_sw, d_sw)

            # Fetch switch ports per discovered switch
            switches_list = (d_sw.get("switches") or []) if st_sw == 200 and isinstance(d_sw, dict) else []
            if not switches_list and snapshots.get("switches", {}).get("data"):
                switches_list = snapshots["switches"]["data"].get("switches") or []
            ports_by_serial: Dict[str, Any] = {}
            ports_err = None
            ports_status = 200
            for sw in switches_list:
                serial = sw.get("serial")
                if not serial:
                    continue
                st_p, d_p = aruba_get(f"/monitoring/v1/switches/{serial}/ports", params={"limit": 100})
                if st_p == 200 and isinstance(d_p, dict):
                    ports_by_serial[serial] = {
                        "switch_name": sw.get("name") or serial,
                        "serial": serial,
                        "ports": d_p.get("ports") or [],
                        "count": d_p.get("count") or len(d_p.get("ports") or []),
                    }
                else:
                    ports_status = st_p
                    ports_err = _extract_error(d_p, st_p)
            if switches_list:
                _save_snapshot(
                    "switch_ports",
                    {"by_serial": ports_by_serial},
                    status_code=200 if ports_by_serial else ports_status,
                    error_message=ports_err if not ports_by_serial else None,
                )
                synced.append("switch_ports")

            st_cw, d_cw = _aruba_get_clients_paginated("/monitoring/v1/clients/wireless")
            record("clients_wireless", st_cw, d_cw)

            st_cd, d_cd = _aruba_get_clients_paginated("/monitoring/v1/clients/wired")
            record("clients_wired", st_cd, d_cd)

            st_notif, d_notif = aruba_get("/central/v1/notifications")
            record("notifications", st_notif, d_notif)

        # --- Medium Tier (>=10 min: BSSIDs, RAPIDS Rogue/Interfering/Suspect/WIDS, AppRF TopStats) ---
        if force_all or _is_tier_due(snapshots, ["bssids", "rapids", "apprf"], MEDIUM_INTERVAL_SEC):
            st_bs, d_bs = _aruba_get_offset_list("/monitoring/v2/bssids", "aps")
            record("bssids", st_bs, d_bs)

            rapids_bundle: Dict[str, Any] = {}
            rapids_errs: List[str] = []
            for key, path, list_key in (
                ("rogue_aps", "/rapids/v1/rogue_aps", "rogue_aps"),
                ("interfering_aps", "/rapids/v1/interfering_aps", "interfering_aps"),
                ("suspect_aps", "/rapids/v1/suspect_aps", "suspect_aps"),
            ):
                st_r, d_r = _aruba_get_offset_list(path, list_key, max_pages=3)
                if st_r == 200 and isinstance(d_r, dict):
                    rapids_bundle[key] = d_r.get(list_key) or []
                    rapids_bundle[f"{key}_total"] = d_r.get("total", len(rapids_bundle[key]))
                else:
                    rapids_bundle[key] = []
                    rapids_bundle[f"{key}_total"] = 0
                    err = _extract_error(d_r, st_r)
                    if err:
                        rapids_errs.append(f"{key}: {err}")

            st_wids, d_wids = aruba_get("/rapids/v1/wids/events")
            if st_wids == 200 and isinstance(d_wids, dict):
                wids_list = d_wids.get("wids_aps_info_list") or []
                rapids_bundle["wids_events"] = wids_list
                rapids_bundle["wids_events_total"] = d_wids.get("count", len(wids_list))
            else:
                rapids_bundle["wids_events"] = []
                rapids_bundle["wids_events_total"] = 0
                err = _extract_error(d_wids, st_wids)
                if err:
                    rapids_errs.append(f"wids_events: {err}")

            _save_snapshot(
                "rapids",
                rapids_bundle,
                status_code=200 if not rapids_errs else 207,
                error_message="; ".join(rapids_errs) if rapids_errs else None,
            )
            synced.append("rapids")

            st_app, d_app = aruba_get("/apprf/v1/topstats")
            record("apprf", st_app, d_app)

        # --- Slow Tier (>=30 min: Sites, Topology, Licensing Subscriptions, Firmware Versions) ---
        if force_all or _is_tier_due(snapshots, ["sites", "topology", "subscriptions", "firmware_versions"], SLOW_INTERVAL_SEC):
            st_sites, d_sites = _aruba_get_offset_list("/central/v2/sites", "sites")
            record("sites", st_sites, d_sites)

            sites_list = (d_sites.get("sites") or []) if st_sites == 200 and isinstance(d_sites, dict) else []
            if not sites_list and snapshots.get("sites", {}).get("data"):
                sites_list = snapshots["sites"]["data"].get("sites") or []

            topo_by_site: Dict[str, Any] = {}
            topo_err = None
            for site in sites_list:
                sid = site.get("site_id")
                if sid is None:
                    continue
                st_t, d_t = aruba_get(f"/topology_external_api/{sid}")
                if st_t == 200 and isinstance(d_t, dict):
                    topo_by_site[str(sid)] = {
                        "site_id": sid,
                        "site_name": site.get("site_name") or f"Site {sid}",
                        "devices": d_t.get("devices") or [],
                        "edges": d_t.get("edges") or [],
                        "expiring_devices": d_t.get("expiring_devices") or [],
                    }
                else:
                    topo_err = _extract_error(d_t, st_t)
            if sites_list:
                _save_snapshot(
                    "topology",
                    {"by_site": topo_by_site},
                    status_code=200 if topo_by_site else 500,
                    error_message=topo_err if not topo_by_site else None,
                )
                synced.append("topology")

            st_sub, d_sub = _aruba_get_offset_list("/platform/licensing/v1/subscriptions", "subscriptions")
            record("subscriptions", st_sub, d_sub)

            st_fw, d_fw = aruba_get("/firmware/v1/versions", params={"device_type": "IAP"})
            record("firmware_versions", st_fw, d_fw)

        return {"success": True, "synced": synced, "errors": errors}
    except Exception as exc:
        logger.error(f"Aruba Central sync failed: {exc}")
        return {"success": False, "error": str(exc)}
    finally:
        _SYNC_LOCK.release()


def format_uptime_seconds(seconds: Any) -> str:
    """Convert uptime seconds into a concise human-readable duration."""
    try:
        total = int(seconds or 0)
    except (TypeError, ValueError):
        return "-"
    if total <= 0:
        return "-"
    days, rem = divmod(total, 86400)
    hours, rem = divmod(rem, 3600)
    mins, _ = divmod(rem, 60)
    if days > 0:
        return f"{days}d {hours}h {mins}m"
    if hours > 0:
        return f"{hours}h {mins}m"
    return f"{mins}m"


def format_epoch_timestamp(ts_val: Any) -> str:
    """Format epoch seconds or milliseconds into 'YYYY-MM-DD HH:MM:SS'."""
    if ts_val in (None, "", 0):
        return "-"
    if isinstance(ts_val, str) and not ts_val.isdigit():
        return ts_val
    try:
        num = float(ts_val)
        if num > 1e12:
            num /= 1000.0
        return datetime.fromtimestamp(num).strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return str(ts_val)


def compute_mem_pct(mem_free: Any, mem_total: Any) -> float:
    """Compute memory usage percentage from mem_free and mem_total."""
    try:
        free_v = float(mem_free or 0)
        total_v = float(mem_total or 0)
        if total_v <= 0:
            return 0.0
        used_pct = ((total_v - free_v) / total_v) * 100.0
        return round(max(0.0, min(100.0, used_pct)), 1)
    except (TypeError, ValueError):
        return 0.0


def _safe_float(val: Any, default: float = 0.0) -> float:
    """Safely parse numeric strings (ignoring placeholders like '-', 'N/A', '')."""
    if val in (None, "", "-", "N/A", "na", "null"):
        return default
    try:
        return float(val)
    except (TypeError, ValueError):
        return default


def _safe_int(val: Any, default: int = 0) -> int:
    """Safely parse integer values (ignoring placeholders like '-', 'N/A', '')."""
    if val in (None, "", "-", "N/A", "na", "null"):
        return default
    try:
        return int(float(val))
    except (TypeError, ValueError):
        return default


def _mask_key(val: Any) -> str:
    s = str(val or "").strip()
    if len(s) <= 8:
        return s or "-"
    return f"{s[:4]}...{s[-4:]}"


def get_aruba_dashboard_payload() -> Dict[str, Any]:
    """Assemble the full big-picture Aruba Central payload from PostgreSQL snapshots."""
    token_status = get_token_status()
    snapshots = _load_snapshots()

    sites = (snapshots.get("sites", {}).get("data") or {}).get("sites") or []
    raw_aps = (snapshots.get("aps", {}).get("data") or {}).get("aps") or []
    raw_bssids = (snapshots.get("bssids", {}).get("data") or {}).get("aps") or []
    raw_switches = (snapshots.get("switches", {}).get("data") or {}).get("switches") or []
    ports_by_serial = (snapshots.get("switch_ports", {}).get("data") or {}).get("by_serial") or {}
    wireless_clients = (snapshots.get("clients_wireless", {}).get("data") or {}).get("clients") or []
    wired_clients = (snapshots.get("clients_wired", {}).get("data") or {}).get("clients") or []
    topo_by_site = (snapshots.get("topology", {}).get("data") or {}).get("by_site") or {}
    rapids_data = snapshots.get("rapids", {}).get("data") or {}
    raw_subs = (snapshots.get("subscriptions", {}).get("data") or {}).get("subscriptions") or []
    notifications = (snapshots.get("notifications", {}).get("data") or {}).get("notifications") or []
    apprf_raw = snapshots.get("apprf", {}).get("data") or {}
    fw_raw = snapshots.get("firmware_versions", {}).get("data")
    firmware_versions = fw_raw if isinstance(fw_raw, list) else []

    # Map BSSIDs and wireless client counts by AP serial
    bssid_map: Dict[str, List[Dict[str, Any]]] = {}
    ssid_bssid_counts: Dict[str, Dict[str, Any]] = {}
    for entry in raw_bssids:
        serial = entry.get("serial") or ""
        radio_bssids = entry.get("radio_bssids") or []
        bssid_map[serial] = radio_bssids
        for rb in radio_bssids:
            for b in rb.get("bssids") or []:
                essid = b.get("essid") or b.get("ssid") or ""
                if not essid:
                    continue
                bucket = ssid_bssid_counts.setdefault(essid, {"ssid": essid, "bssid_count": 0, "client_count": 0, "aps": set()})
                bucket["bssid_count"] += 1
                if entry.get("name"):
                    bucket["aps"].add(entry["name"])

    ap_client_counts: Dict[str, int] = {}
    for wc in wireless_clients:
        ap_name = wc.get("associated_device_name") or ""
        ap_serial = wc.get("associated_device") or ""
        if ap_name:
            ap_client_counts[ap_name] = ap_client_counts.get(ap_name, 0) + 1
        if ap_serial:
            ap_client_counts[ap_serial] = ap_client_counts.get(ap_serial, 0) + 1
        ssid = wc.get("network") or ""
        if ssid:
            bucket = ssid_bssid_counts.setdefault(ssid, {"ssid": ssid, "bssid_count": 0, "client_count": 0, "aps": set()})
            bucket["client_count"] += 1
            if ap_name:
                bucket["aps"].add(ap_name)

    aps_norm = []
    for ap in raw_aps:
        serial = ap.get("serial") or ""
        name = ap.get("name") or serial
        status_raw = str(ap.get("status") or "Down")
        is_up = status_raw.lower() == "up"
        radios = ap.get("radios") or []
        radio_summary = []
        for r in radios:
            radio_summary.append({
                "index": r.get("index"),
                "band": r.get("band") or "-",
                "channel": r.get("channel") or "-",
                "status": r.get("status") or "-",
                "tx_power": r.get("tx_power"),
                "utilization": r.get("utilization"),
                "macaddr": r.get("macaddr") or "-",
            })
        bssid_entries = bssid_map.get(serial, [])
        ssids_on_ap = sorted({
            (b.get("essid") or b.get("ssid"))
            for rb in bssid_entries
            for b in (rb.get("bssids") or [])
            if (b.get("essid") or b.get("ssid"))
        })
        client_cnt = ap_client_counts.get(serial) or ap_client_counts.get(name) or 0
        aps_norm.append({
            "name": name,
            "serial": serial,
            "macaddr": ap.get("macaddr") or "-",
            "ip_address": ap.get("ip_address") or "-",
            "public_ip_address": ap.get("public_ip_address") or "-",
            "model": ap.get("model") or "-",
            "firmware_version": ap.get("firmware_version") or "-",
            "site": ap.get("site") or "-",
            "group_name": ap.get("group_name") or ap.get("ap_group") or "-",
            "status": "UP" if is_up else "DOWN",
            "status_raw": status_raw,
            "sleep_status": bool(ap.get("sleep_status")),
            "cpu": round(_safe_float(ap.get("cpu_utilization")), 1),
            "mem": compute_mem_pct(ap.get("mem_free"), ap.get("mem_total")),
            "uptime_sec": ap.get("uptime") or 0,
            "uptime": format_uptime_seconds(ap.get("uptime")),
            "client_count": client_cnt,
            "swarm_master": bool(ap.get("swarm_master")),
            "swarm_name": ap.get("swarm_name") or "-",
            "deployment_mode": ap.get("ap_deployment_mode") or "-",
            "last_modified": format_epoch_timestamp(ap.get("last_modified")),
            "radios": radio_summary,
            "ssids": ssids_on_ap,
            "bssid_groups": bssid_entries,
            "notes": ap.get("notes") or "",
        })

    switches_norm = []
    all_ports: List[Dict[str, Any]] = []
    total_poe_watts = 0.0
    total_ports_up = 0
    total_ports_count = 0

    for sw in raw_switches:
        serial = sw.get("serial") or ""
        status_raw = str(sw.get("status") or "Down")
        is_up = status_raw.lower() == "up"
        poe_cons = _safe_float(sw.get("poe_consumption"))
        total_poe_watts += poe_cons
        port_bundle = ports_by_serial.get(serial, {})
        sw_ports = port_bundle.get("ports") or []
        up_cnt = sum(1 for p in sw_ports if str(p.get("status") or p.get("oper_state") or "").lower() == "up")
        total_ports_up += up_cnt
        total_ports_count += len(sw_ports)

        for p in sw_ports:
            p_status = str(p.get("status") or p.get("oper_state") or "Down")
            all_ports.append({
                "switch_serial": serial,
                "switch_name": sw.get("name") or serial,
                "port": p.get("port") or str(p.get("port_number") or "-"),
                "port_number": p.get("port_number"),
                "status": "UP" if p_status.lower() == "up" else "DOWN",
                "admin_state": p.get("admin_state") or "-",
                "oper_state": p.get("oper_state") or "-",
                "speed": p.get("speed") or "-",
                "duplex_mode": p.get("duplex_mode") or "-",
                "mode": p.get("mode") or "-",
                "vlan": p.get("vlan") if p.get("vlan") is not None else "-",
                "allowed_vlan": p.get("allowed_vlan") or [],
                "is_uplink": bool(p.get("is_uplink")),
                "has_poe": bool(p.get("has_poe")),
                "poe_state": p.get("poe_state") or "-",
                "power_consumption": round(_safe_float(p.get("power_consumption")), 2),
                "rx_usage": round(_safe_float(p.get("rx_usage")), 2),
                "tx_usage": round(_safe_float(p.get("tx_usage")), 2),
                "in_errors": _safe_int(p.get("in_errors")),
                "out_errors": _safe_int(p.get("out_errors")),
            })

        switches_norm.append({
            "name": sw.get("name") or serial,
            "serial": serial,
            "macaddr": sw.get("macaddr") or "-",
            "ip_address": sw.get("ip_address") or "-",
            "public_ip_address": sw.get("public_ip_address") or "-",
            "model": sw.get("model") or "-",
            "switch_type": sw.get("switch_type") or "-",
            "switch_role": sw.get("switch_role") or "-",
            "firmware_version": sw.get("firmware_version") or "-",
            "site": sw.get("site") or "-",
            "group_name": sw.get("group_name") or "-",
            "status": "UP" if is_up else "DOWN",
            "status_raw": status_raw,
            "cpu": round(_safe_float(sw.get("cpu_utilization")), 1),
            "mem": compute_mem_pct(sw.get("mem_free"), sw.get("mem_total")),
            "temperature": sw.get("temperature"),
            "fan_speed": sw.get("fan_speed") or "-",
            "poe_consumption": round(poe_cons, 1),
            "power_consumption": round(_safe_float(sw.get("power_consumption")), 1),
            "max_power": round(_safe_float(sw.get("max_power")), 1),
            "uplink_ports": sw.get("uplink_ports") or [],
            "uptime": format_uptime_seconds(sw.get("uptime")),
            "ports_total": len(sw_ports),
            "ports_up": up_cnt,
        })

    # Normalize clients (wireless + wired)
    clients_norm: List[Dict[str, Any]] = []
    for c in wireless_clients:
        clients_norm.append({
            "type": "Wireless",
            "hostname": c.get("hostname") or c.get("name") or c.get("macaddr") or "Station",
            "os_type": c.get("os_type") or c.get("client_type") or "-",
            "manufacturer": c.get("manufacturer") or "-",
            "ip_address": c.get("ip_address") or "-",
            "macaddr": c.get("macaddr") or "-",
            "network": c.get("network") or "-",
            "vlan": c.get("vlan") if c.get("vlan") is not None else "-",
            "connected_device": c.get("associated_device_name") or c.get("associated_device") or "-",
            "port_or_radio": f"{c.get('band') or '-'} (Ch {c.get('channel') or '-'})",
            "signal_db": c.get("signal_db"),
            "signal_strength": c.get("signal_strength") or "-",
            "snr": c.get("snr"),
            "health": c.get("health"),
            "speed": c.get("speed"),
            "maxspeed": c.get("maxspeed"),
            "auth_type": c.get("authentication_type") or "-",
            "encryption": c.get("encryption_method") or "-",
            "user_role": c.get("user_role") or "-",
            "last_connection_time": format_epoch_timestamp(c.get("last_connection_time")),
        })
    for c in wired_clients:
        clients_norm.append({
            "type": "Wired",
            "hostname": c.get("hostname") or c.get("name") or c.get("macaddr") or "Wired Device",
            "os_type": c.get("os_type") or c.get("client_type") or "-",
            "manufacturer": c.get("manufacturer") or "-",
            "ip_address": c.get("ip_address") or "-",
            "macaddr": c.get("macaddr") or "-",
            "network": c.get("network") or "Wired LAN",
            "vlan": c.get("vlan") if c.get("vlan") is not None else "-",
            "connected_device": c.get("associated_device_name") or c.get("associated_device") or "-",
            "port_or_radio": c.get("interface_port") or "-",
            "signal_db": None,
            "signal_strength": "-",
            "snr": None,
            "health": None,
            "speed": c.get("speed"),
            "maxspeed": None,
            "auth_type": c.get("authentication_type") or "-",
            "encryption": c.get("encryption_method") or "-",
            "user_role": c.get("user_role") or "-",
            "last_connection_time": format_epoch_timestamp(c.get("last_connection_time")),
        })

    ssids_summary = [
        {
            "ssid": v["ssid"],
            "bssid_count": v["bssid_count"],
            "client_count": v["client_count"],
            "ap_count": len(v["aps"]),
            "aps": sorted(v["aps"]),
        }
        for v in sorted(ssid_bssid_counts.values(), key=lambda x: (-x["client_count"], x["ssid"]))
    ]

    # Topology normalization
    topo_sites = list(topo_by_site.values())
    topo_devices_count = sum(len(t.get("devices") or []) for t in topo_sites)
    topo_edges_count = sum(len(t.get("edges") or []) for t in topo_sites)

    # RAPIDS normalization
    rogue_aps = rapids_data.get("rogue_aps") or []
    interfering_aps = rapids_data.get("interfering_aps") or []
    suspect_aps = rapids_data.get("suspect_aps") or []
    wids_events = rapids_data.get("wids_events") or []

    def _norm_rapids_list(rows, category):
        out = []
        for r in rows:
            out.append({
                "category": category,
                "id": r.get("id") or "-",
                "ssid": r.get("ssid") or "(Hidden SSID)",
                "name": r.get("name") or "-",
                "mac_vendor": r.get("mac_vendor") or "-",
                "classification": r.get("classification") or category,
                "classification_method": r.get("classification_method") or "-",
                "containment_status": r.get("containment_status") or "-",
                "encryption": r.get("encryption") or "-",
                "signal": r.get("signal"),
                "detected_by": r.get("last_det_device_name") or r.get("first_det_device_name") or "-",
                "first_seen": format_epoch_timestamp(r.get("first_seen")),
                "last_seen": format_epoch_timestamp(r.get("last_seen")),
                "acknowledged": bool(r.get("acknowledged")),
            })
        return out

    wids_norm = [
        {
            "attack_type": w.get("attack_type") or w.get("event_type") or "-",
            "description": w.get("description") or "-",
            "detected_ap": w.get("detected_ap") or "-",
            "macaddr": w.get("macaddr") or "-",
            "radio_band": w.get("radio_band") or "-",
            "level": w.get("level") or "-",
            "event_time": format_epoch_timestamp(w.get("event_time")),
        }
        for w in wids_events
    ]

    # Subscriptions normalization
    now_epoch = time.time()
    subs_norm = []
    expiring_soon_count = 0
    for s in raw_subs:
        end_raw = s.get("end_date")
        days_left = None
        try:
            end_num = float(end_raw)
            if end_num > 1e12:
                end_num /= 1000.0
            days_left = int((end_num - now_epoch) // 86400)
            if 0 <= days_left <= 60:
                expiring_soon_count += 1
        except (TypeError, ValueError):
            pass
        subs_norm.append({
            "app_name": s.get("acpapp_name") or "-",
            "license_type": s.get("license_type") or s.get("subscription_type") or "-",
            "sku": s.get("sku") or "-",
            "quantity": s.get("quantity") or 0,
            "available": s.get("available") or 0,
            "status": s.get("status") or ("ACTIVE" if s.get("active") else "INACTIVE"),
            "active": bool(s.get("active")),
            "start_date": format_epoch_timestamp(s.get("start_date")),
            "end_date": format_epoch_timestamp(end_raw),
            "days_left": days_left,
            "subscription_key_masked": _mask_key(s.get("subscription_key")),
        })

    # Sync metadata (exclude internal __env_seed_meta entry)
    fetched_times = [
        s["fetched_at_str"]
        for k, s in snapshots.items()
        if not k.startswith("__") and s.get("fetched_at_str") and s["fetched_at_str"] != "-"
    ]
    last_synced_at = max(fetched_times) if fetched_times else "-"
    sync_errors = {
        k: v["error_message"]
        for k, v in snapshots.items()
        if not k.startswith("__") and v.get("error_message")
    }

    aps_up = sum(1 for a in aps_norm if a["status"] == "UP")
    sw_up = sum(1 for s in switches_norm if s["status"] == "UP")

    return {
        "token_status": token_status,
        "last_synced_at": last_synced_at,
        "sync_errors": sync_errors,
        "summary": {
            "sites_count": len(sites),
            "aps_total": len(aps_norm),
            "aps_up": aps_up,
            "aps_down": len(aps_norm) - aps_up,
            "switches_total": len(switches_norm),
            "switches_up": sw_up,
            "switches_down": len(switches_norm) - sw_up,
            "ports_total": total_ports_count,
            "ports_up": total_ports_up,
            "poe_watts": round(total_poe_watts, 1),
            "clients_wireless": len(wireless_clients),
            "clients_wired": len(wired_clients),
            "clients_total": len(clients_norm),
            "ssids_count": len(ssids_summary),
            "rogue_total": rapids_data.get("rogue_aps_total", len(rogue_aps)),
            "interfering_total": rapids_data.get("interfering_aps_total", len(interfering_aps)),
            "suspect_total": rapids_data.get("suspect_aps_total", len(suspect_aps)),
            "wids_total": rapids_data.get("wids_events_total", len(wids_events)),
            "subscriptions_total": len(subs_norm),
            "subscriptions_active": sum(1 for s in subs_norm if s["active"]),
            "subscriptions_expiring_soon": expiring_soon_count,
            "topology_devices": topo_devices_count,
            "topology_edges": topo_edges_count,
            "notifications_count": len(notifications),
            "firmware_versions_count": len(firmware_versions),
        },
        "sites": sites,
        "aps": aps_norm,
        "switches": switches_norm,
        "switch_ports": all_ports,
        "clients": clients_norm,
        "ssids": ssids_summary,
        "topology": topo_sites,
        "rapids": {
            "rogue": _norm_rapids_list(rogue_aps, "Rogue"),
            "interfering": _norm_rapids_list(interfering_aps, "Interfering"),
            "suspect": _norm_rapids_list(suspect_aps, "Suspect"),
            "wids_events": wids_norm,
        },
        "subscriptions": subs_norm,
        "notifications": notifications,
        "apprf": apprf_raw,
        "firmware_versions": firmware_versions[:60],
    }
