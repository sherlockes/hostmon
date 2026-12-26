"""SQLite database layer for HostMon (locations, networks, hosts, events, settings)."""

import ipaddress
import os
import re
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from app import config

_MAC_RE = re.compile(
    r"^([0-9a-fA-F]{1,2})([:-])([0-9a-fA-F]{1,2})\2([0-9a-fA-F]{1,2})\2([0-9a-fA-F]{1,2})\2([0-9a-fA-F]{1,2})\2([0-9a-fA-F]{1,2})$"
)


def normalize_mac(mac_str: str) -> str:
    """Normalize a MAC address to AA:BB:CC:DD:EE:FF, returning '' for invalid/broadcast/zero MACs."""
    raw = (mac_str or "").strip()
    if not raw:
        return ""
    m = _MAC_RE.match(raw)
    if not m:
        return ""
    octets = [m.group(i).zfill(2).upper() for i in (1, 3, 4, 5, 6, 7)]
    norm = ":".join(octets)
    if norm in ("00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF"):
        return ""
    return norm


def utc_now_iso() -> str:
    """Return current local-aware or ISO timestamp string without microseconds."""
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def get_db_path() -> str:
    """Return active SQLite database path."""
    return os.getenv("DB_PATH", config.DB_PATH)


@contextmanager
def get_conn():
    """Yield a configured SQLite connection with foreign keys enabled."""
    db_path = get_db_path()
    parent = os.path.dirname(os.path.abspath(db_path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    conn = sqlite3.connect(db_path, timeout=30.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA journal_mode = WAL;")
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db() -> None:
    """Initialize SQLite schema and seed default settings, locations, and networks."""
    with get_conn() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS networks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE,
                type TEXT NOT NULL DEFAULT 'local',
                cidr TEXT NOT NULL DEFAULT '',
                description TEXT NOT NULL DEFAULT '',
                color TEXT NOT NULL DEFAULT '#10b981',
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS locations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE,
                description TEXT NOT NULL DEFAULT '',
                icon TEXT NOT NULL DEFAULT '📍',
                color TEXT NOT NULL DEFAULT '#3b82f6',
                network_id INTEGER REFERENCES networks(id) ON DELETE SET NULL,
                sort_order INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS hosts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE,
                description TEXT NOT NULL DEFAULT '',
                mac TEXT NOT NULL DEFAULT '',
                location_id INTEGER REFERENCES locations(id) ON DELETE SET NULL,
                network_id INTEGER REFERENCES networks(id) ON DELETE SET NULL,
                ip_local TEXT NOT NULL DEFAULT '',
                ip_zerotier TEXT NOT NULL DEFAULT '',
                ip_tailscale TEXT NOT NULL DEFAULT '',
                ip_wireguard TEXT NOT NULL DEFAULT '',
                monitor_method TEXT NOT NULL DEFAULT 'ping',
                monitor_target TEXT NOT NULL DEFAULT 'auto',
                ssh_user TEXT NOT NULL DEFAULT '',
                ssh_port INTEGER NOT NULL DEFAULT 22,
                schedule TEXT NOT NULL DEFAULT 'libre',
                mute INTEGER NOT NULL DEFAULT 0,
                enabled INTEGER NOT NULL DEFAULT 1,
                status TEXT NOT NULL DEFAULT 'UNKNOWN',
                latency_ms REAL,
                last_online_at TEXT,
                last_checked_at TEXT,
                last_error TEXT NOT NULL DEFAULT '',
                last_jump_host TEXT NOT NULL DEFAULT '',
                jump_status TEXT NOT NULL DEFAULT 'none',
                jump_missing_deps TEXT NOT NULL DEFAULT '',
                detected_mac TEXT NOT NULL DEFAULT '',
                local_online INTEGER NOT NULL DEFAULT 0,
                zerotier_online INTEGER NOT NULL DEFAULT 0,
                tailscale_online INTEGER NOT NULL DEFAULT 0,
                wireguard_online INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS host_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
                old_status TEXT,
                new_status TEXT NOT NULL,
                message TEXT NOT NULL DEFAULT '',
                latency_ms REAL,
                created_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_hosts_location ON hosts(location_id);
            CREATE INDEX IF NOT EXISTS idx_hosts_network ON hosts(network_id);
            CREATE INDEX IF NOT EXISTS idx_host_events_host_id ON host_events(host_id, id DESC);

            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            """
        )

        # Lightweight schema migrations for existing SQLite DBs
        loc_cols = {r["name"] for r in conn.execute("PRAGMA table_info(locations)").fetchall()}
        if "network_id" not in loc_cols:
            conn.execute("ALTER TABLE locations ADD COLUMN network_id INTEGER REFERENCES networks(id) ON DELETE SET NULL")
        if "sort_order" not in loc_cols:
            conn.execute("ALTER TABLE locations ADD COLUMN sort_order INTEGER NOT NULL DEFAULT 0")
            # Conservar el orden alfabético que se veía hasta ahora.
            rows = conn.execute("SELECT id FROM locations ORDER BY name COLLATE NOCASE ASC").fetchall()
            for pos, row in enumerate(rows):
                conn.execute("UPDATE locations SET sort_order = ? WHERE id = ?", (pos, row["id"]))
        for legacy_col in ("jump_host", "jump_user", "jump_port"):
            if legacy_col in loc_cols:
                try:
                    conn.execute(f"ALTER TABLE locations DROP COLUMN {legacy_col}")
                except sqlite3.OperationalError:
                    pass

        net_cols = {r["name"] for r in conn.execute("PRAGMA table_info(networks)").fetchall()}
        for legacy_col in ("jump_host", "jump_user", "jump_port"):
            if legacy_col in net_cols:
                try:
                    conn.execute(f"ALTER TABLE networks DROP COLUMN {legacy_col}")
                except sqlite3.OperationalError:
                    pass

        host_cols = {r["name"] for r in conn.execute("PRAGMA table_info(hosts)").fetchall()}
        if "last_jump_host" not in host_cols:
            conn.execute("ALTER TABLE hosts ADD COLUMN last_jump_host TEXT NOT NULL DEFAULT ''")
        if "jump_status" not in host_cols:
            conn.execute("ALTER TABLE hosts ADD COLUMN jump_status TEXT NOT NULL DEFAULT 'none'")
        if "jump_missing_deps" not in host_cols:
            conn.execute("ALTER TABLE hosts ADD COLUMN jump_missing_deps TEXT NOT NULL DEFAULT ''")
        if "detected_mac" not in host_cols:
            conn.execute("ALTER TABLE hosts ADD COLUMN detected_mac TEXT NOT NULL DEFAULT ''")
        if "local_online" not in host_cols:
            conn.execute("ALTER TABLE hosts ADD COLUMN local_online INTEGER NOT NULL DEFAULT 0")
        if "zerotier_online" not in host_cols:
            conn.execute("ALTER TABLE hosts ADD COLUMN zerotier_online INTEGER NOT NULL DEFAULT 0")
        if "tailscale_online" not in host_cols:
            conn.execute("ALTER TABLE hosts ADD COLUMN tailscale_online INTEGER NOT NULL DEFAULT 0")
        if "ip_wireguard" not in host_cols:
            conn.execute("ALTER TABLE hosts ADD COLUMN ip_wireguard TEXT NOT NULL DEFAULT ''")
        if "wireguard_online" not in host_cols:
            conn.execute("ALTER TABLE hosts ADD COLUMN wireguard_online INTEGER NOT NULL DEFAULT 0")

        # Seed default locations & networks only when both tables are empty (fresh DB)
        loc_count = conn.execute("SELECT COUNT(*) FROM locations").fetchone()[0]
        net_count = conn.execute("SELECT COUNT(*) FROM networks").fetchone()[0]
        now = utc_now_iso()

        if loc_count == 0:
            default_locations = [
                ("Casa", "Red doméstica principal", "🏠", "#3b82f6", 0, now),
                ("Pueblo", "Ubicación remota secundaria", "🏡", "#8b5cf6", 1, now),
                ("Cloud / VPS", "Servidores en la nube", "☁️", "#06b6d4", 2, now),
            ]
            conn.executemany(
                "INSERT INTO locations (name, description, icon, color, sort_order, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                default_locations,
            )

        if net_count == 0:
            default_networks = [
                ("LAN Remota", "remote", "192.168.20.0/24", "Red local remota con Jump Host dinámico (ZT/TS)", "#10b981", now),
                ("ZeroTier", "zerotier", "192.168.50.0/24", "Red virtual ZeroTier", "#f59e0b", now),
                ("Tailscale", "tailscale", "100.64.0.0/10", "Red mesh Tailscale / Headscale", "#6366f1", now),
                ("WireGuard", "wireguard", "10.66.66.0/24", "Red VPN WireGuard", "#06b6d4", now),
                ("Pública", "public", "", "Hosts accesibles directamente por Internet", "#ec4899", now),
            ]
            conn.executemany(
                """
                INSERT INTO networks (name, type, cidr, description, color, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                default_networks,
            )

        default_settings = {
            "check_interval": str(config.CHECK_INTERVAL_SECONDS),
            "check_retries": str(config.CHECK_RETRIES),
            "check_retry_delay": str(config.CHECK_RETRY_DELAY_SECONDS),
            "notify_offline": "true" if config.NOTIFY_OFFLINE else "false",
            "notify_online": "true" if config.NOTIFY_ONLINE else "false",
            "notify_off_schedule": "true" if config.NOTIFY_OFF_SCHEDULE else "false",
            "notify_startup": "true" if config.NOTIFY_STARTUP else "false",
            "notify_api_error": "true" if config.NOTIFY_API_ERROR else "false",
            "last_update": "Nunca",
        }
        for k, v in default_settings.items():
            conn.execute(
                "INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)",
                (k, v),
            )


# ───────────────── SETTINGS ─────────────────

def get_all_settings() -> Dict[str, str]:
    with get_conn() as conn:
        rows = conn.execute("SELECT key, value FROM settings").fetchall()
        return {r["key"]: r["value"] for r in rows}


def get_setting(key: str, default: str = "") -> str:
    with get_conn() as conn:
        row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
        return row["value"] if row else default


def set_settings(values: Dict[str, Any]) -> Dict[str, str]:
    with get_conn() as conn:
        for k, v in values.items():
            if isinstance(v, bool):
                val_str = "true" if v else "false"
            else:
                val_str = str(v)
            conn.execute(
                "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (k, val_str),
            )
    return get_all_settings()


# ───────────────── LOCATIONS ─────────────────

LOCATION_SELECT = """
SELECT l.*,
       ln.name AS network_name,
       ln.type AS network_type,
       ln.cidr AS network_cidr,
       ln.color AS network_color
FROM locations l
LEFT JOIN networks ln ON ln.id = l.network_id
"""


def list_locations() -> List[Dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute(
            """
            SELECT l.*,
                   ln.name AS network_name,
                   ln.type AS network_type,
                   ln.cidr AS network_cidr,
                   ln.color AS network_color,
                   COUNT(h.id) AS host_count,
                   SUM(CASE WHEN h.status = 'ONLINE' THEN 1 ELSE 0 END) AS online_count,
                   SUM(CASE WHEN h.status IN ('OFFLINE', 'OFFLINE (Cortesía)') THEN 1 ELSE 0 END) AS offline_count
            FROM locations l
            LEFT JOIN networks ln ON ln.id = l.network_id
            LEFT JOIN hosts h ON h.location_id = l.id
            GROUP BY l.id
            ORDER BY l.sort_order ASC, l.name COLLATE NOCASE ASC
            """
        ).fetchall()
        return [dict(r) for r in rows]


def get_location(location_id: int) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        row = conn.execute(LOCATION_SELECT + " WHERE l.id = ?", (location_id,)).fetchone()
        return dict(row) if row else None


def create_location(data: Dict[str, Any]) -> Dict[str, Any]:
    now = utc_now_iso()
    with get_conn() as conn:
        next_order = conn.execute(
            "SELECT COALESCE(MAX(sort_order), -1) + 1 FROM locations"
        ).fetchone()[0]
        cur = conn.execute(
            """
            INSERT INTO locations (name, description, icon, color, network_id, sort_order, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                data["name"].strip(),
                data.get("description", "").strip(),
                (data.get("icon") or "📍").strip(),
                (data.get("color") or "#3b82f6").strip(),
                data.get("network_id") or None,
                next_order,
                now,
            ),
        )
        loc_id = cur.lastrowid
    return get_location(loc_id)


def update_location(location_id: int, data: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        existing = conn.execute("SELECT * FROM locations WHERE id = ?", (location_id,)).fetchone()
        if not existing:
            return None
        conn.execute(
            """
            UPDATE locations
            SET name = ?, description = ?, icon = ?, color = ?, network_id = ?
            WHERE id = ?
            """,
            (
                data.get("name", existing["name"]).strip(),
                data.get("description", existing["description"]).strip(),
                (data.get("icon") if data.get("icon") is not None else existing["icon"]).strip() or "📍",
                (data.get("color") if data.get("color") is not None else existing["color"]).strip() or "#3b82f6",
                data["network_id"] if "network_id" in data else existing["network_id"],
                location_id,
            ),
        )
    return get_location(location_id)


def delete_location(location_id: int) -> bool:
    with get_conn() as conn:
        cur = conn.execute("DELETE FROM locations WHERE id = ?", (location_id,))
        return cur.rowcount > 0


def reorder_locations(ids: List[int]) -> List[Dict[str, Any]]:
    """Guarda el orden personalizado de las ubicaciones (arrastrar y soltar)."""
    with get_conn() as conn:
        known = {r["id"] for r in conn.execute("SELECT id FROM locations").fetchall()}
        ordered = [i for i in dict.fromkeys(ids) if i in known]
        # Las no mencionadas conservan su orden relativo al final.
        rest = [r["id"] for r in conn.execute(
            "SELECT id FROM locations ORDER BY sort_order ASC, name COLLATE NOCASE ASC"
        ).fetchall() if r["id"] not in ordered]
        for pos, loc_id in enumerate(ordered + rest):
            conn.execute("UPDATE locations SET sort_order = ? WHERE id = ?", (pos, loc_id))
    return list_locations()


# ───────────────── NETWORKS ─────────────────

_OVERLAY_NET_FIELDS = {
    "zerotier": ("ip_zerotier", "zerotier_online"),
    "tailscale": ("ip_tailscale", "tailscale_online"),
    "wireguard": ("ip_wireguard", "wireguard_online"),
}


def _parse_cidr_safe(cidr: str):
    text = (cidr or "").strip()
    if not text:
        return None
    try:
        return ipaddress.ip_network(text, strict=False)
    except ValueError:
        return None


def _ip_in_cidr(ip_str: str, net_obj) -> bool:
    try:
        return ipaddress.ip_address((ip_str or "").strip()) in net_obj
    except ValueError:
        return False


def _is_public_target(target: str) -> bool:
    text = (target or "").strip()
    if not text:
        return False
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return True
    return not (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def list_networks() -> List[Dict[str, Any]]:
    with get_conn() as conn:
        net_rows = conn.execute(
            "SELECT * FROM networks ORDER BY name COLLATE NOCASE ASC"
        ).fetchall()
        host_rows = conn.execute(
            """
            SELECT h.id, h.status, h.ip_local, h.ip_zerotier, h.ip_tailscale, h.ip_wireguard,
                   h.local_online, h.zerotier_online, h.tailscale_online, h.wireguard_online,
                   COALESCE(ln.id, h.network_id) AS effective_network_id
            FROM hosts h
            LEFT JOIN locations l ON l.id = h.location_id
            LEFT JOIN networks ln ON ln.id = l.network_id
            """
        ).fetchall()

    networks = [dict(r) for r in net_rows]
    hosts = [dict(r) for r in host_rows]
    type_counts: Dict[str, int] = {}
    for net in networks:
        ntype = net.get("type") or "local"
        type_counts[ntype] = type_counts.get(ntype, 0) + 1

    for net in networks:
        nid = net["id"]
        ntype = net.get("type") or "local"
        net_obj = _parse_cidr_safe(net.get("cidr") or "")
        filter_by_cidr = type_counts.get(ntype, 0) > 1 and net_obj is not None

        host_count = 0
        online_count = 0
        offline_count = 0

        for h in hosts:
            is_direct = h["effective_network_id"] == nid
            if ntype in _OVERLAY_NET_FIELDS:
                ip_field, online_field = _OVERLAY_NET_FIELDS[ntype]
                ip_val = (h.get(ip_field) or "").strip()
                ip_matches = bool(ip_val) and (_ip_in_cidr(ip_val, net_obj) if filter_by_cidr else True)
                belongs = is_direct or ip_matches
                is_online = bool(h.get(online_field)) or (is_direct and not ip_val and h["status"] == "ONLINE")
            elif ntype == "public":
                ip_val = (h.get("ip_local") or "").strip()
                if net_obj is not None:
                    ip_matches = bool(ip_val) and h["effective_network_id"] is None and _ip_in_cidr(ip_val, net_obj)
                else:
                    ip_matches = bool(ip_val) and h["effective_network_id"] is None and _is_public_target(ip_val)
                belongs = is_direct or ip_matches
                is_online = bool(h.get("local_online")) or (is_direct and h["status"] == "ONLINE")
            else:
                belongs = is_direct
                is_online = h["status"] == "ONLINE"

            if not belongs:
                continue
            host_count += 1
            if is_online:
                online_count += 1
            elif h["status"] in ("OFFLINE", "OFFLINE (Cortesía)"):
                offline_count += 1

        net["host_count"] = host_count
        net["online_count"] = online_count
        net["offline_count"] = offline_count

    return networks


def get_network(network_id: int) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM networks WHERE id = ?", (network_id,)).fetchone()
        return dict(row) if row else None


def create_network(data: Dict[str, Any]) -> Dict[str, Any]:
    now = utc_now_iso()
    with get_conn() as conn:
        cur = conn.execute(
            """
            INSERT INTO networks (name, type, cidr, description, color, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                data["name"].strip(),
                (data.get("type") or "local").strip(),
                data.get("cidr", "").strip(),
                data.get("description", "").strip(),
                (data.get("color") or "#10b981").strip(),
                now,
            ),
        )
        row = conn.execute("SELECT * FROM networks WHERE id = ?", (cur.lastrowid,)).fetchone()
        return dict(row)


def update_network(network_id: int, data: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        existing = conn.execute("SELECT * FROM networks WHERE id = ?", (network_id,)).fetchone()
        if not existing:
            return None
        conn.execute(
            """
            UPDATE networks
            SET name = ?, type = ?, cidr = ?, description = ?, color = ?
            WHERE id = ?
            """,
            (
                data.get("name", existing["name"]).strip(),
                (data.get("type") if data.get("type") is not None else existing["type"]).strip(),
                (data.get("cidr") if data.get("cidr") is not None else existing["cidr"]).strip(),
                (data.get("description") if data.get("description") is not None else existing["description"]).strip(),
                (data.get("color") if data.get("color") is not None else existing["color"]).strip() or "#10b981",
                network_id,
            ),
        )
        row = conn.execute("SELECT * FROM networks WHERE id = ?", (network_id,)).fetchone()
        return dict(row)


def delete_network(network_id: int) -> bool:
    with get_conn() as conn:
        cur = conn.execute("DELETE FROM networks WHERE id = ?", (network_id,))
        return cur.rowcount > 0


# ───────────────── HOSTS ─────────────────

HOST_SELECT = """
SELECT h.id, h.name, h.description, h.mac, h.location_id,
       COALESCE(ln.id, n.id) AS network_id,
       h.ip_local, h.ip_zerotier, h.ip_tailscale, h.ip_wireguard,
       h.monitor_method, h.monitor_target, h.ssh_user, h.ssh_port,
       h.schedule, h.mute, h.enabled, h.status, h.latency_ms,
       h.last_online_at, h.last_checked_at, h.last_error, h.last_jump_host,
       h.jump_status, h.jump_missing_deps, h.detected_mac,
       h.local_online, h.zerotier_online, h.tailscale_online, h.wireguard_online,
       h.created_at, h.updated_at,
       l.name AS location_name,
       l.icon AS location_icon,
       l.color AS location_color,
       l.network_id AS location_network_id,
       ln.name AS location_network_name,
       ln.type AS location_network_type,
       ln.cidr AS location_network_cidr,
       COALESCE(ln.name, n.name) AS network_name,
       COALESCE(ln.type, n.type) AS network_type,
       COALESCE(ln.cidr, n.cidr) AS network_cidr,
       COALESCE(ln.color, n.color) AS network_color
FROM hosts h
LEFT JOIN locations l ON l.id = h.location_id
LEFT JOIN networks ln ON ln.id = l.network_id
LEFT JOIN networks n ON n.id = h.network_id
"""


def _resolve_host_network_id(conn: sqlite3.Connection, location_id: Optional[int], explicit_network_id: Optional[int]) -> Optional[int]:
    """Derive host network_id from its location when not explicitly supplied."""
    if explicit_network_id:
        return explicit_network_id
    if location_id:
        row_loc = conn.execute("SELECT network_id FROM locations WHERE id = ?", (location_id,)).fetchone()
        if row_loc:
            return row_loc["network_id"]
    return None


def _row_to_host(row: sqlite3.Row) -> Dict[str, Any]:
    d = dict(row)
    d["mute"] = bool(d["mute"])
    d["enabled"] = bool(d["enabled"])
    d["local_online"] = bool(d.get("local_online"))
    d["zerotier_online"] = bool(d.get("zerotier_online"))
    d["tailscale_online"] = bool(d.get("tailscale_online"))
    d["wireguard_online"] = bool(d.get("wireguard_online"))
    saved_norm = normalize_mac(d.get("mac") or "")
    det_norm = normalize_mac(d.get("detected_mac") or "")
    d["detected_mac"] = det_norm
    d["mac_mismatch"] = bool(saved_norm and det_norm and saved_norm != det_norm)
    raw_deps = (d.get("jump_missing_deps") or "").strip()
    d["jump_missing_deps"] = [x.strip() for x in raw_deps.split(",") if x.strip()]
    return d


def list_hosts() -> List[Dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute(HOST_SELECT + " ORDER BY h.name COLLATE NOCASE ASC").fetchall()
        return [_row_to_host(r) for r in rows]


def get_host(host_id: int) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        row = conn.execute(HOST_SELECT + " WHERE h.id = ?", (host_id,)).fetchone()
        return _row_to_host(row) if row else None


def create_host(data: Dict[str, Any]) -> Dict[str, Any]:
    now = utc_now_iso()
    location_id = data.get("location_id") or None
    with get_conn() as conn:
        network_id = _resolve_host_network_id(conn, location_id, data.get("network_id") or None)
        cur = conn.execute(
            """
            INSERT INTO hosts (
                name, description, mac, location_id, network_id,
                ip_local, ip_zerotier, ip_tailscale, ip_wireguard,
                monitor_method, monitor_target, ssh_user, ssh_port,
                schedule, mute, enabled, status, created_at, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                data["name"].strip(),
                data.get("description", "").strip(),
                data.get("mac", "").strip(),
                location_id,
                network_id,
                data.get("ip_local", "").strip(),
                data.get("ip_zerotier", "").strip(),
                data.get("ip_tailscale", "").strip(),
                data.get("ip_wireguard", "").strip(),
                (data.get("monitor_method") or "ping").strip().lower(),
                (data.get("monitor_target") or "auto").strip().lower(),
                data.get("ssh_user", "").strip(),
                int(data.get("ssh_port") or 22),
                (data.get("schedule") or "libre").strip(),
                1 if data.get("mute") else 0,
                1 if data.get("enabled", True) else 0,
                "PAUSED" if not data.get("enabled", True) else "UNKNOWN",
                now,
                now,
            ),
        )
        host_id = cur.lastrowid
    return get_host(host_id)


def update_host(host_id: int, data: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    existing = get_host(host_id)
    if not existing:
        return None
    now = utc_now_iso()
    enabled = bool(data.get("enabled", existing["enabled"]))
    status = existing["status"]
    if not enabled:
        status = "PAUSED"
    elif existing["status"] == "PAUSED":
        status = "UNKNOWN"

    location_id = data["location_id"] if "location_id" in data else existing["location_id"]
    ip_zt = (data.get("ip_zerotier") if data.get("ip_zerotier") is not None else existing["ip_zerotier"]).strip()
    ip_ts = (data.get("ip_tailscale") if data.get("ip_tailscale") is not None else existing["ip_tailscale"]).strip()
    ip_wg = (data.get("ip_wireguard") if data.get("ip_wireguard") is not None else existing.get("ip_wireguard", "")).strip()
    ssh_user = (data.get("ssh_user") if data.get("ssh_user") is not None else existing["ssh_user"]).strip()

    with get_conn() as conn:
        if "network_id" in data:
            network_id = _resolve_host_network_id(conn, location_id, data["network_id"] or None)
        elif "location_id" in data:
            network_id = _resolve_host_network_id(conn, location_id, None)
        else:
            network_id = existing["network_id"]

        ip_local = (data.get("ip_local") if data.get("ip_local") is not None else existing["ip_local"]).strip()

        jump_status = existing.get("jump_status") or "none"
        jump_missing_deps = ",".join(existing.get("jump_missing_deps") or [])
        if (
            not enabled
            or not ssh_user
            or (not ip_zt and not ip_ts)
            or location_id != existing["location_id"]
            or network_id != existing["network_id"]
        ):
            jump_status = "none"
            jump_missing_deps = ""

        local_online = 1 if (enabled and ip_local and ip_local == existing["ip_local"] and existing.get("local_online")) else 0
        zerotier_online = 1 if (enabled and ip_zt and ip_zt == existing["ip_zerotier"] and existing.get("zerotier_online")) else 0
        tailscale_online = 1 if (enabled and ip_ts and ip_ts == existing["ip_tailscale"] and existing.get("tailscale_online")) else 0
        wireguard_online = 1 if (enabled and ip_wg and ip_wg == existing.get("ip_wireguard", "") and existing.get("wireguard_online")) else 0
        detected_mac = existing.get("detected_mac") or ""
        if not enabled or ip_local != existing["ip_local"]:
            detected_mac = ""

        conn.execute(
            """
            UPDATE hosts
            SET name = ?, description = ?, mac = ?, location_id = ?, network_id = ?,
                ip_local = ?, ip_zerotier = ?, ip_tailscale = ?, ip_wireguard = ?,
                monitor_method = ?, monitor_target = ?, ssh_user = ?, ssh_port = ?,
                schedule = ?, mute = ?, enabled = ?, status = ?, jump_status = ?, jump_missing_deps = ?, detected_mac = ?,
                local_online = ?, zerotier_online = ?, tailscale_online = ?, wireguard_online = ?, updated_at = ?
            WHERE id = ?
            """,
            (
                data.get("name", existing["name"]).strip(),
                (data.get("description") if data.get("description") is not None else existing["description"]).strip(),
                (data.get("mac") if data.get("mac") is not None else existing["mac"]).strip(),
                location_id,
                network_id,
                ip_local,
                ip_zt,
                ip_ts,
                ip_wg,
                (data.get("monitor_method") or existing["monitor_method"]).strip().lower(),
                (data.get("monitor_target") or existing["monitor_target"]).strip().lower(),
                ssh_user,
                int(data.get("ssh_port") or existing["ssh_port"] or 22),
                (data.get("schedule") if data.get("schedule") is not None else existing["schedule"]).strip() or "libre",
                1 if data.get("mute", existing["mute"]) else 0,
                1 if enabled else 0,
                status,
                jump_status,
                jump_missing_deps,
                detected_mac,
                local_online,
                zerotier_online,
                tailscale_online,
                wireguard_online,
                now,
                host_id,
            ),
        )
    return get_host(host_id)


def delete_host(host_id: int) -> bool:
    with get_conn() as conn:
        cur = conn.execute("DELETE FROM hosts WHERE id = ?", (host_id,))
        return cur.rowcount > 0


def update_host_local_ip(host_id: int, old_ip: str, new_ip: str, detected_mac: str = "") -> Optional[Dict[str, Any]]:
    """Update a host's local IP after it was relocated by MAC address.

    The update only applies if the stored IP still matches ``old_ip``, so a
    manual edit made while the LAN scan was running is never overwritten.
    Returns the updated host, or None if the stored IP had already changed.
    """
    try:
        new_ip_norm = str(ipaddress.ip_address((new_ip or "").strip()))
    except ValueError:
        return None
    norm_mac = normalize_mac(detected_mac)
    with get_conn() as conn:
        cur = conn.execute(
            """
            UPDATE hosts
            SET ip_local = ?, detected_mac = ?, local_online = 1, updated_at = ?
            WHERE id = ? AND ip_local = ?
            """,
            (new_ip_norm, norm_mac, utc_now_iso(), host_id, (old_ip or "").strip()),
        )
        if cur.rowcount == 0:
            return None
    return get_host(host_id)


def set_host_jump_status(host_id: int, jump_status: str) -> None:
    with get_conn() as conn:
        conn.execute(
            "UPDATE hosts SET jump_status = ?, jump_missing_deps = '', detected_mac = '', local_online = 0, zerotier_online = 0, tailscale_online = 0, wireguard_online = 0 WHERE id = ?",
            (jump_status, host_id),
        )


def update_host_status(
    host_id: int,
    new_status: str,
    latency_ms: Optional[float],
    checked_at: str,
    is_online: bool,
    last_error: str = "",
    record_event_msg: Optional[str] = None,
    last_jump_host: str = "",
    jump_status: Optional[str] = None,
    jump_missing_deps: Optional[List[str]] = None,
    local_online: Optional[bool] = None,
    zerotier_online: Optional[bool] = None,
    tailscale_online: Optional[bool] = None,
    wireguard_online: Optional[bool] = None,
    detected_mac: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """Persist host check result and record status transition in host_events."""
    with get_conn() as conn:
        row = conn.execute(
            "SELECT status, last_online_at, mac, detected_mac, jump_status, jump_missing_deps, local_online, zerotier_online, tailscale_online, wireguard_online FROM hosts WHERE id = ?",
            (host_id,),
        ).fetchone()
        if not row:
            return None
        old_status = row["status"]
        last_online = checked_at if is_online else row["last_online_at"]
        effective_jump_status = jump_status if jump_status is not None else (row["jump_status"] or "none")
        effective_missing_deps = (
            ",".join(jump_missing_deps)
            if jump_missing_deps is not None
            else (row["jump_missing_deps"] or "")
        )
        eff_local = int(local_online) if local_online is not None else int(row["local_online"] or 0)
        eff_zt = int(zerotier_online) if zerotier_online is not None else int(row["zerotier_online"] or 0)
        eff_ts = int(tailscale_online) if tailscale_online is not None else int(row["tailscale_online"] or 0)
        eff_wg = int(wireguard_online) if wireguard_online is not None else int(row["wireguard_online"] or 0)
        eff_mac = row["mac"] or ""
        eff_detected_mac = row["detected_mac"] or ""
        if detected_mac is not None:
            norm_det = normalize_mac(detected_mac)
            eff_detected_mac = norm_det
            if norm_det and not eff_mac.strip():
                eff_mac = norm_det
        conn.execute(
            """
            UPDATE hosts
            SET status = ?, latency_ms = ?, last_online_at = ?, last_checked_at = ?, last_error = ?,
                last_jump_host = ?, jump_status = ?, jump_missing_deps = ?, mac = ?, detected_mac = ?, local_online = ?, zerotier_online = ?, tailscale_online = ?, wireguard_online = ?, updated_at = ?
            WHERE id = ?
            """,
            (
                new_status, latency_ms, last_online, checked_at, last_error,
                last_jump_host, effective_jump_status, effective_missing_deps, eff_mac, eff_detected_mac, eff_local, eff_zt, eff_ts, eff_wg, checked_at, host_id,
            ),
        )
        if old_status != new_status or record_event_msg is not None:
            conn.execute(
                """
                INSERT INTO host_events (host_id, old_status, new_status, message, latency_ms, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (host_id, old_status, new_status, record_event_msg or last_error or "", latency_ms, checked_at),
            )
            # Keep last 50 events per host
            conn.execute(
                """
                DELETE FROM host_events
                WHERE host_id = ? AND id NOT IN (
                    SELECT id FROM host_events WHERE host_id = ? ORDER BY id DESC LIMIT 50
                )
                """,
                (host_id, host_id),
            )
    return get_host(host_id)


def list_host_events(host_id: int, limit: int = 25) -> List[Dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM host_events WHERE host_id = ? ORDER BY id DESC LIMIT ?",
            (host_id, limit),
        ).fetchall()
        return [dict(r) for r in rows]
