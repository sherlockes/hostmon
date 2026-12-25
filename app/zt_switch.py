"""Centralised enable/disable switch for one ZeroTier network.

Disabling deauthorises every member of the configured network through the
ZeroTier Central API; enabling restores the exact previous state (which
members were authorised, their names and IP assignments) from a snapshot
kept in HostMon's settings table. The network itself is never deleted and
no other network is touched.
"""

import json
from typing import Any, Dict, List

import httpx

from app import config, database

API_BASE = "https://api.zerotier.com/api/v1"
SNAPSHOT_KEY = "zt_switch_snapshot"


class ZTSwitchError(Exception):
    pass


def switch_network() -> str:
    return (config.ZT_SWITCH_NETWORK or config.ZT_NETWORK or "").strip()


def _headers() -> Dict[str, str]:
    return {"Authorization": f"token {config.ZT_TOKEN}"}


def _require_configured() -> str:
    network = switch_network()
    if not config.ZT_TOKEN or not network:
        raise ZTSwitchError(
            "Interruptor ZeroTier no configurado: define ZT_TOKEN y ZT_SWITCH_NETWORK (o ZT_NETWORK)."
        )
    return network


def _fetch_members(network: str) -> List[Dict[str, Any]]:
    try:
        resp = httpx.get(
            f"{API_BASE}/network/{network}/member", headers=_headers(), timeout=15.0
        )
        resp.raise_for_status()
        raw = resp.json()
    except Exception as exc:
        raise ZTSwitchError(f"Error consultando la API de ZeroTier: {exc}")
    members = []
    for m in raw if isinstance(raw, list) else []:
        cfg = m.get("config") or {}
        node_id = cfg.get("id") or m.get("nodeId") or ""
        if not node_id:
            continue
        members.append(
            {
                "node_id": node_id,
                "name": m.get("name") or "",
                "authorized": bool(cfg.get("authorized", False)),
                "ip_assignments": list(cfg.get("ipAssignments") or []),
            }
        )
    return members


def _set_member(network: str, member: Dict[str, Any], authorized: bool) -> None:
    payload = {
        "config": {
            "authorized": authorized,
            "ipAssignments": member.get("ip_assignments") or [],
        },
        "name": member.get("name") or "",
    }
    try:
        resp = httpx.post(
            f"{API_BASE}/network/{network}/member/{member['node_id']}",
            headers=_headers(),
            json=payload,
            timeout=15.0,
        )
        resp.raise_for_status()
    except Exception as exc:
        raise ZTSwitchError(
            f"Error actualizando el miembro {member['node_id']} en ZeroTier: {exc}"
        )


def _load_snapshot() -> List[Dict[str, Any]]:
    raw = database.get_setting(SNAPSHOT_KEY, "")
    if not raw:
        return []
    try:
        data = json.loads(raw)
        return data if isinstance(data, list) else []
    except (ValueError, TypeError):
        return []


def _save_snapshot(members: List[Dict[str, Any]]) -> None:
    database.set_settings({SNAPSHOT_KEY: json.dumps(members)})


def _status_payload(network: str, members: List[Dict[str, Any]]) -> Dict[str, Any]:
    authorized = sum(1 for m in members if m["authorized"])
    return {
        "configured": True,
        "network_id": network,
        "total": len(members),
        "authorized": authorized,
        "enabled": authorized > 0,
        "has_snapshot": bool(_load_snapshot()),
    }


def get_status() -> Dict[str, Any]:
    network = switch_network()
    if not config.ZT_TOKEN or not network:
        return {
            "configured": False,
            "network_id": network,
            "total": 0,
            "authorized": 0,
            "enabled": False,
            "has_snapshot": bool(_load_snapshot()),
        }
    return _status_payload(network, _fetch_members(network))


def disable() -> Dict[str, Any]:
    network = _require_configured()
    members = _fetch_members(network)
    if any(m["authorized"] for m in members):
        # Snapshot first so enabling restores exactly this state.
        _save_snapshot(members)
    changed = 0
    for m in members:
        if m["authorized"]:
            _set_member(network, m, False)
            m["authorized"] = False
            changed += 1
    result = _status_payload(network, members)
    result["changed"] = changed
    return result


def enable() -> Dict[str, Any]:
    network = _require_configured()
    members = _fetch_members(network)
    snapshot = {m["node_id"]: m for m in _load_snapshot()}
    changed = 0
    for m in members:
        saved = snapshot.get(m["node_id"])
        # Restore the snapshot when there is one; without it, authorise all.
        target = bool(saved["authorized"]) if saved else True
        restore = dict(m)
        if saved:
            restore["name"] = saved.get("name") or m["name"]
            restore["ip_assignments"] = saved.get("ip_assignments") or m["ip_assignments"]
        if m["authorized"] != target or (
            saved and restore["ip_assignments"] != m["ip_assignments"]
        ):
            _set_member(network, restore, target)
            m["authorized"] = target
            m["ip_assignments"] = restore["ip_assignments"]
            changed += 1
    result = _status_payload(network, members)
    result["changed"] = changed
    return result
