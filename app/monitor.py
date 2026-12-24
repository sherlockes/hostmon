"""Monitoring engine, discovery, SSH config import, and Telegram notifications."""

import ipaddress
import json
import os
import re
import shlex
import subprocess
import threading
import time
import uuid
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional, Tuple

import httpx

from app import config, database

ON_DEMAND_VALUES = {"none", "-", "libre", "opcional", "ondemand"}

monitor_wake_event = threading.Event()
_cycle_lock = threading.Lock()
_is_checking = False
_api_error_flags = {"zerotier": False, "tailscale": False, "wireguard": False}
_host_check_jobs: Dict[str, "_HostCheckTracker"] = {}
_host_check_jobs_lock = threading.Lock()
_MAX_HOST_CHECK_JOBS = 40
# Last LAN MAC scan per remote CIDR: cidr -> (monotonic timestamp, neigh entries).
# Lets several offline hosts in the same LAN share one scan, and throttles
# repeated scans for hosts that are simply switched off.
_mac_scan_last: Dict[str, Tuple[float, List[Tuple[str, str, str]]]] = {}
_mac_scan_lock = threading.Lock()


def is_checking_now() -> bool:
    return _is_checking


def trigger_monitor_cycle() -> None:
    monitor_wake_event.set()


# ───────────────── SCHEDULE HELPERS ─────────────────

def is_within_schedule(horario_str: str, current_hour: int) -> bool:
    if not horario_str or not horario_str.strip():
        return True
    if horario_str.strip().lower() in ON_DEMAND_VALUES:
        return False
    try:
        start, end = map(int, horario_str.strip().split("-"))
        if start == end:
            return True
        if start < end:
            return start <= current_hour < end
        return current_hour >= start or current_hour < end
    except Exception:
        return True


def is_courtesy_period(horario_str: str, now: datetime) -> bool:
    if not horario_str or not horario_str.strip():
        return False
    if horario_str.strip().lower() in ON_DEMAND_VALUES:
        return False
    try:
        start, _ = map(int, horario_str.strip().split("-"))
        return now.hour == start and now.minute < 5
    except Exception:
        return False


# ───────────────── TELEGRAM ─────────────────

def send_telegram(msg: str) -> bool:
    token = config.TELEGRAM_BOT_TOKEN
    chat_id = config.TELEGRAM_CHAT_ID
    if not token or not chat_id:
        return False
    try:
        url = f"https://api.telegram.org/bot{token}/sendMessage"
        resp = httpx.post(url, data={"chat_id": chat_id, "text": msg}, timeout=6.0)
        return resp.status_code == 200
    except Exception as exc:
        print(f"[HOSTMON] Error enviando Telegram: {exc}", flush=True)
        return False


# ───────────────── TARGET RESOLUTION ─────────────────

def resolve_target_ip(host: Dict[str, Any]) -> Tuple[str, str]:
    """Return (target_ip, target_source) based on monitor_target and monitor_method."""
    target = (host.get("monitor_target") or "auto").lower()
    method = (host.get("monitor_method") or "ping").lower()

    ip_local = (host.get("ip_local") or "").strip()
    ip_zt = (host.get("ip_zerotier") or "").strip()
    ip_ts = (host.get("ip_tailscale") or "").strip()
    ip_wg = (host.get("ip_wireguard") or "").strip()

    if target == "local" and ip_local:
        return ip_local, "local"
    if target == "zerotier" and ip_zt:
        return ip_zt, "zerotier"
    if target == "tailscale" and ip_ts:
        return ip_ts, "tailscale"
    if target == "wireguard" and ip_wg:
        return ip_wg, "wireguard"

    if method == "zerotier":
        if ip_zt:
            return ip_zt, "zerotier"
        if ip_local:
            return ip_local, "local"
    elif method == "tailscale":
        if ip_ts:
            return ip_ts, "tailscale"
        if ip_local:
            return ip_local, "local"
    elif method == "wireguard":
        if ip_wg:
            return ip_wg, "wireguard"
        if ip_local:
            return ip_local, "local"
    else:
        if ip_local:
            return ip_local, "local"
        if ip_tailscale := ip_ts:
            return ip_tailscale, "tailscale"
        if ip_wg:
            return ip_wg, "wireguard"
        if ip_zt:
            return ip_zt, "zerotier"

    return "", "none"


# ───────────────── LOW-LEVEL PROBES ─────────────────

def _ssh_base_cmd(port: int = 22, connect_timeout: int = 5) -> List[str]:
    return [
        "ssh",
        "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null",
        "-o", "LogLevel=ERROR",
        "-o", "BatchMode=yes",
        "-o", f"ConnectTimeout={connect_timeout}",
        "-p", str(port or 22),
    ]


def verify_ssh_connection(host: str, user: str, port: int = 22, jump_host: str = "", jump_user: str = "", jump_port: int = 22) -> Tuple[bool, Optional[float], str]:
    if not host or not user:
        return False, None, "Falta host o usuario SSH"
    cmd = _ssh_base_cmd(port=port, connect_timeout=4)
    if jump_host and jump_user:
        cmd.extend(["-J", f"{jump_user}@{jump_host}:{jump_port or 22}"])
    cmd.extend([f"{user}@{host}", "true"])

    t0 = time.monotonic()
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=8)
        elapsed_ms = round((time.monotonic() - t0) * 1000.0, 1)
        if res.returncode == 0:
            return True, elapsed_ms, ""
        err = (res.stderr or "").strip() or f"SSH exit code {res.returncode}"
        return False, None, err
    except subprocess.TimeoutExpired:
        return False, None, "SSH timeout"
    except Exception as exc:
        return False, None, str(exc)


def _extract_ping_ms(output: Any) -> Optional[float]:
    if not isinstance(output, str):
        return None
    # fping -e: "192.168.1.1 is alive (1.23 ms)"
    m = re.search(r"\((\d+(?:\.\d+)?)\s*ms\)", output)
    if m:
        return round(float(m.group(1)), 1)
    # iputils ping: "time=1.23 ms"
    m = re.search(r"time[=<](\d+(?:\.\d+)?)\s*ms", output)
    if m:
        return round(float(m.group(1)), 1)
    return None


_MAC_MARKER = "__HOSTMON_MAC__"
_MAC_SEARCH_RE = re.compile(r"\b([0-9a-fA-F]{1,2}([:-])[0-9a-fA-F]{1,2}(?:\2[0-9a-fA-F]{1,2}){4})\b")


def _mac_lookup_snippet(ip: str, is_self: bool = False) -> str:
    """Return a remote shell snippet that outputs the MAC address for ip after __HOSTMON_MAC__."""
    try:
        ip_str = str(ipaddress.ip_address(ip))
    except ValueError:
        return "true"
    if is_self:
        ip_prefix = f"{ip_str}/"
        return (
            f"echo {_MAC_MARKER}; "
            f"iface=$(ip -4 -o addr show 2>/dev/null | awk -v p='{ip_prefix}' 'index($4,p)==1{{print $2; exit}}'); "
            '[ -n "$iface" ] && ip -o link show dev "$iface" 2>/dev/null; true'
        )
    return f"echo {_MAC_MARKER}; ip -4 neigh show {ip_str} 2>/dev/null || arp -n {ip_str} 2>/dev/null; true"


def _extract_mac_from_output(output: Any) -> str:
    """Extract and normalize a MAC address from remote ip neigh / arp / ip link output."""
    if not isinstance(output, str) or not output:
        return ""
    if _MAC_MARKER in output:
        section = output.split(_MAC_MARKER, 1)[1]
    else:
        lines = [
            line for line in output.splitlines()
            if any(tok in line.lower() for tok in ("lladdr", "ether", "link/ether", " at "))
        ]
        section = "\n".join(lines)

    for line in section.splitlines():
        low = line.lower()
        if any(bad in low for bad in ("incomplete", "failed", "(incomplete)")):
            continue
        for match in _MAC_SEARCH_RE.finditer(line):
            norm = database.normalize_mac(match.group(1))
            if norm:
                return norm
    return ""


def _probe_mac_via_jump(
    jump_host: str,
    jump_user: str,
    jump_port: int,
    target_ip: str,
    is_self: bool = False,
) -> str:
    """Query the jump host neighbor/link table via SSH to retrieve target_ip's MAC."""
    if not (jump_host and jump_user and target_ip):
        return ""
    cmd = _ssh_base_cmd(port=jump_port or 22, connect_timeout=4)
    cmd.extend([f"{jump_user}@{jump_host}", _mac_lookup_snippet(target_ip, is_self=is_self)])
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=6)
        if res.returncode == 0:
            return _extract_mac_from_output(res.stdout or "")
    except Exception:
        pass
    return ""


# ───────────────── LOCAL IP RECOVERY BY MAC ─────────────────
# When a host with a saved MAC stops answering at its local IP, it may simply
# have been given a different DHCP address. HostMon scans the host's remote
# LAN from a jump host inside that LAN, looks the MAC up in the jump host's
# ARP/neighbor table, verifies the candidate IP answers ping with that same
# MAC, and only then updates ip_local in the database.

_NEIGH_MARKER = "__HOSTMON_NEIGH__"
_NEIGH_STATE_RANK = {"PERMANENT": 0, "REACHABLE": 1, "DELAY": 2, "PROBE": 3, "STALE": 4, "NOARP": 5}
_MAX_MAC_SCAN_ADDRESSES = 512


def _parse_neigh_entries(output: Any) -> List[Tuple[str, str, str]]:
    """Parse `ip neigh` / `arp -an` output into [(ip, normalized_mac, state)]."""
    if not isinstance(output, str) or not output:
        return []
    if _NEIGH_MARKER in output:
        output = output.split(_NEIGH_MARKER, 1)[1]
    entries: List[Tuple[str, str, str]] = []
    seen = set()
    for line in output.splitlines():
        low = line.lower()
        if "incomplete" in low or "failed" in low:
            continue
        mac_match = _MAC_SEARCH_RE.search(line)
        if not mac_match:
            continue
        mac = database.normalize_mac(mac_match.group(1))
        if not mac:
            continue
        ip = ""
        for token in re.split(r"[\s()]+", line.strip()):
            try:
                addr = ipaddress.ip_address(token)
            except ValueError:
                continue
            if addr.version == 4:
                ip = str(addr)
                break
        if not ip or (ip, mac) in seen:
            continue
        seen.add((ip, mac))
        state = ""
        for known_state in _NEIGH_STATE_RANK:
            if known_state.lower() in low.split():
                state = known_state
                break
        entries.append((ip, mac, state))
    return entries


def _mac_scan_network(host: Dict[str, Any], remote_net: Dict[str, Any]) -> Optional[Any]:
    """Return the IPv4 network to scan for host's MAC, or None if not scannable.

    Uses the remote network CIDR when it is a reasonable size; for larger
    networks (or a missing CIDR) it scans the /24 containing the current
    local IP, which is where a DHCP reassignment would land.
    """
    ip_local = (host.get("ip_local") or "").strip()
    ip_obj = None
    if ip_local:
        try:
            ip_obj = ipaddress.ip_address(ip_local)
        except ValueError:
            return None
        if ip_obj.version != 4:
            return None

    cidr = (remote_net.get("cidr") or "").strip()
    net_obj = None
    if cidr:
        try:
            net_obj = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            net_obj = None
    if net_obj is not None:
        if net_obj.version != 4:
            return None
        if ip_obj is not None and ip_obj not in net_obj:
            # The saved local IP is not part of this LAN (e.g. a public IP):
            # relocating it from a LAN scan would be wrong.
            return None
        if net_obj.num_addresses <= _MAX_MAC_SCAN_ADDRESSES:
            return net_obj
        if ip_obj is None:
            return None
    if ip_obj is None:
        return None
    return ipaddress.ip_network(f"{ip_obj}/24", strict=False)


def _build_mac_scan_remote_cmd(cidr: str) -> str:
    """Build a shell command that sweeps cidr from the jump host and dumps its neighbor table."""
    py_script = (
        "import concurrent.futures, ipaddress, subprocess, sys\n"
        "net = ipaddress.ip_network(sys.argv[1], strict=False)\n"
        "hosts = [str(ip) for ip in net.hosts()][:512]\n"
        "def ping(ip):\n"
        "    try:\n"
        "        subprocess.run(['ping', '-c', '1', '-W', '1', ip], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3)\n"
        "    except Exception:\n"
        "        pass\n"
        "with concurrent.futures.ThreadPoolExecutor(max_workers=64) as ex:\n"
        "    list(ex.map(ping, hosts))\n"
        "for cmd in (['ip', '-4', 'neigh', 'show'], ['arp', '-an']):\n"
        "    try:\n"
        "        r = subprocess.run(cmd, capture_output=True, text=True, timeout=5)\n"
        "    except Exception:\n"
        "        continue\n"
        "    if r.stdout.strip():\n"
        "        print(r.stdout)\n"
        "        break\n"
        "# Also report the jump host's own addresses: they never appear in its\n"
        "# neighbor table, but the host being searched may be the jump itself.\n"
        "try:\n"
        "    links = {}\n"
        "    r = subprocess.run(['ip', '-o', 'link', 'show'], capture_output=True, text=True, timeout=5)\n"
        "    for line in r.stdout.splitlines():\n"
        "        parts = line.split()\n"
        "        if len(parts) > 2 and 'link/ether' in parts:\n"
        "            links[parts[1].rstrip(':').split('@')[0]] = parts[parts.index('link/ether') + 1]\n"
        "    r = subprocess.run(['ip', '-4', '-o', 'addr', 'show', 'scope', 'global'], capture_output=True, text=True, timeout=5)\n"
        "    for line in r.stdout.splitlines():\n"
        "        parts = line.split()\n"
        "        if len(parts) > 3 and parts[1] in links:\n"
        "            print(parts[3].split('/')[0] + ' dev ' + parts[1] + ' lladdr ' + links[parts[1]] + ' PERMANENT')\n"
        "except Exception:\n"
        "    pass\n"
    )
    neigh_dump = "ip -4 neigh show 2>/dev/null || arp -an 2>/dev/null"
    return (
        f"echo {_NEIGH_MARKER}; "
        f"if command -v python3 >/dev/null 2>&1; then "
        f"python3 -c {shlex.quote(py_script)} {shlex.quote(cidr)}; "
        f"elif command -v fping >/dev/null 2>&1; then "
        f"fping -a -g {shlex.quote(cidr)} >/dev/null 2>&1; {neigh_dump}; "
        f"elif command -v nmap >/dev/null 2>&1; then "
        f"nmap -sn -n {shlex.quote(cidr)} >/dev/null 2>&1; {neigh_dump}; "
        f"else {neigh_dump}; fi; true"
    )


def _scan_lan_neigh_entries(
    cand: Dict[str, Any],
    cidr: str,
    jump_cache: Dict[Any, Any],
    force: bool = False,
) -> Optional[List[Tuple[str, str, str]]]:
    """Scan cidr via jump candidate cand and return neighbor entries, or None on failure.

    Results are shared through jump_cache within a check cycle and reused
    across cycles for MAC_IP_SCAN_INTERVAL_SECONDS, unless force is set
    (manual single-host check).
    """
    cache_key = ("mac_scan", cidr, cand["ip"], cand["user"], cand["port"])
    if cache_key in jump_cache:
        return jump_cache[cache_key]

    interval = max(0, int(getattr(config, "MAC_IP_SCAN_INTERVAL_SECONDS", 900) or 0))
    if not force and interval > 0:
        with _mac_scan_lock:
            last = _mac_scan_last.get(cidr)
        if last and (time.monotonic() - last[0]) < interval:
            jump_cache[cache_key] = last[1]
            return last[1]

    cmd = _ssh_base_cmd(port=cand["port"], connect_timeout=5)
    cmd.extend([f"{cand['user']}@{cand['ip']}", _build_mac_scan_remote_cmd(cidr)])
    entries: Optional[List[Tuple[str, str, str]]] = None
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=40)
        if res.returncode == 0 and _NEIGH_MARKER in (res.stdout or ""):
            entries = _parse_neigh_entries(res.stdout)
    except Exception:
        entries = None

    if entries is not None:
        with _mac_scan_lock:
            _mac_scan_last[cidr] = (time.monotonic(), entries)
    jump_cache[cache_key] = entries
    return entries


_REMOTE_PING_JUMP_ERROR_MARKERS = (
    "operation not permitted",
    "permission denied",
    "socket:",
    "icmp open socket",
    "must be root",
    "cannot create socket",
    "command not found",
    "no such file or directory",
    "cannot execute",
    "exec format error",
    "connection refused",
    "connection timed out",
    "operation timed out",
    "connection closed",
    "broken pipe",
    "no route to host",
    "could not resolve hostname",
    "host key verification failed",
    "kex_exchange_identification",
    "banner exchange",
    "network is unreachable",
)

_HOST_LEVEL_PING_ERROR_MARKERS = (
    "operation not permitted",
    "permission denied",
    "socket:",
    "icmp open socket",
    "must be root",
    "cannot create socket",
    "command not found",
    "no such file or directory",
    "cannot execute",
    "exec format error",
)

_SSH_JUMP_ERROR_MARKERS = (
    "administratively prohibited",
    "stdio forwarding failed",
    "channel 0: open failed",
    "kex_exchange_identification",
    "ssh_exchange_identification",
    "banner exchange",
    "host key verification failed",
)


def _is_remote_ping_jump_error(returncode: int, stdout: str, stderr: str) -> bool:
    """Return True when a remote SSH ping failure originates from the jump host rather than the target."""
    if returncode in (126, 127, 255):
        return True
    combined = f"{stderr or ''}\n{stdout or ''}".lower()
    if any(marker in combined for marker in _REMOTE_PING_JUMP_ERROR_MARKERS):
        return True
    stderr_low = (stderr or "").strip().lower()
    if stderr_low:
        if "ping:" in stderr_low and any(tok in stderr_low for tok in ("not found", "usage:", "invalid")):
            return True
        has_ping_stats = any(tok in combined for tok in ("transmitted", "received", "packet loss", "alive"))
        if not has_ping_stats:
            return True
    return False


def _is_host_level_ping_error(returncode: int, stdout: str, stderr: str) -> bool:
    """Return True when a remote ping error applies to the jump host OS/binary rather than an SSH transport failure."""
    if returncode == 255:
        return False
    if returncode in (126, 127):
        return True
    combined = f"{stderr or ''}\n{stdout or ''}".lower()
    return any(marker in combined for marker in _HOST_LEVEL_PING_ERROR_MARKERS)


def _is_ssh_jump_error(err: str, target_ip: str, jump_host: str) -> bool:
    """Return True when an SSH -J failure indicates a problem with the jump host rather than the target."""
    if not err or not jump_host:
        return False
    err_low = err.lower()
    if any(marker in err_low for marker in _SSH_JUMP_ERROR_MARKERS):
        return True
    if jump_host != target_ip and jump_host.lower() in err_low and target_ip.lower() not in err_low:
        return True
    return False


def _check_ping_with_jump_and_mac(
    ip: str,
    retries: int = 3,
    delay: int = 2,
    jump_host: str = "",
    jump_user: str = "",
    jump_port: int = 22,
    collect_mac: bool = False,
    is_self: bool = False,
) -> Tuple[bool, Optional[float], str, str, str]:
    """Run ping directly or via SSH jump host; returns (ok, latency_ms, err, jump_failure_scope, mac)."""
    if not ip:
        return False, None, "Sin IP configurada", "", ""

    last_err = ""
    for attempt in range(max(1, retries)):
        if jump_host and jump_user:
            cmd = _ssh_base_cmd(port=jump_port or 22, connect_timeout=5)
            remote_cmd = f"ping -c 1 -W 1 {ip}"
            if collect_mac:
                remote_cmd = f"{remote_cmd} && {{ {_mac_lookup_snippet(ip, is_self=is_self)}; }}"
            cmd.extend([f"{jump_user}@{jump_host}", remote_cmd])
            try:
                res = subprocess.run(cmd, capture_output=True, text=True, timeout=8)
                if res.returncode == 0:
                    mac = _extract_mac_from_output(res.stdout or "") if collect_mac else ""
                    return True, _extract_ping_ms(res.stdout), "", "", mac
                err = (res.stderr or res.stdout or "").strip() or f"Ping remoto fallido ({res.returncode})"
                if _is_remote_ping_jump_error(res.returncode, res.stdout or "", res.stderr or ""):
                    scope = "host" if _is_host_level_ping_error(res.returncode, res.stdout or "", res.stderr or "") else "endpoint"
                    return False, None, err, scope, ""
                last_err = err
            except Exception as exc:
                return False, None, str(exc), "endpoint", ""
        else:
            # Try fping first, fallback to ping if fping is unavailable or lacks privileges
            try:
                res = subprocess.run(["fping", "-c", "1", "-t", "800", "-e", ip], capture_output=True, text=True, timeout=4)
                if res.returncode == 0:
                    return True, _extract_ping_ms(res.stdout + " " + res.stderr), "", "", ""
                stderr_low = (res.stderr or "").lower()
                if "operation not permitted" in stderr_low or "socket" in stderr_low:
                    res2 = subprocess.run(["ping", "-c", "1", "-W", "1", ip], capture_output=True, text=True, timeout=4)
                    if res2.returncode == 0:
                        return True, _extract_ping_ms(res2.stdout), "", "", ""
                    last_err = (res2.stderr or res2.stdout or "").strip() or "Sin respuesta ping"
                else:
                    last_err = (res.stderr or res.stdout or "").strip() or "Sin respuesta fping"
            except FileNotFoundError:
                try:
                    res2 = subprocess.run(["ping", "-c", "1", "-W", "1", ip], capture_output=True, text=True, timeout=4)
                    if res2.returncode == 0:
                        return True, _extract_ping_ms(res2.stdout), "", "", ""
                    last_err = (res2.stderr or res2.stdout or "").strip() or "Sin respuesta ping"
                except Exception as exc2:
                    last_err = str(exc2)
            except Exception as exc:
                last_err = str(exc)

        if attempt < retries - 1 and delay > 0:
            time.sleep(delay)

    return False, None, last_err or "Host inalcanzable", "", ""


def _check_ping_with_jump_status(
    ip: str,
    retries: int = 3,
    delay: int = 2,
    jump_host: str = "",
    jump_user: str = "",
    jump_port: int = 22,
) -> Tuple[bool, Optional[float], str, str]:
    """Run ping directly or via SSH jump host; returns (ok, latency_ms, err, jump_failure_scope)."""
    ok, latency_ms, last_err, scope, _ = _check_ping_with_jump_and_mac(
        ip,
        retries=retries,
        delay=delay,
        jump_host=jump_host,
        jump_user=jump_user,
        jump_port=jump_port,
    )
    return ok, latency_ms, last_err, scope


def check_ping(
    ip: str,
    retries: int = 3,
    delay: int = 2,
    jump_host: str = "",
    jump_user: str = "",
    jump_port: int = 22,
) -> Tuple[bool, Optional[float], str]:
    ok, latency_ms, last_err, _ = _check_ping_with_jump_status(
        ip,
        retries=retries,
        delay=delay,
        jump_host=jump_host,
        jump_user=jump_user,
        jump_port=jump_port,
    )
    return ok, latency_ms, last_err


def check_ssh_host(
    ip: str,
    ssh_user: str,
    ssh_port: int = 22,
    retries: int = 2,
    delay: int = 1,
    jump_host: str = "",
    jump_user: str = "",
    jump_port: int = 22,
) -> Tuple[bool, Optional[float], str]:
    if not ip:
        return False, None, "Sin IP configurada"
    user = ssh_user or jump_user or config.DEFAULT_SSH_USER
    if not user:
        return False, None, "Sin usuario SSH configurado"

    last_err = ""
    for attempt in range(max(1, retries)):
        ok, latency, err = verify_ssh_connection(
            ip, user, port=ssh_port or 22,
            jump_host=jump_host, jump_user=jump_user, jump_port=jump_port or 22,
        )
        if ok:
            return True, latency, ""
        last_err = err
        if attempt < retries - 1 and delay > 0:
            time.sleep(delay)
    return False, None, last_err or "SSH no disponible"


# ───────────────── ZEROTIER & TAILSCALE/HEADSCALE ─────────────────

def fetch_zerotier_nodes() -> Dict[str, Any]:
    token = config.ZT_TOKEN
    network = config.ZT_NETWORK
    if not token or not network:
        return {"configured": False, "nodes": [], "by_ip": {}, "by_name": {}, "error": ""}

    url = f"https://api.zerotier.com/api/v1/network/{network}/member"
    try:
        resp = httpx.get(url, headers={"Authorization": f"token {token}"}, timeout=10.0)
        resp.raise_for_status()
        raw = resp.json()
        now_ms = time.time() * 1000.0
        nodes: List[Dict[str, Any]] = []
        by_ip: Dict[str, Dict[str, Any]] = {}
        by_name: Dict[str, Dict[str, Any]] = {}

        for m in raw:
            cfg = m.get("config") or {}
            if not cfg.get("authorized", False):
                continue
            last_ts = m.get("lastOnline") or m.get("lastSeen") or 0
            ips = cfg.get("ipAssignments") or []
            ip = ips[0] if ips else ""
            name = (m.get("name") or m.get("nodeId") or "Desconocido").strip()
            is_online = bool(last_ts and (now_ms - last_ts) < 300_000)

            info = {
                "name": name,
                "ip": ip,
                "ips": ips,
                "is_online": is_online,
                "last_online_ms": last_ts,
                "node_id": m.get("nodeId", ""),
                "description": m.get("description") or f"ZT Node ({m.get('nodeId', '')})",
                "source": "zerotier",
            }
            nodes.append(info)
            for addr in ips:
                existing = by_ip.get(addr)
                if not existing or last_ts >= existing["last_online_ms"]:
                    by_ip[addr] = info
            key_name = name.lower()
            existing_n = by_name.get(key_name)
            if not existing_n or last_ts >= existing_n["last_online_ms"]:
                by_name[key_name] = info

        return {"configured": True, "nodes": nodes, "by_ip": by_ip, "by_name": by_name, "error": ""}
    except Exception as exc:
        return {"configured": True, "nodes": [], "by_ip": {}, "by_name": {}, "error": str(exc)}


def _fetch_headscale_nodes() -> Tuple[bool, List[Dict[str, Any]], str]:
    url = config.HEADSCALE_URL
    api_key = config.HEADSCALE_API_KEY
    if not url or not api_key:
        return False, [], ""
    try:
        resp = httpx.get(
            f"{url}/api/v1/node",
            headers={"Authorization": f"Bearer {api_key}"},
            timeout=8.0,
        )
        resp.raise_for_status()
        payload = resp.json()
        raw_nodes = payload.get("nodes") or []
        nodes: List[Dict[str, Any]] = []
        for n in raw_nodes:
            all_ips = n.get("ipAddresses") or n.get("ip_addresses") or []
            ips = [ip for ip in all_ips if ":" not in ip] or all_ips
            name = (n.get("givenName") or n.get("given_name") or n.get("name") or "").strip()
            nodes.append({
                "name": name,
                "ip": ips[0] if ips else "",
                "ips": all_ips,
                "is_online": bool(n.get("online", False)),
                "last_seen": n.get("lastSeen") or n.get("last_seen") or "",
                "source": "headscale",
                "description": f"Headscale ({(n.get('user') or {}).get('name', 'node')})",
            })
        return True, nodes, ""
    except Exception as exc:
        return True, [], f"Headscale API: {exc}"


def _fetch_tailscale_socket_nodes() -> Tuple[bool, List[Dict[str, Any]], str]:
    sock_path = config.TAILSCALE_SOCKET
    if not sock_path or not os.path.exists(sock_path):
        return False, [], ""
    try:
        transport = httpx.HTTPTransport(uds=sock_path)
        with httpx.Client(transport=transport, timeout=5.0) as client:
            resp = client.get("http://local-tailscaled.sock/localapi/v0/status")
            resp.raise_for_status()
            data = resp.json()

        nodes: List[Dict[str, Any]] = []
        backend_running = data.get("BackendState") == "Running"
        self_node = data.get("Self") or {}
        if self_node:
            ips = [ip for ip in (self_node.get("TailscaleIPs") or []) if ":" not in ip] or (self_node.get("TailscaleIPs") or [])
            nodes.append({
                "name": (self_node.get("HostName") or "").strip(),
                "ip": ips[0] if ips else "",
                "ips": self_node.get("TailscaleIPs") or [],
                "is_online": bool(self_node.get("Online", backend_running)),
                "last_seen": self_node.get("LastSeen") or "",
                "source": "tailscale_socket",
                "description": f"Tailscale local ({self_node.get('OS', 'host')})",
            })

        for peer in (data.get("Peer") or {}).values():
            ips = [ip for ip in (peer.get("TailscaleIPs") or []) if ":" not in ip] or (peer.get("TailscaleIPs") or [])
            nodes.append({
                "name": (peer.get("HostName") or "").strip(),
                "ip": ips[0] if ips else "",
                "ips": peer.get("TailscaleIPs") or [],
                "is_online": bool(peer.get("Online", False)),
                "last_seen": peer.get("LastSeen") or "",
                "source": "tailscale_socket",
                "description": f"Tailscale ({peer.get('OS', 'peer')})",
            })
        return True, nodes, ""
    except Exception as exc:
        return True, [], f"Tailscale socket: {exc}"


def fetch_tailscale_nodes() -> Dict[str, Any]:
    """Fetch Tailscale nodes from Headscale API and/or local tailscaled Unix socket."""
    hs_cfg, hs_nodes, hs_err = _fetch_headscale_nodes()
    sock_cfg, sock_nodes, sock_err = _fetch_tailscale_socket_nodes()

    configured = hs_cfg or sock_cfg
    errors = [e for e in (hs_err, sock_err) if e]
    merged: List[Dict[str, Any]] = []
    by_ip: Dict[str, Dict[str, Any]] = {}
    by_name: Dict[str, Dict[str, Any]] = {}

    # Prefer Headscale API first, then merge/supplement with local socket
    for node in hs_nodes + sock_nodes:
        merged.append(node)
        for addr in node.get("ips") or []:
            if addr not in by_ip or node["is_online"]:
                by_ip[addr] = node
        name_key = (node.get("name") or "").lower()
        if name_key and (name_key not in by_name or node["is_online"]):
            by_name[name_key] = node

    # If at least one source succeeded, don't block on secondary error
    fatal_err = ""
    if configured and not merged and errors:
        fatal_err = "; ".join(errors)

    return {
        "configured": configured,
        "headscale_configured": hs_cfg,
        "socket_available": sock_cfg and not sock_err,
        "nodes": merged,
        "by_ip": by_ip,
        "by_name": by_name,
        "error": fatal_err,
        "warnings": errors,
    }


def _wg_jump_endpoints() -> List[Tuple[str, str, int]]:
    """Return configured SSH endpoints [(host, user, port)] for querying/probing WireGuard."""
    raw_hosts = (config.WG_HOST or "").strip()
    if not raw_hosts:
        return []
    user = (config.WG_USER or config.DEFAULT_SSH_USER or "usuario").strip()
    port = int(config.WG_PORT or 22)
    endpoints: List[Tuple[str, str, int]] = []
    seen = set()
    for part in raw_hosts.split(","):
        host = part.strip()
        if not host or host in seen:
            continue
        seen.add(host)
        endpoints.append((host, user, port))
    return endpoints


def _parse_wireguard_addon_json(raw_text: str, now_ts: Optional[float] = None) -> Optional[List[Dict[str, Any]]]:
    """Parse HAOS WireGuard add-on HTTP JSON into normalized peer node dicts, or None if not JSON."""
    text = (raw_text or "").strip()
    if not text or not text.startswith("{"):
        return None
    try:
        payload = json.loads(text)
    except ValueError:
        return None
    if not isinstance(payload, dict):
        return None

    now_sec = time.time() if now_ts is None else now_ts
    max_age = max(30, int(getattr(config, "WG_HANDSHAKE_MAX_AGE", 300) or 300))
    nodes: List[Dict[str, Any]] = []
    for peer_name, info in payload.items():
        if not isinstance(info, dict):
            continue
        name = str(peer_name or "").strip()
        if not name:
            continue
        try:
            hs = int(info.get("latest_handshake") or 0)
        except (TypeError, ValueError):
            hs = 0
        endpoint = str(info.get("endpoint") or "").strip()
        is_online = bool(hs > 0 and (now_sec - hs) < max_age)
        desc = f"WireGuard ({endpoint})" if endpoint and endpoint != "(none)" else "WireGuard peer (HAOS)"
        nodes.append({
            "name": name,
            "ip": "",
            "ips": [],
            "is_online": is_online,
            "latest_handshake": hs,
            "endpoint": endpoint,
            "source": "wireguard_addon",
            "description": desc,
        })
    return nodes


def _parse_wg_show_dump(raw_text: str, now_ts: Optional[float] = None) -> Optional[List[Dict[str, Any]]]:
    """Parse `wg show all dump` tab-separated output into normalized peer node dicts."""
    lines = [ln.strip() for ln in (raw_text or "").splitlines() if ln.strip()]
    if not lines:
        return None
    now_sec = time.time() if now_ts is None else now_ts
    max_age = max(30, int(getattr(config, "WG_HANDSHAKE_MAX_AGE", 300) or 300))
    nodes: List[Dict[str, Any]] = []
    parsed_any = False

    for line in lines:
        cols = line.split("\t")
        if len(cols) == 5:
            parsed_any = True
            continue
        if len(cols) < 8:
            continue
        parsed_any = True
        pubkey = cols[1].strip()
        endpoint = cols[3].strip()
        raw_allowed = [x.strip() for x in cols[4].split(",") if x.strip() and x.strip() != "(none)"]
        all_ips = [item.split("/", 1)[0].strip() for item in raw_allowed if "/" in item or "." in item or ":" in item]
        v4_ips = [addr for addr in all_ips if ":" not in addr]
        primary_ip = (v4_ips or all_ips or [""])[0]
        try:
            hs = int(cols[5] or 0)
        except (TypeError, ValueError):
            hs = 0
        is_online = bool(hs > 0 and (now_sec - hs) < max_age)
        label = primary_ip or pubkey[:12]
        desc = f"WireGuard ({endpoint})" if endpoint and endpoint != "(none)" else f"WireGuard ({pubkey[:10]})"
        nodes.append({
            "name": label,
            "ip": primary_ip,
            "ips": all_ips,
            "is_online": is_online,
            "latest_handshake": hs,
            "endpoint": endpoint,
            "pubkey": pubkey,
            "source": "wireguard_dump",
            "description": desc,
        })
    return nodes if parsed_any else None


_WG_IPS_MARKER = "__HOSTMON_WG_IPS__"
_WG_CONF_MARKER = "__HOSTMON_WG_CONF__"


def _extract_endpoint_ip(endpoint: str) -> str:
    """Extract the IP address from a WireGuard endpoint string like '1.2.3.4:51820' or '[::1]:51820'."""
    ep = (endpoint or "").strip()
    if not ep or ep == "(none)":
        return ""
    if ep.startswith("[") and "]" in ep:
        return ep[1:ep.index("]")].strip()
    if ":" in ep:
        return ep.rsplit(":", 1)[0].strip()
    return ep


def _parse_wg_conf_addresses(raw_text: str) -> Dict[str, List[str]]:
    """Parse '<peer_name>\\tAddress = 10.66.66.x/24' lines into {peer_name_lower: [ip, ...]}."""
    mapping: Dict[str, List[str]] = {}
    for line in (raw_text or "").splitlines():
        if "\t" not in line:
            continue
        peer_name, addr_line = line.split("\t", 1)
        key = peer_name.strip().lower()
        if not key or "=" not in addr_line:
            continue
        raw_vals = addr_line.split("=", 1)[1]
        ips: List[str] = []
        for item in raw_vals.split(","):
            ip = item.strip().split("/", 1)[0].strip()
            if ip:
                ips.append(ip)
        if ips:
            mapping[key] = ips
    return mapping


def _enrich_wg_addon_nodes(
    nodes: List[Dict[str, Any]],
    wg_dump_extra: str,
    wg_conf_extra: str,
) -> None:
    """Populate WireGuard tunnel IPs on add-on nodes from readable client.conf or `wg show all dump`."""
    conf_map = _parse_wg_conf_addresses(wg_conf_extra)
    dump_nodes = _parse_wg_show_dump(wg_dump_extra) if wg_dump_extra.strip() else None

    ep_to_ips: Dict[str, List[str]] = {}
    if dump_nodes:
        ep_counts: Dict[str, int] = {}
        for dn in dump_nodes:
            ep = (dn.get("endpoint") or "").strip()
            if ep and ep != "(none)" and dn.get("ips"):
                ep_counts[ep] = ep_counts.get(ep, 0) + 1
                ep_to_ips[ep] = dn["ips"]
        for ep, cnt in ep_counts.items():
            if cnt > 1:
                ep_to_ips.pop(ep, None)

    for node in nodes:
        if node.get("ips"):
            continue
        addrs = conf_map.get((node.get("name") or "").lower())
        if not addrs:
            ep = (node.get("endpoint") or "").strip()
            if ep in ep_to_ips:
                addrs = ep_to_ips[ep]
        if addrs:
            v4 = [a for a in addrs if ":" not in a]
            node["ips"] = list(addrs)
            node["ip"] = (v4 or addrs)[0]


def fetch_wireguard_nodes() -> Dict[str, Any]:
    """Fetch WireGuard peers from HAOS add-on status API or `wg show all dump` via SSH."""
    endpoints = _wg_jump_endpoints()
    if not endpoints:
        return {"configured": False, "nodes": [], "by_ip": {}, "by_name": {}, "error": "", "jump": None}

    status_url = (getattr(config, "WG_STATUS_URL", "") or "").strip()
    if status_url:
        remote_cmd = (
            f"out=$(curl -fsS --max-time 4 {shlex.quote(status_url)} 2>/dev/null); "
            "if [ -n \"$out\" ]; then "
            f"printf '%s\\n{_WG_IPS_MARKER}\\n' \"$out\"; "
            "(wg show all dump 2>/dev/null || sudo -n wg show all dump 2>/dev/null || true); "
            f"printf '{_WG_CONF_MARKER}\\n'; "
            "(sudo -n /usr/local/bin/wg-peer-ips 2>/dev/null || true); "
            "find /ssl/wireguard /etc/wireguard -maxdepth 2 -name client.conf 2>/dev/null | "
            "while IFS= read -r f; do "
            "[ -r \"$f\" ] && addr=$(grep -im1 '^Address' \"$f\" 2>/dev/null || true) && "
            "[ -n \"$addr\" ] && printf '%s\\t%s\\n' \"$(basename \"$(dirname \"$f\")\")\" \"$addr\"; "
            "done; true; "
            "else wg show all dump 2>/dev/null; fi"
        )
    else:
        remote_cmd = "wg show all dump 2>/dev/null"

    last_err = ""
    for wg_host, wg_user, wg_port in endpoints:
        cmd = _ssh_base_cmd(port=wg_port, connect_timeout=4)
        cmd.extend([f"{wg_user}@{wg_host}", remote_cmd])
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        except Exception as exc:
            last_err = f"{wg_host}: {exc}"
            continue

        if res.returncode != 0:
            err = (res.stderr or res.stdout or "").strip() or f"exit code {res.returncode}"
            last_err = f"{wg_host}: {err}"
            continue

        stdout = res.stdout or ""
        addon_raw = stdout
        wg_dump_extra = ""
        wg_conf_extra = ""
        if _WG_IPS_MARKER in stdout:
            addon_raw, rest = stdout.split(_WG_IPS_MARKER, 1)
            if _WG_CONF_MARKER in rest:
                wg_dump_extra, wg_conf_extra = rest.split(_WG_CONF_MARKER, 1)
            else:
                wg_dump_extra = rest

        nodes = _parse_wireguard_addon_json(addon_raw)
        if nodes is not None:
            _enrich_wg_addon_nodes(nodes, wg_dump_extra, wg_conf_extra)
        else:
            nodes = _parse_wg_show_dump(stdout)
        if nodes is None:
            last_err = f"{wg_host}: respuesta WireGuard no válida"
            continue

        by_ip: Dict[str, Dict[str, Any]] = {}
        by_name: Dict[str, Dict[str, Any]] = {}
        for node in nodes:
            for addr in node.get("ips") or []:
                if addr not in by_ip or node["is_online"]:
                    by_ip[addr] = node
            name_key = (node.get("name") or "").lower()
            if name_key and (name_key not in by_name or node["is_online"]):
                by_name[name_key] = node

        return {
            "configured": True,
            "nodes": nodes,
            "by_ip": by_ip,
            "by_name": by_name,
            "error": "",
            "jump": {"ip": wg_host, "user": wg_user, "port": wg_port},
        }

    return {
        "configured": True,
        "nodes": [],
        "by_ip": {},
        "by_name": {},
        "error": last_err or "WireGuard no accesible",
        "jump": None,
    }


# ───────────────── HOST CHECK PIPELINE ─────────────────

def _remote_network_for_host(host: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Return the effective 'remote' network metadata for a host, or None if not in a remote LAN."""
    net_type = (host.get("network_type") or "").strip()
    if net_type == "remote":
        return {
            "id": host.get("network_id"),
            "name": (host.get("network_name") or "").strip(),
            "cidr": (host.get("network_cidr") or "").strip(),
        }

    if net_type not in ("public", "local") and (host.get("location_network_type") or "").strip() == "remote":
        return {
            "id": host.get("location_network_id"),
            "name": (host.get("location_network_name") or "").strip(),
            "cidr": (host.get("location_network_cidr") or "").strip(),
        }

    return None


def _host_in_subnet(candidate: Dict[str, Any], net_id: Optional[int], net_obj: Any) -> bool:
    """Return True if candidate belongs to the target remote subnet (by CIDR IP or network link)."""
    cand_ip_local = (candidate.get("ip_local") or "").strip()
    if net_obj is not None and cand_ip_local:
        try:
            return ipaddress.ip_address(cand_ip_local) in net_obj
        except ValueError:
            pass

    if net_id is None:
        return False
    return (
        candidate.get("network_id") == net_id
        or candidate.get("location_network_id") == net_id
    )


def _overlay_online_rank(ip: str, overlay_data: Dict[str, Any]) -> int:
    """Return sort rank based on ZeroTier/Tailscale online status (0=online, 1=unknown, 2=offline)."""
    if overlay_data.get("configured") and not overlay_data.get("error"):
        node = (overlay_data.get("by_ip") or {}).get(ip)
        if node is not None:
            return 0 if node.get("is_online") else 2
    return 1


def _collect_dynamic_jump_candidates(
    remote_net: Dict[str, Any],
    all_hosts: List[Dict[str, Any]],
    zt_data: Dict[str, Any],
    ts_data: Dict[str, Any],
    exclude_host_id: Optional[int] = None,
) -> List[Dict[str, Any]]:
    """Collect and rank candidate SSH jump hosts inside a remote subnet reachable via Tailscale or ZeroTier."""
    net_id = remote_net.get("id")
    cidr = (remote_net.get("cidr") or "").strip()
    net_obj = None
    if cidr:
        try:
            net_obj = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            net_obj = None

    ranked: List[Tuple[Tuple[Any, ...], Dict[str, Any]]] = []
    for cand in all_hosts:
        if not cand.get("enabled", True):
            continue
        if not _host_in_subnet(cand, net_id, net_obj):
            continue

        jump_user = (cand.get("ssh_user") or "").strip()
        if not jump_user:
            continue
        jump_port = int(cand.get("ssh_port") or 22)

        is_self = 1 if (exclude_host_id is not None and cand.get("id") == exclude_host_id) else 0
        cand_status = cand.get("status") or "UNKNOWN"
        status_rank = 0 if cand_status == "ONLINE" else (1 if cand_status == "UNKNOWN" else 2)
        direct_member_rank = 0 if (
            net_id is not None and (cand.get("network_id") == net_id or cand.get("location_network_id") == net_id)
        ) else 1
        cand_name = (cand.get("name") or "").strip()

        for ip, source, overlay_rank, source_rank in _host_overlay_endpoints(cand, zt_data, ts_data):
            sort_key = (is_self, overlay_rank, status_rank, direct_member_rank, source_rank, cand_name.lower(), ip)
            ranked.append((
                sort_key,
                {
                    "ip": ip,
                    "user": jump_user,
                    "port": jump_port,
                    "host_id": cand.get("id"),
                    "host_name": cand_name or ip,
                    "source": source,
                },
            ))

    ranked.sort(key=lambda item: item[0])
    return [item[1] for item in ranked]


def _host_overlay_endpoints(
    cand: Dict[str, Any],
    zt_data: Dict[str, Any],
    ts_data: Dict[str, Any],
) -> List[Tuple[str, str, int, int]]:
    """Return sorted [(ip, source, overlay_rank, source_rank)] for a host's Tailscale/ZeroTier IPs."""
    endpoints: List[Tuple[str, str, int, int]] = []
    ip_ts = (cand.get("ip_tailscale") or "").strip()
    ip_zt = (cand.get("ip_zerotier") or "").strip()
    if ip_ts:
        endpoints.append((ip_ts, "tailscale", _overlay_online_rank(ip_ts, ts_data), 0))
    if ip_zt:
        endpoints.append((ip_zt, "zerotier", _overlay_online_rank(ip_zt, zt_data), 1))
    endpoints.sort(key=lambda item: (item[2], item[3]))
    return endpoints


def _remote_networks_with_cidr(networks: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Pre-parse remote networks and their CIDR objects for jump host eligibility checks."""
    result: List[Dict[str, Any]] = []
    for n in networks:
        if (n.get("type") or "").strip() != "remote":
            continue
        cidr = (n.get("cidr") or "").strip()
        net_obj = None
        if cidr:
            try:
                net_obj = ipaddress.ip_network(cidr, strict=False)
            except ValueError:
                net_obj = None
        result.append({
            "id": n.get("id"),
            "name": (n.get("name") or "").strip(),
            "cidr": cidr,
            "net_obj": net_obj,
        })
    return result


def _host_can_be_jump(host: Dict[str, Any], remote_nets: List[Dict[str, Any]]) -> bool:
    """Return True if host is eligible to act as a dynamic jump host in any remote network."""
    if not host.get("enabled", True):
        return False
    jump_user = (host.get("ssh_user") or "").strip()
    if not jump_user:
        return False
    if not ((host.get("ip_tailscale") or "").strip() or (host.get("ip_zerotier") or "").strip()):
        return False
    return any(_host_in_subnet(host, rn["id"], rn["net_obj"]) for rn in remote_nets)


_OFFLINE_HOST_STATUSES = ("OFFLINE", "OFFLINE (CORTESÍA)", "OFFLINE (SCHEDULED)")


def _collect_wol_jump_candidates(
    host: Dict[str, Any],
    all_hosts: List[Dict[str, Any]],
    remote_nets: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Return active jump host endpoints in the same remote network(s) as host, excluding host itself."""
    host_id = host.get("id")
    matching_nets = [rn for rn in remote_nets if _host_in_subnet(host, rn["id"], rn["net_obj"])]
    if not matching_nets:
        return []

    ranked: List[Tuple[Tuple[Any, ...], Dict[str, Any]]] = []
    seen_endpoints = set()
    for cand in all_hosts:
        if cand.get("id") == host_id:
            continue
        if (cand.get("status") or "").upper() != "ONLINE":
            continue
        if not _host_can_be_jump(cand, matching_nets):
            continue

        jump_user = (cand.get("ssh_user") or "").strip()
        jump_port = int(cand.get("ssh_port") or 22)
        wol_dep_rank = 1 if "wakeonlan" in (cand.get("jump_missing_deps") or []) else 0
        jump_rank = 0 if (cand.get("jump_status") or "").lower() == "ok" else 1
        cand_name = (cand.get("name") or "").strip()

        endpoints: List[Tuple[str, str, int, int]] = []
        ip_ts = (cand.get("ip_tailscale") or "").strip()
        ip_zt = (cand.get("ip_zerotier") or "").strip()
        if ip_ts:
            endpoints.append((ip_ts, "tailscale", 0 if cand.get("tailscale_online") else 1, 0))
        if ip_zt:
            endpoints.append((ip_zt, "zerotier", 0 if cand.get("zerotier_online") else 1, 1))

        for ip, source, iface_rank, source_rank in endpoints:
            ep_key = (ip, jump_user, jump_port)
            if ep_key in seen_endpoints:
                continue
            seen_endpoints.add(ep_key)
            sort_key = (wol_dep_rank, jump_rank, iface_rank, source_rank, cand_name.lower(), ip)
            ranked.append((
                sort_key,
                {
                    "ip": ip,
                    "user": jump_user,
                    "port": jump_port,
                    "host_id": cand.get("id"),
                    "host_name": cand_name or ip,
                    "source": source,
                },
            ))

    ranked.sort(key=lambda item: item[0])
    return [item[1] for item in ranked]


def is_host_wol_eligible(
    host: Dict[str, Any],
    all_hosts: List[Dict[str, Any]],
    remote_nets: List[Dict[str, Any]],
) -> bool:
    """Return True if host is an offline potential jump host with a valid MAC and an active jump host in its LAN."""
    if not host.get("enabled", True):
        return False
    if not database.normalize_mac(host.get("mac") or ""):
        return False
    if (host.get("status") or "").upper() not in _OFFLINE_HOST_STATUSES:
        return False
    if (host.get("jump_status") or "").lower() != "offline":
        return False
    return bool(_collect_wol_jump_candidates(host, all_hosts, remote_nets))


def enrich_hosts_wol(
    hosts: List[Dict[str, Any]],
    all_hosts: Optional[List[Dict[str, Any]]] = None,
    networks: Optional[List[Dict[str, Any]]] = None,
) -> List[Dict[str, Any]]:
    """Annotate each host dict in place with 'can_wol' boolean."""
    if not hosts:
        return hosts
    nets = networks if networks is not None else database.list_networks()
    remote_nets = _remote_networks_with_cidr(nets)
    ref_hosts = all_hosts if all_hosts is not None else hosts
    for h in hosts:
        h["can_wol"] = is_host_wol_eligible(h, ref_hosts, remote_nets)
    return hosts


def _wol_broadcast_targets(host: Dict[str, Any], remote_nets: List[Dict[str, Any]]) -> List[str]:
    """Return broadcast IP targets for Wake-on-LAN: global broadcast plus matching subnet broadcasts."""
    targets = ["255.255.255.255"]
    for rn in remote_nets:
        if not _host_in_subnet(host, rn["id"], rn["net_obj"]):
            continue
        net_obj = rn.get("net_obj")
        if getattr(net_obj, "version", None) == 4 and net_obj.prefixlen <= 30:
            bcast = str(net_obj.broadcast_address)
            if bcast not in targets:
                targets.append(bcast)
    return targets


def _build_wol_remote_cmd(mac: str, broadcast_targets: Optional[List[str]] = None) -> str:
    """Build a POSIX shell command that sends a WoL magic packet via wakeonlan or python3."""
    targets = broadcast_targets or ["255.255.255.255"]
    targets_args = " ".join(shlex.quote(t) for t in targets)
    py_script = (
        "import socket, sys\n"
        "m = sys.argv[1].replace(':', '').replace('-', '')\n"
        "p = b'\\xff' * 6 + bytes.fromhex(m) * 16\n"
        "errs = []\n"
        "ok = 0\n"
        "with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:\n"
        "    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)\n"
        "    for a in sys.argv[2:]:\n"
        "        try:\n"
        "            s.sendto(p, (a, 9))\n"
        "            ok += 1\n"
        "        except OSError as e:\n"
        "            errs.append(f'{a}: {e}')\n"
        "if not ok:\n"
        "    sys.exit('; '.join(errs) or 1)\n"
        "print('Sending magic packet to ' + ','.join(sys.argv[2:]) + ':9 with ' + sys.argv[1])"
    )
    return (
        f"if command -v wakeonlan >/dev/null 2>&1; then "
        f"wakeonlan {shlex.quote(mac)}; "
        f"elif command -v python3 >/dev/null 2>&1; then "
        f"python3 -c {shlex.quote(py_script)} {shlex.quote(mac)} {targets_args}; "
        f"else "
        f"echo 'wakeonlan/python3: command not found' >&2; exit 127; "
        f"fi"
    )


def wake_host(host_id: int) -> Tuple[int, Any]:
    """Send a Wake-on-LAN magic packet to host_id via an active jump host on its remote LAN.

    Returns (http_status, payload_or_error_detail).
    """
    host = database.get_host(host_id)
    if not host:
        return 404, "Host no encontrado"
    if not host.get("enabled", True):
        return 400, "El host está deshabilitado"
    mac = database.normalize_mac(host.get("mac") or "")
    if not mac:
        return 400, "El host no tiene una MAC válida configurada"
    if (host.get("status") or "").upper() not in _OFFLINE_HOST_STATUSES:
        return 400, "El host no está apagado"
    if (host.get("jump_status") or "").lower() != "offline":
        return 400, "Solo se pueden encender equipos con rol de máquina de salto apagados"

    all_hosts = database.list_hosts()
    remote_nets = _remote_networks_with_cidr(database.list_networks())
    candidates = _collect_wol_jump_candidates(host, all_hosts, remote_nets)
    if not candidates:
        return 400, "No hay ninguna máquina de salto activa disponible en su red"

    remote_cmd = _build_wol_remote_cmd(mac, _wol_broadcast_targets(host, remote_nets))
    errors: List[str] = []
    failed_host_ids = set()
    for cand in candidates:
        cand_host_id = cand.get("host_id")
        if cand_host_id is not None and cand_host_id in failed_host_ids:
            continue
        cmd = _ssh_base_cmd(port=cand["port"], connect_timeout=5)
        cmd.extend([f"{cand['user']}@{cand['ip']}", remote_cmd])
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        except Exception as exc:
            errors.append(f"{cand['host_name']}: {exc}")
            continue
        if res.returncode == 0:
            jump_label = f"{cand['host_name']} ({cand['ip']})"
            return 200, {
                "ok": True,
                "host_id": host_id,
                "host_name": host["name"],
                "mac": mac,
                "jump_host": jump_label,
                "output": (res.stdout or "").strip(),
                "message": f"Wake-on-LAN enviado a {host['name']} ({mac}) vía {jump_label}",
            }
        err = (res.stderr or res.stdout or "").strip() or f"exit code {res.returncode}"
        errors.append(f"{cand['host_name']}: {err}")
        if cand_host_id is not None and (res.returncode in (126, 127) or "command not found" in err.lower()):
            failed_host_ids.add(cand_host_id)

    return 502, f"No se pudo enviar Wake-on-LAN ({'; '.join(errors)})"


def _is_jump_host_active(
    host: Dict[str, Any],
    zt_data: Dict[str, Any],
    ts_data: Dict[str, Any],
    host_result: Optional[Dict[str, Any]] = None,
    iface: Optional[Dict[str, bool]] = None,
) -> Optional[bool]:
    """Return True if host is active, False if disconnected, or None if indeterminate."""
    if host_result is None:
        status = (host.get("status") or "UNKNOWN").upper()
        if status in ("OFFLINE", "OFFLINE (CORTESÍA)", "OFFLINE (SCHEDULED)", "PAUSED"):
            return False
        if status == "ONLINE":
            return True
        return None

    if not host_result.get("skip_check"):
        return bool(host_result.get("is_online"))

    if iface and (iface.get("zerotier_online") or iface.get("tailscale_online")):
        return True

    new_status = (host_result.get("new_status") or "").upper()
    if new_status in ("OFFLINE", "OFFLINE (CORTESÍA)", "OFFLINE (SCHEDULED)", "PAUSED"):
        return False

    ip_zt = (host.get("ip_zerotier") or "").strip()
    ip_ts = (host.get("ip_tailscale") or "").strip()
    known_overlay_states: List[bool] = []
    if ip_zt and zt_data.get("configured") and not zt_data.get("error"):
        node = (zt_data.get("by_ip") or {}).get(ip_zt)
        if node is not None:
            known_overlay_states.append(bool(node.get("is_online")))
    if ip_ts and ts_data.get("configured") and not ts_data.get("error"):
        node = (ts_data.get("by_ip") or {}).get(ip_ts)
        if node is not None:
            known_overlay_states.append(bool(node.get("is_online")))
    if known_overlay_states:
        return any(known_overlay_states)

    if iface is not None:
        return False

    return None


_JUMP_DEP_CMDS = ("ping", "wakeonlan", "python3", "nmap", "fping")


def _jump_deps_snippet() -> str:
    cmds = " ".join(_JUMP_DEP_CMDS)
    return (
        f'for c in {cmds}; do '
        'command -v "$c" >/dev/null 2>&1 && echo "__HOSTMON_DEP_OK:$c" || echo "__HOSTMON_DEP_MISS:$c"; '
        "done"
    )


def _parse_jump_deps_output(output: str) -> Optional[List[str]]:
    """Parse __HOSTMON_DEP_OK/MISS markers into missing dependency labels, or None if not present."""
    if not output:
        return None
    present = set()
    missing_raw = set()
    for line in output.splitlines():
        line = line.strip()
        if line.startswith("__HOSTMON_DEP_OK:"):
            present.add(line.split(":", 1)[1].strip())
        elif line.startswith("__HOSTMON_DEP_MISS:"):
            missing_raw.add(line.split(":", 1)[1].strip())
    if not present and not missing_raw:
        return None

    missing: List[str] = []
    if "ping" in missing_raw or "ping" not in present:
        missing.append("ping")
    if "wakeonlan" not in present and "python3" not in present:
        missing.append("wakeonlan")
    if "nmap" not in present and "fping" not in present:
        missing.append("nmap/fping")
    return missing


def _probe_jump_deps_cached(
    jump_host: str,
    jump_user: str,
    jump_port: int,
    jump_cache: Dict[Any, Any],
) -> List[str]:
    ep_key = (jump_host, jump_user, jump_port or 22)
    cache_key = ("deps_ep", *ep_key)
    if cache_key in jump_cache:
        return jump_cache[cache_key]

    cmd = _ssh_base_cmd(port=jump_port or 22, connect_timeout=4)
    cmd.extend([f"{jump_user}@{jump_host}", _jump_deps_snippet()])
    deps: Optional[List[str]] = None
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=6)
        deps = _parse_jump_deps_output(res.stdout or "")
    except Exception:
        deps = None
    result = deps if deps is not None else []
    jump_cache[cache_key] = result
    return result


def _check_jump_ping_and_deps(
    jump_host: str,
    jump_user: str,
    jump_port: int,
    jump_cache: Dict[Any, Any],
) -> Tuple[bool, str, List[str]]:
    """Check both jump dependency binaries and 127.0.0.1 ping via a single SSH call."""
    ep_key = (jump_host, jump_user, jump_port or 22)
    cmd = _ssh_base_cmd(port=jump_port or 22, connect_timeout=5)
    cmd.extend([f"{jump_user}@{jump_host}", f"{_jump_deps_snippet()}; ping -c 1 -W 1 127.0.0.1"])
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=8)
    except Exception:
        return False, "endpoint", jump_cache.get(("deps_ep", *ep_key), [])

    stdout = res.stdout or ""
    stderr = res.stderr or ""
    parsed_deps = _parse_jump_deps_output(stdout)
    if res.returncode == 0:
        deps = parsed_deps if parsed_deps is not None else []
        jump_cache[("deps_ep", *ep_key)] = deps
        return True, "", deps

    scope = "host" if _is_host_level_ping_error(res.returncode, stdout, stderr) else (
        "endpoint" if _is_remote_ping_jump_error(res.returncode, stdout, stderr) else "host"
    )
    if parsed_deps is not None:
        deps = parsed_deps
    elif scope == "host" and (res.returncode == 127 or "command not found" in (stderr + stdout).lower()):
        deps = ["ping"]
    else:
        deps = []
    if parsed_deps is not None or deps:
        jump_cache[("deps_ep", *ep_key)] = deps
    return False, scope, deps


def evaluate_host_jump_state(
    host: Dict[str, Any],
    remote_nets: List[Dict[str, Any]],
    zt_data: Dict[str, Any],
    ts_data: Dict[str, Any],
    jump_cache: Dict[Any, Any],
    host_result: Optional[Dict[str, Any]] = None,
    iface: Optional[Dict[str, bool]] = None,
    step_cb: Optional[Callable[[str], None]] = None,
) -> Tuple[str, List[str]]:
    """Return (jump_status, missing_deps) for host as a potential jump host."""
    if not _host_can_be_jump(host, remote_nets):
        return "none", []

    active_state = _is_jump_host_active(host, zt_data, ts_data, host_result=host_result, iface=iface)
    if active_state is False:
        return "offline", []

    host_id = host.get("id")
    ping_host_failed = host_id is not None and jump_cache.get(("ping_host_ok", host_id)) is False

    jump_user = (host.get("ssh_user") or "").strip()
    jump_port = int(host.get("ssh_port") or 22)
    ssh_ok_seen = False
    last_deps: List[str] = []

    for ip, _, _, _ in _host_overlay_endpoints(host, zt_data, ts_data):
        if step_cb:
            step_cb(f"Probando acceso SSH en {ip}...")
        if not _probe_jump_cached(ip, jump_user, jump_port, jump_cache):
            continue
        ssh_ok_seen = True
        ep_key = (ip, jump_user, jump_port)
        ssh_ep_failed = jump_cache.get(("ssh_ep_ok", *ep_key)) is False
        ping_ep_ok = jump_cache.get(("ping_ep_ok", *ep_key))

        if ping_ep_ok is True and not ssh_ep_failed and not ping_host_failed:
            if step_cb:
                step_cb(f"Verificando dependencias en {ip}...")
            deps = _probe_jump_deps_cached(ip, jump_user, jump_port, jump_cache)
            if "ping" in deps:
                return "fail", deps
            return "ok", deps

        if ping_ep_ok is False or ssh_ep_failed or ping_host_failed:
            if step_cb:
                step_cb(f"Verificando dependencias en {ip}...")
            last_deps = _probe_jump_deps_cached(ip, jump_user, jump_port, jump_cache)
            if ping_host_failed:
                return "fail", last_deps
            continue

        if step_cb:
            step_cb(f"Comprobando ping y dependencias en {ip}...")
        can_ping, scope, deps = _check_jump_ping_and_deps(ip, jump_user, jump_port, jump_cache)
        last_deps = deps
        if can_ping:
            jump_cache[("ping_ep_ok", *ep_key)] = True
            return "ok", deps

        jump_cache[("ping_ep_ok", *ep_key)] = False
        if scope == "host" and host_id is not None:
            jump_cache[("ping_host_ok", host_id)] = False
            return "fail", deps

    if ssh_ok_seen or active_state is True:
        return "fail", last_deps
    return "offline", []


def evaluate_host_jump_status(
    host: Dict[str, Any],
    remote_nets: List[Dict[str, Any]],
    zt_data: Dict[str, Any],
    ts_data: Dict[str, Any],
    jump_cache: Dict[Any, Any],
    host_result: Optional[Dict[str, Any]] = None,
    iface: Optional[Dict[str, bool]] = None,
) -> str:
    """Return 'ok' if active host can jump and check others, 'fail' if active and SSH/check fails, 'offline' if down, else 'none'."""
    status, _ = evaluate_host_jump_state(
        host, remote_nets, zt_data, ts_data, jump_cache,
        host_result=host_result, iface=iface,
    )
    return status


def _probe_jump_cached(
    jump_host: str,
    jump_user: str,
    jump_port: int,
    jump_cache: Dict[Any, Any],
) -> bool:
    key = (jump_host, jump_user, jump_port or 22)
    if key not in jump_cache:
        ok, _, _ = verify_ssh_connection(jump_host, jump_user, port=jump_port or 22)
        jump_cache[key] = ok
    return bool(jump_cache[key])


def resolve_dynamic_jump_for_network(
    remote_net: Dict[str, Any],
    all_hosts: List[Dict[str, Any]],
    zt_data: Dict[str, Any],
    ts_data: Dict[str, Any],
    jump_cache: Dict[Any, Any],
    exclude_host_id: Optional[int] = None,
) -> Tuple[Optional[Dict[str, Any]], int]:
    """Find the first SSH-reachable host in remote_net via Tailscale or ZeroTier."""
    candidates = _collect_dynamic_jump_candidates(
        remote_net=remote_net,
        all_hosts=all_hosts,
        zt_data=zt_data,
        ts_data=ts_data,
        exclude_host_id=exclude_host_id,
    )
    for cand in candidates:
        if _probe_jump_cached(cand["ip"], cand["user"], cand["port"], jump_cache):
            return cand, len(candidates)
    return None, len(candidates)


def resolve_jump_for_target(
    host: Dict[str, Any],
    target_source: str,
    all_hosts: List[Dict[str, Any]],
    zt_data: Dict[str, Any],
    ts_data: Dict[str, Any],
    jump_cache: Dict[Any, Any],
) -> Dict[str, Any]:
    """Resolve dynamic SSH jump host for probing a local target IP in a remote LAN."""
    if target_source != "local":
        return {
            "jump_required": False,
            "jump_host": "",
            "jump_user": "",
            "jump_port": 22,
            "jump_label": "",
            "error": "",
        }

    remote_net = _remote_network_for_host(host)
    if not remote_net:
        return {
            "jump_required": False,
            "jump_host": "",
            "jump_user": "",
            "jump_port": 22,
            "jump_label": "",
            "error": "",
        }

    net_label = remote_net.get("name") or "LAN Remota"
    chosen, tried = resolve_dynamic_jump_for_network(
        remote_net=remote_net,
        all_hosts=all_hosts,
        zt_data=zt_data,
        ts_data=ts_data,
        jump_cache=jump_cache,
        exclude_host_id=host.get("id"),
    )
    if chosen:
        return {
            "jump_required": True,
            "jump_host": chosen["ip"],
            "jump_user": chosen["user"],
            "jump_port": chosen["port"],
            "jump_label": f"{chosen['host_name']} ({chosen['ip']})",
            "error": "",
        }

    if tried == 0:
        err = f"Sin Jump Host disponible en {net_label} (ningún host de la subred con ZeroTier/Tailscale)"
    else:
        err = f"Ningún Jump Host accesible en {net_label} ({tried} probados)"
    return {
        "jump_required": True,
        "jump_host": "",
        "jump_user": "",
        "jump_port": 22,
        "jump_label": "",
        "error": err,
    }


def _probe_target_with_dynamic_jump(
    method: str,
    host: Dict[str, Any],
    target_ip: str,
    target_source: str,
    all_hosts: List[Dict[str, Any]],
    zt_data: Dict[str, Any],
    ts_data: Dict[str, Any],
    jump_cache: Dict[Any, Any],
    retries: int,
    delay: int,
    step_cb: Optional[Callable[[str], None]] = None,
) -> Tuple[bool, bool, Optional[float], str, str, str]:
    """Probe target_ip (ping or ssh), falling back across dynamic jump hosts; returns (ok, skipped, latency_ms, err, jump_label, observed_mac)."""
    remote_net = _remote_network_for_host(host) if target_source == "local" else None
    if not remote_net:
        if step_cb:
            step_cb(f"Ejecutando {method.upper()} directo a {target_ip}...")
        if method == "ssh":
            ok, lat, err = check_ssh_host(
                target_ip,
                ssh_user=host.get("ssh_user") or "",
                ssh_port=int(host.get("ssh_port") or 22),
                retries=min(retries, 2),
                delay=delay,
            )
        else:
            ok, lat, err = check_ping(target_ip, retries=retries, delay=delay)
        return ok, False, lat, err, "", ""

    net_label = remote_net.get("name") or "LAN Remota"
    candidates = _collect_dynamic_jump_candidates(
        remote_net=remote_net,
        all_hosts=all_hosts,
        zt_data=zt_data,
        ts_data=ts_data,
        exclude_host_id=host.get("id"),
    )
    if not candidates:
        return (
            False,
            True,
            None,
            f"Sin Jump Host disponible en {net_label} (ningún host de la subred con ZeroTier/Tailscale)",
            "",
            "",
        )

    last_jump_error = ""
    for cand in candidates:
        ep_key = (cand["ip"], cand["user"], cand["port"])
        host_id = cand.get("host_id")

        if method == "ping":
            if host_id is not None and jump_cache.get(("ping_host_ok", host_id)) is False:
                last_jump_error = jump_cache.get(("ping_host_err", host_id)) or last_jump_error
                continue
            if jump_cache.get(("ping_ep_ok", *ep_key)) is False:
                last_jump_error = jump_cache.get(("ping_ep_err", *ep_key)) or last_jump_error
                continue
        else:
            if jump_cache.get(("ssh_ep_ok", *ep_key)) is False:
                last_jump_error = jump_cache.get(("ssh_ep_err", *ep_key)) or last_jump_error
                continue

        cand_label = f"{cand['host_name']} ({cand['ip']})"
        if step_cb:
            step_cb(f"Probando Jump Host: {cand_label}...")
        if not _probe_jump_cached(cand["ip"], cand["user"], cand["port"], jump_cache):
            continue

        is_self = host_id is not None and host_id == host.get("id")
        if step_cb:
            step_cb(f"Comprobando {method.upper()} a {target_ip} vía {cand_label}...")
        if method == "ping":
            ok, lat, err, scope, mac = _check_ping_with_jump_and_mac(
                target_ip,
                retries=retries,
                delay=delay,
                jump_host=cand["ip"],
                jump_user=cand["user"],
                jump_port=cand["port"],
                collect_mac=True,
                is_self=is_self,
            )
            if scope:
                jump_cache[("ping_ep_ok", *ep_key)] = False
                jump_cache[("ping_ep_err", *ep_key)] = err
                if scope == "host" and host_id is not None:
                    jump_cache[("ping_host_ok", host_id)] = False
                    jump_cache[("ping_host_err", host_id)] = err
                last_jump_error = err
                continue
            jump_cache[("ping_ep_ok", *ep_key)] = True
            return ok, False, lat, err, cand_label, mac

        ok, lat, err = check_ssh_host(
            target_ip,
            ssh_user=host.get("ssh_user") or "",
            ssh_port=int(host.get("ssh_port") or 22),
            retries=min(retries, 2),
            delay=delay,
            jump_host=cand["ip"],
            jump_user=cand["user"],
            jump_port=cand["port"],
        )
        if not ok and _is_ssh_jump_error(err, target_ip, cand["ip"]):
            jump_cache[("ssh_ep_ok", *ep_key)] = False
            jump_cache[("ssh_ep_err", *ep_key)] = err
            last_jump_error = err
            continue
        jump_cache[("ssh_ep_ok", *ep_key)] = True
        mac = _probe_mac_via_jump(cand["ip"], cand["user"], cand["port"], target_ip, is_self=is_self) if ok else ""
        return ok, False, lat, err, cand_label, mac

    if last_jump_error:
        return False, True, None, f"Ningún Jump Host operativo en {net_label} ({last_jump_error})", "", ""
    return False, True, None, f"Ningún Jump Host accesible en {net_label} ({len(candidates)} probados)", "", ""


def _probe_wireguard_target(
    method: str,
    host: Dict[str, Any],
    target_ip: str,
    wg_data: Dict[str, Any],
    jump_cache: Dict[Any, Any],
    retries: int,
    delay: int,
    step_cb: Optional[Callable[[str], None]] = None,
) -> Tuple[bool, bool, Optional[float], str, str]:
    """Probe a WireGuard IP via configured WG_HOST jump endpoint, or directly if WG_HOST is unset."""
    endpoints = _wg_jump_endpoints()
    if not endpoints:
        if step_cb:
            step_cb(f"Ejecutando {method.upper()} directo a {target_ip}...")
        if method == "ssh":
            ok, lat, err = check_ssh_host(
                target_ip,
                ssh_user=host.get("ssh_user") or "",
                ssh_port=int(host.get("ssh_port") or 22),
                retries=min(retries, 2),
                delay=delay,
            )
        else:
            ok, lat, err = check_ping(target_ip, retries=retries, delay=delay)
        return ok, False, lat, err, ""

    ordered: List[Tuple[str, str, int]] = []
    preferred = wg_data.get("jump") if isinstance(wg_data, dict) else None
    if isinstance(preferred, dict) and preferred.get("ip"):
        ordered.append((preferred["ip"], preferred.get("user") or endpoints[0][1], int(preferred.get("port") or 22)))
    for ep in endpoints:
        if ep not in ordered:
            ordered.append(ep)

    last_jump_error = ""
    for ep_ip, ep_user, ep_port in ordered:
        ep_key = (ep_ip, ep_user, ep_port)
        if method == "ping":
            if jump_cache.get(("ping_ep_ok", *ep_key)) is False:
                last_jump_error = jump_cache.get(("ping_ep_err", *ep_key)) or last_jump_error
                continue
        elif jump_cache.get(("ssh_ep_ok", *ep_key)) is False:
            last_jump_error = jump_cache.get(("ssh_ep_err", *ep_key)) or last_jump_error
            continue

        if step_cb:
            step_cb(f"Probando pasarela WireGuard ({ep_ip})...")
        if not _probe_jump_cached(ep_ip, ep_user, ep_port, jump_cache):
            continue

        jump_label = f"WireGuard ({ep_ip})"
        if step_cb:
            step_cb(f"Comprobando {method.upper()} a {target_ip} vía {jump_label}...")
        if method == "ping":
            ok, lat, err, scope, _ = _check_ping_with_jump_and_mac(
                target_ip,
                retries=retries,
                delay=delay,
                jump_host=ep_ip,
                jump_user=ep_user,
                jump_port=ep_port,
                collect_mac=False,
            )
            if scope:
                jump_cache[("ping_ep_ok", *ep_key)] = False
                jump_cache[("ping_ep_err", *ep_key)] = err
                last_jump_error = err
                continue
            jump_cache[("ping_ep_ok", *ep_key)] = True
            return ok, False, lat, err, jump_label

        ok, lat, err = check_ssh_host(
            target_ip,
            ssh_user=host.get("ssh_user") or "",
            ssh_port=int(host.get("ssh_port") or 22),
            retries=min(retries, 2),
            delay=delay,
            jump_host=ep_ip,
            jump_user=ep_user,
            jump_port=ep_port,
        )
        if not ok and _is_ssh_jump_error(err, target_ip, ep_ip):
            jump_cache[("ssh_ep_ok", *ep_key)] = False
            jump_cache[("ssh_ep_err", *ep_key)] = err
            last_jump_error = err
            continue
        jump_cache[("ssh_ep_ok", *ep_key)] = True
        return ok, False, lat, err, jump_label

    if last_jump_error:
        return False, True, None, f"Pasarela WireGuard no operativa ({last_jump_error})", ""
    return False, True, None, "Pasarela WireGuard inaccesible", ""


def _eval_zerotier(
    host: Dict[str, Any],
    zt_data: Dict[str, Any],
    fallback_ip: str,
    retries: int,
    delay: int,
) -> Tuple[bool, bool, Optional[float], str]:
    """Evaluate host connectivity via ZeroTier API (with optional ping fallback if unconfigured)."""
    if not zt_data.get("configured"):
        if fallback_ip:
            ok, lat, err = check_ping(fallback_ip, retries=retries, delay=delay)
            if not ok:
                err = f"ZT API no configurada; {err}"
            return ok, False, lat, err
        return False, True, None, "ZT API no configurada y sin IP ZeroTier"
    if zt_data.get("error"):
        return False, True, None, f"Error API ZeroTier: {zt_data['error']}"
    ip_zt = (host.get("ip_zerotier") or "").strip()
    node = zt_data["by_ip"].get(ip_zt) if ip_zt else None
    if not node:
        node = zt_data["by_name"].get(host["name"].lower())
    if node:
        is_online = bool(node["is_online"])
        return is_online, False, None, ("" if is_online else "Nodo desconectado en ZeroTier")
    return False, False, None, "Host no encontrado en ZeroTier"


def _eval_tailscale(
    host: Dict[str, Any],
    ts_data: Dict[str, Any],
    retries: int,
    delay: int,
) -> Tuple[bool, bool, Optional[float], str]:
    """Evaluate host connectivity via Headscale/Tailscale (with ping fallback)."""
    ip_ts = (host.get("ip_tailscale") or "").strip()
    if ts_data.get("configured") and not ts_data.get("error"):
        node = ts_data["by_ip"].get(ip_ts) if ip_ts else None
        if not node:
            node = ts_data["by_name"].get(host["name"].lower())
        if node:
            is_online = bool(node["is_online"])
            return is_online, False, None, ("" if is_online else "Nodo desconectado en Tailscale/Headscale")
        if ip_ts:
            ok, lat, err = check_ping(ip_ts, retries=1, delay=0)
            return ok, False, lat, err
        return False, False, None, "Host no encontrado en Tailscale/Headscale"
    if ts_data.get("error"):
        if ip_ts:
            ok, lat, err = check_ping(ip_ts, retries=1, delay=0)
            return ok, False, lat, err
        return False, True, None, ts_data["error"]
    if ip_ts:
        ok, lat, err = check_ping(ip_ts, retries=retries, delay=delay)
        return ok, False, lat, err
    return False, True, None, "Headscale/Tailscale no configurado y sin IP Tailscale"


def _eval_wireguard(
    host: Dict[str, Any],
    wg_data: Dict[str, Any],
    jump_cache: Dict[Any, Any],
    retries: int,
    delay: int,
    step_cb: Optional[Callable[[str], None]] = None,
) -> Tuple[bool, bool, Optional[float], str, str]:
    """Evaluate host connectivity via WireGuard add-on/wg show (with jump-ping fallback)."""
    ip_wg = (host.get("ip_wireguard") or "").strip()
    if wg_data.get("configured") and not wg_data.get("error"):
        node = wg_data["by_ip"].get(ip_wg) if ip_wg else None
        if not node:
            node = wg_data["by_name"].get(host["name"].lower())
        if node:
            is_online = bool(node["is_online"])
            return is_online, False, None, ("" if is_online else "Peer desconectado en WireGuard"), ""
        if ip_wg:
            return _probe_wireguard_target("ping", host, ip_wg, wg_data, jump_cache, retries=1, delay=0, step_cb=step_cb)
        return False, False, None, "Host no encontrado en WireGuard", ""
    if wg_data.get("error"):
        if ip_wg and not config.WG_HOST:
            ok, lat, err = check_ping(ip_wg, retries=1, delay=0)
            return ok, False, lat, err, ""
        return False, True, None, wg_data["error"], ""
    if ip_wg:
        ok, lat, err = check_ping(ip_wg, retries=retries, delay=delay)
        return ok, False, lat, err, ""
    return False, True, None, "WireGuard no configurado y sin IP WireGuard", ""


def _format_connection_step(
    ok: bool,
    skipped: bool,
    err: str = "",
    via: str = "",
    mac: str = "",
    ok_label: str = "Activa",
) -> Tuple[str, str]:
    """Return (step_status, detail_text) for a resolved connection check."""
    if skipped:
        return "skipped", err or "Comprobación omitida"
    if ok:
        parts = [ok_label]
        if via:
            parts.append(f"vía {via}")
        if mac:
            parts.append(f"MAC {mac}")
        return "ok", " · ".join(parts)
    parts = [err or "Sin respuesta"]
    if via:
        parts.append(f"vía {via}")
    return "fail", " · ".join(parts)


class _HostCheckTracker:
    """Thread-safe progress tracker for a background single-host check."""

    def __init__(self, job_id: str, host: Dict[str, Any], steps: List[Dict[str, Any]]):
        self.job_id = job_id
        self.host_id = host["id"]
        self.host_name = host["name"]
        self.monitor_method = (host.get("monitor_method") or "ping").lower()
        self.status = "running"
        self.progress = 5 if steps else 10
        self.current_step = "Iniciando comprobación..."
        self.started_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.finished_at: Optional[str] = None
        self.error = ""
        self.host: Optional[Dict[str, Any]] = None
        self.steps: List[Dict[str, Any]] = steps
        self._lock = threading.Lock()

    def _recompute_progress(self) -> None:
        if self.status == "done":
            self.progress = 100
            return
        total = len(self.steps)
        if total == 0:
            return
        done_weight = 0.0
        for st in self.steps:
            if st["status"] in ("ok", "fail", "skipped"):
                done_weight += 1.0
            elif st["status"] == "running":
                done_weight += 0.45
        pct = int(round((done_weight / (total + 0.5)) * 100))
        self.progress = max(self.progress, min(95, pct))

    def has_step(self, key: str) -> bool:
        with self._lock:
            return any(s["key"] == key for s in self.steps)

    def ensure_step(
        self,
        key: str,
        *,
        kind: str,
        label: str,
        target: str = "",
        method_hint: str = "",
        is_primary: bool = False,
    ) -> None:
        with self._lock:
            if any(s["key"] == key for s in self.steps):
                return
            insert_idx = len(self.steps)
            for idx, st in enumerate(self.steps):
                if st.get("kind") == "jump":
                    insert_idx = idx
                    break
            self.steps.insert(insert_idx, {
                "key": key,
                "kind": kind,
                "label": label,
                "target": target,
                "method_hint": method_hint,
                "is_primary": is_primary,
                "status": "pending",
                "detail": "En cola...",
                "latency_ms": None,
                "via": "",
            })

    def update_step(
        self,
        key: str,
        *,
        status: Optional[str] = None,
        detail: Optional[str] = None,
        latency_ms: Optional[float] = None,
        via: Optional[str] = None,
    ) -> None:
        with self._lock:
            step = next((s for s in self.steps if s["key"] == key), None)
            if not step:
                return
            if status is not None:
                step["status"] = status
            if detail is not None:
                step["detail"] = detail
            if latency_ms is not None:
                step["latency_ms"] = latency_ms
            if via is not None:
                step["via"] = via
            if status == "running" or (detail is not None and step["status"] == "running"):
                self.current_step = f"{step['label']}: {step['detail']}"
            self._recompute_progress()

    def set_phase(self, text: str, progress: Optional[int] = None) -> None:
        with self._lock:
            self.current_step = text
            if progress is not None:
                self.progress = max(self.progress, min(99, progress))

    def complete(self, updated_host: Optional[Dict[str, Any]], summary_text: str = "") -> None:
        with self._lock:
            self.status = "done"
            self.progress = 100
            self.finished_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            self.host = updated_host
            if summary_text:
                self.current_step = summary_text
            elif updated_host:
                lat = updated_host.get("latency_ms")
                lat_txt = f" ({lat} ms)" if lat is not None else ""
                self.current_step = f"Completado · {updated_host.get('status', 'OK')}{lat_txt}"
            else:
                self.current_step = "Comprobación completada"

    def fail(self, error_msg: str) -> None:
        with self._lock:
            self.status = "error"
            self.error = error_msg
            self.finished_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            self.current_step = f"Error: {error_msg}"

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "job_id": self.job_id,
                "host_id": self.host_id,
                "host_name": self.host_name,
                "monitor_method": self.monitor_method,
                "status": self.status,
                "progress": self.progress,
                "current_step": self.current_step,
                "started_at": self.started_at,
                "finished_at": self.finished_at,
                "error": self.error,
                "steps": [dict(s) for s in self.steps],
                "host": dict(self.host) if isinstance(self.host, dict) else self.host,
            }


def _evaluate_multi_host(
    host: Dict[str, Any],
    zt_data: Dict[str, Any],
    ts_data: Dict[str, Any],
    wg_data: Dict[str, Any],
    jump_cache: Dict[Any, Any],
    all_hosts: List[Dict[str, Any]],
    tracker: Optional[_HostCheckTracker] = None,
) -> Dict[str, Any]:
    """Evaluate all configured interfaces of host; ONLINE if any interface is active."""
    ip_local = (host.get("ip_local") or "").strip()
    ip_zt = (host.get("ip_zerotier") or "").strip()
    ip_ts = (host.get("ip_tailscale") or "").strip()
    ip_wg = (host.get("ip_wireguard") or "").strip()
    wg_by_name = wg_data.get("by_name") or {}
    has_wg_peer = bool(ip_wg) or (
        wg_data.get("configured") and not wg_data.get("error") and host["name"].lower() in wg_by_name
    )

    local_online = False
    zerotier_online = False
    tailscale_online = False
    wireguard_online = False
    observed_mac = ""
    last_jump_host = ""
    latency_ms: Optional[float] = None
    active_sources: List[Tuple[str, str, Optional[float]]] = []
    skip_errors: List[str] = []
    completed_checks = 0

    if ip_zt:
        if tracker:
            tracker.update_step("conn_zerotier", status="running", detail=f"Comprobando {ip_zt}...")
        ok_zt, sk_zt, lat_zt, err_zt = _eval_zerotier(host, zt_data, ip_zt, retries=1, delay=0)
        if tracker:
            st_zt, det_zt = _format_connection_step(ok_zt, sk_zt, err=err_zt, ok_label="Activa (nodo conectado)")
            tracker.update_step("conn_zerotier", status=st_zt, detail=det_zt, latency_ms=lat_zt)
        if sk_zt:
            if err_zt:
                skip_errors.append(err_zt)
        else:
            completed_checks += 1
            zerotier_online = bool(ok_zt)
            if ok_zt:
                active_sources.append(("zerotier", ip_zt, lat_zt))

    if ip_ts:
        if tracker:
            tracker.update_step("conn_tailscale", status="running", detail=f"Comprobando {ip_ts}...")
        ok_ts, sk_ts, lat_ts, err_ts = _eval_tailscale(host, ts_data, retries=1, delay=0)
        if tracker:
            st_ts, det_ts = _format_connection_step(ok_ts, sk_ts, err=err_ts, ok_label="Activa (nodo conectado)")
            tracker.update_step("conn_tailscale", status=st_ts, detail=det_ts, latency_ms=lat_ts)
        if sk_ts:
            if err_ts:
                skip_errors.append(err_ts)
        else:
            completed_checks += 1
            tailscale_online = bool(ok_ts)
            if ok_ts:
                active_sources.append(("tailscale", ip_ts, lat_ts))

    if has_wg_peer:
        if tracker:
            tracker.ensure_step(
                "conn_wireguard",
                kind="connection",
                label="WireGuard",
                target=ip_wg or host["name"],
                method_hint="Peer / Pasarela",
            )
            tracker.update_step("conn_wireguard", status="running", detail=f"Comprobando {ip_wg or host['name']}...")
        wg_cb = (lambda msg: tracker.update_step("conn_wireguard", detail=msg)) if tracker else None
        ok_wg, sk_wg, lat_wg, err_wg, j_wg = _eval_wireguard(host, wg_data, jump_cache, retries=1, delay=0, step_cb=wg_cb)
        if tracker:
            st_wg, det_wg = _format_connection_step(ok_wg, sk_wg, err=err_wg, via=j_wg, ok_label="Activa")
            tracker.update_step("conn_wireguard", status=st_wg, detail=det_wg, latency_ms=lat_wg, via=j_wg)
        if sk_wg:
            if err_wg:
                skip_errors.append(err_wg)
        else:
            completed_checks += 1
            wireguard_online = bool(ok_wg)
            if ok_wg:
                active_sources.append(("wireguard", ip_wg or host["name"], lat_wg))
                if j_wg and not last_jump_host:
                    last_jump_host = j_wg

    if ip_local:
        if tracker:
            tracker.update_step("conn_local", status="running", detail=f"Comprobando {ip_local}...")
        loc_cb = (lambda msg: tracker.update_step("conn_local", detail=msg)) if tracker else None
        ok_loc, sk_loc, lat_loc, err_loc, j_loc, mac_loc = _probe_target_with_dynamic_jump(
            method="ping",
            host=host,
            target_ip=ip_local,
            target_source="local",
            all_hosts=all_hosts,
            zt_data=zt_data,
            ts_data=ts_data,
            jump_cache=jump_cache,
            retries=1,
            delay=0,
            step_cb=loc_cb,
        )
        observed_mac = mac_loc
        if tracker:
            st_loc, det_loc = _format_connection_step(ok_loc, sk_loc, err=err_loc, via=j_loc, mac=mac_loc)
            tracker.update_step("conn_local", status=st_loc, detail=det_loc, latency_ms=lat_loc, via=j_loc)
        if sk_loc:
            if err_loc:
                skip_errors.append(err_loc)
        else:
            completed_checks += 1
            local_online = bool(ok_loc)
            if ok_loc:
                active_sources.append(("local", ip_local, lat_loc))
                if j_loc:
                    last_jump_host = j_loc

    iface_states = {
        "local_online": local_online,
        "zerotier_online": zerotier_online,
        "tailscale_online": tailscale_online,
        "wireguard_online": wireguard_online,
        "observed_mac": observed_mac,
    }

    if active_sources:
        # Prefer local -> tailscale -> wireguard -> zerotier for display/alerts
        prio = {"local": 0, "tailscale": 1, "wireguard": 2, "zerotier": 3}
        active_sources.sort(key=lambda item: prio.get(item[0], 9))
        best_src, best_ip, best_lat = active_sources[0]
        if best_lat is None:
            for _, _, cand_lat in active_sources:
                if cand_lat is not None:
                    best_lat = cand_lat
                    break
        return {
            "is_online": True,
            "skip_check": False,
            "latency_ms": best_lat,
            "last_error": "",
            "target_ip": best_ip,
            "target_source": best_src,
            "last_jump_host": last_jump_host,
            "observed_mac": observed_mac,
            "iface_states": iface_states,
        }

    fallback_ip, fallback_src = resolve_target_ip(host)
    if not (ip_local or ip_zt or ip_ts or has_wg_peer):
        return {
            "is_online": False,
            "skip_check": True,
            "latency_ms": None,
            "last_error": "Sin IPs ni interfaces configuradas",
            "target_ip": fallback_ip,
            "target_source": fallback_src,
            "last_jump_host": "",
            "observed_mac": "",
            "iface_states": iface_states,
        }
    if completed_checks == 0:
        return {
            "is_online": False,
            "skip_check": True,
            "latency_ms": None,
            "last_error": "; ".join(skip_errors) or "No se pudo comprobar ninguna red",
            "target_ip": fallback_ip,
            "target_source": fallback_src,
            "last_jump_host": "",
            "observed_mac": "",
            "iface_states": iface_states,
        }
    return {
        "is_online": False,
        "skip_check": False,
        "latency_ms": latency_ms,
        "last_error": "Sin conexión en ninguna red configurada",
        "target_ip": fallback_ip,
        "target_source": fallback_src,
        "last_jump_host": last_jump_host,
        "observed_mac": observed_mac,
        "iface_states": iface_states,
    }


def _evaluate_host(
    host: Dict[str, Any],
    zt_data: Dict[str, Any],
    ts_data: Dict[str, Any],
    jump_cache: Dict[Any, Any],
    retries: int,
    delay: int,
    now: datetime,
    all_hosts: Optional[List[Dict[str, Any]]] = None,
    wg_data: Optional[Dict[str, Any]] = None,
    tracker: Optional[_HostCheckTracker] = None,
) -> Dict[str, Any]:
    method = (host.get("monitor_method") or "ping").lower()
    target_ip, target_source = resolve_target_ip(host)
    wg_data = wg_data or {"configured": False, "by_ip": {}, "by_name": {}, "error": "", "jump": None}

    is_online = False
    skip_check = False
    latency_ms: Optional[float] = None
    last_error = ""
    last_jump_host = ""
    observed_mac = ""
    iface_states: Optional[Dict[str, Any]] = None

    primary_key = None
    if method in ("zerotier", "tailscale", "wireguard"):
        primary_key = f"conn_{method}"
    elif method != "multi":
        primary_key = "conn_none" if target_source == "none" else f"conn_{target_source}"

    if tracker and primary_key:
        tracker.update_step(primary_key, status="running", detail=f"Comprobando {target_ip or host['name']} ({method.upper()})...")
    primary_cb = (lambda msg: tracker.update_step(primary_key, detail=msg)) if (tracker and primary_key) else None

    if method == "multi":
        multi_res = _evaluate_multi_host(
            host, zt_data, ts_data, wg_data, jump_cache, all_hosts or [], tracker=tracker,
        )
        is_online = multi_res["is_online"]
        skip_check = multi_res["skip_check"]
        latency_ms = multi_res["latency_ms"]
        last_error = multi_res["last_error"]
        target_ip = multi_res["target_ip"]
        target_source = multi_res["target_source"]
        last_jump_host = multi_res["last_jump_host"]
        observed_mac = multi_res["observed_mac"]
        iface_states = multi_res["iface_states"]

    elif method == "zerotier":
        is_online, skip_check, latency_ms, last_error = _eval_zerotier(
            host, zt_data, target_ip, retries=retries, delay=delay,
        )

    elif method == "tailscale":
        is_online, skip_check, latency_ms, last_error = _eval_tailscale(
            host, ts_data, retries=retries, delay=delay,
        )

    elif method == "wireguard":
        is_online, skip_check, latency_ms, last_error, last_jump_host = _eval_wireguard(
            host, wg_data, jump_cache, retries=retries, delay=delay, step_cb=primary_cb,
        )

    elif method == "ssh":
        if not target_ip:
            skip_check = True
            last_error = "Sin IP para comprobar SSH"
        elif target_source == "wireguard":
            is_online, skip_check, latency_ms, last_error, last_jump_host = _probe_wireguard_target(
                "ssh", host, target_ip, wg_data, jump_cache, retries=retries, delay=delay, step_cb=primary_cb,
            )
        else:
            is_online, skip_check, latency_ms, last_error, last_jump_host, observed_mac = _probe_target_with_dynamic_jump(
                method="ssh",
                host=host,
                target_ip=target_ip,
                target_source=target_source,
                all_hosts=all_hosts or [],
                zt_data=zt_data,
                ts_data=ts_data,
                jump_cache=jump_cache,
                retries=retries,
                delay=delay,
                step_cb=primary_cb,
            )

    else:  # ping
        if not target_ip:
            skip_check = True
            last_error = "Sin IP para ping"
        elif target_source == "wireguard":
            is_online, skip_check, latency_ms, last_error, last_jump_host = _probe_wireguard_target(
                "ping", host, target_ip, wg_data, jump_cache, retries=retries, delay=delay, step_cb=primary_cb,
            )
        else:
            is_online, skip_check, latency_ms, last_error, last_jump_host, observed_mac = _probe_target_with_dynamic_jump(
                method="ping",
                host=host,
                target_ip=target_ip,
                target_source=target_source,
                all_hosts=all_hosts or [],
                zt_data=zt_data,
                ts_data=ts_data,
                jump_cache=jump_cache,
                retries=retries,
                delay=delay,
                step_cb=primary_cb,
            )

    if tracker and primary_key:
        ok_lbl = "Activa (nodo conectado)" if method in ("zerotier", "tailscale") and latency_ms is None else "Activa"
        st_p, det_p = _format_connection_step(
            is_online, skip_check, err=last_error, via=last_jump_host, mac=observed_mac, ok_label=ok_lbl,
        )
        tracker.update_step(primary_key, status=st_p, detail=det_p, latency_ms=latency_ms, via=last_jump_host)

    if skip_check:
        new_status = host.get("status") or "UNKNOWN"
    else:
        scheduled_online = is_within_schedule(host.get("schedule", "libre"), now.hour)
        courtesy_active = is_courtesy_period(host.get("schedule", "libre"), now)
        if is_online:
            new_status = "ONLINE"
        elif scheduled_online:
            new_status = "OFFLINE (Cortesía)" if courtesy_active else "OFFLINE"
        else:
            new_status = "OFFLINE (Scheduled)"

    res = {
        "is_online": is_online,
        "skip_check": skip_check,
        "new_status": new_status,
        "latency_ms": latency_ms,
        "last_error": last_error,
        "target_ip": target_ip,
        "target_source": target_source,
        "last_jump_host": last_jump_host,
        "observed_mac": observed_mac,
    }
    if iface_states is not None:
        res["iface_states"] = iface_states
    return res


def _jump_cache_ip_ok(jump_cache: Dict[Any, Any], ip: str) -> bool:
    return any(
        isinstance(k, tuple) and len(k) == 3 and k[0] == ip and bool(v)
        for k, v in jump_cache.items()
    )


def _probe_overlay_interface(
    ip: str,
    source_name: str,
    primary_source: str,
    primary_online: bool,
    primary_skipped: bool,
    overlay_data: Dict[str, Any],
    jump_cache: Dict[Any, Any],
    fallback_ping_when_missing: bool,
) -> Tuple[bool, Optional[float], str]:
    """Return (is_online, latency_ms, detail) for an overlay IP (zerotier/tailscale)."""
    if not ip:
        return False, None, ""
    if primary_source == source_name and not primary_skipped:
        return bool(primary_online), None, ""
    if overlay_data.get("configured") and not overlay_data.get("error"):
        node = (overlay_data.get("by_ip") or {}).get(ip)
        if node is not None:
            ok = bool(node.get("is_online"))
            return ok, None, ("Activa (nodo conectado)" if ok else "Desconectada en red overlay")
        if _jump_cache_ip_ok(jump_cache, ip):
            return True, None, "Activa (accesible por SSH)"
        if fallback_ping_when_missing:
            ok, lat, err = check_ping(ip, retries=1, delay=0)
            return ok, lat, ("Activa" if ok else (err or "Sin respuesta ping"))
        return False, None, "Host no encontrado en overlay"
    if _jump_cache_ip_ok(jump_cache, ip):
        return True, None, "Activa (accesible por SSH)"
    ok, lat, err = check_ping(ip, retries=1, delay=0)
    return ok, lat, ("Activa" if ok else (err or "Sin respuesta ping"))


def _check_overlay_online(
    ip: str,
    source_name: str,
    primary_source: str,
    primary_online: bool,
    primary_skipped: bool,
    overlay_data: Dict[str, Any],
    jump_cache: Dict[Any, Any],
    fallback_ping_when_missing: bool,
) -> bool:
    """Return True if an overlay IP (zerotier/tailscale) is currently active."""
    ok, _, _ = _probe_overlay_interface(
        ip, source_name, primary_source, primary_online, primary_skipped,
        overlay_data, jump_cache, fallback_ping_when_missing,
    )
    return ok


def _evaluate_interface_states(
    host: Dict[str, Any],
    primary_source: str,
    primary_online: bool,
    primary_skipped: bool,
    zt_data: Dict[str, Any],
    ts_data: Dict[str, Any],
    jump_cache: Dict[Any, Any],
    all_hosts: List[Dict[str, Any]],
    wg_data: Optional[Dict[str, Any]] = None,
    tracker: Optional[_HostCheckTracker] = None,
) -> Dict[str, Any]:
    """Evaluate active connectivity for local, zerotier, tailscale, and wireguard IPs and any observed LAN MAC."""
    ip_local = (host.get("ip_local") or "").strip()
    ip_zt = (host.get("ip_zerotier") or "").strip()
    ip_ts = (host.get("ip_tailscale") or "").strip()
    ip_wg = (host.get("ip_wireguard") or "").strip()
    wg_data = wg_data or {"configured": False, "by_ip": {}, "by_name": {}, "error": "", "jump": None}
    observed_mac = ""

    if not ip_local:
        local_online = False
    elif primary_source == "local":
        local_online = bool(primary_online and not primary_skipped)
    else:
        if tracker:
            tracker.update_step("conn_local", status="running", detail=f"Comprobando {ip_local}...")
        loc_cb = (lambda msg: tracker.update_step("conn_local", detail=msg)) if tracker else None
        ok, skipped, lat_loc, err_loc, j_loc, observed_mac = _probe_target_with_dynamic_jump(
            method="ping",
            host=host,
            target_ip=ip_local,
            target_source="local",
            all_hosts=all_hosts,
            zt_data=zt_data,
            ts_data=ts_data,
            jump_cache=jump_cache,
            retries=1,
            delay=0,
            step_cb=loc_cb,
        )
        local_online = bool(ok and not skipped)
        if tracker:
            st_loc, det_loc = _format_connection_step(ok, skipped, err=err_loc, via=j_loc, mac=observed_mac)
            tracker.update_step("conn_local", status=st_loc, detail=det_loc, latency_ms=lat_loc, via=j_loc)

    if ip_zt and not (primary_source == "zerotier" and not primary_skipped):
        if tracker:
            tracker.update_step("conn_zerotier", status="running", detail=f"Comprobando {ip_zt}...")
        zerotier_online, lat_zt, det_zt = _probe_overlay_interface(
            ip_zt, "zerotier", primary_source, primary_online, primary_skipped,
            zt_data, jump_cache, fallback_ping_when_missing=False,
        )
        if tracker:
            tracker.update_step(
                "conn_zerotier",
                status=("ok" if zerotier_online else "fail"),
                detail=det_zt,
                latency_ms=lat_zt,
            )
    else:
        zerotier_online = _check_overlay_online(
            ip_zt, "zerotier", primary_source, primary_online, primary_skipped,
            zt_data, jump_cache, fallback_ping_when_missing=False,
        )

    if ip_ts and not (primary_source == "tailscale" and not primary_skipped):
        if tracker:
            tracker.update_step("conn_tailscale", status="running", detail=f"Comprobando {ip_ts}...")
        tailscale_online, lat_ts, det_ts = _probe_overlay_interface(
            ip_ts, "tailscale", primary_source, primary_online, primary_skipped,
            ts_data, jump_cache, fallback_ping_when_missing=True,
        )
        if tracker:
            tracker.update_step(
                "conn_tailscale",
                status=("ok" if tailscale_online else "fail"),
                detail=det_ts,
                latency_ms=lat_ts,
            )
    else:
        tailscale_online = _check_overlay_online(
            ip_ts, "tailscale", primary_source, primary_online, primary_skipped,
            ts_data, jump_cache, fallback_ping_when_missing=True,
        )

    if not ip_wg:
        wireguard_online = False
    elif primary_source == "wireguard" and not primary_skipped:
        wireguard_online = bool(primary_online)
    elif wg_data.get("configured") and not wg_data.get("error"):
        if tracker:
            tracker.update_step("conn_wireguard", status="running", detail=f"Comprobando {ip_wg}...")
        wg_node = (wg_data.get("by_ip") or {}).get(ip_wg) or (wg_data.get("by_name") or {}).get((host.get("name") or "").lower())
        if wg_node is not None:
            wireguard_online = bool(wg_node.get("is_online"))
            if tracker:
                tracker.update_step(
                    "conn_wireguard",
                    status=("ok" if wireguard_online else "fail"),
                    detail=("Activa (handshake reciente)" if wireguard_online else "Peer desconectado en WireGuard"),
                )
        else:
            wg_cb = (lambda msg: tracker.update_step("conn_wireguard", detail=msg)) if tracker else None
            ok_wg, skipped_wg, lat_wg, err_wg, j_wg = _probe_wireguard_target(
                "ping", host, ip_wg, wg_data, jump_cache, retries=1, delay=0, step_cb=wg_cb,
            )
            wireguard_online = bool(ok_wg and not skipped_wg)
            if tracker:
                st_wg, det_wg = _format_connection_step(ok_wg, skipped_wg, err=err_wg, via=j_wg)
                tracker.update_step("conn_wireguard", status=st_wg, detail=det_wg, latency_ms=lat_wg, via=j_wg)
    elif wg_data.get("error"):
        wireguard_online = False
        if tracker:
            tracker.update_step("conn_wireguard", status="skipped", detail=wg_data["error"])
    else:
        if tracker:
            tracker.update_step("conn_wireguard", status="running", detail=f"Comprobando {ip_wg}...")
        ok_wg, lat_wg, err_wg = check_ping(ip_wg, retries=1, delay=0)
        wireguard_online = bool(ok_wg)
        if tracker:
            st_wg, det_wg = _format_connection_step(ok_wg, False, err=err_wg)
            tracker.update_step("conn_wireguard", status=st_wg, detail=det_wg, latency_ms=lat_wg)

    return {
        "local_online": local_online,
        "zerotier_online": zerotier_online,
        "tailscale_online": tailscale_online,
        "wireguard_online": wireguard_online,
        "observed_mac": observed_mac,
    }


def _resolve_detected_mac_update(result: Dict[str, Any], iface: Dict[str, Any]) -> Optional[str]:
    """Return observed MAC if detected, '' to clear mismatch when offline, or None to keep unchanged."""
    observed_mac = result.get("observed_mac") or iface.get("observed_mac") or ""
    if observed_mac:
        return observed_mac
    if not result.get("skip_check") and not result.get("is_online"):
        return ""
    if result.get("target_source") != "local" and not iface.get("local_online"):
        return ""
    return None


def _maybe_recover_local_ip_by_mac(
    host: Dict[str, Any],
    result: Dict[str, Any],
    iface: Dict[str, Any],
    all_hosts: List[Dict[str, Any]],
    zt_data: Dict[str, Any],
    ts_data: Dict[str, Any],
    jump_cache: Dict[Any, Any],
    retries: int,
    delay: int,
    now: datetime,
    wg_data: Optional[Dict[str, Any]] = None,
    tracker: Optional[_HostCheckTracker] = None,
    force: bool = False,
) -> Tuple[Dict[str, Any], Dict[str, Any], Optional[Dict[str, Any]]]:
    """If host's local IP stopped answering, look for its saved MAC in its LAN.

    On a verified match at a different IP, ip_local is updated in the
    database, the host dict is mutated, and the host is re-evaluated so the
    caller persists the fresh status. Returns (result, iface, ip_change),
    where ip_change is None when nothing was relocated.
    """
    mac = database.normalize_mac(host.get("mac") or "")
    old_ip = (host.get("ip_local") or "").strip()
    if not mac:
        return result, iface, None
    # The old IP may answer again because DHCP gave it to a different
    # device; a MAC mismatch there is as much a sign of an IP change as
    # no answer at all.
    observed_mac = database.normalize_mac(result.get("observed_mac") or iface.get("observed_mac") or "")
    mac_mismatch = bool(observed_mac and observed_mac != mac)
    if iface.get("local_online") and not mac_mismatch:
        return result, iface, None
    if result.get("skip_check") and old_ip and not mac_mismatch:
        # The check itself could not run (e.g. no jump host reachable);
        # a LAN scan would fail the same way.
        return result, iface, None
    remote_net = _remote_network_for_host(host)
    if not remote_net:
        return result, iface, None
    scan_net = _mac_scan_network(host, remote_net)
    if scan_net is None:
        return result, iface, None
    cidr = str(scan_net)

    if tracker:
        tracker.ensure_step(
            "mac_ip_recovery",
            kind="connection",
            label="Búsqueda por MAC",
            target=mac,
            method_hint=f"Escaneo {cidr} vía Jump",
        )
        tracker.update_step(
            "mac_ip_recovery",
            status="running",
            detail=f"Buscando la MAC {mac} en {cidr}...",
        )

    def _tracker_done(status: str, detail: str) -> None:
        if tracker:
            tracker.update_step("mac_ip_recovery", status=status, detail=detail)

    candidates = _collect_dynamic_jump_candidates(
        remote_net=remote_net,
        all_hosts=all_hosts,
        zt_data=zt_data,
        ts_data=ts_data,
        exclude_host_id=host.get("id"),
    )
    if not candidates:
        _tracker_done("skipped", f"Sin Jump Host disponible en {remote_net.get('name') or cidr}")
        return result, iface, None

    for cand in candidates:
        cand_label = f"{cand['host_name']} ({cand['ip']})"
        if not _probe_jump_cached(cand["ip"], cand["user"], cand["port"], jump_cache):
            continue
        entries = _scan_lan_neigh_entries(cand, cidr, jump_cache, force=force)
        if entries is None:
            continue

        matches = [
            (ip, state) for ip, entry_mac, state in entries
            if entry_mac == mac and ipaddress.ip_address(ip) in scan_net
        ]
        matches.sort(key=lambda item: _NEIGH_STATE_RANK.get(item[1], 9))
        if not matches:
            _tracker_done("fail", f"MAC {mac} no localizada en {cidr} vía {cand_label}")
            return result, iface, None

        for new_ip, _state in matches:
            ok, _lat, _err, _scope, observed_mac = _check_ping_with_jump_and_mac(
                new_ip,
                retries=2,
                delay=1,
                jump_host=cand["ip"],
                jump_user=cand["user"],
                jump_port=cand["port"],
                collect_mac=True,
                is_self=cand.get("host_id") is not None and cand.get("host_id") == host.get("id"),
            )
            if not ok or observed_mac != mac:
                continue

            if new_ip == old_ip:
                # Same IP after all; the earlier failure was transient.
                _tracker_done("ok", f"MAC localizada en la misma IP {new_ip} vía {cand_label}")
                new_result = _evaluate_host(
                    host, zt_data, ts_data, jump_cache, retries, delay, now,
                    all_hosts=all_hosts, wg_data=wg_data, tracker=tracker,
                )
                new_iface = new_result.get("iface_states") or _evaluate_interface_states(
                    host, new_result["target_source"], new_result["is_online"], new_result["skip_check"],
                    zt_data, ts_data, jump_cache, all_hosts, wg_data=wg_data, tracker=tracker,
                )
                return new_result, new_iface, None

            updated = database.update_host_local_ip(host["id"], old_ip, new_ip, detected_mac=mac)
            if not updated:
                _tracker_done("skipped", "La IP local cambió mientras se escaneaba; no se sobrescribe")
                return result, iface, None

            host["ip_local"] = new_ip
            host["detected_mac"] = mac
            host["local_online"] = True
            for other in all_hosts:
                if other.get("id") == host.get("id"):
                    other["ip_local"] = new_ip
                    other["detected_mac"] = mac
                    other["local_online"] = True

            if old_ip:
                message = f"IP local actualizada por MAC {mac}: {old_ip} → {new_ip}"
            else:
                message = f"IP local detectada por MAC {mac}: {new_ip}"
            print(f"[HOSTMON] {host['name']}: {message} (vía {cand_label})", flush=True)
            _tracker_done("ok", f"{message} vía {cand_label}")

            new_result = _evaluate_host(
                host, zt_data, ts_data, jump_cache, retries, delay, now,
                all_hosts=all_hosts, wg_data=wg_data, tracker=tracker,
            )
            new_iface = new_result.get("iface_states") or _evaluate_interface_states(
                host, new_result["target_source"], new_result["is_online"], new_result["skip_check"],
                zt_data, ts_data, jump_cache, all_hosts, wg_data=wg_data, tracker=tracker,
            )
            ip_change = {
                "old_ip": old_ip,
                "new_ip": new_ip,
                "mac": mac,
                "jump_host": cand_label,
                "message": message,
            }
            return new_result, new_iface, ip_change

        _tracker_done(
            "fail",
            f"MAC {mac} vista en {cidr} vía {cand_label}, pero sin ping verificado con esa MAC",
        )
        return result, iface, None

    _tracker_done("skipped", f"Ningún Jump Host accesible para escanear {cidr}")
    return result, iface, None


def _build_alert(
    host: Dict[str, Any],
    old_status: str,
    new_status: str,
    target_ip: str,
    settings: Dict[str, str],
    ip_change: Optional[Dict[str, Any]] = None,
) -> Optional[str]:
    if host.get("mute"):
        return None
    if ip_change:
        old_ip = ip_change.get("old_ip") or "sin IP"
        return (
            f"🔄 INFO: {host['name']} ha cambiado de IP local: {old_ip} → {ip_change['new_ip']} "
            f"(detectado por su MAC {ip_change['mac']}; estado: {new_status})."
        )
    if old_status == new_status:
        return None

    notify_offline = settings.get("notify_offline", "true") == "true"
    notify_online = settings.get("notify_online", "true") == "true"
    notify_off_schedule = settings.get("notify_off_schedule", "true") == "true"

    schedule = (host.get("schedule") or "libre").strip()
    now_hour = datetime.now().hour
    scheduled_online = is_within_schedule(schedule, now_hour)
    ip_label = f" ({target_ip})" if target_ip else ""

    if new_status == "OFFLINE" and notify_offline:
        return f"🔴 ALERTA: {host['name']}{ip_label} ha pasado a OFFLINE (horario: {schedule})."
    if new_status == "ONLINE" and old_status != "UNKNOWN":
        if scheduled_online and notify_online:
            return f"🟢 INFO: {host['name']}{ip_label} vuelve a estar ONLINE."
        if not scheduled_online and notify_off_schedule:
            if schedule.lower() in ON_DEMAND_VALUES:
                return f"ℹ️ INFO: {host['name']}{ip_label} se ha conectado."
            return f"⚠️ ATENCIÓN: {host['name']}{ip_label} se ha conectado FUERA DE HORARIO ({schedule})."
    return None


def _needs_dynamic_jump(host: Dict[str, Any]) -> bool:
    method = (host.get("monitor_method") or "ping").lower()
    if method == "multi":
        return bool((host.get("ip_local") or "").strip()) and _remote_network_for_host(host) is not None
    if method not in ("ping", "ssh"):
        return False
    _, target_source = resolve_target_ip(host)
    if target_source != "local":
        return False
    return _remote_network_for_host(host) is not None


def _build_host_check_plan(host: Dict[str, Any], networks: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Build the ordered list of connection/resolution steps expected for a host check."""
    method = (host.get("monitor_method") or "ping").lower()
    target_ip, target_source = resolve_target_ip(host)
    ip_local = (host.get("ip_local") or "").strip()
    ip_zt = (host.get("ip_zerotier") or "").strip()
    ip_ts = (host.get("ip_tailscale") or "").strip()
    ip_wg = (host.get("ip_wireguard") or "").strip()
    remote_net = _remote_network_for_host(host)
    remote_nets = _remote_networks_with_cidr(networks)

    needs_dyn = _needs_dynamic_jump(host)
    needs_zt = (method == "zerotier") or needs_dyn or bool(ip_zt)
    needs_ts = (method == "tailscale") or needs_dyn or bool(ip_ts)
    needs_wg = (method in ("wireguard", "multi")) or (target_source == "wireguard") or bool(ip_wg)

    steps: List[Dict[str, Any]] = []

    def add_step(key: str, kind: str, label: str, target: str = "", method_hint: str = "", is_primary: bool = False) -> None:
        if any(s["key"] == key for s in steps):
            return
        steps.append({
            "key": key,
            "kind": kind,
            "label": label,
            "target": target,
            "method_hint": method_hint,
            "is_primary": is_primary,
            "status": "pending",
            "detail": "En cola...",
            "latency_ms": None,
            "via": "",
        })

    if needs_zt and config.ZT_TOKEN and config.ZT_NETWORK:
        add_step("api_zt", "overlay", "API ZeroTier", target=config.ZT_NETWORK, method_hint="API")
    if needs_ts and (
        (config.HEADSCALE_URL and config.HEADSCALE_API_KEY)
        or (config.TAILSCALE_SOCKET and os.path.exists(config.TAILSCALE_SOCKET))
    ):
        add_step("api_ts", "overlay", "Tailscale / Headscale", target="", method_hint="API / Socket")
    if needs_wg and config.WG_HOST:
        add_step("api_wg", "overlay", "Pasarela WireGuard", target=config.WG_HOST, method_hint="SSH / Add-on")

    local_hint = f"{'SSH' if (method == 'ssh' and target_source == 'local') else 'Ping'} · {'Jump' if remote_net else 'directo'}"
    conn_defs = {
        "local": ("conn_local", "Red Local / Pública", ip_local, local_hint),
        "zerotier": ("conn_zerotier", "ZeroTier", ip_zt or host["name"], "API / Ping"),
        "tailscale": ("conn_tailscale", "Tailscale", ip_ts or host["name"], "API / Ping"),
        "wireguard": ("conn_wireguard", "WireGuard", ip_wg or host["name"], "Peer / Pasarela"),
    }

    def add_conn(src: str, is_primary: bool = False, hint_override: Optional[str] = None) -> None:
        c_key, c_lbl, c_tgt, c_hint = conn_defs[src]
        add_step(
            c_key,
            "connection",
            c_lbl,
            target=c_tgt,
            method_hint=hint_override or c_hint,
            is_primary=is_primary,
        )

    if method == "multi":
        if ip_zt:
            add_conn("zerotier")
        if ip_ts:
            add_conn("tailscale")
        if ip_wg:
            add_conn("wireguard")
        if ip_local:
            add_conn("local")
        if not (ip_zt or ip_ts or ip_wg or ip_local):
            add_step("conn_none", "connection", "Conexiones", target="Sin IPs", method_hint="Multi-red", is_primary=True)
    else:
        primary_src = method if method in ("zerotier", "tailscale", "wireguard") else target_source
        if primary_src == "none":
            add_step("conn_none", "connection", "Conexión principal", target="Sin IP", method_hint=method.upper(), is_primary=True)
        else:
            hint_ovr = f"SSH · {primary_src.title()}" if (method == "ssh" and primary_src != "local") else None
            add_conn(primary_src, is_primary=True, hint_override=hint_ovr)

        if ip_local and primary_src != "local":
            add_conn("local", hint_override=f"Ping · {'Jump' if remote_net else 'directo'}")
        if ip_zt and primary_src != "zerotier":
            add_conn("zerotier")
        if ip_ts and primary_src != "tailscale":
            add_conn("tailscale")
        if ip_wg and primary_src != "wireguard":
            add_conn("wireguard")

    if _host_can_be_jump(host, remote_nets):
        add_step("jump_role", "jump", "Rol Jump Host", target=host.get("ssh_user") or "SSH", method_hint="SSH + deps")

    return steps


def _prune_host_check_jobs_locked() -> None:
    if len(_host_check_jobs) <= _MAX_HOST_CHECK_JOBS:
        return
    finished = [jid for jid, job in _host_check_jobs.items() if job.status != "running"]
    for jid in finished[:max(0, len(_host_check_jobs) - _MAX_HOST_CHECK_JOBS)]:
        _host_check_jobs.pop(jid, None)


def get_host_check_job(job_id: str) -> Optional[Dict[str, Any]]:
    with _host_check_jobs_lock:
        tracker = _host_check_jobs.get(job_id)
        return tracker.snapshot() if tracker else None


def start_host_check_job(host_id: int) -> Optional[Dict[str, Any]]:
    """Launch a background single-host check and return its initial job snapshot."""
    host = database.get_host(host_id)
    if not host:
        return None

    with _host_check_jobs_lock:
        for existing in _host_check_jobs.values():
            if existing.host_id == host_id and existing.status == "running":
                return existing.snapshot()

        if not host.get("enabled", True):
            job_id = uuid.uuid4().hex
            steps = [{
                "key": "paused",
                "kind": "connection",
                "label": "Monitorización pausada",
                "target": host["name"],
                "method_hint": "Pausado",
                "is_primary": True,
                "status": "skipped",
                "detail": "El host tiene la monitorización desactivada",
                "latency_ms": None,
                "via": "",
            }]
            tracker = _HostCheckTracker(job_id, host, steps)
            tracker.complete(host, summary_text="Host pausado (sin comprobación)")
            _host_check_jobs[job_id] = tracker
            _prune_host_check_jobs_locked()
            return tracker.snapshot()

        networks = database.list_networks()
        steps = _build_host_check_plan(host, networks)
        job_id = uuid.uuid4().hex
        tracker = _HostCheckTracker(job_id, host, steps)
        _host_check_jobs[job_id] = tracker
        _prune_host_check_jobs_locked()

    def _worker() -> None:
        try:
            updated = check_single_host(host_id, tracker=tracker)
            tracker.complete(updated)
        except Exception as exc:
            tracker.fail(str(exc))

    threading.Thread(target=_worker, daemon=True).start()
    return tracker.snapshot()


def check_single_host(host_id: int, tracker: Optional[_HostCheckTracker] = None) -> Optional[Dict[str, Any]]:
    host = database.get_host(host_id)
    if not host:
        return None
    if not host.get("enabled", True):
        return host

    settings = database.get_all_settings()
    retries = max(1, int(settings.get("check_retries", "2") or 2))
    delay = max(0, int(settings.get("check_retry_delay", "1") or 1))
    method = (host.get("monitor_method") or "ping").lower()
    needs_dyn = _needs_dynamic_jump(host)
    # A saved MAC in a remote LAN also needs jump candidates, so a changed
    # local IP can be relocated by MAC even without a current ip_local.
    needs_local_probe = _remote_network_for_host(host) is not None and bool(
        (host.get("ip_local") or "").strip() or database.normalize_mac(host.get("mac") or "")
    )
    networks = database.list_networks()
    remote_nets = _remote_networks_with_cidr(networks)
    all_hosts = database.list_hosts() if (needs_dyn or needs_local_probe) else []

    needs_zt = (method == "zerotier") or needs_dyn or needs_local_probe or bool((host.get("ip_zerotier") or "").strip())
    needs_ts = (method == "tailscale") or needs_dyn or needs_local_probe or bool((host.get("ip_tailscale") or "").strip())
    needs_wg = (method in ("wireguard", "multi")) or (resolve_target_ip(host)[1] == "wireguard") or bool((host.get("ip_wireguard") or "").strip())

    if needs_zt:
        if tracker and tracker.has_step("api_zt"):
            tracker.update_step("api_zt", status="running", detail="Consultando miembros de ZeroTier...")
        zt_data = fetch_zerotier_nodes()
        if tracker and tracker.has_step("api_zt"):
            if zt_data.get("error"):
                tracker.update_step("api_zt", status="fail", detail=f"Error: {zt_data['error']}")
            else:
                tracker.update_step("api_zt", status="ok", detail=f"{len(zt_data.get('nodes') or [])} nodos obtenidos")
    else:
        zt_data = {"configured": False, "by_ip": {}, "by_name": {}}

    if needs_ts:
        if tracker and tracker.has_step("api_ts"):
            tracker.update_step("api_ts", status="running", detail="Consultando nodos Tailscale / Headscale...")
        ts_data = fetch_tailscale_nodes()
        if tracker and tracker.has_step("api_ts"):
            if ts_data.get("error"):
                tracker.update_step("api_ts", status="fail", detail=f"Error: {ts_data['error']}")
            else:
                tracker.update_step("api_ts", status="ok", detail=f"{len(ts_data.get('nodes') or [])} nodos obtenidos")
    else:
        ts_data = {"configured": False, "by_ip": {}, "by_name": {}}

    if needs_wg:
        if tracker and tracker.has_step("api_wg"):
            tracker.update_step("api_wg", status="running", detail=f"Consultando peers en {config.WG_HOST}...")
        wg_data = fetch_wireguard_nodes()
        if tracker and tracker.has_step("api_wg"):
            if wg_data.get("error"):
                tracker.update_step("api_wg", status="fail", detail=f"Error: {wg_data['error']}")
            else:
                tracker.update_step("api_wg", status="ok", detail=f"{len(wg_data.get('nodes') or [])} peers obtenidos")
    else:
        wg_data = {"configured": False, "by_ip": {}, "by_name": {}, "error": "", "jump": None}

    now = datetime.now()
    checked_at = now.strftime("%Y-%m-%d %H:%M:%S")
    jump_cache: Dict[Any, Any] = {}
    result = _evaluate_host(
        host, zt_data, ts_data, jump_cache, retries, delay, now,
        all_hosts=all_hosts, wg_data=wg_data, tracker=tracker,
    )
    iface = result.get("iface_states") or _evaluate_interface_states(
        host, result["target_source"], result["is_online"], result["skip_check"],
        zt_data, ts_data, jump_cache, all_hosts, wg_data=wg_data, tracker=tracker,
    )
    # Manual check: scan immediately if the local IP may have changed.
    result, iface, ip_change = _maybe_recover_local_ip_by_mac(
        host, result, iface, all_hosts, zt_data, ts_data, jump_cache,
        retries, delay, now, wg_data=wg_data, tracker=tracker, force=True,
    )
    jump_cb = None
    if tracker and tracker.has_step("jump_role"):
        tracker.update_step("jump_role", status="running", detail="Verificando capacidad como Jump Host...")
        jump_cb = lambda msg: tracker.update_step("jump_role", detail=msg)
    jump_status, jump_missing_deps = evaluate_host_jump_state(
        host, remote_nets, zt_data, ts_data, jump_cache,
        host_result=result, iface=iface, step_cb=jump_cb,
    )
    if tracker and tracker.has_step("jump_role"):
        if jump_status == "ok":
            deps_note = f" (falta: {', '.join(jump_missing_deps)})" if jump_missing_deps else ""
            tracker.update_step("jump_role", status="ok", detail=f"Operativo{deps_note}")
        elif jump_status == "fail":
            deps_note = f" (falta: {', '.join(jump_missing_deps)})" if jump_missing_deps else ""
            tracker.update_step("jump_role", status="fail", detail=f"Falla SSH o ping remoto{deps_note}")
        else:
            tracker.update_step("jump_role", status="skipped", detail="Host desconectado")

    if tracker:
        tracker.set_phase("Guardando resultado en base de datos...", 96)

    updated = database.update_host_status(
        host_id=host["id"],
        new_status=result["new_status"],
        latency_ms=result["latency_ms"],
        checked_at=checked_at,
        is_online=result["is_online"],
        last_error=result["last_error"],
        record_event_msg=ip_change["message"] if ip_change else None,
        last_jump_host=result.get("last_jump_host", ""),
        jump_status=jump_status,
        jump_missing_deps=jump_missing_deps,
        local_online=iface["local_online"],
        zerotier_online=iface["zerotier_online"],
        tailscale_online=iface["tailscale_online"],
        wireguard_online=iface["wireguard_online"],
        detected_mac=_resolve_detected_mac_update(result, iface),
    )
    if updated:
        enrich_hosts_wol([updated], all_hosts=all_hosts or database.list_hosts(), networks=networks)
    return updated


def run_monitor_cycle() -> Dict[str, Any]:
    global _is_checking
    if not _cycle_lock.acquire(blocking=False):
        return {"skipped": True, "reason": "Cycle already running"}

    _is_checking = True
    alerts: List[str] = []
    checked_count = 0
    try:
        settings = database.get_all_settings()
        retries = max(1, int(settings.get("check_retries", "3") or 3))
        delay = max(0, int(settings.get("check_retry_delay", "2") or 2))
        notify_api_error = settings.get("notify_api_error", "true") == "true"

        hosts = database.list_hosts()
        remote_nets = _remote_networks_with_cidr(database.list_networks())
        enabled_hosts = []
        for h in hosts:
            if h.get("enabled", True):
                enabled_hosts.append(h)
            elif h.get("jump_status") != "none":
                database.set_host_jump_status(h["id"], "none")

        needs_zt = any(
            (h.get("monitor_method") or "").lower() == "zerotier"
            or ((h.get("monitor_method") or "").lower() == "multi" and (h.get("ip_zerotier") or "").strip())
            for h in enabled_hosts
        )
        needs_ts = any(
            (h.get("monitor_method") or "").lower() == "tailscale"
            or ((h.get("monitor_method") or "").lower() == "multi" and (h.get("ip_tailscale") or "").strip())
            for h in enabled_hosts
        )
        needs_wg = any(
            (h.get("monitor_method") or "").lower() in ("wireguard", "multi")
            or resolve_target_ip(h)[1] == "wireguard"
            or (h.get("ip_wireguard") or "").strip()
            for h in enabled_hosts
        )
        needs_dyn_jump = any(_needs_dynamic_jump(h) for h in enabled_hosts)
        needs_zt_jump = any(_host_can_be_jump(h, remote_nets) and (h.get("ip_zerotier") or "").strip() for h in enabled_hosts)
        needs_ts_jump = any(_host_can_be_jump(h, remote_nets) and (h.get("ip_tailscale") or "").strip() for h in enabled_hosts)
        has_zt_ip = any((h.get("ip_zerotier") or "").strip() for h in enabled_hosts)
        has_ts_ip = any((h.get("ip_tailscale") or "").strip() for h in enabled_hosts)

        zt_data = fetch_zerotier_nodes() if (needs_zt or needs_dyn_jump or needs_zt_jump or has_zt_ip) else {"configured": False, "by_ip": {}, "by_name": {}, "error": ""}
        ts_data = fetch_tailscale_nodes() if (needs_ts or needs_dyn_jump or needs_ts_jump or has_ts_ip) else {"configured": False, "by_ip": {}, "by_name": {}, "error": ""}
        wg_data = fetch_wireguard_nodes() if needs_wg else {"configured": False, "by_ip": {}, "by_name": {}, "error": "", "jump": None}

        if needs_zt and zt_data.get("configured"):
            if zt_data.get("error") and not _api_error_flags["zerotier"]:
                _api_error_flags["zerotier"] = True
                if notify_api_error:
                    alerts.append(f"❌ ERROR: API de ZeroTier no responde ({zt_data['error']}).")
            elif not zt_data.get("error") and _api_error_flags["zerotier"]:
                _api_error_flags["zerotier"] = False
                if notify_api_error:
                    alerts.append("✅ INFO: La API de ZeroTier vuelve a estar operativa.")

        if needs_ts and ts_data.get("configured"):
            if ts_data.get("error") and not _api_error_flags["tailscale"]:
                _api_error_flags["tailscale"] = True
                if notify_api_error:
                    alerts.append(f"❌ ERROR: Headscale/Tailscale no responde ({ts_data['error']}).")
            elif not ts_data.get("error") and _api_error_flags["tailscale"]:
                _api_error_flags["tailscale"] = False
                if notify_api_error:
                    alerts.append("✅ INFO: Headscale/Tailscale vuelve a estar operativo.")

        if needs_wg and wg_data.get("configured"):
            if wg_data.get("error") and not _api_error_flags["wireguard"]:
                _api_error_flags["wireguard"] = True
                if notify_api_error:
                    alerts.append(f"❌ ERROR: WireGuard no responde ({wg_data['error']}).")
            elif not wg_data.get("error") and _api_error_flags["wireguard"]:
                _api_error_flags["wireguard"] = False
                if notify_api_error:
                    alerts.append("✅ INFO: WireGuard vuelve a estar operativo.")

        jump_cache: Dict[Any, Any] = {}
        now = datetime.now()
        checked_at = now.strftime("%Y-%m-%d %H:%M:%S")

        evaluated: List[Tuple[Dict[str, Any], Dict[str, Any], Dict[str, Any], Optional[Dict[str, Any]]]] = []
        for h in enabled_hosts:
            result = _evaluate_host(h, zt_data, ts_data, jump_cache, retries, delay, now, all_hosts=hosts, wg_data=wg_data)
            iface = result.get("iface_states") or _evaluate_interface_states(
                h, result["target_source"], result["is_online"], result["skip_check"],
                zt_data, ts_data, jump_cache, hosts, wg_data=wg_data,
            )
            result, iface, ip_change = _maybe_recover_local_ip_by_mac(
                h, result, iface, hosts, zt_data, ts_data, jump_cache,
                retries, delay, now, wg_data=wg_data,
            )
            evaluated.append((h, result, iface, ip_change))

        ip_changes = 0
        for h, result, iface, ip_change in evaluated:
            old_status = h.get("status") or "UNKNOWN"
            jump_status, jump_missing_deps = evaluate_host_jump_state(
                h, remote_nets, zt_data, ts_data, jump_cache,
                host_result=result, iface=iface,
            )
            database.update_host_status(
                host_id=h["id"],
                new_status=result["new_status"],
                latency_ms=result["latency_ms"],
                checked_at=checked_at,
                is_online=result["is_online"],
                last_error=result["last_error"],
                record_event_msg=ip_change["message"] if ip_change else None,
                last_jump_host=result.get("last_jump_host", ""),
                jump_status=jump_status,
                jump_missing_deps=jump_missing_deps,
                local_online=iface["local_online"],
                zerotier_online=iface["zerotier_online"],
                tailscale_online=iface["tailscale_online"],
                wireguard_online=iface["wireguard_online"],
                detected_mac=_resolve_detected_mac_update(result, iface),
            )
            checked_count += 1
            if ip_change:
                ip_changes += 1
            if ip_change or not result["skip_check"]:
                alert = _build_alert(
                    h, old_status, result["new_status"], result["target_ip"], settings,
                    ip_change=ip_change,
                )
                if alert:
                    alerts.append(alert)

        database.set_settings({"last_update": checked_at})
        for msg in alerts:
            send_telegram(msg)
            print(msg, flush=True)

        return {
            "skipped": False,
            "checked": checked_count,
            "alerts": len(alerts),
            "ip_changes": ip_changes,
            "timestamp": checked_at,
        }
    finally:
        _is_checking = False
        _cycle_lock.release()


def monitor_loop(stop_event: threading.Event) -> None:
    settings = database.get_all_settings()
    if settings.get("notify_startup", "true") == "true":
        send_telegram("🤖 HostMon iniciado y monitorizando redes.")

    while not stop_event.is_set():
        try:
            run_monitor_cycle()
        except Exception as exc:
            print(f"[HOSTMON] Error en ciclo de monitorización: {exc}", flush=True)

        settings = database.get_all_settings()
        try:
            interval = max(5, int(settings.get("check_interval", "300") or 300))
        except ValueError:
            interval = 300

        monitor_wake_event.wait(timeout=interval)
        monitor_wake_event.clear()


# ───────────────── DISCOVERY & SSH CONFIG IMPORT ─────────────────

def _parse_nmap_or_fping(stdout: str, network_name: str, network_id: Optional[int]) -> List[Dict[str, Any]]:
    results: List[Dict[str, Any]] = []
    seen = set()
    current_ip = ""
    current_name = ""
    vendor = ""

    def commit():
        nonlocal current_ip, current_name, vendor
        if current_ip and current_ip not in seen:
            seen.add(current_ip)
            desc = current_name or current_ip
            if vendor:
                desc = f"{desc} - {vendor}"
            results.append({
                "name": (current_name or f"host_{current_ip.split('.')[-1]}").replace(" ", "_"),
                "ip": current_ip,
                "ip_field": "ip_local",
                "monitor_method": "ping",
                "network_name": network_name,
                "network_id": network_id,
                "description": desc,
                "is_online": True,
            })

    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("Nmap scan report for"):
            if current_ip:
                commit()
            current_ip = ""
            current_name = ""
            vendor = ""
            parts = line.replace("Nmap scan report for", "").strip()
            if "(" in parts and parts.endswith(")"):
                current_name = parts.split("(")[0].strip()
                current_ip = parts.split("(")[1].replace(")", "").strip()
            else:
                current_ip = parts
                current_name = f"host_{current_ip.split('.')[-1]}"
        elif line.startswith("MAC Address:"):
            mac_info = line.replace("MAC Address:", "").strip()
            if "(" in mac_info and mac_info.endswith(")"):
                vendor = mac_info.split("(")[1].replace(")", "").strip()
        elif line.count(".") == 3 and not line.startswith(("Host:", "Starting", "Nmap")):
            if current_ip:
                commit()
            current_ip = line.split()[0]
            current_name = f"host_{current_ip.split('.')[-1]}"
            vendor = ""

    if current_ip:
        commit()
    return results


def discover_devices() -> Dict[str, Any]:
    """Discover hosts from ZeroTier, Headscale/Tailscale, WireGuard, and CIDR networks."""
    existing_hosts = database.list_hosts()
    known_ips = set()
    known_names = set()
    known_wg_host_ips = set()
    for h in existing_hosts:
        known_names.add(h["name"].lower())
        has_wg = bool((h.get("ip_wireguard") or "").strip())
        for field in ("ip_local", "ip_zerotier", "ip_tailscale", "ip_wireguard"):
            if h.get(field):
                addr = h[field].strip()
                known_ips.add(addr)
                if has_wg:
                    known_wg_host_ips.add(addr)

    networks = database.list_networks()
    net_by_type = {n["type"]: n for n in networks}
    discovered: List[Dict[str, Any]] = []
    seen_ips = set()

    # 1. ZeroTier API
    zt = fetch_zerotier_nodes()
    zt_net = net_by_type.get("zerotier")
    for n in zt.get("nodes", []):
        ip = n.get("ip") or ""
        if ip and ip in seen_ips:
            continue
        if ip:
            seen_ips.add(ip)
        discovered.append({
            "name": n["name"].replace(" ", "_"),
            "ip": ip,
            "ip_field": "ip_zerotier",
            "monitor_method": "zerotier",
            "network_name": zt_net["name"] if zt_net else "ZeroTier",
            "network_id": zt_net["id"] if zt_net else None,
            "description": n.get("description") or "",
            "is_online": n.get("is_online", False),
            "already_exists": (ip in known_ips) or (n["name"].lower() in known_names),
        })

    # 2. Headscale / Tailscale
    ts = fetch_tailscale_nodes()
    ts_net = net_by_type.get("tailscale")
    for n in ts.get("nodes", []):
        ip = n.get("ip") or ""
        if ip and ip in seen_ips:
            continue
        if ip:
            seen_ips.add(ip)
        discovered.append({
            "name": (n["name"] or f"ts_{ip.split('.')[-1]}").replace(" ", "_"),
            "ip": ip,
            "ip_field": "ip_tailscale",
            "monitor_method": "tailscale",
            "network_name": ts_net["name"] if ts_net else "Tailscale",
            "network_id": ts_net["id"] if ts_net else None,
            "description": n.get("description") or "",
            "is_online": n.get("is_online", False),
            "already_exists": (ip in known_ips) or ((n.get("name") or "").lower() in known_names),
        })

    # 3. WireGuard (HAOS / wg show)
    wg = fetch_wireguard_nodes()
    wg_net = net_by_type.get("wireguard")
    for n in wg.get("nodes", []):
        ip = n.get("ip") or ""
        if ip and ip in seen_ips:
            continue
        if ip:
            seen_ips.add(ip)
        name_val = (n.get("name") or f"wg_{ip.split('.')[-1]}").replace(" ", "_")
        ep_ip = _extract_endpoint_ip(n.get("endpoint") or "")
        all_node_ips = [a for a in (n.get("ips") or []) if a]
        if ip and ip not in all_node_ips:
            all_node_ips.append(ip)
        already = (
            any(addr in known_ips for addr in all_node_ips)
            or bool(ep_ip and ep_ip in known_wg_host_ips)
            or ((n.get("name") or "").lower() in known_names)
            or (name_val.lower() in known_names)
        )
        discovered.append({
            "name": name_val,
            "ip": ip,
            "ip_field": "ip_wireguard",
            "monitor_method": "wireguard",
            "network_name": wg_net["name"] if wg_net else "WireGuard",
            "network_id": wg_net["id"] if wg_net else None,
            "description": n.get("description") or "",
            "is_online": n.get("is_online", False),
            "already_exists": already,
        })

    # 4. CIDR networks (remote via dynamic Jump Host, WireGuard via WG_HOST, or explicit VPS-direct 'local')
    discover_jump_cache: Dict[Any, Any] = {}
    for net in networks:
        cidr = (net.get("cidr") or "").strip()
        net_type = net.get("type")
        if not cidr or net_type in ("zerotier", "tailscale", "public"):
            continue
        if net_type == "wireguard" and not wg.get("jump"):
            continue
        try:
            net_obj = ipaddress.ip_network(cidr, strict=False)
            if net_obj.num_addresses > 512:
                continue
        except ValueError:
            continue

        stdout = ""
        try:
            if net_type == "wireguard":
                wg_jump = wg["jump"]
                cmd = _ssh_base_cmd(port=wg_jump["port"], connect_timeout=5)
                cmd.extend([
                    f"{wg_jump['user']}@{wg_jump['ip']}",
                    f"nmap -sn {cidr} 2>/dev/null || fping -a -g {cidr} 2>/dev/null",
                ])
                res = subprocess.run(cmd, capture_output=True, text=True, timeout=35)
                if res.returncode == 0 and (res.stdout or "").strip():
                    stdout = res.stdout
            elif net_type == "remote":
                candidates = _collect_dynamic_jump_candidates(
                    remote_net=net,
                    all_hosts=existing_hosts,
                    zt_data=zt,
                    ts_data=ts,
                )
                for cand in candidates:
                    if not _probe_jump_cached(cand["ip"], cand["user"], cand["port"], discover_jump_cache):
                        continue
                    cmd = _ssh_base_cmd(port=cand["port"], connect_timeout=5)
                    cmd.extend([
                        f"{cand['user']}@{cand['ip']}",
                        f"nmap -sn {cidr} 2>/dev/null || fping -a -g {cidr} 2>/dev/null",
                    ])
                    try:
                        res = subprocess.run(cmd, capture_output=True, text=True, timeout=35)
                    except Exception as exc:
                        print(f"[HOSTMON] Error escaneando {net['name']} ({cidr}) vía {cand['host_name']}: {exc}", flush=True)
                        continue
                    if res.returncode == 0 and (res.stdout or "").strip():
                        stdout = res.stdout
                        break
            else:
                res = subprocess.run(["nmap", "-sn", cidr], capture_output=True, text=True, timeout=25)
                stdout = res.stdout
                if not stdout.strip():
                    res2 = subprocess.run(["fping", "-a", "-g", cidr], capture_output=True, text=True, timeout=20)
                    stdout = res2.stdout
        except Exception as exc:
            print(f"[HOSTMON] Error escaneando {net['name']} ({cidr}): {exc}", flush=True)

        for item in _parse_nmap_or_fping(stdout, net["name"], net["id"]):
            if net_type == "wireguard":
                item["ip_field"] = "ip_wireguard"
                item["monitor_method"] = "wireguard"
            if item["ip"] in seen_ips:
                continue
            seen_ips.add(item["ip"])
            item["already_exists"] = (item["ip"] in known_ips) or (item["name"].lower() in known_names)
            discovered.append(item)

    return {
        "devices": discovered,
        "zerotier_error": zt.get("error", ""),
        "tailscale_error": ts.get("error", ""),
        "wireguard_error": wg.get("error", ""),
    }


def parse_ssh_config_text(content: str) -> List[Dict[str, Any]]:
    """Parse OpenSSH config text (including zerotier-monitor metadata comments) into host candidates."""
    hosts: List[Dict[str, Any]] = []
    current: Optional[Dict[str, Any]] = None

    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("Host "):
            parts = [p.strip() for p in line.split("#")]
            raw_host = parts[0].replace("Host ", "", 1).strip()
            if not raw_host or "*" in raw_host or "?" in raw_host:
                current = None
                continue
            name = raw_host.split()[0]
            desc = parts[1] if len(parts) >= 2 else ""
            mac = parts[2] if len(parts) >= 4 else ""
            if mac in ("-", "None"):
                mac = ""
            horario = parts[2] if len(parts) == 3 else (parts[3] if len(parts) >= 4 else "libre")
            mute = parts[4].lower() in ("mute", "true", "yes", "1") if len(parts) >= 5 else False

            current = {
                "name": name,
                "description": desc,
                "mac": mac,
                "schedule": horario or "libre",
                "mute": mute,
                "ip_local": "",
                "ip_zerotier": "",
                "ip_tailscale": "",
                "ip_wireguard": "",
                "ssh_user": "",
                "ssh_port": 22,
                "monitor_method": "ping",
            }
            hosts.append(current)
        elif current is not None:
            low = line.lower()
            tokens = line.split()
            if low.startswith("hostname") and len(tokens) >= 2:
                ip = tokens[1].strip()
                if ip.startswith(os.environ.get("ZT_IP_PREFIX", "192.168.50.")) or current["name"].endswith("z"):
                    current["ip_zerotier"] = ip
                    current["monitor_method"] = "zerotier"
                elif ip.startswith("100."):
                    current["ip_tailscale"] = ip
                    current["monitor_method"] = "tailscale"
                elif ip.startswith(os.environ.get("WG_IP_PREFIX", "10.66.66.")):
                    current["ip_wireguard"] = ip
                    current["monitor_method"] = "wireguard"
                else:
                    current["ip_local"] = ip
            elif low.startswith("user") and len(tokens) >= 2:
                current["ssh_user"] = tokens[1].strip()
            elif low.startswith("port") and len(tokens) >= 2:
                try:
                    current["ssh_port"] = int(tokens[1].strip())
                except ValueError:
                    pass

    return hosts
