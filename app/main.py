"""FastAPI application for HostMon."""

import os
import sqlite3
import threading
from contextlib import asynccontextmanager
from typing import Any, Dict, List, Optional

from fastapi import Body, FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field

from app import config, database, monitor, zt_switch

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STATIC_DIR = os.path.join(BASE_DIR, "static")
TEMPLATES_DIR = os.path.join(BASE_DIR, "templates")

_stop_event = threading.Event()
_monitor_thread: Optional[threading.Thread] = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    global _monitor_thread
    database.init_db()
    if os.getenv("HOSTMON_DISABLE_BG_THREAD", "").lower() not in ("1", "true", "yes"):
        _stop_event.clear()
        _monitor_thread = threading.Thread(target=monitor.monitor_loop, args=(_stop_event,), daemon=True)
        _monitor_thread.start()
    try:
        yield
    finally:
        _stop_event.set()
        monitor.trigger_monitor_cycle()


app = FastAPI(
    title="HostMon",
    description="Monitorización de hosts multi-red (Ping, SSH, ZeroTier, Tailscale, WireGuard) con SQLite",
    version="1.0.0",
    lifespan=lifespan,
)

app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
templates = Jinja2Templates(directory=TEMPLATES_DIR)


# ───────────────── SCHEMAS ─────────────────

class LocationPayload(BaseModel):
    name: str = Field(..., min_length=1, max_length=80)
    description: str = ""
    icon: str = "📍"
    color: str = "#3b82f6"
    network_id: Optional[int] = None


class LocationOrderPayload(BaseModel):
    ids: List[int] = Field(default_factory=list, max_length=200)


class NetworkPayload(BaseModel):
    name: str = Field(..., min_length=1, max_length=80)
    type: str = Field("local", pattern="^(local|remote|zerotier|tailscale|wireguard|public)$")
    cidr: str = ""
    description: str = ""
    color: str = "#10b981"


class HostPayload(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    description: str = ""
    mac: str = ""
    location_id: Optional[int] = None
    network_id: Optional[int] = None
    ip_local: str = ""
    ip_zerotier: str = ""
    ip_tailscale: str = ""
    ip_wireguard: str = ""
    monitor_method: str = Field("ping", pattern="^(ping|ssh|zerotier|tailscale|wireguard|multi)$")
    monitor_target: str = Field("auto", pattern="^(auto|local|zerotier|tailscale|wireguard)$")
    ssh_user: str = ""
    ssh_port: int = Field(22, ge=1, le=65535)
    schedule: str = "libre"
    mute: bool = False
    enabled: bool = True


class SettingsPayload(BaseModel):
    check_interval: Optional[int] = Field(None, ge=5, le=86400)
    check_retries: Optional[int] = Field(None, ge=1, le=10)
    check_retry_delay: Optional[int] = Field(None, ge=0, le=30)
    notify_offline: Optional[bool] = None
    notify_online: Optional[bool] = None
    notify_off_schedule: Optional[bool] = None
    notify_startup: Optional[bool] = None
    notify_api_error: Optional[bool] = None


class ImportSSHPayload(BaseModel):
    content: Optional[str] = None
    location_id: Optional[int] = None
    network_id: Optional[int] = None


# ───────────────── PAGES ─────────────────

def _asset_version() -> str:
    mtimes = []
    for fname in ("styles.css", "app.js"):
        fpath = os.path.join(STATIC_DIR, fname)
        if os.path.exists(fpath):
            mtimes.append(int(os.path.getmtime(fpath)))
    return str(max(mtimes) if mtimes else 1)


@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={"asset_version": _asset_version()},
        headers={"Cache-Control": "no-cache, no-store, must-revalidate"},
    )


@app.get("/health")
async def health():
    return {"status": "ok", "app": "HostMon"}


# ───────────────── DASHBOARD / STATE ─────────────────

@app.get("/api/dashboard")
async def api_dashboard():
    locations = database.list_locations()
    networks = database.list_networks()
    hosts = monitor.enrich_hosts_wol(database.list_hosts(), networks=networks)
    settings = database.get_all_settings()

    summary = {
        "total": len(hosts),
        "online": sum(1 for h in hosts if h["status"] == "ONLINE"),
        "offline": sum(1 for h in hosts if h["status"] in ("OFFLINE", "OFFLINE (Cortesía)")),
        "scheduled": sum(1 for h in hosts if h["status"] == "OFFLINE (Scheduled)"),
        "paused": sum(1 for h in hosts if h["status"] == "PAUSED"),
        "unknown": sum(1 for h in hosts if h["status"] == "UNKNOWN"),
    }

    integrations = {
        "zerotier": bool(config.ZT_TOKEN and config.ZT_NETWORK),
        "headscale": bool(config.HEADSCALE_URL and config.HEADSCALE_API_KEY),
        "tailscale_socket": bool(config.TAILSCALE_SOCKET and os.path.exists(config.TAILSCALE_SOCKET)),
        "wireguard": bool(config.WG_HOST),
        "telegram": bool(config.TELEGRAM_BOT_TOKEN and config.TELEGRAM_CHAT_ID),
        "ssh_config_import": bool(config.SSH_CONFIG_IMPORT_PATH and os.path.exists(config.SSH_CONFIG_IMPORT_PATH)),
    }

    return {
        "hosts": hosts,
        "locations": locations,
        "networks": networks,
        "summary": summary,
        "settings": settings,
        "integrations": integrations,
        "is_checking": monitor.is_checking_now(),
        "last_update": settings.get("last_update", "Nunca"),
    }


@app.post("/api/check-all")
async def api_check_all():
    monitor.trigger_monitor_cycle()
    return {"status": "triggered"}


@app.post("/api/check-all/sync")
async def api_check_all_sync():
    result = monitor.run_monitor_cycle()
    return result


# ───────────────── HOSTS CRUD ─────────────────

@app.get("/api/hosts")
async def api_list_hosts():
    return monitor.enrich_hosts_wol(database.list_hosts())


@app.post("/api/hosts", status_code=201)
async def api_create_host(payload: HostPayload):
    try:
        host = database.create_host(payload.model_dump())
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail=f"Ya existe un host llamado '{payload.name.strip()}'")
    host["can_wol"] = False
    return host


@app.get("/api/hosts/{host_id}")
async def api_get_host(host_id: int):
    host = database.get_host(host_id)
    if not host:
        raise HTTPException(status_code=404, detail="Host no encontrado")
    monitor.enrich_hosts_wol([host], all_hosts=database.list_hosts())
    events = database.list_host_events(host_id)
    return {"host": host, "events": events}


@app.put("/api/hosts/{host_id}")
async def api_update_host(host_id: int, payload: HostPayload):
    try:
        host = database.update_host(host_id, payload.model_dump())
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail=f"Ya existe otro host llamado '{payload.name.strip()}'")
    if not host:
        raise HTTPException(status_code=404, detail="Host no encontrado")
    monitor.enrich_hosts_wol([host], all_hosts=database.list_hosts())
    return host


@app.delete("/api/hosts/{host_id}")
async def api_delete_host(host_id: int):
    if not database.delete_host(host_id):
        raise HTTPException(status_code=404, detail="Host no encontrado")
    return {"deleted": True}


@app.post("/api/hosts/{host_id}/check")
async def api_check_host(host_id: int):
    updated = monitor.check_single_host(host_id)
    if not updated:
        raise HTTPException(status_code=404, detail="Host no encontrado")
    return updated


@app.post("/api/hosts/{host_id}/check/start")
async def api_start_check_host(host_id: int):
    job = monitor.start_host_check_job(host_id)
    if not job:
        raise HTTPException(status_code=404, detail="Host no encontrado")
    return job


@app.get("/api/check-jobs/{job_id}")
async def api_get_check_job(job_id: str):
    job = monitor.get_host_check_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Trabajo de comprobación no encontrado")
    return job


@app.post("/api/hosts/{host_id}/wake")
async def api_wake_host(host_id: int):
    status_code, result = monitor.wake_host(host_id)
    if status_code != 200:
        raise HTTPException(status_code=status_code, detail=result)
    return result


# ───────────────── LOCATIONS CRUD ─────────────────

@app.get("/api/locations")
async def api_list_locations():
    return database.list_locations()


@app.put("/api/locations/order")
async def api_reorder_locations(payload: LocationOrderPayload):
    return database.reorder_locations(payload.ids)


@app.post("/api/locations", status_code=201)
async def api_create_location(payload: LocationPayload):
    try:
        return database.create_location(payload.model_dump())
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail=f"Ya existe una ubicación llamada '{payload.name.strip()}'")


@app.put("/api/locations/{location_id}")
async def api_update_location(location_id: int, payload: LocationPayload):
    try:
        loc = database.update_location(location_id, payload.model_dump())
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail=f"Ya existe una ubicación llamada '{payload.name.strip()}'")
    if not loc:
        raise HTTPException(status_code=404, detail="Ubicación no encontrada")
    return loc


@app.delete("/api/locations/{location_id}")
async def api_delete_location(location_id: int):
    if not database.delete_location(location_id):
        raise HTTPException(status_code=404, detail="Ubicación no encontrada")
    return {"deleted": True}


# ───────────────── NETWORKS CRUD ─────────────────

@app.get("/api/networks")
async def api_list_networks():
    return database.list_networks()


@app.post("/api/networks", status_code=201)
async def api_create_network(payload: NetworkPayload):
    try:
        return database.create_network(payload.model_dump())
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail=f"Ya existe una red llamada '{payload.name.strip()}'")


@app.put("/api/networks/{network_id}")
async def api_update_network(network_id: int, payload: NetworkPayload):
    try:
        net = database.update_network(network_id, payload.model_dump())
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail=f"Ya existe una red llamada '{payload.name.strip()}'")
    if not net:
        raise HTTPException(status_code=404, detail="Red no encontrada")
    return net


@app.delete("/api/networks/{network_id}")
async def api_delete_network(network_id: int):
    if not database.delete_network(network_id):
        raise HTTPException(status_code=404, detail="Red no encontrada")
    return {"deleted": True}


# ───────────────── ZEROTIER NETWORK SWITCH ─────────────────

@app.get("/api/zerotier/switch")
async def api_zt_switch_status():
    try:
        return zt_switch.get_status()
    except zt_switch.ZTSwitchError as exc:
        raise HTTPException(status_code=502, detail=str(exc))


@app.post("/api/zerotier/switch/disable")
async def api_zt_switch_disable():
    try:
        return zt_switch.disable()
    except zt_switch.ZTSwitchError as exc:
        raise HTTPException(status_code=502, detail=str(exc))


@app.post("/api/zerotier/switch/enable")
async def api_zt_switch_enable():
    try:
        return zt_switch.enable()
    except zt_switch.ZTSwitchError as exc:
        raise HTTPException(status_code=502, detail=str(exc))


# ───────────────── SETTINGS, DISCOVERY & IMPORT ─────────────────

@app.get("/api/settings")
async def api_get_settings():
    return database.get_all_settings()


@app.put("/api/settings")
async def api_update_settings(payload: SettingsPayload):
    updates = {k: v for k, v in payload.model_dump().items() if v is not None}
    saved = database.set_settings(updates)
    monitor.trigger_monitor_cycle()
    return saved


@app.post("/api/telegram/test")
async def api_test_telegram():
    ok = monitor.send_telegram("🔔 HostMon: mensaje de prueba enviado correctamente.")
    if not ok:
        raise HTTPException(status_code=400, detail="No se pudo enviar. Revisa TELEGRAM_BOT_TOKEN y TELEGRAM_CHAT_ID.")
    return {"sent": True}


@app.get("/api/discover")
async def api_discover():
    return monitor.discover_devices()


@app.post("/api/discover/add")
async def api_discover_add(items: List[HostPayload] = Body(...)):
    created = []
    skipped = []
    for item in items:
        try:
            created.append(database.create_host(item.model_dump()))
        except sqlite3.IntegrityError:
            skipped.append(item.name)
    if created:
        monitor.trigger_monitor_cycle()
    return {"created": created, "skipped": skipped}


@app.post("/api/import-ssh")
async def api_import_ssh(payload: ImportSSHPayload):
    text = payload.content
    if not text:
        path = config.SSH_CONFIG_IMPORT_PATH
        if not path or not os.path.exists(path):
            raise HTTPException(status_code=400, detail="No se proporcionó contenido ni existe archivo SSH config montado.")
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            text = fh.read()

    candidates = monitor.parse_ssh_config_text(text)
    created = 0
    skipped = 0
    for c in candidates:
        c["location_id"] = payload.location_id
        c["network_id"] = payload.network_id
        try:
            database.create_host(c)
            created += 1
        except sqlite3.IntegrityError:
            skipped += 1

    if created:
        monitor.trigger_monitor_cycle()
    return {"parsed": len(candidates), "created": created, "skipped": skipped}
