"""Automated test suite for HostMon."""

import os
from datetime import datetime
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient


@pytest.fixture()
def client(tmp_path, monkeypatch):
    db_file = tmp_path / "test_hostmon.db"
    monkeypatch.setenv("DB_PATH", str(db_file))
    monkeypatch.setenv("HOSTMON_DISABLE_BG_THREAD", "1")

    from app import config, main

    monkeypatch.setattr(config, "DB_PATH", str(db_file))
    monkeypatch.setattr(config, "TELEGRAM_BOT_TOKEN", "")
    monkeypatch.setattr(config, "TELEGRAM_CHAT_ID", "")
    monkeypatch.setattr(config, "ZT_TOKEN", "")
    monkeypatch.setattr(config, "ZT_NETWORK", "")
    monkeypatch.setattr(config, "HEADSCALE_API_KEY", "")
    monkeypatch.setattr(config, "TAILSCALE_SOCKET", "/nonexistent/tailscaled.sock")
    monkeypatch.setattr(config, "WG_HOST", "")

    with TestClient(main.app) as tc:
        yield tc


def test_seed_and_dashboard(client):
    resp = client.get("/")
    assert resp.status_code == 200
    assert "HostMon" in resp.text

    dash = client.get("/api/dashboard").json()
    assert len(dash["locations"]) >= 3
    assert len(dash["networks"]) >= 4
    assert dash["summary"]["total"] == 0


def test_locations_networks_hosts_crud(client):
    # Create location
    r_loc = client.post("/api/locations", json={"name": "Oficina", "description": "Oficina central", "icon": "🏢", "color": "#22c55e"})
    assert r_loc.status_code == 201
    loc_id = r_loc.json()["id"]

    # Duplicate location fails with 409
    assert client.post("/api/locations", json={"name": "Oficina"}).status_code == 409

    # Create remote network (dynamic jump host via ZT/TS, no static jump fields)
    r_net = client.post(
        "/api/networks",
        json={
            "name": "LAN Pueblo",
            "type": "remote",
            "cidr": "192.168.1.0/24",
        },
    )
    assert r_net.status_code == 201
    net_id = r_net.json()["id"]
    assert "jump_host" not in r_net.json()

    # Create host with all 3 IPs
    r_host = client.post(
        "/api/hosts",
        json={
            "name": "nas-pueblo",
            "description": "NAS principal",
            "location_id": loc_id,
            "network_id": net_id,
            "ip_local": "192.168.1.50",
            "ip_zerotier": "192.168.50.50",
            "ip_tailscale": "100.64.0.15",
            "monitor_method": "ssh",
            "monitor_target": "local",
            "ssh_user": "admin",
            "ssh_port": 22,
            "schedule": "0-24",
            "mute": False,
            "enabled": True,
        },
    )
    assert r_host.status_code == 201
    host = r_host.json()
    assert host["location_name"] == "Oficina"
    assert host["network_name"] == "LAN Pueblo"
    assert host["ip_local"] == "192.168.1.50"
    assert host["ip_zerotier"] == "192.168.50.50"
    assert host["ip_tailscale"] == "100.64.0.15"

    # Update host
    r_upd = client.put(
        f"/api/hosts/{host['id']}",
        json={
            "name": "nas-pueblo",
            "description": "NAS actualizado",
            "location_id": loc_id,
            "network_id": net_id,
            "ip_local": "192.168.1.50",
            "ip_zerotier": "192.168.50.50",
            "ip_tailscale": "100.64.0.15",
            "monitor_method": "ping",
            "monitor_target": "auto",
            "ssh_user": "admin",
            "ssh_port": 22,
            "schedule": "8-22",
            "mute": True,
            "enabled": True,
        },
    )
    assert r_upd.status_code == 200
    assert r_upd.json()["mute"] is True
    assert r_upd.json()["monitor_method"] == "ping"

    # Deleting location sets host location_id to NULL rather than deleting host
    assert client.delete(f"/api/locations/{loc_id}").status_code == 200
    detail = client.get(f"/api/hosts/{host['id']}").json()
    assert detail["host"]["location_id"] is None

    # Delete host
    assert client.delete(f"/api/hosts/{host['id']}").status_code == 200
    assert client.get(f"/api/hosts/{host['id']}").status_code == 404


def test_schedule_helpers():
    from app import monitor

    assert monitor.is_within_schedule("8-18", 8) is True
    assert monitor.is_within_schedule("8-18", 18) is False
    assert monitor.is_within_schedule("22-6", 23) is True
    assert monitor.is_within_schedule("22-6", 3) is True
    assert monitor.is_within_schedule("22-6", 12) is False
    assert monitor.is_within_schedule("libre", 12) is False
    assert monitor.is_within_schedule("0-24", 3) is True
    assert monitor.is_courtesy_period("8-18", datetime(2026, 1, 1, 8, 2)) is True
    assert monitor.is_courtesy_period("8-18", datetime(2026, 1, 1, 8, 10)) is False


def test_monitoring_methods_and_cycle(client, monkeypatch):
    from app import config, monitor

    # Create hosts across all 4 monitoring methods + dynamic jump host in remote subnet
    net_remota = client.post(
        "/api/networks",
        json={"name": "RemotaTest", "type": "remote", "cidr": "192.168.1.0/24"},
    ).json()["id"]

    h_ping = client.post("/api/hosts", json={
        "name": "ping-host", "network_id": net_remota, "ip_local": "192.168.1.20",
        "monitor_method": "ping", "schedule": "0-24"
    }).json()

    client.post("/api/hosts", json={
        "name": "gw-remota", "network_id": net_remota,
        "ip_local": "192.168.1.1", "ip_tailscale": "100.64.0.1",
        "monitor_method": "tailscale", "ssh_user": "jump", "schedule": "0-24"
    })

    h_ssh = client.post("/api/hosts", json={
        "name": "ssh-host", "ip_local": "192.168.20.20",
        "monitor_method": "ssh", "ssh_user": "root", "schedule": "0-24"
    }).json()

    h_zt = client.post("/api/hosts", json={
        "name": "zt-host", "ip_zerotier": "192.168.50.77",
        "monitor_method": "zerotier", "schedule": "0-24"
    }).json()

    h_ts = client.post("/api/hosts", json={
        "name": "ts-host", "ip_tailscale": "100.64.0.99",
        "monitor_method": "tailscale", "schedule": "0-24"
    }).json()

    monkeypatch.setattr(config, "ZT_TOKEN", "tok")
    monkeypatch.setattr(config, "ZT_NETWORK", "net123")
    monkeypatch.setattr(config, "HEADSCALE_API_KEY", "hs_key")

    def fake_run(cmd, capture_output=True, text=True, timeout=10):
        m = MagicMock()
        cmd_str = " ".join(cmd)
        if "jump@100.64.0.1" in cmd_str and cmd[-1] == "true":
            m.returncode = 0
            m.stdout = ""
        elif "ping -c 1 -W 1 192.168.1.20" in cmd_str:
            m.returncode = 0
            m.stdout = "64 bytes from 192.168.1.20: icmp_seq=1 ttl=64 time=12.4 ms"
        elif "root@192.168.20.20" in cmd_str:
            m.returncode = 255
            m.stderr = "Connection refused"
        else:
            m.returncode = 0
        return m

    with patch("app.monitor.subprocess.run", side_effect=fake_run), \
         patch("app.monitor.fetch_zerotier_nodes", return_value={
             "configured": True, "error": "",
             "by_ip": {"192.168.50.77": {"name": "zt-host", "is_online": True}},
             "by_name": {},
         }), \
         patch("app.monitor.fetch_tailscale_nodes", return_value={
             "configured": True, "error": "",
             "by_ip": {
                 "100.64.0.1": {"name": "gw-remota", "is_online": True},
                 "100.64.0.99": {"name": "ts-host", "is_online": False},
             },
             "by_name": {},
         }):
        res = client.post("/api/check-all/sync")
        assert res.status_code == 200
        assert res.json()["checked"] == 5

    hosts = {h["name"]: h for h in client.get("/api/hosts").json()}
    assert hosts["ping-host"]["status"] == "ONLINE"
    assert hosts["ping-host"]["latency_ms"] == 12.4
    assert hosts["ssh-host"]["status"] == "OFFLINE"
    assert hosts["zt-host"]["status"] == "ONLINE"
    assert hosts["ts-host"]["status"] == "OFFLINE"

    # Check events were recorded
    detail = client.get(f"/api/hosts/{h_ping['id']}").json()
    assert len(detail["events"]) == 1
    assert detail["events"][0]["new_status"] == "ONLINE"


def test_import_ssh_config(client):
    sample = """
    Host server_local # Servidor Casa # AA:BB:CC:DD:EE:FF # 8-23 # unmute
        HostName 192.168.20.10
        User usuario

    Host nodo_zt # Portátil ZT # - # libre # mute
        HostName 192.168.50.33
    """
    resp = client.post("/api/import-ssh", json={"content": sample})
    assert resp.status_code == 200
    data = resp.json()
    assert data["parsed"] == 2
    assert data["created"] == 2

    hosts = {h["name"]: h for h in client.get("/api/hosts").json()}
    assert hosts["server_local"]["ip_local"] == "192.168.20.10"
    assert hosts["server_local"]["ssh_user"] == "usuario"
    assert hosts["server_local"]["schedule"] == "8-23"
    assert hosts["nodo_zt"]["ip_zerotier"] == "192.168.50.33"
    assert hosts["nodo_zt"]["monitor_method"] == "zerotier"
    assert hosts["nodo_zt"]["mute"] is True


def test_settings_update(client):
    resp = client.put("/api/settings", json={"check_interval": 120, "notify_offline": False})
    assert resp.status_code == 200
    data = resp.json()
    assert data["check_interval"] == "120"
    assert data["notify_offline"] == "false"


def test_headscale_parser(monkeypatch):
    from app import config, monitor

    monkeypatch.setattr(config, "HEADSCALE_URL", "http://headscale:8080")
    monkeypatch.setattr(config, "HEADSCALE_API_KEY", "test-key")

    mock_resp = MagicMock()
    mock_resp.json.return_value = {
        "nodes": [
            {
                "id": "1",
                "name": "NiPoGi-CK10",
                "givenName": "nipogi",
                "ipAddresses": ["100.64.0.1", "fd7a:115c:a1e0::1"],
                "online": True,
                "user": {"name": "usuario"},
            },
            {
                "id": "2",
                "name": "homeassistant",
                "given_name": "homeassistant",
                "ip_addresses": ["100.64.0.4"],
                "online": False,
                "user": {"name": "usuario"},
            },
        ]
    }
    mock_resp.raise_for_status = MagicMock()

    with patch("app.monitor.httpx.get", return_value=mock_resp) as m_get:
        ok, nodes, err = monitor._fetch_headscale_nodes()
        assert ok is True
        assert err == ""
        assert len(nodes) == 2
        assert nodes[0]["name"] == "nipogi"
        assert nodes[0]["ip"] == "100.64.0.1"
        assert nodes[0]["is_online"] is True
        assert nodes[1]["name"] == "homeassistant"
        assert nodes[1]["is_online"] is False
        m_get.assert_called_once()


def test_vps_location_jump_host_and_direct_tailscale(client):
    net_lan = client.post(
        "/api/networks",
        json={"name": "LAN_Casa", "type": "remote", "cidr": "192.168.20.0/24"},
    ).json()["id"]
    loc_resp = client.post(
        "/api/locations",
        json={"name": "CasaJ", "network_id": net_lan},
    )
    assert loc_resp.status_code == 201
    loc_data = loc_resp.json()
    assert loc_data["network_name"] == "LAN_Casa"
    assert loc_data["network_type"] == "remote"
    loc_casa = loc_data["id"]

    # Host linked to location uses dynamic jump host from the location's remote subnet for ip_local
    client.post("/api/hosts", json={
        "name": "camara-casa", "location_id": loc_casa,
        "ip_local": "192.168.20.80", "ip_tailscale": "100.64.0.80",
        "monitor_method": "ping", "monitor_target": "local", "schedule": "0-24",
    })
    # Host checked via SSH on tailscale IP connects directly without -J, and also acts as dynamic jump for LAN_Casa
    client.post("/api/hosts", json={
        "name": "nas-casa", "location_id": loc_casa, "network_id": net_lan,
        "ip_local": "192.168.20.211", "ip_tailscale": "100.64.0.2",
        "monitor_method": "ssh", "monitor_target": "tailscale", "ssh_user": "pi", "schedule": "0-24",
    })

    seen_cmds = []

    def fake_run(cmd, capture_output=True, text=True, timeout=10):
        seen_cmds.append(cmd)
        m = MagicMock()
        m.returncode = 0
        m.stdout = "64 bytes from 192.168.20.80: icmp_seq=1 ttl=64 time=4.5 ms"
        return m

    with patch("app.monitor.subprocess.run", side_effect=fake_run):
        res = client.post("/api/check-all/sync")
        assert res.status_code == 200
        assert res.json()["checked"] == 2

    cmd_strs = [" ".join(c) for c in seen_cmds]
    assert any("pi@100.64.0.2" in s and "ping -c 1 -W 1 192.168.20.80" in s for s in cmd_strs)
    direct_ssh = [s for s in cmd_strs if s.endswith("pi@100.64.0.2 true")]
    assert len(direct_ssh) >= 1 and all("-J" not in s for s in direct_ssh)


def test_dynamic_jump_host_selection_fallback_and_caching(client):
    net_remote = client.post(
        "/api/networks",
        json={"name": "Local_CO", "type": "remote", "cidr": "192.168.1.0/24"},
    ).json()["id"]
    loc_co = client.post(
        "/api/locations",
        json={"name": "Pueblo_CO", "network_id": net_remote},
    ).json()["id"]

    # LAN-only host linked via location's remote network
    router = client.post("/api/hosts", json={
        "name": "router-co", "location_id": loc_co,
        "ip_local": "192.168.1.1", "monitor_method": "ping", "schedule": "0-24",
    }).json()
    # Another LAN-only host linked directly to the remote network
    cam = client.post("/api/hosts", json={
        "name": "cam-co", "network_id": net_remote,
        "ip_local": "192.168.1.80", "monitor_method": "ssh", "ssh_user": "admin", "schedule": "0-24",
    }).json()
    # Candidate 1: in subnet by CIDR (no network_id), Tailscale unreachable, ZeroTier reachable
    client.post("/api/hosts", json={
        "name": "jump-host",
        "ip_local": "192.168.1.205", "ip_tailscale": "100.64.0.55", "ip_zerotier": "192.168.50.205",
        "monitor_method": "zerotier", "ssh_user": "pi", "schedule": "0-24",
    })
    # Host in a DIFFERENT subnet must never be chosen for 192.168.1.0/24
    client.post("/api/hosts", json={
        "name": "other-lan",
        "ip_local": "192.168.99.10", "ip_tailscale": "100.64.0.99",
        "monitor_method": "tailscale", "ssh_user": "root", "schedule": "0-24",
    })

    probe_calls = []

    def fake_run(cmd, capture_output=True, text=True, timeout=10):
        m = MagicMock()
        m.stderr = ""
        s = " ".join(cmd)
        if cmd[-1] == "true" and "-J" not in cmd:
            probe_calls.append(cmd[-2])
            if "pi@192.168.50.205" in s:
                m.returncode = 0
                m.stdout = ""
            else:
                m.returncode = 255
                m.stderr = "Connection timed out"
        elif "pi@192.168.50.205" in s and "ping -c 1 -W 1 192.168.1.1" in s:
            m.returncode = 0
            m.stdout = "64 bytes from 192.168.1.1: icmp_seq=1 ttl=64 time=3.2 ms"
        elif "-J pi@192.168.50.205:22" in s and "admin@192.168.1.80 true" in s:
            m.returncode = 0
            m.stdout = ""
        else:
            m.returncode = 255
            m.stderr = f"Unexpected cmd: {s}"
        return m

    with patch("app.monitor.subprocess.run", side_effect=fake_run):
        res = client.post("/api/check-all/sync")
        assert res.status_code == 200
        assert res.json()["checked"] == 4

    # Must not probe host from 192.168.99.0/24, and must cache jump probes per cycle
    assert "root@100.64.0.99" not in probe_calls
    assert probe_calls.count("pi@100.64.0.55") == 1
    assert probe_calls.count("pi@192.168.50.205") == 1

    hosts = {h["name"]: h for h in client.get("/api/hosts").json()}
    assert hosts["router-co"]["status"] == "ONLINE"
    assert hosts["router-co"]["latency_ms"] == 3.2
    assert hosts["router-co"]["last_jump_host"] == "jump-host (192.168.50.205)"
    assert hosts["cam-co"]["status"] == "ONLINE"
    assert hosts["cam-co"]["last_jump_host"] == "jump-host (192.168.50.205)"

    # Single host check endpoint must also resolve the dynamic jump host
    with patch("app.monitor.subprocess.run", side_effect=fake_run):
        single = client.post(f"/api/hosts/{router['id']}/check")
        assert single.status_code == 200
        assert single.json()["status"] == "ONLINE"
        assert single.json()["last_jump_host"] == "jump-host (192.168.50.205)"


def test_dynamic_jump_prefers_other_host_and_skips_when_none_reachable(client):
    net_remote = client.post(
        "/api/networks",
        json={"name": "LAN_Dinamica", "type": "remote", "cidr": "192.168.20.0/24"},
    ).json()["id"]

    node_a = client.post("/api/hosts", json={
        "name": "node-a", "network_id": net_remote,
        "ip_local": "192.168.20.10", "ip_tailscale": "100.64.0.10",
        "monitor_method": "ping", "monitor_target": "local", "ssh_user": "usera", "schedule": "0-24",
    }).json()
    client.post("/api/hosts", json={
        "name": "node-b", "network_id": net_remote,
        "ip_local": "192.168.20.20", "ip_tailscale": "100.64.0.20",
        "monitor_method": "tailscale", "ssh_user": "userb", "schedule": "0-24",
    })

    seen_cmds = []

    def fake_run_ok(cmd, capture_output=True, text=True, timeout=10):
        seen_cmds.append(" ".join(cmd))
        m = MagicMock()
        m.returncode = 0
        m.stdout = "64 bytes from 192.168.20.10: icmp_seq=1 ttl=64 time=1.8 ms"
        return m

    with patch("app.monitor.subprocess.run", side_effect=fake_run_ok):
        res = client.post(f"/api/hosts/{node_a['id']}/check")
        assert res.status_code == 200
        # Checking node-a's local IP should jump via node-b instead of node-a itself
        assert res.json()["last_jump_host"] == "node-b (100.64.0.20)"
    assert any("userb@100.64.0.20" in s and "ping -c 1 -W 1 192.168.20.10" in s for s in seen_cmds)

    # Now simulate all jump hosts unreachable -> check must be skipped, preserving status
    lan_only = client.post("/api/hosts", json={
        "name": "lan-only", "network_id": net_remote,
        "ip_local": "192.168.20.50", "monitor_method": "ping", "schedule": "0-24",
    }).json()

    def fake_run_fail(cmd, capture_output=True, text=True, timeout=10):
        m = MagicMock()
        m.returncode = 255
        m.stderr = "No route to host"
        return m

    with patch("app.monitor.subprocess.run", side_effect=fake_run_fail):
        res = client.post(f"/api/hosts/{lan_only['id']}/check")
        assert res.status_code == 200
        data = res.json()
        assert data["status"] == "UNKNOWN"
        assert data["last_jump_host"] == ""
        assert "Ningún Jump Host accesible" in data["last_error"]


def test_discover_uses_dynamic_jump_for_remote_network(client):
    client.post(
        "/api/networks",
        json={"name": "LAN_Scan", "type": "remote", "cidr": "192.168.30.0/24"},
    )
    client.post("/api/hosts", json={
        "name": "gw-scan",
        "ip_local": "192.168.30.5", "ip_tailscale": "100.64.0.30",
        "monitor_method": "tailscale", "ssh_user": "pi", "schedule": "0-24",
    })

    seen_cmds = []

    def fake_run(cmd, capture_output=True, text=True, timeout=10):
        seen_cmds.append(" ".join(cmd))
        m = MagicMock()
        m.returncode = 0
        if cmd[-1] == "true":
            m.stdout = ""
        else:
            m.stdout = "Nmap scan report for nas-scan (192.168.30.40)\n"
        return m

    with patch("app.monitor.subprocess.run", side_effect=fake_run):
        resp = client.get("/api/discover")
        assert resp.status_code == 200
        devices = resp.json()["devices"]

    assert any(d["ip"] == "192.168.30.40" and d["name"] == "nas-scan" for d in devices)
    assert any("pi@100.64.0.30" in s and "nmap -sn 192.168.30.0/24" in s for s in seen_cmds)


def test_legacy_network_jump_columns_migration(tmp_path, monkeypatch):
    import sqlite3
    from app import config, database

    db_file = tmp_path / "legacy.db"
    conn = sqlite3.connect(db_file)
    conn.executescript(
        """
        CREATE TABLE networks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            type TEXT NOT NULL DEFAULT 'local',
            cidr TEXT NOT NULL DEFAULT '',
            description TEXT NOT NULL DEFAULT '',
            jump_host TEXT NOT NULL DEFAULT '',
            jump_user TEXT NOT NULL DEFAULT '',
            jump_port INTEGER NOT NULL DEFAULT 22,
            color TEXT NOT NULL DEFAULT '#10b981',
            created_at TEXT NOT NULL
        );
        INSERT INTO networks (name, type, cidr, description, jump_host, jump_user, jump_port, color, created_at)
        VALUES ('LegacyLAN', 'remote', '192.168.50.0/24', '', '100.64.0.1', 'pi', 22, '#10b981', '2026-01-01 00:00:00');
        """
    )
    conn.commit()
    conn.close()

    monkeypatch.setenv("DB_PATH", str(db_file))
    monkeypatch.setattr(config, "DB_PATH", str(db_file))
    database.init_db()

    nets = database.list_networks()
    assert len(nets) == 1
    assert nets[0]["name"] == "LegacyLAN"
    for col in ("jump_host", "jump_user", "jump_port"):
        assert col not in nets[0]


def test_host_jump_status_states(client):
    net_remote = client.post(
        "/api/networks",
        json={"name": "LAN_JumpTest", "type": "remote", "cidr": "192.168.40.0/24"},
    ).json()["id"]
    net_pub = client.post(
        "/api/networks",
        json={"name": "Pub_JumpTest", "type": "public", "cidr": ""},
    ).json()["id"]

    # 1. Cannot be jump host: LAN-only (no ZT/TS)
    client.post("/api/hosts", json={
        "name": "lan-only-dev", "network_id": net_remote,
        "ip_local": "192.168.40.10", "monitor_method": "ping", "schedule": "0-24",
    })
    # 2. Cannot be jump host: has ZT/TS but not in any remote network
    client.post("/api/hosts", json={
        "name": "vps-pub", "network_id": net_pub,
        "ip_local": "8.8.8.8", "ip_tailscale": "100.64.0.200", "ip_zerotier": "192.168.50.200",
        "monitor_method": "ping", "schedule": "0-24",
    })
    # 3. Can be jump host and SSH login works (fallback TS -> ZT works)
    jump_ok = client.post("/api/hosts", json={
        "name": "jump-ok",
        "ip_local": "192.168.40.20", "ip_tailscale": "100.64.0.20", "ip_zerotier": "192.168.50.20",
        "monitor_method": "ping", "ssh_user": "pi", "schedule": "0-24",
    }).json()
    # 4. Can be jump host but SSH login fails
    jump_fail = client.post("/api/hosts", json={
        "name": "jump-fail",
        "ip_local": "192.168.40.30", "ip_tailscale": "100.64.0.30",
        "monitor_method": "ping", "ssh_user": "baduser", "schedule": "0-24",
    }).json()
    # 5. Cannot be jump host: has ZT/TS in remote network, but NO ssh_user configured
    client.post("/api/hosts", json={
        "name": "no-user-dev",
        "ip_local": "192.168.40.40", "ip_tailscale": "100.64.0.40", "ip_zerotier": "192.168.50.40",
        "monitor_method": "ping", "ssh_user": "", "schedule": "0-24",
    })

    ssh_probe_targets = []

    def fake_run(cmd, capture_output=True, text=True, timeout=10):
        m = MagicMock()
        m.stderr = ""
        s = " ".join(cmd)
        if cmd[-1] == "true" and "-J" not in cmd:
            ssh_probe_targets.append(cmd[-2])
            if "pi@192.168.50.20" in s:
                m.returncode = 0
                m.stdout = ""
            else:
                m.returncode = 255
                m.stderr = "Permission denied"
        elif "ping -c 1 -W 1" in s or "fping" in s or "ping " in s:
            m.returncode = 0
            m.stdout = "64 bytes from 192.168.40.10: icmp_seq=1 ttl=64 time=2.0 ms"
        else:
            m.returncode = 0
        return m

    with patch("app.monitor.subprocess.run", side_effect=fake_run):
        res = client.post("/api/check-all/sync")
        assert res.status_code == 200
        assert res.json()["checked"] == 5

    hosts = {h["name"]: h for h in client.get("/api/hosts").json()}
    assert hosts["lan-only-dev"]["jump_status"] == "none"
    assert hosts["vps-pub"]["jump_status"] == "none"
    assert hosts["no-user-dev"]["jump_status"] == "none"
    assert hosts["jump-ok"]["jump_status"] == "ok"
    assert hosts["jump-fail"]["jump_status"] == "fail"
    assert not any("100.64.0.40" in t or "192.168.50.40" in t for t in ssh_probe_targets)

    # Single host check updates jump_status when login starts working
    def fake_run_fixed(cmd, capture_output=True, text=True, timeout=10):
        m = MagicMock()
        m.returncode = 0
        m.stdout = "64 bytes from 192.168.40.30: icmp_seq=1 ttl=64 time=2.1 ms"
        return m

    with patch("app.monitor.subprocess.run", side_effect=fake_run_fixed):
        single = client.post(f"/api/hosts/{jump_fail['id']}/check")
        assert single.status_code == 200
        assert single.json()["jump_status"] == "ok"

    # Disabling host resets jump_status to 'none'
    upd = client.put(f"/api/hosts/{jump_ok['id']}", json={
        "name": "jump-ok",
        "ip_local": "192.168.40.20", "ip_tailscale": "100.64.0.20", "ip_zerotier": "192.168.50.20",
        "monitor_method": "ping", "ssh_user": "pi", "schedule": "0-24", "enabled": False,
    })
    assert upd.status_code == 200
    assert upd.json()["jump_status"] == "none"


def test_host_network_derived_from_location(client):
    net_a = client.post(
        "/api/networks",
        json={"name": "Red_SedeA", "type": "remote", "cidr": "192.168.60.0/24"},
    ).json()["id"]
    net_b = client.post(
        "/api/networks",
        json={"name": "Red_SedeB", "type": "public", "cidr": ""},
    ).json()["id"]

    loc_a = client.post("/api/locations", json={"name": "SedeA", "network_id": net_a}).json()["id"]
    loc_b = client.post("/api/locations", json={"name": "SedeB", "network_id": net_b}).json()["id"]

    # Host created with only location_id (network_id=None) derives network from location
    created = client.post("/api/hosts", json={
        "name": "srv-sede-a",
        "location_id": loc_a,
        "ip_local": "192.168.60.10",
    }).json()
    assert created["network_id"] == net_a
    assert created["network_name"] == "Red_SedeA"
    assert created["network_type"] == "remote"

    nets = {n["name"]: n for n in client.get("/api/networks").json()}
    assert nets["Red_SedeA"]["host_count"] == 1

    # Moving host to another location updates its derived network
    moved = client.put(f"/api/hosts/{created['id']}", json={
        "name": "srv-sede-a",
        "location_id": loc_b,
        "ip_local": "192.168.60.10",
    }).json()
    assert moved["network_id"] == net_b
    assert moved["network_name"] == "Red_SedeB"
    assert moved["network_type"] == "public"


def test_jump_fallback_when_ping_operation_not_permitted_and_caching(client):
    net_remote = client.post(
        "/api/networks",
        json={"name": "Local_CO_Fallback", "type": "remote", "cidr": "192.168.1.0/24"},
    ).json()["id"]

    # Primary candidate (Tailscale + ZeroTier, like ds216+): SSH works, ping fails with Operation not permitted
    client.post("/api/hosts", json={
        "name": "ds216+", "network_id": net_remote,
        "ip_local": "192.168.1.201", "ip_tailscale": "100.64.0.5", "ip_zerotier": "192.168.50.201",
        "monitor_method": "ping", "ssh_user": "usuario", "schedule": "0-24",
    })
    # Secondary candidate (ZeroTier only, like jump-host): SSH works and ping works
    client.post("/api/hosts", json={
        "name": "jump-host", "network_id": net_remote,
        "ip_local": "192.168.1.205", "ip_zerotier": "192.168.50.205",
        "monitor_method": "ping", "ssh_user": "pi", "schedule": "0-24",
    })
    # LAN-only online host and LAN-only genuinely offline host
    client.post("/api/hosts", json={
        "name": "router-co", "network_id": net_remote,
        "ip_local": "192.168.1.1", "monitor_method": "ping", "schedule": "0-24",
    })
    client.post("/api/hosts", json={
        "name": "offline-dev", "network_id": net_remote,
        "ip_local": "192.168.1.99", "monitor_method": "ping", "schedule": "0-24",
    })

    ping_cmds = []

    def fake_run(cmd, capture_output=True, text=True, timeout=10):
        m = MagicMock()
        m.stderr = ""
        s = " ".join(cmd)
        if cmd[-1] == "true" and "-J" not in cmd:
            m.returncode = 0
            m.stdout = ""
            m.stderr = ""
        elif "ping -c 1 -W 1" in s:
            ping_cmds.append(s)
            if "usuario@100.64.0.5" in s or "usuario@192.168.50.201" in s:
                m.returncode = 2
                m.stdout = ""
                m.stderr = "ping: socket: Operation not permitted\nping: socket: Operation not permitted"
            elif "pi@192.168.50.205" in s:
                if "192.168.1.99" in s:
                    m.returncode = 1
                    m.stdout = "PING 192.168.1.99 (192.168.1.99) 56(84) bytes of data.\n1 packets transmitted, 0 received, 100% packet loss"
                    m.stderr = ""
                else:
                    m.returncode = 0
                    m.stdout = "64 bytes from target: icmp_seq=1 ttl=64 time=1.2 ms"
                    m.stderr = ""
        else:
            m.returncode = 0
            m.stdout = ""
            m.stderr = ""
        return m

    with patch("app.monitor.subprocess.run", side_effect=fake_run), \
         patch("app.monitor.time.sleep"):
        res = client.post("/api/check-all/sync")
        assert res.status_code == 200
        assert res.json()["checked"] == 4

    hosts = {h["name"]: h for h in client.get("/api/hosts").json()}
    assert hosts["ds216+"]["status"] == "ONLINE"
    assert hosts["ds216+"]["jump_status"] == "fail"
    assert hosts["ds216+"]["last_jump_host"] == "jump-host (192.168.50.205)"

    assert hosts["jump-host"]["status"] == "ONLINE"
    assert hosts["jump-host"]["jump_status"] == "ok"
    assert hosts["jump-host"]["last_jump_host"] == "jump-host (192.168.50.205)"

    assert hosts["router-co"]["status"] == "ONLINE"
    assert hosts["router-co"]["last_jump_host"] == "jump-host (192.168.50.205)"

    assert hosts["offline-dev"]["status"] == "OFFLINE"
    assert hosts["offline-dev"]["last_jump_host"] == "jump-host (192.168.50.205)"

    # ds216+ failed once via 100.64.0.5 and must be cached for the rest of the cycle (never even tried via 192.168.50.201)
    ds_ts_calls = [c for c in ping_cmds if "usuario@100.64.0.5" in c]
    ds_zt_calls = [c for c in ping_cmds if "usuario@192.168.50.201" in c]
    assert len(ds_ts_calls) == 1
    assert len(ds_zt_calls) == 0


def test_jump_fallback_ssh_and_all_jumps_broken_skips(client):
    net_remote = client.post(
        "/api/networks",
        json={"name": "LAN_Jump_Errors", "type": "remote", "cidr": "192.168.70.0/24"},
    ).json()["id"]

    client.post("/api/hosts", json={
        "name": "nas-no-fwd", "network_id": net_remote,
        "ip_local": "192.168.70.10", "ip_tailscale": "100.64.0.70",
        "monitor_method": "tailscale", "ssh_user": "nas", "schedule": "0-24",
    })
    client.post("/api/hosts", json={
        "name": "pi-ok", "network_id": net_remote,
        "ip_local": "192.168.70.11", "ip_zerotier": "192.168.50.70",
        "monitor_method": "zerotier", "ssh_user": "pi", "schedule": "0-24",
    })
    srv = client.post("/api/hosts", json={
        "name": "srv-ssh", "network_id": net_remote,
        "ip_local": "192.168.70.20",
        "monitor_method": "ssh", "ssh_user": "admin", "schedule": "0-24",
    }).json()

    def fake_run_ssh_fallback(cmd, capture_output=True, text=True, timeout=10):
        m = MagicMock()
        s = " ".join(cmd)
        if cmd[-1] == "true" and "-J" not in cmd:
            m.returncode = 0
            m.stdout = ""
            m.stderr = ""
        elif "-J nas@100.64.0.70:22" in s:
            m.returncode = 255
            m.stderr = "channel 0: open failed: administratively prohibited: open failed"
        elif "-J pi@192.168.50.70:22" in s:
            m.returncode = 0
            m.stdout = ""
            m.stderr = ""
        else:
            m.returncode = 255
            m.stderr = f"Unexpected: {s}"
        return m

    with patch("app.monitor.subprocess.run", side_effect=fake_run_ssh_fallback), \
         patch("app.monitor.time.sleep"):
        res = client.post(f"/api/hosts/{srv['id']}/check")
        assert res.status_code == 200
        data = res.json()
        assert data["status"] == "ONLINE"
        assert data["last_jump_host"] == "pi-ok (192.168.50.70)"

    # When ALL jump hosts fail ping with Operation not permitted, check must be skipped and error preserved
    lan_ping = client.post("/api/hosts", json={
        "name": "lan-ping-skip", "network_id": net_remote,
        "ip_local": "192.168.70.30", "monitor_method": "ping", "schedule": "0-24",
    }).json()

    def fake_run_all_ping_fail(cmd, capture_output=True, text=True, timeout=10):
        m = MagicMock()
        s = " ".join(cmd)
        if cmd[-1] == "true" and "-J" not in cmd:
            m.returncode = 0
            m.stdout = ""
            m.stderr = ""
        elif "ping -c 1 -W 1" in s:
            m.returncode = 2
            m.stdout = ""
            m.stderr = "ping: socket: Operation not permitted"
        return m

    with patch("app.monitor.subprocess.run", side_effect=fake_run_all_ping_fail):
        res = client.post(f"/api/hosts/{lan_ping['id']}/check")
        assert res.status_code == 200
        data = res.json()
        assert data["status"] == "UNKNOWN"
        assert data["last_jump_host"] == ""
        assert "Operation not permitted" in data["last_error"]


def test_discover_falls_back_when_first_jump_fails(client):
    net_remote = client.post(
        "/api/networks",
        json={"name": "LAN_Scan_Fallback", "type": "remote", "cidr": "192.168.31.0/24"},
    ).json()["id"]
    client.post("/api/hosts", json={
        "name": "nas-scan", "network_id": net_remote,
        "ip_local": "192.168.31.5", "ip_tailscale": "100.64.0.31",
        "monitor_method": "tailscale", "ssh_user": "nas", "schedule": "0-24",
    })
    client.post("/api/hosts", json={
        "name": "pi-scan", "network_id": net_remote,
        "ip_local": "192.168.31.6", "ip_zerotier": "192.168.50.31",
        "monitor_method": "zerotier", "ssh_user": "pi", "schedule": "0-24",
    })

    def fake_run(cmd, capture_output=True, text=True, timeout=10):
        m = MagicMock()
        m.stderr = ""
        s = " ".join(cmd)
        if cmd[-1] == "true":
            m.returncode = 0
            m.stdout = ""
        elif "nas@100.64.0.31" in s:
            m.returncode = 127
            m.stdout = ""
            m.stderr = "nmap: command not found"
        elif "pi@192.168.50.31" in s:
            m.returncode = 0
            m.stdout = "Nmap scan report for cam-scan (192.168.31.40)\n"
        return m

    with patch("app.monitor.subprocess.run", side_effect=fake_run):
        resp = client.get("/api/discover")
        assert resp.status_code == 200
        devices = resp.json()["devices"]

    assert any(d["ip"] == "192.168.31.40" and d["name"] == "cam-scan" for d in devices)


def test_interface_active_flags(client):
    h = client.post("/api/hosts", json={
        "name": "multi-iface",
        "ip_local": "192.168.20.50",
        "ip_zerotier": "192.168.50.50",
        "ip_tailscale": "100.64.0.50",
        "monitor_method": "ping",
        "monitor_target": "auto",
        "schedule": "0-24",
    }).json()
    assert h["local_online"] is False
    assert h["zerotier_online"] is False
    assert h["tailscale_online"] is False

    def fake_run(cmd, capture_output=True, text=True, timeout=10):
        m = MagicMock()
        m.returncode = 0
        m.stdout = "192.168.20.50 is alive (1.5 ms)"
        m.stderr = ""
        return m

    with patch("app.monitor.subprocess.run", side_effect=fake_run), \
         patch("app.monitor.fetch_zerotier_nodes", return_value={
             "configured": True, "error": "",
             "by_ip": {"192.168.50.50": {"name": "multi-iface", "is_online": True}},
             "by_name": {},
         }), \
         patch("app.monitor.fetch_tailscale_nodes", return_value={
             "configured": True, "error": "",
             "by_ip": {"100.64.0.50": {"name": "multi-iface", "is_online": False}},
             "by_name": {},
         }):
        res = client.post(f"/api/hosts/{h['id']}/check")
        assert res.status_code == 200
        data = res.json()

    assert data["status"] == "ONLINE"
    assert data["local_online"] is True
    assert data["zerotier_online"] is True
    assert data["tailscale_online"] is False


def test_jump_status_offline_scheduled_and_capability_checks(client):
    net_remote = client.post(
        "/api/networks",
        json={"name": "LAN_Jump_States2", "type": "remote", "cidr": "192.168.80.0/24"},
    ).json()["id"]

    # 1. Potential jump host disconnected when scheduled off ('libre') -> OFFLINE (Scheduled) + jump_status 'offline'
    sched_off = client.post("/api/hosts", json={
        "name": "pc-libre", "network_id": net_remote,
        "ip_local": "192.168.80.10", "ip_tailscale": "100.64.0.81",
        "monitor_method": "tailscale", "ssh_user": "user1", "schedule": "libre",
    }).json()

    # 2. Potential jump host disconnected when it should be online -> OFFLINE + jump_status 'offline'
    unexpected_off = client.post("/api/hosts", json={
        "name": "pi-down", "network_id": net_remote,
        "ip_local": "192.168.80.11", "ip_tailscale": "100.64.0.82",
        "monitor_method": "tailscale", "ssh_user": "pi", "schedule": "0-24",
    }).json()

    # 3. Active jump host that passes SSH login but cannot ping (e.g. Operation not permitted on 127.0.0.1) -> 'fail'
    no_ping = client.post("/api/hosts", json={
        "name": "nas-no-ping", "network_id": net_remote,
        "ip_local": "192.168.80.12", "ip_tailscale": "100.64.0.83",
        "monitor_method": "tailscale", "ssh_user": "nas", "schedule": "0-24",
    }).json()

    # 4. Active jump host that can ping, but fails SSH -J forwarding for an SSH target -> 'fail'
    no_fwd = client.post("/api/hosts", json={
        "name": "gw-no-fwd", "network_id": net_remote,
        "ip_local": "192.168.80.13", "ip_tailscale": "100.64.0.84",
        "monitor_method": "tailscale", "ssh_user": "fwd", "schedule": "0-24",
    }).json()

    # 5. Healthy active jump host -> 'ok'
    healthy = client.post("/api/hosts", json={
        "name": "pi-healthy", "network_id": net_remote,
        "ip_local": "192.168.80.14", "ip_tailscale": "100.64.0.85",
        "monitor_method": "tailscale", "ssh_user": "pi", "schedule": "0-24",
    }).json()

    # SSH-monitored LAN host so gw-no-fwd is exercised with -J before falling back to pi-healthy
    client.post("/api/hosts", json={
        "name": "srv-ssh-only", "network_id": net_remote,
        "ip_local": "192.168.80.20",
        "monitor_method": "ssh", "ssh_user": "admin", "schedule": "0-24",
    })

    ssh_calls_to_offline = []

    def fake_run(cmd, capture_output=True, text=True, timeout=10):
        m = MagicMock()
        m.stderr = ""
        s = " ".join(cmd)
        if "100.64.0.81" in s or "100.64.0.82" in s:
            ssh_calls_to_offline.append(s)
            m.returncode = 255
            m.stderr = "Connection timed out"
            return m
        if cmd[-1] == "true" and "-J" not in cmd:
            m.returncode = 0
            m.stdout = ""
            m.stderr = ""
        elif "-J fwd@100.64.0.84:22" in s:
            m.returncode = 255
            m.stderr = "channel 0: open failed: administratively prohibited: open failed"
        elif "-J pi@100.64.0.85:22" in s:
            m.returncode = 0
            m.stdout = ""
        elif "nas@100.64.0.83" in s and "ping -c 1 -W 1" in s:
            m.returncode = 2
            m.stdout = ""
            m.stderr = "ping: socket: Operation not permitted"
        elif "ping -c 1 -W 1" in s:
            m.returncode = 0
            m.stdout = "64 bytes from target: icmp_seq=1 ttl=64 time=1.0 ms"
        else:
            m.returncode = 0
            m.stdout = ""
        return m

    ts_nodes = {
        "configured": True,
        "error": "",
        "by_ip": {
            "100.64.0.81": {"name": "pc-libre", "is_online": False},
            "100.64.0.82": {"name": "pi-down", "is_online": False},
            "100.64.0.83": {"name": "nas-no-ping", "is_online": True},
            "100.64.0.84": {"name": "gw-no-fwd", "is_online": True},
            "100.64.0.85": {"name": "pi-healthy", "is_online": True},
        },
        "by_name": {},
    }

    with patch("app.monitor.subprocess.run", side_effect=fake_run), \
         patch("app.monitor.fetch_tailscale_nodes", return_value=ts_nodes), \
         patch("app.monitor.time.sleep"):
        res = client.post("/api/check-all/sync")
        assert res.status_code == 200
        assert res.json()["checked"] == 6

    hosts = {h["name"]: h for h in client.get("/api/hosts").json()}
    assert hosts["pc-libre"]["status"] == "OFFLINE (Scheduled)"
    assert hosts["pc-libre"]["jump_status"] == "offline"
    assert hosts["pi-down"]["status"] == "OFFLINE"
    assert hosts["pi-down"]["jump_status"] == "offline"
    assert hosts["nas-no-ping"]["status"] == "ONLINE"
    assert hosts["nas-no-ping"]["jump_status"] == "fail"
    assert hosts["gw-no-fwd"]["status"] == "ONLINE"
    assert hosts["gw-no-fwd"]["jump_status"] == "fail"
    assert hosts["pi-healthy"]["status"] == "ONLINE"
    assert hosts["pi-healthy"]["jump_status"] == "ok"

    # Single host check on nas-no-ping also marks jump_status 'fail' when 127.0.0.1 ping fails
    with patch("app.monitor.subprocess.run", side_effect=fake_run), \
         patch("app.monitor.fetch_tailscale_nodes", return_value=ts_nodes):
        single = client.post(f"/api/hosts/{no_ping['id']}/check")
        assert single.status_code == 200
        assert single.json()["status"] == "ONLINE"
        assert single.json()["jump_status"] == "fail"

    # Single host check on pc-libre preserves OFFLINE (Scheduled) + jump_status 'offline' without SSH probe
    ssh_calls_to_offline.clear()
    with patch("app.monitor.subprocess.run", side_effect=fake_run), \
         patch("app.monitor.fetch_tailscale_nodes", return_value=ts_nodes):
        single_off = client.post(f"/api/hosts/{sched_off['id']}/check")
        assert single_off.status_code == 200
        assert single_off.json()["status"] == "OFFLINE (Scheduled)"
        assert single_off.json()["jump_status"] == "offline"
    assert ssh_calls_to_offline == []

    # Verify unused variables aren't stale and unexpected_off/no_fwd/healthy IDs exist
    assert unexpected_off["id"] and no_fwd["id"] and healthy["id"]


def test_remote_mac_autosave_and_mismatch_warning(client):
    net_remote = client.post(
        "/api/networks",
        json={"name": "LAN_MAC_Test", "type": "remote", "cidr": "192.168.90.0/24"},
    ).json()["id"]

    # Jump host in remote LAN
    client.post("/api/hosts", json={
        "name": "gw-mac", "network_id": net_remote,
        "ip_local": "192.168.90.1", "ip_tailscale": "100.64.0.90",
        "monitor_method": "tailscale", "ssh_user": "pi", "schedule": "0-24",
    })

    # 1. Ping host without saved MAC -> auto-saves detected MAC
    ping_no_mac = client.post("/api/hosts", json={
        "name": "ping-auto-mac", "network_id": net_remote,
        "ip_local": "192.168.90.10", "monitor_method": "ping", "schedule": "0-24",
    }).json()

    # 2. Ping host with saved MAC (hyphenated lowercase) matching detected MAC
    ping_match = client.post("/api/hosts", json={
        "name": "ping-match-mac", "network_id": net_remote,
        "ip_local": "192.168.90.11", "mac": "aa-bb-cc-dd-ee-11",
        "monitor_method": "ping", "schedule": "0-24",
    }).json()

    # 3. Ping host with saved MAC differing from detected MAC -> ONLINE + mac_mismatch=True
    ping_mismatch = client.post("/api/hosts", json={
        "name": "ping-mismatch-mac", "network_id": net_remote,
        "ip_local": "192.168.90.12", "mac": "AA:BB:CC:DD:EE:99",
        "monitor_method": "ping", "schedule": "0-24",
    }).json()

    # 4. SSH host without saved MAC -> auto-saves MAC via jump host neighbor lookup
    ssh_auto = client.post("/api/hosts", json={
        "name": "ssh-auto-mac", "network_id": net_remote,
        "ip_local": "192.168.90.20",
        "monitor_method": "ssh", "ssh_user": "admin", "schedule": "0-24",
    }).json()

    # 5. SSH host with mismatching MAC -> ONLINE + mac_mismatch=True
    ssh_mismatch = client.post("/api/hosts", json={
        "name": "ssh-mismatch-mac", "network_id": net_remote,
        "ip_local": "192.168.90.21", "mac": "AA:BB:CC:DD:EE:88",
        "monitor_method": "ssh", "ssh_user": "admin", "schedule": "0-24",
    }).json()

    offline_mode = {"down": False}

    def fake_run(cmd, capture_output=True, text=True, timeout=10):
        m = MagicMock()
        m.stderr = ""
        s = " ".join(cmd)
        if cmd[-1] == "true" and "-J" not in cmd:
            m.returncode = 0
            m.stdout = ""
        elif "-J pi@100.64.0.90:22" in s:
            m.returncode = 0
            m.stdout = ""
        elif "ping -c 1 -W 1 192.168.90.10" in s:
            m.returncode = 0
            m.stdout = (
                "64 bytes from 192.168.90.10: icmp_seq=1 ttl=64 time=1.5 ms\n"
                "__HOSTMON_MAC__\n"
                "192.168.90.10 dev eth0 lladdr aa:bb:cc:dd:ee:10 REACHABLE\n"
            )
        elif "ping -c 1 -W 1 192.168.90.11" in s:
            m.returncode = 0
            m.stdout = (
                "64 bytes from 192.168.90.11: icmp_seq=1 ttl=64 time=1.6 ms\n"
                "__HOSTMON_MAC__\n"
                "192.168.90.11 dev eth0 lladdr AA:BB:CC:DD:EE:11 STALE\n"
            )
        elif "ping -c 1 -W 1 192.168.90.12" in s:
            if offline_mode["down"]:
                m.returncode = 1
                m.stdout = "1 packets transmitted, 0 received, 100% packet loss"
            else:
                m.returncode = 0
                m.stdout = (
                    "64 bytes from 192.168.90.12: icmp_seq=1 ttl=64 time=1.7 ms\n"
                    "__HOSTMON_MAC__\n"
                    "192.168.90.12 dev eth0 lladdr 11:22:33:44:55:12 REACHABLE\n"
                )
        elif "__HOSTMON_MAC__" in s and "192.168.90.20" in s:
            m.returncode = 0
            m.stdout = "__HOSTMON_MAC__\n192.168.90.20 ether aa:bb:cc:dd:ee:20 C eth0\n"
        elif "__HOSTMON_MAC__" in s and "192.168.90.21" in s:
            m.returncode = 0
            m.stdout = "__HOSTMON_MAC__\n192.168.90.21 dev eth0 lladdr 11:22:33:44:55:21 REACHABLE\n"
        elif "ping -c 1 -W 1" in s:
            m.returncode = 0
            m.stdout = "64 bytes from target: icmp_seq=1 ttl=64 time=1.0 ms"
        else:
            m.returncode = 0
            m.stdout = ""
        return m

    ts_nodes = {
        "configured": True,
        "error": "",
        "by_ip": {"100.64.0.90": {"name": "gw-mac", "is_online": True}},
        "by_name": {},
    }

    with patch("app.monitor.subprocess.run", side_effect=fake_run), \
         patch("app.monitor.fetch_tailscale_nodes", return_value=ts_nodes), \
         patch("app.monitor.time.sleep"):
        res = client.post("/api/check-all/sync")
        assert res.status_code == 200
        assert res.json()["checked"] == 6

    hosts = {h["name"]: h for h in client.get("/api/hosts").json()}
    assert hosts["ping-auto-mac"]["status"] == "ONLINE"
    assert hosts["ping-auto-mac"]["mac"] == "AA:BB:CC:DD:EE:10"
    assert hosts["ping-auto-mac"]["detected_mac"] == "AA:BB:CC:DD:EE:10"
    assert hosts["ping-auto-mac"]["mac_mismatch"] is False

    assert hosts["ping-match-mac"]["status"] == "ONLINE"
    assert hosts["ping-match-mac"]["mac"] == "aa-bb-cc-dd-ee-11"
    assert hosts["ping-match-mac"]["detected_mac"] == "AA:BB:CC:DD:EE:11"
    assert hosts["ping-match-mac"]["mac_mismatch"] is False

    assert hosts["ping-mismatch-mac"]["status"] == "ONLINE"
    assert hosts["ping-mismatch-mac"]["mac"] == "AA:BB:CC:DD:EE:99"
    assert hosts["ping-mismatch-mac"]["detected_mac"] == "11:22:33:44:55:12"
    assert hosts["ping-mismatch-mac"]["mac_mismatch"] is True

    assert hosts["ssh-auto-mac"]["status"] == "ONLINE"
    assert hosts["ssh-auto-mac"]["mac"] == "AA:BB:CC:DD:EE:20"
    assert hosts["ssh-auto-mac"]["detected_mac"] == "AA:BB:CC:DD:EE:20"
    assert hosts["ssh-auto-mac"]["mac_mismatch"] is False

    assert hosts["ssh-mismatch-mac"]["status"] == "ONLINE"
    assert hosts["ssh-mismatch-mac"]["mac"] == "AA:BB:CC:DD:EE:88"
    assert hosts["ssh-mismatch-mac"]["detected_mac"] == "11:22:33:44:55:21"
    assert hosts["ssh-mismatch-mac"]["mac_mismatch"] is True

    # Going OFFLINE clears stale mac_mismatch
    offline_mode["down"] = True
    with patch("app.monitor.subprocess.run", side_effect=fake_run), \
         patch("app.monitor.fetch_tailscale_nodes", return_value=ts_nodes), \
         patch("app.monitor.time.sleep"):
        off_res = client.post(f"/api/hosts/{ping_mismatch['id']}/check")
        assert off_res.status_code == 200
        assert off_res.json()["status"] == "OFFLINE"
        assert off_res.json()["detected_mac"] == ""
        assert off_res.json()["mac_mismatch"] is False

    assert ping_no_mac["id"] and ping_match["id"] and ssh_auto["id"] and ssh_mismatch["id"]


def test_wake_on_lan_eligibility_and_jump_execution(client):
    net_remote = client.post(
        "/api/networks",
        json={"name": "LAN_WOL", "type": "remote", "cidr": "192.168.95.0/24"},
    ).json()["id"]

    # Active jump host 1 (healthy)
    gw_ok = client.post("/api/hosts", json={
        "name": "gw-wol-ok", "network_id": net_remote,
        "ip_local": "192.168.95.1", "ip_tailscale": "100.64.0.95",
        "monitor_method": "tailscale", "ssh_user": "pi", "schedule": "0-24",
    }).json()

    # Active jump host 2 (SSH works, ping fails -> jump_status='fail')
    gw_fail = client.post("/api/hosts", json={
        "name": "gw-wol-fail", "network_id": net_remote,
        "ip_local": "192.168.95.2", "ip_tailscale": "100.64.0.96",
        "monitor_method": "tailscale", "ssh_user": "nas", "schedule": "0-24",
    }).json()

    # Target 1: Offline potential jump host with MAC (hyphenated lowercase) -> eligible for WoL
    pc_wol = client.post("/api/hosts", json={
        "name": "pc-wol", "network_id": net_remote,
        "ip_local": "192.168.95.10", "ip_tailscale": "100.64.0.97",
        "mac": "aa-bb-cc-dd-ee-95",
        "monitor_method": "tailscale", "ssh_user": "user", "schedule": "libre",
    }).json()

    # Target 2: Offline potential jump host WITHOUT MAC -> NOT eligible
    pc_nomac = client.post("/api/hosts", json={
        "name": "pc-nomac", "network_id": net_remote,
        "ip_local": "192.168.95.11", "ip_tailscale": "100.64.0.98",
        "monitor_method": "tailscale", "ssh_user": "user", "schedule": "0-24",
    }).json()

    # Target 3: Offline LAN-only host WITH MAC (cannot be jump host) -> NOT eligible
    lan_dev = client.post("/api/hosts", json={
        "name": "lan-mac-only", "network_id": net_remote,
        "ip_local": "192.168.95.12", "mac": "11:22:33:44:55:66",
        "monitor_method": "ping", "schedule": "0-24",
    }).json()

    ts_nodes = {
        "configured": True,
        "error": "",
        "by_ip": {
            "100.64.0.95": {"name": "gw-wol-ok", "is_online": True},
            "100.64.0.96": {"name": "gw-wol-fail", "is_online": True},
            "100.64.0.97": {"name": "pc-wol", "is_online": False},
            "100.64.0.98": {"name": "pc-nomac", "is_online": False},
        },
        "by_name": {},
    }

    def fake_cycle_run(cmd, capture_output=True, text=True, timeout=10):
        m = MagicMock()
        m.stderr = ""
        s = " ".join(cmd)
        if "nas@100.64.0.96" in s and "ping -c 1 -W 1" in s:
            m.returncode = 2
            m.stdout = ""
            m.stderr = "ping: socket: Operation not permitted"
        elif "192.168.95.12" in s:
            m.returncode = 1
            m.stdout = "1 packets transmitted, 0 received, 100% packet loss"
        else:
            m.returncode = 0
            m.stdout = "64 bytes from target: icmp_seq=1 ttl=64 time=1.0 ms"
        return m

    with patch("app.monitor.subprocess.run", side_effect=fake_cycle_run), \
         patch("app.monitor.fetch_tailscale_nodes", return_value=ts_nodes), \
         patch("app.monitor.time.sleep"):
        res = client.post("/api/check-all/sync")
        assert res.status_code == 200
        assert res.json()["checked"] == 5

    dash = client.get("/api/dashboard").json()
    hosts = {h["name"]: h for h in dash["hosts"]}
    assert hosts["pc-wol"]["status"] == "OFFLINE (Scheduled)"
    assert hosts["pc-wol"]["jump_status"] == "offline"
    assert hosts["pc-wol"]["can_wol"] is True

    assert hosts["pc-nomac"]["jump_status"] == "offline"
    assert hosts["pc-nomac"]["can_wol"] is False

    assert hosts["lan-mac-only"]["jump_status"] == "none"
    assert hosts["lan-mac-only"]["can_wol"] is False

    assert hosts["gw-wol-ok"]["can_wol"] is False

    # Detail and single check endpoints also return can_wol
    assert client.get(f"/api/hosts/{pc_wol['id']}").json()["host"]["can_wol"] is True

    # Non-eligible hosts return 400 on /wake
    assert client.post(f"/api/hosts/{pc_nomac['id']}/wake").status_code == 400
    assert client.post(f"/api/hosts/{lan_dev['id']}/wake").status_code == 400
    assert client.post(f"/api/hosts/{gw_ok['id']}/wake").status_code == 400
    assert client.post("/api/hosts/99999/wake").status_code == 404

    # Eligible host sends `wakeonlan AA:BB:CC:DD:EE:95` via gw-wol-ok first
    wol_cmds = []

    def fake_wake_ok(cmd, capture_output=True, text=True, timeout=10):
        wol_cmds.append(cmd)
        m = MagicMock()
        m.returncode = 0
        m.stdout = "Sending magic packet to 255.255.255.255:9 with AA:BB:CC:DD:EE:95"
        m.stderr = ""
        return m

    with patch("app.monitor.subprocess.run", side_effect=fake_wake_ok):
        w_res = client.post(f"/api/hosts/{pc_wol['id']}/wake")
        assert w_res.status_code == 200
        data = w_res.json()
        assert data["ok"] is True
        assert data["mac"] == "AA:BB:CC:DD:EE:95"
        assert data["jump_host"] == "gw-wol-ok (100.64.0.95)"

    assert len(wol_cmds) == 1
    assert wol_cmds[0][-2] == "pi@100.64.0.95"
    assert "wakeonlan AA:BB:CC:DD:EE:95" in wol_cmds[0][-1]
    assert "python3 -c" in wol_cmds[0][-1]
    assert "192.168.95.255" in wol_cmds[0][-1]

    # Fallback: if gw-wol-ok lacks wakeonlan, falls back to gw-wol-fail
    fallback_cmds = []

    def fake_wake_fallback(cmd, capture_output=True, text=True, timeout=10):
        fallback_cmds.append(cmd)
        m = MagicMock()
        if "pi@100.64.0.95" in cmd:
            m.returncode = 127
            m.stdout = ""
            m.stderr = "bash: wakeonlan: command not found"
        else:
            m.returncode = 0
            m.stdout = "Sending magic packet"
            m.stderr = ""
        return m

    with patch("app.monitor.subprocess.run", side_effect=fake_wake_fallback):
        w_fb = client.post(f"/api/hosts/{pc_wol['id']}/wake")
        assert w_fb.status_code == 200
        assert w_fb.json()["jump_host"] == "gw-wol-fail (100.64.0.96)"

    assert len(fallback_cmds) == 2

    # If all active jump hosts fail, returns 502 listing all attempted jump hosts
    def fake_wake_all_fail(cmd, capture_output=True, text=True, timeout=10):
        m = MagicMock()
        m.returncode = 127
        m.stdout = ""
        m.stderr = "wakeonlan: command not found"
        return m

    with patch("app.monitor.subprocess.run", side_effect=fake_wake_all_fail):
        w_err = client.post(f"/api/hosts/{pc_wol['id']}/wake")
        assert w_err.status_code == 502
        detail = w_err.json()["detail"]
        assert "gw-wol-ok" in detail
        assert "gw-wol-fail" in detail
        assert "wakeonlan: command not found" in detail

    # Prioritize jump host that has wakeonlan over one missing wakeonlan, and skip duplicate overlay IPs on 127
    from app import database
    database.update_host_status(
        gw_ok["id"], "ONLINE", 1.0, "2026-12-10 12:00:00", True,
        jump_status="ok", jump_missing_deps=["wakeonlan"],
    )
    database.update_host(gw_ok["id"], {"ip_zerotier": "192.168.50.95"})
    database.update_host_status(
        gw_fail["id"], "ONLINE", 1.0, "2026-12-10 12:00:00", True,
        jump_status="ok", jump_missing_deps=[],
    )
    prio_cmds = []

    def fake_wake_prio(cmd, capture_output=True, text=True, timeout=10):
        prio_cmds.append(cmd)
        m = MagicMock()
        m.returncode = 0
        m.stdout = "Sending magic packet"
        m.stderr = ""
        return m

    with patch("app.monitor.subprocess.run", side_effect=fake_wake_prio):
        w_prio = client.post(f"/api/hosts/{pc_wol['id']}/wake")
        assert w_prio.status_code == 200
        assert w_prio.json()["jump_host"] == "gw-wol-fail (100.64.0.96)"
    assert len(prio_cmds) == 1

    # If gw-wol-fail fails with SSH timeout, falls back to gw-wol-ok; if gw-wol-ok returns 127, skips its ZT IP
    database.update_host_status(
        gw_ok["id"], "ONLINE", 1.0, "2026-12-10 12:00:00", True,
        jump_status="ok", jump_missing_deps=[],
    )
    skip_dup_cmds = []

    def fake_wake_skip_dup(cmd, capture_output=True, text=True, timeout=10):
        skip_dup_cmds.append(cmd)
        m = MagicMock()
        if "pi@100.64.0.95" in cmd:
            m.returncode = 127
            m.stdout = ""
            m.stderr = "wakeonlan: command not found"
        else:
            m.returncode = 127
            m.stdout = ""
            m.stderr = "wakeonlan: command not found"
        return m

    with patch("app.monitor.subprocess.run", side_effect=fake_wake_skip_dup):
        w_dup = client.post(f"/api/hosts/{pc_wol['id']}/wake")
        assert w_dup.status_code == 502
    assert not any("192.168.50.95" in " ".join(c) for c in skip_dup_cmds)

    # When no active jump host is online in the subnet, can_wol becomes False and /wake returns 400
    ts_nodes["by_ip"]["100.64.0.95"]["is_online"] = False
    ts_nodes["by_ip"]["100.64.0.96"]["is_online"] = False
    with patch("app.monitor.subprocess.run", side_effect=fake_cycle_run), \
         patch("app.monitor.fetch_tailscale_nodes", return_value=ts_nodes), \
         patch("app.monitor.time.sleep"):
        client.post("/api/check-all/sync")

    pc_after = client.get(f"/api/hosts/{pc_wol['id']}").json()["host"]
    assert pc_after["can_wol"] is False
    assert client.post(f"/api/hosts/{pc_wol['id']}/wake").status_code == 400

    assert gw_fail["id"]


def test_jump_host_dependency_checks(client):
    net_remote = client.post(
        "/api/networks",
        json={"name": "LAN_Deps", "type": "remote", "cidr": "192.168.98.0/24"},
    ).json()["id"]

    # 1. Jump host with all required deps (ping, wakeonlan, fping) -> jump_status='ok', missing=[]
    gw_full = client.post("/api/hosts", json={
        "name": "gw-full", "network_id": net_remote,
        "ip_local": "192.168.98.1", "ip_tailscale": "100.64.0.101",
        "monitor_method": "tailscale", "ssh_user": "pi", "schedule": "0-24",
    }).json()

    # 2. Jump host with ping + nmap, missing wakeonlan -> jump_status='ok', missing=['wakeonlan']
    gw_nowol = client.post("/api/hosts", json={
        "name": "gw-nowol", "network_id": net_remote,
        "ip_local": "192.168.98.2", "ip_tailscale": "100.64.0.102",
        "monitor_method": "tailscale", "ssh_user": "pi", "schedule": "0-24",
    }).json()

    # 3. Jump host missing ping, wakeonlan, nmap, fping (like minimal Ubuntu server) -> jump_status='fail'
    gw_noping = client.post("/api/hosts", json={
        "name": "gw-noping", "network_id": net_remote,
        "ip_local": "192.168.98.3", "ip_tailscale": "100.64.0.103",
        "monitor_method": "tailscale", "ssh_user": "usuario", "schedule": "0-24",
    }).json()

    # LAN target checked via gw-full (so gw-full's ping_ep_ok is cached before evaluate_host_jump_state)
    client.post("/api/hosts", json={
        "name": "lan-target-deps", "network_id": net_remote,
        "ip_local": "192.168.98.20", "monitor_method": "ping", "schedule": "0-24",
    })

    ts_nodes = {
        "configured": True,
        "error": "",
        "by_ip": {
            "100.64.0.101": {"name": "gw-full", "is_online": True},
            "100.64.0.102": {"name": "gw-nowol", "is_online": True},
            "100.64.0.103": {"name": "gw-noping", "is_online": True},
        },
        "by_name": {},
    }

    def fake_run(cmd, capture_output=True, text=True, timeout=10):
        m = MagicMock()
        m.stderr = ""
        s = " ".join(cmd)
        if cmd[-1] == "true" and "-J" not in cmd:
            m.returncode = 0
            m.stdout = ""
        elif "100.64.0.101" in s and "__HOSTMON_DEP_OK" in s:
            m.returncode = 0
            m.stdout = (
                "__HOSTMON_DEP_OK:ping\n"
                "__HOSTMON_DEP_OK:wakeonlan\n"
                "__HOSTMON_DEP_MISS:nmap\n"
                "__HOSTMON_DEP_OK:fping\n"
                "64 bytes from 127.0.0.1: icmp_seq=1 ttl=64 time=0.1 ms\n"
            )
        elif "100.64.0.102" in s and "__HOSTMON_DEP_OK" in s:
            m.returncode = 0
            m.stdout = (
                "__HOSTMON_DEP_OK:ping\n"
                "__HOSTMON_DEP_MISS:wakeonlan\n"
                "__HOSTMON_DEP_OK:nmap\n"
                "__HOSTMON_DEP_MISS:fping\n"
                "64 bytes from 127.0.0.1: icmp_seq=1 ttl=64 time=0.1 ms\n"
            )
        elif "100.64.0.103" in s and ("__HOSTMON_DEP_OK" in s or "ping -c 1 -W 1" in s):
            m.returncode = 127
            m.stdout = (
                "__HOSTMON_DEP_MISS:ping\n"
                "__HOSTMON_DEP_MISS:wakeonlan\n"
                "__HOSTMON_DEP_MISS:nmap\n"
                "__HOSTMON_DEP_MISS:fping\n"
            )
            m.stderr = "bash: line 1: ping: command not found"
        else:
            m.returncode = 0
            m.stdout = "64 bytes from target: icmp_seq=1 ttl=64 time=1.0 ms"
        return m

    with patch("app.monitor.subprocess.run", side_effect=fake_run), \
         patch("app.monitor.fetch_tailscale_nodes", return_value=ts_nodes), \
         patch("app.monitor.time.sleep"):
        res = client.post("/api/check-all/sync")
        assert res.status_code == 200

    hosts = {h["name"]: h for h in client.get("/api/hosts").json()}
    assert hosts["gw-full"]["jump_status"] == "ok"
    assert hosts["gw-full"]["jump_missing_deps"] == []

    assert hosts["gw-nowol"]["jump_status"] == "ok"
    assert hosts["gw-nowol"]["jump_missing_deps"] == ["wakeonlan"]

    assert hosts["gw-noping"]["jump_status"] == "fail"
    assert hosts["gw-noping"]["jump_missing_deps"] == ["ping", "wakeonlan", "nmap/fping"]

    # Single host check also updates jump_missing_deps
    with patch("app.monitor.subprocess.run", side_effect=fake_run), \
         patch("app.monitor.fetch_tailscale_nodes", return_value=ts_nodes):
        single = client.post(f"/api/hosts/{gw_noping['id']}/check")
        assert single.status_code == 200
        assert single.json()["jump_status"] == "fail"
        assert single.json()["jump_missing_deps"] == ["ping", "wakeonlan", "nmap/fping"]

    # Disabling host clears jump_missing_deps
    upd = client.put(f"/api/hosts/{gw_noping['id']}", json={
        "name": "gw-noping", "network_id": net_remote,
        "ip_local": "192.168.98.3", "ip_tailscale": "100.64.0.103",
        "monitor_method": "tailscale", "ssh_user": "usuario", "schedule": "0-24", "enabled": False,
    })
    assert upd.status_code == 200
    assert upd.json()["jump_status"] == "none"
    assert upd.json()["jump_missing_deps"] == []

    assert gw_full["id"] and gw_nowol["id"]


def test_jump_host_python3_wol_fallback(client, tmp_path):
    """Jump hosts without `wakeonlan` but with `python3` (e.g. Synology NAS) satisfy WoL deps and execute python3 WoL."""
    import os
    import shutil
    import subprocess as real_subprocess
    from app import monitor

    # 1. Dependency parsing: missing wakeonlan + present python3 => wakeonlan NOT reported missing
    deps_synology = monitor._parse_jump_deps_output(
        "__HOSTMON_DEP_OK:ping\n"
        "__HOSTMON_DEP_MISS:wakeonlan\n"
        "__HOSTMON_DEP_OK:python3\n"
        "__HOSTMON_DEP_MISS:nmap\n"
        "__HOSTMON_DEP_MISS:fping\n"
    )
    assert deps_synology == ["nmap/fping"]

    # Missing both wakeonlan and python3 => wakeonlan IS reported missing
    deps_minimal = monitor._parse_jump_deps_output(
        "__HOSTMON_DEP_OK:ping\n"
        "__HOSTMON_DEP_MISS:wakeonlan\n"
        "__HOSTMON_DEP_MISS:python3\n"
        "__HOSTMON_DEP_OK:nmap\n"
        "__HOSTMON_DEP_MISS:fping\n"
    )
    assert deps_minimal == ["wakeonlan"]

    # 2. Remote command execution via /bin/sh when only python3 is in PATH
    cmd_str = monitor._build_wol_remote_cmd("AA:BB:CC:DD:EE:95", ["127.0.0.1"])
    py_only_bin = tmp_path / "py_only"
    py_only_bin.mkdir()
    py_path = shutil.which("python3")
    assert py_path
    os.symlink(py_path, py_only_bin / "python3")

    res_ok = real_subprocess.run(
        ["/bin/sh", "-c", cmd_str],
        env={"PATH": str(py_only_bin)},
        capture_output=True,
        text=True,
        timeout=5,
    )
    assert res_ok.returncode == 0, res_ok.stderr
    assert "Sending magic packet to 127.0.0.1:9 with AA:BB:CC:DD:EE:95" in res_ok.stdout

    # 3. Remote command returns 127 when neither wakeonlan nor python3 is available
    empty_bin = tmp_path / "empty_bin"
    empty_bin.mkdir()
    res_miss = real_subprocess.run(
        ["/bin/sh", "-c", cmd_str],
        env={"PATH": str(empty_bin)},
        capture_output=True,
        text=True,
        timeout=5,
    )
    assert res_miss.returncode == 127
    assert "command not found" in res_miss.stderr


def test_wireguard_parsers_and_fetch(monkeypatch):
    import json
    from app import config, monitor

    now_ts = 1_800_000_000.0
    monkeypatch.setattr(config, "WG_HANDSHAKE_MAX_AGE", 300)

    addon_json = json.dumps({
        "peer-ejemplo": {"endpoint": "203.0.113.10:50155", "latest_handshake": int(now_ts - 40), "transfer_rx": 100, "transfer_tx": 200},
        "Poco": {"endpoint": "85.1.2.3:1234", "latest_handshake": int(now_ts - 600), "transfer_rx": 50, "transfer_tx": 50},
        "S010": {"endpoint": "(none)", "latest_handshake": 0, "transfer_rx": 0, "transfer_tx": 0},
    })
    nodes = monitor._parse_wireguard_addon_json(addon_json, now_ts=now_ts)
    assert nodes is not None
    by_name = {n["name"]: n for n in nodes}
    assert by_name["peer-ejemplo"]["is_online"] is True
    assert by_name["Poco"]["is_online"] is False
    assert by_name["S010"]["is_online"] is False

    dump_text = (
        "wg0\tpriv\tpub\t51820\toff\n"
        f"wg0\tpeerkey123456\t(none)\t1.2.3.4:51820\t10.66.66.10/32\t{int(now_ts - 30)}\t10\t20\t25\n"
        f"wg0\tpeerkey654321\t(none)\t(none)\t10.66.66.11/32\t0\t0\t0\t25\n"
    )
    dump_nodes = monitor._parse_wg_show_dump(dump_text, now_ts=now_ts)
    assert dump_nodes is not None
    assert len(dump_nodes) == 2
    assert dump_nodes[0]["ip"] == "10.66.66.10"
    assert dump_nodes[0]["is_online"] is True
    assert dump_nodes[1]["ip"] == "10.66.66.11"
    assert dump_nodes[1]["is_online"] is False

    # fetch_wireguard_nodes falls back across comma-separated WG_HOST endpoints
    monkeypatch.setattr(config, "WG_HOST", "100.64.0.4,192.168.50.202")
    monkeypatch.setattr(config, "WG_USER", "usuario")
    monkeypatch.setattr(config, "WG_PORT", 22)
    monkeypatch.setattr(config, "WG_STATUS_URL", "http://a0d7b954-wireguard")

    calls = []

    def fake_run(cmd, capture_output=True, text=True, timeout=10):
        calls.append(" ".join(cmd))
        m = MagicMock()
        if "100.64.0.4" in " ".join(cmd):
            m.returncode = 255
            m.stdout = ""
            m.stderr = "Connection timed out"
        else:
            m.returncode = 0
            m.stdout = json.dumps({
                "peer-ejemplo": {"endpoint": "203.0.113.10:50155", "latest_handshake": int(time_now := int(monitor.time.time()) - 10), "transfer_rx": 1, "transfer_tx": 1},
            })
            m.stderr = ""
        return m

    with patch("app.monitor.subprocess.run", side_effect=fake_run):
        res = monitor.fetch_wireguard_nodes()
    assert res["configured"] is True
    assert res["error"] == ""
    assert res["jump"]["ip"] == "192.168.50.202"
    assert res["by_name"]["peer-ejemplo"]["is_online"] is True
    assert len(calls) == 2


def test_wireguard_monitoring_discovery_and_ssh_import(client, monkeypatch):
    import json
    from app import config, monitor

    # Default seeded WireGuard network exists
    nets = {n["type"]: n for n in client.get("/api/networks").json()}
    assert "wireguard" in nets
    assert nets["wireguard"]["cidr"] == "10.66.66.0/24"
    wg_net_id = nets["wireguard"]["id"]

    # 1. Peer matched by name from HAOS add-on JSON (offline handshake)
    movil = client.post("/api/hosts", json={
        "name": "Poco",
        "network_id": wg_net_id,
        "ip_wireguard": "10.66.66.2",
        "monitor_method": "wireguard",
        "schedule": "0-24",
    }).json()
    assert movil["ip_wireguard"] == "10.66.66.2"

    # 2. Peer matched by name from HAOS add-on JSON (online handshake)
    sherlo = client.post("/api/hosts", json={
        "name": "peer-ejemplo",
        "network_id": wg_net_id,
        "ip_wireguard": "10.66.66.10",
        "monitor_method": "wireguard",
        "schedule": "0-24",
    }).json()

    # 3. Host with different name (`slzb-06-co`) monitored via ping on target=wireguard (jumps via WG_HOST)
    slzb = client.post("/api/hosts", json={
        "name": "slzb-06-co",
        "ip_local": "192.168.1.2",
        "ip_wireguard": "10.66.66.3",
        "monitor_method": "ping",
        "monitor_target": "wireguard",
        "schedule": "0-24",
    }).json()

    # 4. Host monitored via SSH on target=wireguard (jumps via -J WG_HOST)
    wg_ssh = client.post("/api/hosts", json={
        "name": "sobremesa-wg",
        "network_id": wg_net_id,
        "ip_wireguard": "10.66.66.5",
        "monitor_method": "ssh",
        "monitor_target": "wireguard",
        "ssh_user": "usuario",
        "schedule": "0-24",
    }).json()

    monkeypatch.setattr(config, "WG_HOST", "100.64.0.4")
    monkeypatch.setattr(config, "WG_USER", "usuario")
    monkeypatch.setattr(config, "WG_PORT", 22)
    monkeypatch.setattr(config, "WG_STATUS_URL", "http://a0d7b954-wireguard")

    now_sec = int(monitor.time.time())
    addon_payload = json.dumps({
        "peer-ejemplo": {"endpoint": "203.0.113.10:50155", "latest_handshake": now_sec - 15, "transfer_rx": 100, "transfer_tx": 100},
        "Poco": {"endpoint": "(none)", "latest_handshake": 0, "transfer_rx": 0, "transfer_tx": 0},
        "thinkpad": {"endpoint": "(none)", "latest_handshake": 0, "transfer_rx": 0, "transfer_tx": 0},
    })

    seen_cmds = []

    def fake_run(cmd, capture_output=True, text=True, timeout=10):
        s = " ".join(cmd)
        seen_cmds.append(s)
        m = MagicMock()
        m.stderr = ""
        if "a0d7b954-wireguard" in s:
            m.returncode = 0
            m.stdout = addon_payload
        elif cmd[-1] == "true" and "-J" not in cmd:
            m.returncode = 0
            m.stdout = ""
        elif "ping -c 1 -W 1 10.66.66.3" in s:
            m.returncode = 0
            m.stdout = "64 bytes from 10.66.66.3: icmp_seq=1 ttl=42 time=14.2 ms"
        elif "-J usuario@100.64.0.4:22" in s and "usuario@10.66.66.5 true" in s:
            m.returncode = 0
            m.stdout = ""
        else:
            m.returncode = 0
            m.stdout = "64 bytes from target: icmp_seq=1 ttl=64 time=1.0 ms"
        return m

    with patch("app.monitor.subprocess.run", side_effect=fake_run), \
         patch("app.monitor.time.sleep"):
        res = client.post("/api/check-all/sync")
        assert res.status_code == 200
        assert res.json()["checked"] == 4

    hosts = {h["name"]: h for h in client.get("/api/hosts").json()}
    assert hosts["Poco"]["status"] == "OFFLINE"
    assert hosts["Poco"]["wireguard_online"] is False

    assert hosts["peer-ejemplo"]["status"] == "ONLINE"
    assert hosts["peer-ejemplo"]["wireguard_online"] is True

    assert hosts["slzb-06-co"]["status"] == "ONLINE"
    assert hosts["slzb-06-co"]["latency_ms"] == 14.2
    assert hosts["slzb-06-co"]["wireguard_online"] is True
    assert hosts["slzb-06-co"]["last_jump_host"] == "WireGuard (100.64.0.4)"

    assert hosts["sobremesa-wg"]["status"] == "ONLINE"
    assert hosts["sobremesa-wg"]["wireguard_online"] is True
    assert hosts["sobremesa-wg"]["last_jump_host"] == "WireGuard (100.64.0.4)"

    # Discovery includes WireGuard peers and flags already-existing ones
    with patch("app.monitor.subprocess.run", side_effect=fake_run):
        disc = client.get("/api/discover").json()
    assert disc["wireguard_error"] == ""
    wg_disc = {d["name"]: d for d in disc["devices"] if d["ip_field"] == "ip_wireguard"}
    assert "thinkpad" in wg_disc
    assert wg_disc["thinkpad"]["already_exists"] is False
    assert wg_disc["Poco"]["already_exists"] is True
    assert wg_disc["peer-ejemplo"]["already_exists"] is True

    # SSH config import recognizes 10.66.66.x as ip_wireguard
    parsed = monitor.parse_ssh_config_text("Host wg_box\n    HostName 10.66.66.20\n    User pi\n")
    assert len(parsed) == 1
    assert parsed[0]["ip_wireguard"] == "10.66.66.20"
    assert parsed[0]["monitor_method"] == "wireguard"

    assert wg_ssh["id"] and movil["id"] and sherlo["id"] and slzb["id"]


def test_multi_network_monitoring_method(client, monkeypatch):
    import json
    from app import config, monitor

    monkeypatch.setattr(config, "ZT_TOKEN", "zt_tok")
    monkeypatch.setattr(config, "ZT_NETWORK", "zt_net")
    monkeypatch.setattr(config, "HEADSCALE_API_KEY", "hs_key")
    monkeypatch.setattr(config, "WG_HOST", "100.64.0.4")
    monkeypatch.setattr(config, "WG_USER", "usuario")
    monkeypatch.setattr(config, "WG_STATUS_URL", "http://a0d7b954-wireguard")

    movil = client.post("/api/hosts", json={
        "name": "Poco",
        "ip_zerotier": "192.168.50.150",
        "ip_tailscale": "100.64.0.150",
        "ip_wireguard": "10.66.66.2",
        "monitor_method": "multi",
        "schedule": "libre",
    }).json()

    # Mobile with local WiFi IP + Tailscale, no WG
    tablet = client.post("/api/hosts", json={
        "name": "tablet-casa",
        "ip_local": "192.168.20.155",
        "ip_tailscale": "100.64.0.155",
        "monitor_method": "multi",
        "schedule": "0-24",
    }).json()

    # Empty host with no IPs -> skipped (stays UNKNOWN)
    empty_host = client.post("/api/hosts", json={
        "name": "empty-multi",
        "monitor_method": "multi",
        "schedule": "0-24",
    }).json()

    state_flags = {"zt": False, "ts": False, "wg": True, "local": True}

    def zt_mock():
        return {
            "configured": True, "error": "",
            "by_ip": {"192.168.50.150": {"name": "Poco", "is_online": state_flags["zt"]}},
            "by_name": {},
        }

    def ts_mock():
        return {
            "configured": True, "error": "",
            "by_ip": {
                "100.64.0.150": {"name": "Poco", "is_online": state_flags["ts"]},
                "100.64.0.155": {"name": "tablet-casa", "is_online": False},
            },
            "by_name": {},
        }

    def fake_run(cmd, capture_output=True, text=True, timeout=10):
        s = " ".join(cmd)
        m = MagicMock()
        m.stderr = ""
        now_sec = int(monitor.time.time())
        if "a0d7b954-wireguard" in s:
            hs = now_sec - 20 if state_flags["wg"] else 0
            m.returncode = 0
            m.stdout = json.dumps({"Poco": {"endpoint": "1.2.3.4:555", "latest_handshake": hs}})
        elif "192.168.20.155" in s:
            if state_flags["local"]:
                m.returncode = 0
                m.stdout = "192.168.20.155 is alive (2.3 ms)"
            else:
                m.returncode = 1
                m.stdout = "192.168.20.155 is unreachable"
        else:
            m.returncode = 1
            m.stdout = ""
        return m

    # Case 1: Poco online via WireGuard only; tablet online via local WiFi only
    with patch("app.monitor.fetch_zerotier_nodes", side_effect=zt_mock), \
         patch("app.monitor.fetch_tailscale_nodes", side_effect=ts_mock), \
         patch("app.monitor.subprocess.run", side_effect=fake_run), \
         patch("app.monitor.time.sleep"):
        res = client.post("/api/check-all/sync")
        assert res.status_code == 200
        assert res.json()["checked"] == 3

    hosts = {h["name"]: h for h in client.get("/api/hosts").json()}
    assert hosts["Poco"]["status"] == "ONLINE"
    assert hosts["Poco"]["wireguard_online"] is True
    assert hosts["Poco"]["zerotier_online"] is False
    assert hosts["Poco"]["tailscale_online"] is False

    assert hosts["tablet-casa"]["status"] == "ONLINE"
    assert hosts["tablet-casa"]["local_online"] is True
    assert hosts["tablet-casa"]["tailscale_online"] is False
    assert hosts["tablet-casa"]["latency_ms"] == 2.3

    assert hosts["empty-multi"]["status"] == "UNKNOWN"
    assert "Sin IPs" in hosts["empty-multi"]["last_error"]

    # Case 2: Poco switches from WireGuard to ZeroTier -> still ONLINE
    state_flags["wg"] = False
    state_flags["zt"] = True
    with patch("app.monitor.fetch_zerotier_nodes", side_effect=zt_mock), \
         patch("app.monitor.fetch_tailscale_nodes", side_effect=ts_mock), \
         patch("app.monitor.subprocess.run", side_effect=fake_run), \
         patch("app.monitor.time.sleep"):
        res2 = client.post(f"/api/hosts/{movil['id']}/check")
        assert res2.status_code == 200
        p2 = res2.json()
        assert p2["status"] == "ONLINE"
        assert p2["zerotier_online"] is True
        assert p2["wireguard_online"] is False

    # Case 3: Poco disconnects all VPNs -> OFFLINE (Scheduled) because schedule='libre'
    state_flags["zt"] = False
    with patch("app.monitor.fetch_zerotier_nodes", side_effect=zt_mock), \
         patch("app.monitor.fetch_tailscale_nodes", side_effect=ts_mock), \
         patch("app.monitor.subprocess.run", side_effect=fake_run), \
         patch("app.monitor.time.sleep"):
        res3 = client.post(f"/api/hosts/{movil['id']}/check")
        assert res3.status_code == 200
        p3 = res3.json()
        assert p3["status"] == "OFFLINE (Scheduled)"
        assert p3["zerotier_online"] is False
        assert p3["tailscale_online"] is False
        assert p3["wireguard_online"] is False

    assert tablet["id"] and empty_host["id"]


def test_background_single_host_check_progress_and_dedup(client, monkeypatch):
    import json
    import threading
    import time
    from app import config, monitor

    monitor._host_check_jobs.clear()

    # HTML contains the check progress modal elements
    html = client.get("/").text
    assert 'id="hostCheckModal"' in html
    assert 'id="hostCheckSteps"' in html
    assert 'id="hostCheckBar"' in html

    # 404 cases
    assert client.post("/api/hosts/99999/check/start").status_code == 404
    assert client.get("/api/check-jobs/nonexistent-job").status_code == 404

    monkeypatch.setattr(config, "ZT_TOKEN", "zt_tok")
    monkeypatch.setattr(config, "ZT_NETWORK", "zt_net")
    monkeypatch.setattr(config, "HEADSCALE_API_KEY", "hs_key")
    monkeypatch.setattr(config, "WG_HOST", "100.64.0.4")
    monkeypatch.setattr(config, "WG_USER", "usuario")
    monkeypatch.setattr(config, "WG_STATUS_URL", "http://a0d7b954-wireguard")

    net_remote = client.post("/api/networks", json={
        "name": "LAN Remota Bg", "type": "remote", "cidr": "192.168.77.0/24",
    }).json()["id"]

    jump = client.post("/api/hosts", json={
        "name": "bg-jump",
        "network_id": net_remote,
        "ip_local": "192.168.77.2",
        "ip_tailscale": "100.64.0.70",
        "monitor_method": "tailscale",
        "ssh_user": "pi",
        "schedule": "0-24",
    }).json()

    target = client.post("/api/hosts", json={
        "name": "bg-target",
        "network_id": net_remote,
        "ip_local": "192.168.77.50",
        "ip_zerotier": "192.168.50.77",
        "ip_tailscale": "100.64.0.77",
        "ip_wireguard": "10.66.66.77",
        "monitor_method": "ping",
        "ssh_user": "admin",
        "schedule": "0-24",
    }).json()

    paused = client.post("/api/hosts", json={
        "name": "bg-paused",
        "ip_local": "192.168.77.99",
        "enabled": False,
    }).json()

    # Paused host resolves immediately without spawning a long job
    p_job = client.post(f"/api/hosts/{paused['id']}/check/start").json()
    assert p_job["status"] == "done"
    assert p_job["progress"] == 100
    assert p_job["steps"][0]["key"] == "paused"
    assert p_job["steps"][0]["status"] == "skipped"

    gate = threading.Event()

    def zt_mock():
        gate.wait(timeout=3)
        return {
            "configured": True, "error": "",
            "nodes": [{"name": "bg-target", "is_online": False}],
            "by_ip": {"192.168.50.77": {"name": "bg-target", "is_online": False}},
            "by_name": {},
        }

    def ts_mock():
        return {
            "configured": True, "error": "",
            "nodes": [
                {"name": "bg-jump", "is_online": True},
                {"name": "bg-target", "is_online": True},
            ],
            "by_ip": {
                "100.64.0.70": {"name": "bg-jump", "is_online": True},
                "100.64.0.77": {"name": "bg-target", "is_online": True},
            },
            "by_name": {},
        }

    def fake_run(cmd, capture_output=True, text=True, timeout=10):
        m = MagicMock()
        m.stderr = ""
        s = " ".join(cmd)
        now_sec = int(monitor.time.time())
        if "a0d7b954-wireguard" in s:
            m.returncode = 0
            m.stdout = json.dumps({"bg-target": {"endpoint": "1.2.3.4:555", "latest_handshake": now_sec - 15}})
        elif cmd[-1] == "true" and "-J" not in cmd:
            m.returncode = 0
            m.stdout = ""
        elif "192.168.77.50" in s and "ping -c 1" in s:
            m.returncode = 0
            m.stdout = "64 bytes from 192.168.77.50: icmp_seq=1 ttl=64 time=9.4 ms\n__HOSTMON_MAC__\n192.168.77.50 dev eth0 lladdr aa:bb:cc:dd:ee:77 REACHABLE"
        elif "__HOSTMON_DEP_OK" in s:
            m.returncode = 0
            m.stdout = "__HOSTMON_DEP_OK:ping\n__HOSTMON_DEP_OK:wakeonlan\n__HOSTMON_DEP_OK:nmap\n"
        else:
            m.returncode = 1
            m.stdout = ""
        return m

    with patch("app.monitor.fetch_zerotier_nodes", side_effect=zt_mock), \
         patch("app.monitor.fetch_tailscale_nodes", side_effect=ts_mock), \
         patch("app.monitor.subprocess.run", side_effect=fake_run), \
         patch("app.monitor.time.sleep"):
        r_start = client.post(f"/api/hosts/{target['id']}/check/start")
        assert r_start.status_code == 200
        job = r_start.json()
        job_id = job["job_id"]
        assert job["host_id"] == target["id"]
        assert job["status"] == "running"
        step_keys = [s["key"] for s in job["steps"]]
        assert "api_zt" in step_keys
        assert "api_ts" in step_keys
        assert "api_wg" in step_keys
        assert "conn_local" in step_keys
        assert "conn_zerotier" in step_keys
        assert "conn_tailscale" in step_keys
        assert "conn_wireguard" in step_keys
        assert "jump_role" in step_keys

        # Second start while still running returns the active job instead of duplicating
        r_dup = client.post(f"/api/hosts/{target['id']}/check/start")
        assert r_dup.status_code == 200
        assert r_dup.json()["job_id"] == job_id

        # Unblock worker and poll until completion
        gate.set()
        final_job = None
        for _ in range(60):
            snap = client.get(f"/api/check-jobs/{job_id}").json()
            if snap["status"] != "running":
                final_job = snap
                break
            time.sleep(0.05)

    assert final_job is not None
    assert final_job["status"] == "done"
    assert final_job["progress"] == 100
    assert final_job["host"]["status"] == "ONLINE"
    assert final_job["host"]["latency_ms"] == 9.4
    assert final_job["host"]["local_online"] is True
    assert final_job["host"]["zerotier_online"] is False
    assert final_job["host"]["tailscale_online"] is True
    assert final_job["host"]["wireguard_online"] is True
    assert final_job["host"]["mac"] == "AA:BB:CC:DD:EE:77"

    steps_by_key = {s["key"]: s for s in final_job["steps"]}
    assert steps_by_key["conn_local"]["status"] == "ok"
    assert steps_by_key["conn_local"]["latency_ms"] == 9.4
    assert "bg-jump (100.64.0.70)" in steps_by_key["conn_local"]["via"]
    assert steps_by_key["conn_zerotier"]["status"] == "fail"
    assert steps_by_key["conn_tailscale"]["status"] == "ok"
    assert steps_by_key["conn_wireguard"]["status"] == "ok"
    assert steps_by_key["jump_role"]["status"] == "ok"
    assert jump["id"]


def test_background_multi_host_check_steps(client, monkeypatch):
    from app import monitor
    import time

    monitor._host_check_jobs.clear()

    host = client.post("/api/hosts", json={
        "name": "multi-bg-host",
        "ip_local": "192.168.20.44",
        "ip_tailscale": "100.64.0.44",
        "monitor_method": "multi",
        "schedule": "0-24",
    }).json()

    def ts_mock():
        return {
            "configured": True, "error": "",
            "nodes": [{"name": "multi-bg-host", "is_online": True}],
            "by_ip": {"100.64.0.44": {"name": "multi-bg-host", "is_online": True}},
            "by_name": {},
        }

    def fake_run(cmd, capture_output=True, text=True, timeout=10):
        m = MagicMock()
        m.stderr = ""
        m.returncode = 1
        m.stdout = "192.168.20.44 is unreachable"
        return m

    with patch("app.monitor.fetch_tailscale_nodes", side_effect=ts_mock), \
         patch("app.monitor.subprocess.run", side_effect=fake_run), \
         patch("app.monitor.time.sleep"):
        job_id = client.post(f"/api/hosts/{host['id']}/check/start").json()["job_id"]
        final_job = None
        for _ in range(50):
            snap = client.get(f"/api/check-jobs/{job_id}").json()
            if snap["status"] != "running":
                final_job = snap
                break
            time.sleep(0.05)

    assert final_job is not None
    assert final_job["status"] == "done"
    assert final_job["host"]["status"] == "ONLINE"
    steps_by_key = {s["key"]: s for s in final_job["steps"]}
    assert steps_by_key["conn_tailscale"]["status"] == "ok"
    assert steps_by_key["conn_local"]["status"] == "fail"


def test_wireguard_discovery_ip_enrichment_and_matching(client, monkeypatch):
    import json
    from app import config, monitor

    monkeypatch.setattr(config, "WG_HOST", "100.64.0.4")
    monkeypatch.setattr(config, "WG_USER", "usuario")
    monkeypatch.setattr(config, "WG_PORT", 22)
    monkeypatch.setattr(config, "WG_STATUS_URL", "http://a0d7b954-wireguard")

    # Existing hosts with names that differ from WireGuard peer names
    client.post("/api/hosts", json={
        "name": "servidor",
        "ip_local": "203.0.113.10",
        "ip_wireguard": "10.66.66.10",
        "monitor_method": "ping",
    })
    client.post("/api/hosts", json={
        "name": "slzb-06-co",
        "ip_local": "192.168.1.2",
        "ip_wireguard": "10.66.66.3",
        "monitor_method": "ping",
    })
    client.post("/api/hosts", json={
        "name": "homeassistant",
        "ip_local": "192.168.20.202",
        "ip_wireguard": "10.66.66.1",
        "monitor_method": "ping",
    })

    now_sec = int(monitor.time.time())
    addon_json = json.dumps({
        # No conf IP, matched via endpoint IP against servidor.ip_local
        "peer-ejemplo": {"endpoint": "203.0.113.10:53772", "latest_handshake": now_sec - 10},
        # Matched via client.conf Address against slzb-06-co.ip_wireguard
        "slzb-06": {"endpoint": "185.163.102.35:12403", "latest_handshake": now_sec - 12},
        # Enriched via wg show dump endpoint match -> new device with resolved IP
        "laptop-wg": {"endpoint": "80.1.2.3:51820", "latest_handshake": now_sec - 20},
        # Enriched via client.conf Address -> new offline device with resolved IP
        "tablet-wg": {"endpoint": "(none)", "latest_handshake": 0},
    })
    wg_dump = (
        "wg0\tpriv\tpub\t51820\toff\n"
        f"wg0\tpubkey1\t(none)\t80.1.2.3:51820\t10.66.66.15/32\t{now_sec - 20}\t10\t20\t25\n"
    )
    wg_conf = (
        "slzb-06\tAddress = 10.66.66.3/24\n"
        "tablet-wg\tAddress = 10.66.66.16/24\n"
    )
    combined_stdout = (
        f"{addon_json}\n"
        f"{monitor._WG_IPS_MARKER}\n"
        f"{wg_dump}\n"
        f"{monitor._WG_CONF_MARKER}\n"
        f"{wg_conf}"
    )

    def fake_run(cmd, capture_output=True, text=True, timeout=10):
        s = " ".join(cmd)
        m = MagicMock()
        m.stderr = ""
        m.returncode = 0
        if "a0d7b954-wireguard" in s:
            m.stdout = combined_stdout
        elif "nmap -sn 10.66.66.0/24" in s:
            m.stdout = (
                "Nmap scan report for 10.66.66.1\nHost is up (0.001s latency).\n"
                "Nmap scan report for 10.66.66.3\nHost is up (0.01s latency).\n"
                "Nmap scan report for 10.66.66.12\nHost is up (0.02s latency).\n"
            )
        else:
            m.stdout = ""
        return m

    with patch("app.monitor.subprocess.run", side_effect=fake_run):
        disc = client.get("/api/discover").json()

    wg_items = [d for d in disc["devices"] if d["ip_field"] == "ip_wireguard"]
    by_name = {d["name"]: d for d in wg_items}
    by_ip = {d["ip"]: d for d in wg_items if d["ip"]}

    assert by_name["peer-ejemplo"]["already_exists"] is True
    assert by_name["slzb-06"]["ip"] == "10.66.66.3"
    assert by_name["slzb-06"]["already_exists"] is True

    assert by_name["laptop-wg"]["ip"] == "10.66.66.15"
    assert by_name["laptop-wg"]["already_exists"] is False
    assert by_name["tablet-wg"]["ip"] == "10.66.66.16"
    assert by_name["tablet-wg"]["already_exists"] is False

    # Active host found via WireGuard CIDR scan (not already in DB)
    assert "10.66.66.12" in by_ip
    assert by_ip["10.66.66.12"]["already_exists"] is False
    assert by_ip["10.66.66.12"]["monitor_method"] == "wireguard"
    # Existing WG gateway IP found via CIDR scan is flagged as already_exists
    assert by_ip["10.66.66.1"]["already_exists"] is True


def test_network_counts_include_overlay_and_public_interfaces(client):
    from app import database

    nets = {n["type"]: n for n in client.get("/api/networks").json()}
    loc_casa = client.post("/api/locations", json={
        "name": "Casa_Test",
        "network_id": nets["remote"]["id"],
    }).json()["id"]

    # Host in local remote location with ZT, TS, and WG IPs (only ZT and WG online)
    h1 = client.post("/api/hosts", json={
        "name": "ha-box",
        "location_id": loc_casa,
        "ip_local": "192.168.20.202",
        "ip_zerotier": "192.168.50.202",
        "ip_tailscale": "100.64.0.4",
        "ip_wireguard": "10.66.66.1",
    }).json()
    database.update_host_status(
        host_id=h1["id"],
        new_status="ONLINE",
        latency_ms=2.5,
        checked_at="2026-12-18 11:00:00",
        is_online=True,
        local_online=True,
        zerotier_online=True,
        tailscale_online=False,
        wireguard_online=True,
    )

    # Host with no location network, public IP + TS + WG (offline)
    h2 = client.post("/api/hosts", json={
        "name": "vps-pub",
        "ip_local": "203.0.113.10",
        "ip_tailscale": "100.64.0.3",
        "ip_wireguard": "10.66.66.10",
    }).json()
    database.update_host_status(
        host_id=h2["id"],
        new_status="ONLINE",
        latency_ms=10.0,
        checked_at="2026-12-18 11:00:00",
        is_online=True,
        local_online=True,
        zerotier_online=False,
        tailscale_online=True,
        wireguard_online=False,
    )

    # Second host in ZeroTier offline
    h3 = client.post("/api/hosts", json={
        "name": "laptop-zt",
        "location_id": loc_casa,
        "ip_zerotier": "192.168.50.99",
    }).json()
    database.update_host_status(
        host_id=h3["id"],
        new_status="OFFLINE",
        latency_ms=None,
        checked_at="2026-12-18 11:00:00",
        is_online=False,
        local_online=False,
        zerotier_online=False,
    )

    updated_nets = {n["type"]: n for n in client.get("/api/networks").json()}
    assert updated_nets["remote"]["host_count"] == 2
    assert updated_nets["remote"]["online_count"] == 1

    assert updated_nets["zerotier"]["host_count"] == 2
    assert updated_nets["zerotier"]["online_count"] == 1
    assert updated_nets["zerotier"]["offline_count"] == 1

    assert updated_nets["tailscale"]["host_count"] == 2
    assert updated_nets["tailscale"]["online_count"] == 1

    assert updated_nets["wireguard"]["host_count"] == 2
    assert updated_nets["wireguard"]["online_count"] == 1

    assert updated_nets["public"]["host_count"] == 1
    assert updated_nets["public"]["online_count"] == 1
















def test_local_ip_recovery_by_mac_updates_ip(client, monkeypatch):
    """A host that stops answering at its local IP is relocated by its saved MAC."""
    from app import config, monitor

    monkeypatch.setattr(config, "MAC_IP_SCAN_INTERVAL_SECONDS", 0)
    monitor._mac_scan_last.clear()

    net_remote = client.post(
        "/api/networks",
        json={"name": "LAN_MAC_Recovery", "type": "remote", "cidr": "192.168.91.0/24"},
    ).json()["id"]

    client.post("/api/hosts", json={
        "name": "gw-recovery", "network_id": net_remote,
        "ip_local": "192.168.91.205", "ip_tailscale": "100.64.0.91",
        "monitor_method": "tailscale", "ssh_user": "pi", "schedule": "0-24",
    })
    sat = client.post("/api/hosts", json={
        "name": "sat-recovery", "network_id": net_remote,
        "ip_local": "192.168.91.31", "mac": "78:D2:94:34:19:56",
        "monitor_method": "ping", "schedule": "0-24",
    }).json()

    # The satellite actually lives at sat_ip now; HostMon still has .31 saved.
    state = {"sat_ip": "192.168.91.28", "verify_mac": "78:d2:94:34:19:56", "squatter_ip": ""}

    def fake_run(cmd, capture_output=True, text=True, timeout=10):
        m = MagicMock()
        m.stderr = ""
        s = " ".join(cmd)
        if "__HOSTMON_NEIGH__" in s:
            m.returncode = 0
            m.stdout = (
                "__HOSTMON_NEIGH__\n"
                f"{state['sat_ip']} dev eth0 lladdr 78:d2:94:34:19:56 REACHABLE\n"
                "192.168.91.31 dev eth0  FAILED\n"
                "192.168.91.205 dev eth0 lladdr b8:27:eb:55:e1:e8 PERMANENT\n"
            )
        elif "__HOSTMON_DEP" in s:
            m.returncode = 0
            m.stdout = "__HOSTMON_DEP_OK:ping\n__HOSTMON_DEP_OK:python3\n__HOSTMON_DEP_OK:nmap\n"
        elif cmd[-1] == "true":
            m.returncode = 0
            m.stdout = ""
        else:
            m.returncode = 0
            m.stdout = "64 bytes from target: icmp_seq=1 ttl=64 time=1.0 ms"
            for ip in ("192.168.91.28", "192.168.91.29", "192.168.91.30", "192.168.91.31", "192.168.91.205"):
                if f"ping -c 1 -W 1 {ip}" in s:
                    if ip == state["sat_ip"]:
                        m.returncode = 0
                        m.stdout = (
                            f"64 bytes from {ip}: icmp_seq=1 ttl=64 time=2.5 ms\n"
                            "__HOSTMON_MAC__\n"
                            f"{ip} dev eth0 lladdr {state['verify_mac']} REACHABLE\n"
                        )
                    elif ip == state["squatter_ip"]:
                        # Another device now answers at the satellite's old IP.
                        m.returncode = 0
                        m.stdout = (
                            f"64 bytes from {ip}: icmp_seq=1 ttl=64 time=3.0 ms\n"
                            "__HOSTMON_MAC__\n"
                            f"{ip} dev eth0 lladdr 54:60:09:1c:76:ee REACHABLE\n"
                        )
                    elif ip == "192.168.91.205":
                        m.returncode = 0
                        m.stdout = (
                            f"64 bytes from {ip}: icmp_seq=1 ttl=64 time=0.5 ms\n"
                            "__HOSTMON_MAC__\n"
                            f"{ip} dev eth0 lladdr b8:27:eb:55:e1:e8 REACHABLE\n"
                        )
                    else:
                        m.returncode = 1
                        m.stdout = "1 packets transmitted, 0 received, 100% packet loss"
                    break
        return m

    ts_nodes = {
        "configured": True,
        "error": "",
        "by_ip": {"100.64.0.91": {"name": "gw-recovery", "is_online": True}},
        "by_name": {},
    }
    telegram_msgs = []

    def fake_telegram(msg):
        telegram_msgs.append(msg)
        return True

    # 1. Periodic cycle relocates .31 -> .28 by MAC and marks the host ONLINE.
    with patch("app.monitor.subprocess.run", side_effect=fake_run), \
         patch("app.monitor.fetch_tailscale_nodes", return_value=ts_nodes), \
         patch("app.monitor.send_telegram", side_effect=fake_telegram), \
         patch("app.monitor.time.sleep"):
        res = client.post("/api/check-all/sync")
        assert res.status_code == 200
        assert res.json()["ip_changes"] == 1

    hosts = {h["name"]: h for h in client.get("/api/hosts").json()}
    assert hosts["sat-recovery"]["ip_local"] == "192.168.91.28"
    assert hosts["sat-recovery"]["status"] == "ONLINE"
    assert hosts["sat-recovery"]["local_online"] is True
    assert hosts["sat-recovery"]["detected_mac"] == "78:D2:94:34:19:56"
    assert any("ha cambiado de IP local: 192.168.91.31 → 192.168.91.28" in msg for msg in telegram_msgs)

    detail = client.get(f"/api/hosts/{sat['id']}").json()
    assert any("192.168.91.31 → 192.168.91.28" in e["message"] for e in detail["events"])

    # 2. Manual single-host check relocates again (.28 -> .29) immediately.
    state["sat_ip"] = "192.168.91.29"
    with patch("app.monitor.subprocess.run", side_effect=fake_run), \
         patch("app.monitor.fetch_tailscale_nodes", return_value=ts_nodes), \
         patch("app.monitor.time.sleep"):
        res = client.post(f"/api/hosts/{sat['id']}/check")
        assert res.status_code == 200
        assert res.json()["ip_local"] == "192.168.91.29"
        assert res.json()["status"] == "ONLINE"

    # 3. If the candidate IP answers with a different MAC, the IP is not updated.
    state["sat_ip"] = "192.168.91.30"
    state["verify_mac"] = "aa:bb:cc:dd:ee:30"
    with patch("app.monitor.subprocess.run", side_effect=fake_run), \
         patch("app.monitor.fetch_tailscale_nodes", return_value=ts_nodes), \
         patch("app.monitor.time.sleep"):
        res = client.post(f"/api/hosts/{sat['id']}/check")
        assert res.status_code == 200
        assert res.json()["ip_local"] == "192.168.91.29"
        assert res.json()["status"] == "OFFLINE"

    # 4. DHCP gave the old IP (.29) to another device, which answers ping
    # with a different MAC, while the satellite is verified at .30.
    state["verify_mac"] = "78:d2:94:34:19:56"
    state["squatter_ip"] = "192.168.91.29"
    with patch("app.monitor.subprocess.run", side_effect=fake_run), \
         patch("app.monitor.fetch_tailscale_nodes", return_value=ts_nodes), \
         patch("app.monitor.time.sleep"):
        res = client.post(f"/api/hosts/{sat['id']}/check")
        assert res.status_code == 200
        assert res.json()["ip_local"] == "192.168.91.30"
        assert res.json()["status"] == "ONLINE"
        assert res.json()["detected_mac"] == "78:D2:94:34:19:56"
        assert res.json()["mac_mismatch"] is False

    monitor._mac_scan_last.clear()


def test_zerotier_switch_disable_enable_restores_snapshot(client, monkeypatch):
    from app import config, zt_switch

    monkeypatch.setattr(config, "ZT_TOKEN", "token-de-prueba")
    monkeypatch.setattr(config, "ZT_NETWORK", "red-monitorizada")
    monkeypatch.setattr(config, "ZT_SWITCH_NETWORK", "red-vieja")

    members = [
        {"name": "equipo-a", "config": {"id": "aaaa000001", "authorized": True, "ipAssignments": ["192.168.50.10"]}},
        {"name": "equipo-b", "config": {"id": "bbbb000002", "authorized": True, "ipAssignments": ["192.168.50.11"]}},
        {"name": "equipo-c", "config": {"id": "cccc000003", "authorized": False, "ipAssignments": []}},
    ]
    posted = []

    class FakeResp:
        def raise_for_status(self):
            pass

        def json(self):
            return members

    def fake_get(url, headers=None, timeout=None):
        assert "/network/red-vieja/member" in url
        return FakeResp()

    def fake_post(url, headers=None, json=None, timeout=None):
        posted.append((url, json))
        node = url.rsplit("/", 1)[-1]
        for m in members:
            if m["config"]["id"] == node:
                m["config"]["authorized"] = json["config"]["authorized"]
                m["config"]["ipAssignments"] = json["config"]["ipAssignments"]
                m["name"] = json["name"]
        return FakeResp()

    monkeypatch.setattr(zt_switch.httpx, "get", fake_get)
    monkeypatch.setattr(zt_switch.httpx, "post", fake_post)

    status = client.get("/api/zerotier/switch").json()
    assert status["configured"] is True
    assert status["total"] == 3 and status["authorized"] == 2 and status["enabled"] is True

    disabled = client.post("/api/zerotier/switch/disable").json()
    assert disabled["authorized"] == 0 and disabled["enabled"] is False and disabled["changed"] == 2
    # Names and IPs preserved while deauthorised
    assert members[0]["name"] == "equipo-a"
    assert members[0]["config"]["ipAssignments"] == ["192.168.50.10"]

    enabled = client.post("/api/zerotier/switch/enable").json()
    # Exact previous state: a and b back, c stays deauthorised
    assert enabled["authorized"] == 2 and enabled["enabled"] is True and enabled["changed"] == 2
    assert members[2]["config"]["authorized"] is False
    assert all("/network/red-vieja/" in url for url, _ in posted)


def test_zerotier_switch_unconfigured(client, monkeypatch):
    from app import config

    monkeypatch.setattr(config, "ZT_SWITCH_NETWORK", "")
    status = client.get("/api/zerotier/switch").json()
    assert status["configured"] is False
    assert client.post("/api/zerotier/switch/disable").status_code == 502


def test_hosts_grouped_by_location_ui():
    """La pestaña Hosts agrupa por ubicación con desplegables de estado."""
    base = os.path.join(os.path.dirname(__file__), "..", "app", "static")
    with open(os.path.join(base, "app.js"), encoding="utf-8") as fh:
        js = fh.read()
    with open(os.path.join(base, "styles.css"), encoding="utf-8") as fh:
        css = fh.read()

    # Métricas de cabecera en una línea: registrados, deberían estar
    # encendidos, encendidos, saltos operativos e interfaces disp/total.
    assert "function locationStats(hosts)" in js
    assert "loc-group-metrics" in js
    assert "${s.total}</b> reg" in js
    assert "${s.expected}</b> deb" in js
    assert "${s.online}</b> on" in js
    assert "🔀<b>${s.jumpOk}</b>" in js
    assert "🌐<b>${s.ifacesUp}/${s.ifacesTotal}</b>" in js
    assert "Sin ubicación" in js
    # Horario libre no cuenta como esperado, pero si está encendido
    # todas sus interfaces deberían responder.
    assert "ON_DEMAND_SCHEDULES" in js and "'libre'" in js
    assert "function hostExpectedNow(h" in js
    # Desplegable con estado persistente entre refrescos.
    assert "function toggleLocationGroup(key)" in js
    assert "state.locationOpen" in js
    # Verde todo OK, naranja interfaz caída, rojo equipo no localizado.
    assert ".loc-group.loc-ok" in css
    assert ".loc-group.loc-warn" in css
    assert ".loc-group.loc-error" in css


def test_location_icon_picker():
    """El icono de ubicación se elige en un desplegable, no se teclea."""
    base = os.path.join(os.path.dirname(__file__), "..", "app")
    with open(os.path.join(base, "templates", "index.html"), encoding="utf-8") as fh:
        html = fh.read()
    with open(os.path.join(base, "static", "app.js"), encoding="utf-8") as fh:
        js = fh.read()

    assert '<select id="locIcon">' in html
    assert "🏡 Casa de pueblo" in html
    assert "🏢 Piso de ciudad" in html
    assert "☁️ Alojamiento en la nube" in html
    assert "📱 Aparatos en movilidad" in html
    # Un emoji previo distinto se conserva como opción al editar.
    assert "function setLocationIcon(icon)" in js
    assert "Icono actual" in js


def test_locations_custom_order(client):
    """El orden de ubicaciones se puede personalizar y persiste."""
    locs = client.get("/api/locations").json()
    assert [l["name"] for l in locs[:3]] == ["Casa", "Pueblo", "Cloud / VPS"]

    reversed_ids = [l["id"] for l in reversed(locs)]
    r = client.put("/api/locations/order", json={"ids": reversed_ids})
    assert r.status_code == 200
    assert [l["id"] for l in r.json()] == reversed_ids
    # Persiste en el listado y en el dashboard.
    assert [l["id"] for l in client.get("/api/locations").json()] == reversed_ids
    dash = client.get("/api/dashboard").json()
    assert [l["id"] for l in dash["locations"]] == reversed_ids

    # Una ubicación nueva va al final, no rompe el orden guardado.
    r_new = client.post("/api/locations", json={"name": "Movilidad", "icon": "📱"})
    assert r_new.status_code == 201
    names = [l["name"] for l in client.get("/api/locations").json()]
    assert names[-1] == "Movilidad"


def test_location_drag_ui():
    """Los desplegables de ubicación se arrastran por el asa ⠿."""
    base = os.path.join(os.path.dirname(__file__), "..", "app", "static")
    with open(os.path.join(base, "app.js"), encoding="utf-8") as fh:
        js = fh.read()
    with open(os.path.join(base, "styles.css"), encoding="utf-8") as fh:
        css = fh.read()

    assert "function startLocationDrag(event, locId)" in js
    assert "loc-drag-handle" in js and "⠿" in js
    assert "/api/locations/order" in js
    assert "touch-action: none" in css
    assert ".loc-group.dragging" in css
