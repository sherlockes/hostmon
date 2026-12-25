"""Runtime configuration defaults loaded from environment variables."""

import os


def _env_bool(name: str, default: bool = True) -> bool:
    val = os.getenv(name)
    if val is None:
        return default
    return val.strip().lower() in ("1", "true", "yes", "on")


def _env_int(name: str, default: int) -> int:
    val = os.getenv(name)
    if val is None or not val.strip():
        return default
    try:
        return int(val.strip())
    except ValueError:
        return default


DB_PATH = os.getenv("DB_PATH", "/app/data/hostmon.db")
PORT = _env_int("PORT", 8080)

# ZeroTier
ZT_TOKEN = os.getenv("ZT_TOKEN", "").strip()
ZT_NETWORK = os.getenv("ZT_NETWORK", "").strip()
# Network controlled by the centralised enable/disable switch in the UI.
# Defaults to ZT_NETWORK; set it explicitly if the monitored network changes
# but the switch must keep acting on the old one.
ZT_SWITCH_NETWORK = os.getenv("ZT_SWITCH_NETWORK", "").strip()

# Headscale / Tailscale
HEADSCALE_URL = os.getenv("HEADSCALE_URL", "http://headscale:8080").strip().rstrip("/")
HEADSCALE_API_KEY = os.getenv("HEADSCALE_API_KEY", "").strip()
TAILSCALE_SOCKET = os.getenv("TAILSCALE_SOCKET", "/var/run/tailscale/tailscaled.sock").strip()

# WireGuard (HAOS Add-on / wg show via SSH)
WG_HOST = os.getenv("WG_HOST", "").strip()
WG_USER = os.getenv("WG_USER", "").strip()
WG_PORT = _env_int("WG_PORT", 22)
WG_STATUS_URL = os.getenv("WG_STATUS_URL", "http://a0d7b954-wireguard").strip().rstrip("/")
WG_HANDSHAKE_MAX_AGE = max(30, _env_int("WG_HANDSHAKE_MAX_AGE", 300))

# Telegram
TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "").strip()

# Notifications
NOTIFY_OFFLINE = _env_bool("NOTIFY_OFFLINE", True)
NOTIFY_ONLINE = _env_bool("NOTIFY_ONLINE", True)
NOTIFY_OFF_SCHEDULE = _env_bool("NOTIFY_OFF_SCHEDULE", True)
NOTIFY_STARTUP = _env_bool("NOTIFY_STARTUP", True)
NOTIFY_API_ERROR = _env_bool("NOTIFY_API_ERROR", True)

# Monitoring intervals and defaults
CHECK_INTERVAL_SECONDS = max(5, _env_int("CHECK_INTERVAL_SECONDS", 300))
CHECK_RETRIES = max(1, _env_int("CHECK_RETRIES", 3))
CHECK_RETRY_DELAY_SECONDS = max(0, _env_int("CHECK_RETRY_DELAY_SECONDS", 2))
# Minimum seconds between LAN scans (per remote network) when searching for a
# host whose local IP may have changed, identified by its saved MAC address.
# A manual single-host check always scans immediately. 0 disables throttling.
MAC_IP_SCAN_INTERVAL_SECONDS = max(0, _env_int("MAC_IP_SCAN_INTERVAL_SECONDS", 900))
DEFAULT_SSH_USER = os.getenv("DEFAULT_SSH_USER", "usuario").strip()
SSH_CONFIG_IMPORT_PATH = os.getenv("SSH_CONFIG_IMPORT_PATH", "/app/data/ssh_config").strip()
