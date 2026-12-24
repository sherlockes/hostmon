# HostMon

Webapp mobile-first (PWA-ready) con **FastAPI + SQLite** para monitorizar el estado de todos tus hosts en múltiples redes y ubicaciones mediante **Ping**, **SSH**, **ZeroTier**, **Tailscale / Headscale** o **WireGuard**.

## Características

- **Almacenamiento en SQLite** (`/app/data/hostmon.db`): gestión completa de **Ubicaciones**, **Redes**, **Hosts**, **Ajustes** e historial de cambios de estado.
- **6 métodos de monitorización por host**:
  - `ping`: ICMP ping directo o a través de un **Jump Host SSH dinámico** en redes *LAN Remota* (cualquier host de la subred accesible por Tailscale o ZeroTier) o pasarela WireGuard.
  - `ssh`: comprobación real de acceso SSH (directo o vía `-J` Jump Host dinámico).
  - `zerotier`: consulta a la API de ZeroTier Central.
  - `tailscale`: consulta a la API de **Headscale** (`HEADSCALE_URL` + `HEADSCALE_API_KEY`) y/o al socket local de Tailscale (`/var/run/tailscale/tailscaled.sock`), con fallback opcional por ping.
  - `wireguard`: consulta vía SSH al add-on WireGuard de HAOS (`WG_HOST` + `WG_STATUS_URL`) o `wg show all dump`, con umbral configurable de handshake (`WG_HANDSHAKE_MAX_AGE`) y fallback por ping.
  - `multi`: comprobación **Multi-red** (ideal para móviles/portátiles) que marca el host como `ONLINE` si cualquiera de sus redes configuradas (`Local`, `ZeroTier`, `Tailscale` o `WireGuard`) está activa.
- **Múltiples IPs por host**: cada host permite definir su **IP Local / Pública**, **IP ZeroTier**, **IP Tailscale** e **IP WireGuard**, además de su **Ubicación** y **Red**.
- **Recuperación de IP local por MAC**: si un host con MAC guardada deja de responder en su IP local dentro de una LAN remota, o esa IP responde con otra MAC (DHCP se la ha dado a otro equipo), HostMon escanea esa LAN desde un Jump Host, busca la MAC en la tabla ARP/neighbor, verifica que la nueva IP responde a ping con esa misma MAC y actualiza la IP local automáticamente (con evento en el historial y aviso por Telegram). El escaneo se repite como máximo cada `MAC_IP_SCAN_INTERVAL_SECONDS` (900 s por defecto) por red; la comprobación manual de un host escanea al momento.
- **Diseñada para móvil**: interfaz oscura con barra de navegación inferior, tarjetas interactivas, copia de IP con un toque, filtros rápidos y modales tipo *bottom sheet*.
- **Horarios y alertas Telegram**: soporta rangos horarios (`8-18`, `0-24`), modos opcionales (`libre`, `none`, `-`), periodo de cortesía y silencio por host (`mute`).
- **Descubrimiento e importación**: escaneo de nodos desde ZeroTier, Headscale/Tailscale, WireGuard y subredes CIDR, además de importador de `~/.ssh/config`.

## Despliegue

1. Copia `.env.example` a `.env` y completa los tokens que necesites:
   ```bash
   cp .env.example .env
   ```
2. Crea la carpeta `data` (si quieres asegurar permisos de usuario `1000:1000`):
   ```bash
   mkdir -p data
   ```
3. Construye y arranca el contenedor:
   ```bash
   docker compose up -d --build
   ```
4. Expón `hostmon:8080` a través de tu proxy inverso (por ejemplo, Nginx Proxy Manager en la red `proxy`).
