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
- **Hosts agrupados por ubicación**: cada ubicación es un desplegable cuya cabecera muestra, en una sola línea, hosts registrados (`reg`), los que deberían estar encendidos ahora (`deb`: habilitados y dentro de su horario; el horario `libre` no cuenta como esperado), los que están encendidos (`on`), las máquinas de salto operativas (🔀) y las interfaces disponibles frente a las que deberían estar (🌐, Local/ZeroTier/Tailscale/WireGuard de los equipos esperados y de cualquier equipo encendido). El color resume el estado: **verde** si todo está operativo, **naranja** si algún equipo encendido —también de horario libre— tiene alguna interfaz caída (o su función de salto no opera) pero se le localiza por otra, y **rojo** si un equipo que debería estar disponible no está localizado. Las ubicaciones en naranja o rojo se abren solas y el estado de cada desplegable se mantiene entre refrescos. El orden de las ubicaciones se personaliza arrastrando cada desplegable por su asa ⠿ (ratón o dedo); el orden se guarda en la base de datos y se aplica también en la pestaña Ubicaciones.
- **Horarios y alertas Telegram**: soporta rangos horarios (`8-18`, `0-24`), modos opcionales (`libre`, `none`, `-`), periodo de cortesía y silencio por host (`mute`).
- **Descubrimiento e importación**: escaneo de nodos desde ZeroTier, Headscale/Tailscale, WireGuard y subredes CIDR, además de importador de `~/.ssh/config`.
- **Interruptor ZeroTier**: en la pestaña *Redes*, un switch deshabilita centralizadamente todos los miembros de la red indicada en `ZT_SWITCH_NETWORK` (por defecto, `ZT_NETWORK`) desautorizándolos en ZeroTier Central, sin borrar la red; al habilitarla se restaura el estado exacto anterior (miembros autorizados, nombres e IPs) desde una copia guardada en la base de datos. Útil para apagar de facto una red comprometida o en desuso y reactivarla al momento si hace falta.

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

## Copia de seguridad y recuperación

El repositorio solo contiene el código y el `docker-compose.yml`. La configuración real vive fuera de Git y es lo que hay que respaldar para poder recuperarla si el servidor desaparece:

- **`data/hostmon.db`**: hosts, redes, ubicaciones, ajustes e historial. Es el grueso de la configuración.
- **`.env`**: tokens (Telegram, Headscale, ZeroTier, WireGuard) y parámetros de chequeo. Guárdalo con permisos `600` y nunca lo subas al repositorio; lo mismo vale para la base de datos, que contiene IPs y MACs de tu red.
- **`~/.ssh/known_hosts`** (opcional): las huellas de los hosts a los que conecta el contenedor. Es regenerable aceptando las huellas de nuevo, pero guardarlo evita avisos al restaurar.

Recomendaciones:

- Haz la copia **cifrada y fuera del servidor** (por ejemplo, restic o borg contra un destino remoto). Una copia en el mismo disco no protege ante la pérdida del servidor, y la contraseña de la copia debe estar en tu gestor de contraseñas, no solo en el propio servidor.
- La base de datos usa SQLite en modo WAL: **no copies el fichero en caliente** tal cual, porque una copia pillada a mitad de escritura puede salir corrupta. Genera antes una copia consistente y respalda esa:
  ```bash
  sqlite3 data/hostmon.db ".backup 'data/hostmon-backup.db'"
  sqlite3 data/hostmon-backup.db "PRAGMA integrity_check;"
  ```
- **Clave SSH**: el compose monta la clave privada *cliente* del usuario (`~/.ssh/id_ed25519`), con la que HostMon entra en los Jump Hosts. Guardarla en la copia permite restaurar y seguir funcionando sin tocar los hosts, pero si el desastre es un compromiso del servidor hay que rotarla y revocar la pública antigua en cada host, no restaurarla. La alternativa es no respaldarla: en un servidor nuevo generas una clave nueva y autorizas su pública en los Jump Hosts. Las *host keys* del servidor (`/etc/ssh/ssh_host_*`) cambiarán en cualquier caso; basta aceptar la nueva huella tras verificarla.
- Ten en cuenta las **dependencias externas** que el compose da por hechas: la red Docker `proxy` (externa), tu proxy inverso, Headscale si usas la API de Tailscale, y el socket de tailscaled del host (`/var/run/tailscale/tailscaled.sock`) si consultas el estado local de Tailscale.

Orden de restauración en un servidor nuevo:

1. Clona este repositorio.
2. Crea la red externa si no existe: `docker network create proxy`.
3. Restaura `.env` (permisos `600`) y la base de datos en `data/hostmon.db` (si respaldaste la copia consistente, renómbrala a `hostmon.db`).
4. Restaura la clave SSH cliente o genera una nueva y autoriza su pública en los Jump Hosts; restaura o regenera `known_hosts` y tu `~/.ssh/config`.
5. Levanta las dependencias que uses (proxy inverso, Headscale, Tailscale en el host).
6. Arranca con `docker compose up -d --build` y comprueba que los hosts vuelven a chequearse y que llegan las alertas.

Y prueba la restauración de vez en cuando en una carpeta temporal: una copia no probada es solo una hipótesis.
