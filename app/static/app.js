const state = {
    hosts: [],
    locations: [],
    networks: [],
    summary: { total: 0, online: 0, offline: 0, scheduled: 0, paused: 0, unknown: 0 },
    settings: {},
    integrations: {},
    activeTab: 'hosts',
    statusFilter: 'all',
    discovered: [],
    checkJobs: {},
    checkPollTimers: {},
    activeCheckModalJobId: null,
    detailHostId: null,
    locationOpen: {},
    draggingLocation: false,
    suppressToggleUntil: 0,
};

const METHOD_LABELS = {
    ping: 'Ping',
    ssh: 'SSH',
    zerotier: 'ZeroTier',
    tailscale: 'Tailscale',
    wireguard: 'WireGuard',
    multi: 'Multi-red',
};

const NET_TYPE_LABELS = {
    local: 'Directa VPS',
    remote: 'LAN Remota',
    zerotier: 'ZeroTier',
    tailscale: 'Tailscale',
    wireguard: 'WireGuard',
    public: 'Pública',
};

function esc(str) {
    if (str === null || str === undefined) return '';
    return String(str)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

function statusKey(status) {
    return (status || 'UNKNOWN')
        .replace(' (Cortesía)', '_CORTESIA')
        .replace(' (Scheduled)', '_SCHEDULED');
}

function showToast(msg) {
    const el = document.getElementById('toast');
    el.textContent = msg;
    el.classList.remove('hidden');
    clearTimeout(window._toastTimer);
    window._toastTimer = setTimeout(() => el.classList.add('hidden'), 2600);
}

async function apiFetch(url, options = {}) {
    const res = await fetch(url, {
        headers: { 'Content-Type': 'application/json', ...(options.headers || {}) },
        ...options,
    });
    let data = null;
    try {
        data = await res.json();
    } catch (_) {}
    if (!res.ok) {
        const detail = (data && data.detail) ? data.detail : `Error HTTP ${res.status}`;
        throw new Error(detail);
    }
    return data;
}

// ───────────────── NAVIGATION ─────────────────

function switchTab(tab) {
    state.activeTab = tab;
    document.querySelectorAll('.tab-panel').forEach(p => p.classList.remove('active'));
    document.getElementById(`tab-${tab}`).classList.add('active');

    document.querySelectorAll('[data-tab]').forEach(btn => {
        btn.classList.toggle('active', btn.dataset.tab === tab);
    });

    const addBtn = document.getElementById('btnPrimaryAdd');
    if (tab === 'networks') {
        addBtn.textContent = '+ Red';
        addBtn.onclick = () => openNetworkModal();
    } else if (tab === 'locations') {
        addBtn.textContent = '+ Ubicación';
        addBtn.onclick = () => openLocationModal();
    } else {
        addBtn.textContent = '+ Host';
        addBtn.onclick = () => openHostModal();
    }
}

// ───────────────── DATA LOADING & RENDER ─────────────────

async function loadDashboard() {
    try {
        const data = await apiFetch('/api/dashboard');
        state.hosts = data.hosts || [];
        state.locations = data.locations || [];
        state.networks = data.networks || [];
        state.summary = data.summary || {};
        state.settings = data.settings || {};
        state.integrations = data.integrations || {};

        document.getElementById('lastUpdateText').textContent = `Última: ${data.last_update || 'Nunca'}`;
        document.getElementById('btnCheckAll').classList.toggle('spinning', Boolean(data.is_checking));

        renderKPIs();
        populateSelects();
        if (!state.draggingLocation) renderHosts();
        renderNetworks();
        renderLocations();
        renderSettings();
    } catch (err) {
        showToast(err.message);
    }
}

function renderKPIs() {
    const s = state.summary;
    document.getElementById('kpiTotal').textContent = s.total || 0;
    document.getElementById('kpiOnline').textContent = s.online || 0;
    document.getElementById('kpiOffline').textContent = s.offline || 0;
    document.getElementById('kpiOther').textContent = (s.scheduled || 0) + (s.paused || 0) + (s.unknown || 0);
}

function setSelectOptions(id, emptyLabel, optionsHtml) {
    const el = document.getElementById(id);
    if (!el) return;
    const prev = el.value;
    el.innerHTML = `<option value="">${emptyLabel}</option>${optionsHtml}`;
    if (prev && Array.from(el.options).some(opt => opt.value === prev)) {
        el.value = prev;
    }
}

function populateSelects() {
    const locOptions = state.locations.map(l => `<option value="${l.id}">${esc(l.icon)} ${esc(l.name)}</option>`).join('');
    const netOptions = state.networks.map(n => `<option value="${n.id}">${esc(n.name)}</option>`).join('');

    setSelectOptions('hostLocation', 'Sin ubicación', locOptions);
    setSelectOptions('locNetwork', 'Sin red asignada', netOptions);
    setSelectOptions('importLocationId', 'Sin ubicación', locOptions);
    updateHostLocationHint();
}

function filteredHosts() {
    return state.hosts
        .filter(h => {
            if (state.statusFilter === 'online' && h.status !== 'ONLINE') return false;
            if (state.statusFilter === 'offline' && !['OFFLINE', 'OFFLINE (Cortesía)'].includes(h.status)) return false;
            if (state.statusFilter === 'other' && ['ONLINE', 'OFFLINE', 'OFFLINE (Cortesía)'].includes(h.status)) return false;
            return true;
        })
        .sort((a, b) => {
            const rank = s => {
                if (s === 'OFFLINE') return 0;
                if (s === 'OFFLINE (Cortesía)') return 1;
                if (s === 'ONLINE') return 2;
                return 3;
            };
            const diff = rank(a.status) - rank(b.status);
            return diff !== 0 ? diff : a.name.localeCompare(b.name);
        });
}

function copyText(ev, value, label) {
    ev.stopPropagation();
    if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(value).then(() => showToast(`${label}: ${value}`)).catch(() => showToast(value));
    } else {
        showToast(value);
    }
}

function copyIp(ev, ip) {
    copyText(ev, ip, 'IP copiada');
}

function copyMac(ev, mac) {
    copyText(ev, mac, 'MAC copiada');
}

function hostUsesJump(h) {
    const isRemoteNet = (h.network_type === 'remote')
        || (!['public', 'local'].includes(h.network_type || '') && h.location_network_type === 'remote');
    return ['ping', 'ssh', 'multi'].includes(h.monitor_method)
        && ((h.monitor_target === 'local') || (h.monitor_target === 'auto' && Boolean(h.ip_local)))
        && isRemoteNet;
}

function jumpDotInfo(h) {
    const js = (h.jump_status || 'none').toLowerCase();
    const missing = Array.isArray(h.jump_missing_deps) ? h.jump_missing_deps : [];
    const depsSuffix = missing.length ? ` · Faltan deps: ${missing.join(', ')}` : '';
    if (js === 'ok') {
        return { cls: 'jump-ok', title: `Jump Host operativo (SSH y comprobación de red OK)${depsSuffix}` };
    }
    if (js === 'fail') {
        return { cls: 'jump-fail', title: `Jump Host activo, pero falla SSH o no puede comprobar otros hosts${depsSuffix}` };
    }
    if (js === 'offline') {
        const title = h.status === 'OFFLINE (Scheduled)'
            ? 'Jump Host desconectado (fuera de horario)'
            : 'Jump Host desconectado';
        return { cls: 'jump-offline', title };
    }
    return { cls: 'jump-none', title: 'No puede actuar como Jump Host' };
}

function formatShortTimestamp(ts) {
    if (!ts) return '';
    const s = String(ts).trim();
    if (s.length < 16) return s;
    const now = new Date();
    const pad = n => String(n).padStart(2, '0');
    const today = `${now.getFullYear()}-${pad(now.getMonth() + 1)}-${pad(now.getDate())}`;
    if (s.slice(0, 10) === today) {
        return s.slice(11, 19);
    }
    return s.slice(5, 16);
}

function shortStatusLabel(status) {
    if (status === 'OFFLINE (Scheduled)') return 'PROGRAMADO';
    if (status === 'OFFLINE (Cortesía)') return 'CORTESÍA';
    return status || 'UNKNOWN';
}

function hostCardHtml(h) {
        const sk = statusKey(h.status);
        const jd = jumpDotInfo(h);
        const ips = [];
        if (h.ip_local) ips.push(`<button type="button" class="ip-chip" onclick="copyIp(event, '${esc(h.ip_local)}')" title="Local: ${esc(h.ip_local)}"><span class="ip-chip-tag${h.local_online ? ' is-active' : ''}">LOC</span><span class="ip-chip-val">${esc(h.ip_local)}</span></button>`);
        if (h.ip_zerotier) ips.push(`<button type="button" class="ip-chip" onclick="copyIp(event, '${esc(h.ip_zerotier)}')" title="ZeroTier: ${esc(h.ip_zerotier)}"><span class="ip-chip-tag${h.zerotier_online ? ' is-active' : ''}">ZT</span><span class="ip-chip-val">${esc(h.ip_zerotier)}</span></button>`);
        if (h.ip_tailscale) ips.push(`<button type="button" class="ip-chip" onclick="copyIp(event, '${esc(h.ip_tailscale)}')" title="Tailscale: ${esc(h.ip_tailscale)}"><span class="ip-chip-tag${h.tailscale_online ? ' is-active' : ''}">TS</span><span class="ip-chip-val">${esc(h.ip_tailscale)}</span></button>`);
        if (h.ip_wireguard) ips.push(`<button type="button" class="ip-chip" onclick="copyIp(event, '${esc(h.ip_wireguard)}')" title="WireGuard: ${esc(h.ip_wireguard)}"><span class="ip-chip-tag${h.wireguard_online ? ' is-active' : ''}">WG</span><span class="ip-chip-val">${esc(h.ip_wireguard)}</span></button>`);

        const methodLabel = METHOD_LABELS[h.monitor_method] || h.monitor_method || 'ping';
        const targetLabel = (h.monitor_target && h.monitor_target !== 'auto') ? ` · ${h.monitor_target}` : '';
        const netBadge = h.network_name
            ? `<span class="pc-chip" style="border-color:${esc(h.network_color || '#10b981')}55" title="Red: ${esc(h.network_name)}">🌐 ${esc(h.network_name)}</span>`
            : '';
        const methodBadge = `<span class="pc-chip pc-chip-method" title="Método: ${esc(methodLabel)}${esc(targetLabel)}">${esc(methodLabel)}${esc(targetLabel)}</span>`;
        const latencyBadge = (h.latency_ms !== null && h.latency_ms !== undefined)
            ? `<span class="pc-chip pc-chip-latency" title="Latencia">${h.latency_ms} ms</span>`
            : '';
        const statusBadge = `<span class="pc-chip pc-chip-status-${sk}" title="${esc(h.status)}">${esc(shortStatusLabel(h.status))}</span>`;

        const sshText = h.ssh_user
            ? `${h.ssh_user}${(h.ssh_port && h.ssh_port !== 22) ? `:${h.ssh_port}` : ''}`
            : '';
        const sshChip = sshText
            ? `<span class="pc-chip" title="SSH: ${esc(h.ssh_user)} (puerto ${h.ssh_port || 22})">🔑 ${esc(sshText)}</span>`
            : '';
        const macMismatch = Boolean(h.mac_mismatch && h.detected_mac);
        const macTitle = macMismatch
            ? `MAC guardada: ${h.mac} · MAC detectada: ${h.detected_mac} (no coincide). Clic para copiar.`
            : `Copiar MAC: ${h.mac}`;
        const canWol = Boolean(h.can_wol && h.mac);
        const macChip = canWol
            ? `<button type="button" class="ip-chip pc-mac-chip pc-wol-btn" onclick="wakeHost(event, ${h.id}, this)" title="Encender por Wake-on-LAN (${esc(h.mac)})">⚡ Encender</button>`
            : (h.mac
                ? `<button type="button" class="ip-chip pc-mac-chip${macMismatch ? ' is-mac-mismatch' : ''}" onclick="copyMac(event, '${esc(h.mac)}')" title="${esc(macTitle)}"><span class="ip-chip-tag">${macMismatch ? '⚠️ MAC' : 'MAC'}</span><span class="ip-chip-val">${esc(h.mac)}</span></button>`
                : '');
        const macDetectedWarnChip = macMismatch
            ? `<span class="pc-chip pc-chip-warn pc-mac-warn" title="MAC detectada actualmente en red: ${esc(h.detected_mac)}">⚠️ Detectada: ${esc(h.detected_mac)}</span>`
            : '';
        const macMobileWarn = macMismatch
            ? `<span class="mac-warn-mobile" title="MAC detectada (${esc(h.detected_mac)}) distinta a la guardada (${esc(h.mac)})">⚠️</span>`
            : '';

        const js = (h.jump_status || 'none').toLowerCase();
        const missingDeps = Array.isArray(h.jump_missing_deps) ? h.jump_missing_deps : [];
        const missingDepsText = missingDeps.join(', ');
        const jumpRoleChip = js === 'ok'
            ? '<span class="pc-chip pc-chip-ok" title="Puede actuar como Jump Host">🔀 Jump OK</span>'
            : (js === 'fail'
                ? '<span class="pc-chip pc-chip-fail" title="Jump Host activo, pero falla SSH o chequeo de red">🔀 Jump falla</span>'
                : (js === 'offline'
                    ? '<span class="pc-chip" title="Potencial Jump Host desconectado">🔀 Jump off</span>'
                    : ''));
        const jumpDepsChip = (['ok', 'fail'].includes(js) && missingDeps.length > 0)
            ? `<span class="pc-chip pc-chip-warn" title="Faltan dependencias en la máquina de salto: ${esc(missingDepsText)}">📦 Falta: ${esc(missingDepsText)}</span>`
            : '';

        const viaJumpChip = h.last_jump_host
            ? `<span class="pc-chip" title="Último Jump Host usado: ${esc(h.last_jump_host)}">↪ ${esc(h.last_jump_host)}</span>`
            : (hostUsesJump(h) ? '<span class="pc-chip" title="Usa Jump Host dinámico (ZT/TS)">🔀 Jump</span>' : '');

        const schedChip = `<span class="pc-chip" title="Horario: ${esc(h.schedule || 'libre')}">🕒 ${esc(h.schedule || 'libre')}</span>`;
        const muteChip = h.mute ? '<span class="pc-chip" title="Alertas silenciadas">🔇</span>' : '';
        const pausedChip = h.enabled === false ? '<span class="pc-chip" title="Monitorización pausada">⏸️</span>' : '';
        const errSpan = h.last_error
            ? `<span class="pc-error" title="${esc(h.last_error)}">⚠️ ${esc(h.last_error)}</span>`
            : '';

        const timeParts = [];
        if (h.status !== 'ONLINE' && h.last_online_at) {
            timeParts.push(`<span class="pc-last-online" title="Última vez online: ${esc(h.last_online_at)}">Online: ${esc(formatShortTimestamp(h.last_online_at))}</span>`);
        }
        if (h.last_checked_at) {
            timeParts.push(`<span title="Último chequeo: ${esc(h.last_checked_at)}">✓ ${esc(formatShortTimestamp(h.last_checked_at))}</span>`);
        }
        const timeSpan = timeParts.length ? `<span class="pc-time">${timeParts.join(' · ')}</span>` : '';
        const runningJob = getRunningJobForHost(h.id);
        const checkingPill = runningJob
            ? `<button type="button" class="host-checking-pill" data-job-id="${esc(runningJob.job_id)}" onclick="event.stopPropagation(); openHostCheckModal('${esc(runningJob.job_id)}')" title="Ver progreso de comprobación"><span class="step-spinner"></span><span class="host-checking-pct">${runningJob.progress || 0}%</span></button>`
            : '';

        return `
            <article class="host-card status-${sk}" onclick="openHostDetail(${h.id})">
                <div class="host-line-1">
                    <div class="host-line-1-left">
                        <span class="status-dot dot-${sk}" title="${esc(h.status)}"></span>
                        <span class="jump-dot ${jd.cls}" title="${esc(jd.title)}"></span>
                        <span class="host-name">${esc(h.name)}</span>
                        ${checkingPill}
                        ${macMobileWarn}
                        ${h.description ? `<span class="host-desc" title="${esc(h.description)}">${esc(h.description)}</span>` : ''}
                        ${macChip}${macDetectedWarnChip}
                    </div>
                    <div class="host-pc-meta-top">
                        ${netBadge}${methodBadge}${latencyBadge}${statusBadge}
                    </div>
                </div>
                <div class="host-line-2${ips.length ? '' : ' host-line-2-empty'}">
                    ${ips.length ? `<div class="host-ips">${ips.join('')}</div>` : ''}
                    <div class="host-pc-meta-bottom">
                        ${sshChip}${jumpRoleChip}${jumpDepsChip}${viaJumpChip}${schedChip}${muteChip}${pausedChip}${errSpan}${timeSpan}
                    </div>
                </div>
            </article>
        `;
}

// ───────────────── HOSTS AGRUPADOS POR UBICACIÓN ─────────────────

// Horarios "libre" y equivalentes: el equipo puede estar o no, no se
// espera que esté encendido (mismo criterio que el backend).
const ON_DEMAND_SCHEDULES = ['none', '-', 'libre', 'opcional', 'ondemand'];
const HOST_INTERFACES = [
    ['ip_local', 'local_online', 'LOC'],
    ['ip_zerotier', 'zerotier_online', 'ZT'],
    ['ip_tailscale', 'tailscale_online', 'TS'],
    ['ip_wireguard', 'wireguard_online', 'WG'],
];

// ¿Debería estar encendido ahora? Habilitado y dentro de su horario.
// Los de horario libre nunca cuentan como esperados.
function hostExpectedNow(h, hour = new Date().getHours()) {
    if (h.enabled === false) return false;
    const schedule = String(h.schedule || '').trim().toLowerCase();
    if (ON_DEMAND_SCHEDULES.includes(schedule)) return false;
    if (!schedule) return true;
    const match = schedule.match(/^(\d{1,2})-(\d{1,2})$/);
    if (!match) return true;
    const start = Number(match[1]);
    const end = Number(match[2]);
    if (start === end) return true;
    return start < end
        ? (hour >= start && hour < end)
        : (hour >= start || hour < end);
}

function locationStats(hosts) {
    const stats = {
        total: hosts.length,   // registrados en la ubicación
        expected: 0,           // deberían estar encendidos ahora
        online: 0,             // están encendidos (incluye horario libre)
        errors: [],            // esperados pero no localizados -> rojo
        ifaceDown: [],         // interfaces caídas en equipos encendidos -> naranja
        jumpOk: 0,             // máquinas de salto operativas
        jumpFail: [],          // salto encendido pero no operativo -> naranja
        ifacesUp: 0,           // interfaces disponibles
        ifacesTotal: 0,        // interfaces que deberían estar
        scheduled: 0,
        paused: 0,
    };
    hosts.forEach(h => {
        if ((h.jump_status || '').toLowerCase() === 'ok') stats.jumpOk += 1;
        if (h.enabled === false) {
            stats.paused += 1;
            return;
        }
        const expected = hostExpectedNow(h);
        const online = h.status === 'ONLINE';
        if (expected) {
            stats.expected += 1;
            if (!online) stats.errors.push(h);
        } else if (!online) {
            stats.scheduled += 1;
        }
        if (online) stats.online += 1;
        if (online && (h.jump_status || '').toLowerCase() === 'fail') {
            stats.jumpFail.push(h);
        }
        // Interfaces que deberían estar: las de los equipos esperados y
        // las de cualquier equipo encendido (también horario libre: si
        // está encendido, todas sus interfaces deberían responder).
        if (expected || online) {
            HOST_INTERFACES.forEach(([ipField, onlineField, tag]) => {
                if (!h[ipField]) return;
                stats.ifacesTotal += 1;
                if (h[onlineField]) {
                    stats.ifacesUp += 1;
                } else if (online) {
                    stats.ifaceDown.push(`${h.name}:${tag}`);
                }
            });
        }
    });
    return stats;
}

function toggleLocationGroup(key) {
    if (Date.now() < state.suppressToggleUntil) return;
    const section = document.querySelector(`.loc-group[data-loc-key="${key}"]`);
    const currentlyOpen = section ? section.classList.contains('open') : false;
    state.locationOpen[key] = !currentlyOpen;
    renderHosts();
}

// Arrastrar una ubicación por su asa ⠿ para personalizar el orden.
// Funciona con ratón y con el dedo (pointer events); el orden se guarda
// en el servidor (sort_order) y se aplica también en la pestaña Ubicaciones.
function startLocationDrag(event, locId) {
    if (event.button !== undefined && event.button > 0) return;
    const handle = event.currentTarget;
    const section = handle.closest('.loc-group');
    const grid = document.getElementById('hostsGrid');
    if (!section || !grid) return;
    event.preventDefault();
    event.stopPropagation();
    const startOrder = state.locations.map(l => l.id);
    let moved = false;
    section.classList.add('dragging');
    state.draggingLocation = true;
    // Escuchar en window: al mover la sección en el DOM se perdería la
    // captura del puntero si estuviera en el asa.

    const onMove = (ev) => {
        const y = ev.clientY;
        const others = Array.from(grid.querySelectorAll('.loc-group:not(.dragging)'));
        const target = others.find(sec => {
            const r = sec.getBoundingClientRect();
            return y < r.top + r.height / 2;
        });
        const before = section.nextElementSibling;
        if (target) {
            if (section.nextElementSibling !== target) grid.insertBefore(section, target);
        } else {
            const orphan = grid.querySelector('.loc-group[data-loc-key="loc-none"]');
            if (orphan && orphan !== section) {
                if (section.nextElementSibling !== orphan) grid.insertBefore(section, orphan);
            } else if (grid.lastElementChild !== section) {
                grid.appendChild(section);
            }
        }
        if (section.nextElementSibling !== before) moved = true;
    };

    const onUp = async () => {
        window.removeEventListener('pointermove', onMove);
        window.removeEventListener('pointerup', onUp);
        window.removeEventListener('pointercancel', onUp);
        section.classList.remove('dragging');
        state.draggingLocation = false;
        state.suppressToggleUntil = Date.now() + 400;
        if (!moved) return;
        const ids = Array.from(grid.querySelectorAll('.loc-group[data-loc-id]'))
            .map(sec => Number(sec.dataset.locId));
        if (ids.join(',') === startOrder.join(',')) return;
        const byId = new Map(state.locations.map(l => [l.id, l]));
        state.locations = ids.map(id => byId.get(id)).filter(Boolean);
        renderLocations();
        try {
            await apiFetch('/api/locations/order', {
                method: 'PUT',
                body: JSON.stringify({ ids }),
            });
            showToast('Orden de ubicaciones guardado');
        } catch (err) {
            showToast(err.message);
            loadDashboard();
        }
    };

    window.addEventListener('pointermove', onMove);
    window.addEventListener('pointerup', onUp);
    window.addEventListener('pointercancel', onUp);
}

function renderHosts() {
    const grid = document.getElementById('hostsGrid');
    const visible = filteredHosts();
    if (state.hosts.length === 0) {
        grid.innerHTML = `
            <div class="empty-state">
                <p>No hay hosts todavía.</p>
                <button class="primary-btn" onclick="openHostModal()">+ Añadir primer host</button>
            </div>`;
        return;
    }
    if (visible.length === 0) {
        grid.innerHTML = `
            <div class="empty-state">
                <p>No hay hosts que coincidan con el filtro.</p>
            </div>`;
        return;
    }

    const knownIds = new Set(state.locations.map(l => String(l.id)));
    const groups = state.locations.map(l => ({
        key: `loc-${l.id}`,
        locId: l.id,
        name: l.name,
        icon: l.icon || '📍',
        color: l.color || '#3b82f6',
        all: state.hosts.filter(h => String(h.location_id) === String(l.id)),
        shown: visible.filter(h => String(h.location_id) === String(l.id)),
    }));
    const orphanAll = state.hosts.filter(h => !h.location_id || !knownIds.has(String(h.location_id)));
    if (orphanAll.length > 0) {
        groups.push({
            key: 'loc-none',
            name: 'Sin ubicación',
            icon: '❔',
            color: '#64748b',
            all: orphanAll,
            shown: visible.filter(h => !h.location_id || !knownIds.has(String(h.location_id))),
        });
    }

    const filtering = state.statusFilter !== 'all';
    grid.innerHTML = groups
        .filter(g => !filtering || g.shown.length > 0)
        .map(g => {
            const s = locationStats(g.all);
            // Rojo: un equipo esperado no está localizado. Naranja: todo
            // localizado, pero alguna interfaz de un equipo encendido (o
            // su función de salto) no está operativa. Verde: todo OK.
            const hasErrors = s.errors.length > 0;
            const hasWarnings = s.ifaceDown.length > 0 || s.jumpFail.length > 0;
            const stateCls = hasErrors ? 'loc-error'
                : (hasWarnings ? 'loc-warn'
                    : ((s.expected > 0 || s.online > 0) ? 'loc-ok' : 'loc-idle'));
            const open = Object.prototype.hasOwnProperty.call(state.locationOpen, g.key)
                ? state.locationOpen[g.key]
                : (filtering || hasErrors || hasWarnings);

            const detailParts = [];
            if (hasErrors) detailParts.push(`No localizados: ${s.errors.map(h => h.name).join(', ')}`);
            if (s.ifaceDown.length > 0) detailParts.push(`Interfaces caídas: ${s.ifaceDown.join(', ')}`);
            if (s.jumpFail.length > 0) detailParts.push(`Salto no operativo: ${s.jumpFail.map(h => h.name).join(', ')}`);
            if (s.scheduled > 0) detailParts.push(`${s.scheduled} fuera de horario/libre apagados`);
            if (s.paused > 0) detailParts.push(`${s.paused} pausados`);
            const headerTitle = detailParts.join(' · ') || 'Todo operativo';
            const stateIcon = hasErrors || hasWarnings ? '⚠' : '✓';

            const dragHandle = (g.locId && !filtering)
                ? `<span class="loc-drag-handle" title="Arrastrar para reordenar" onpointerdown="startLocationDrag(event, ${g.locId})">⠿</span>`
                : '<span class="loc-group-dot" aria-hidden="true"></span>';

            return `
            <section class="loc-group ${stateCls}${open ? ' open' : ''}" data-loc-key="${g.key}"${g.locId ? ` data-loc-id="${g.locId}"` : ''}>
                <button type="button" class="loc-group-header" onclick="toggleLocationGroup('${g.key}')"
                        aria-expanded="${open}" title="${esc(headerTitle)}">
                    ${dragHandle}
                    <span class="loc-group-chevron" aria-hidden="true">▸</span>
                    <span class="loc-group-name">${esc(g.icon)} ${esc(g.name)}</span>
                    <span class="loc-group-metrics">
                        <span title="Hosts registrados en la ubicación"><b>${s.total}</b> reg</span>·<span title="Deberían estar encendidos ahora"><b>${s.expected}</b> deb</span>·<span title="Están encendidos"><b>${s.online}</b> on</span>·<span title="Máquinas de salto operativas">🔀<b>${s.jumpOk}</b></span>·<span title="Interfaces disponibles / que deberían estar">🌐<b>${s.ifacesUp}/${s.ifacesTotal}</b></span>
                    </span>
                    <span class="loc-group-state" aria-hidden="true">${stateIcon}</span>
                </button>
                <div class="loc-group-body">
                    ${g.shown.length > 0
                        ? g.shown.map(hostCardHtml).join('')
                        : '<p class="loc-group-empty">Sin equipos en esta ubicación.</p>'}
                </div>
            </section>`;
        }).join('');
}

function renderNetworks() {
    const grid = document.getElementById('networksGrid');
    if (state.networks.length === 0) {
        grid.innerHTML = `<div class="empty-state"><p>No hay redes creadas todavía.</p></div>`;
        return;
    }

    grid.innerHTML = state.networks.map(n => `
        <article class="entity-card" style="border-left: 4px solid ${esc(n.color || '#10b981')}">
            <div class="card-top-row">
                <div>
                    <strong>${esc(n.name)}</strong>
                    <div class="muted">${esc(n.description || NET_TYPE_LABELS[n.type] || n.type)}</div>
                </div>
                <span class="badge">${esc(NET_TYPE_LABELS[n.type] || n.type)}</span>
            </div>
            <div class="badges-row">
                <span class="badge">🖥️ ${n.host_count || 0} hosts</span>
                <span class="badge badge-status-ONLINE">${n.online_count || 0} online</span>
                ${n.cidr ? `<span class="badge">${esc(n.cidr)}</span>` : ''}
                ${n.type === 'remote' ? '<span class="badge">🔀 Jump dinámico (ZT/TS)</span>' : ''}
            </div>
            <div class="btn-row">
                <button class="secondary-btn" onclick="openNetworkModal(${n.id})">Editar</button>
                <button class="danger-btn" onclick="deleteNetwork(${n.id}, '${esc(n.name)}')">Eliminar</button>
            </div>
        </article>
    `).join('');
}

function renderLocations() {
    const grid = document.getElementById('locationsGrid');
    if (state.locations.length === 0) {
        grid.innerHTML = `<div class="empty-state"><p>No hay ubicaciones creadas todavía.</p></div>`;
        return;
    }

    grid.innerHTML = state.locations.map(l => `
        <article class="entity-card" style="border-left: 4px solid ${esc(l.color || '#3b82f6')}">
            <div class="card-top-row">
                <div>
                    <strong>${esc(l.icon || '📍')} ${esc(l.name)}</strong>
                    <div class="muted">${esc(l.description || 'Sin descripción')}</div>
                </div>
            </div>
            <div class="badges-row">
                ${l.network_name ? `<span class="badge" style="border-color:${esc(l.network_color || '#10b981')}55">🌐 ${esc(l.network_name)}</span>` : ''}
                ${l.network_type === 'remote' ? '<span class="badge">🔀 Jump dinámico (ZT/TS)</span>' : ''}
                <span class="badge">🖥️ ${l.host_count || 0} hosts</span>
                <span class="badge badge-status-ONLINE">${l.online_count || 0} online</span>
                ${l.offline_count ? `<span class="badge badge-status-OFFLINE">${l.offline_count} offline</span>` : ''}
            </div>
            <div class="btn-row">
                <button class="secondary-btn" onclick="openLocationModal(${l.id})">Editar</button>
                <button class="danger-btn" onclick="deleteLocation(${l.id}, '${esc(l.name)}')">Eliminar</button>
            </div>
        </article>
    `).join('');
}

function renderSettings() {
    const intg = state.integrations;
    const rows = [
        ['ZeroTier API', intg.zerotier],
        ['Headscale API', intg.headscale],
        ['Tailscale Socket', intg.tailscale_socket],
        ['WireGuard (HAOS)', intg.wireguard],
        ['Bot Telegram', intg.telegram],
    ];
    document.getElementById('integrationsList').innerHTML = rows.map(([label, ok]) => `
        <div class="integration-item">
            <span>${esc(label)}</span>
            <span class="badge ${ok ? 'badge-status-ONLINE' : ''}">${ok ? 'Activo' : 'No config.'}</span>
        </div>
    `).join('');

    const s = state.settings;
    document.getElementById('setCheckInterval').value = s.check_interval || 300;
    document.getElementById('setCheckRetries').value = s.check_retries || 3;
    document.getElementById('setRetryDelay').value = s.check_retry_delay || 2;
    document.getElementById('setNotifyOffline').checked = s.notify_offline !== 'false';
    document.getElementById('setNotifyOnline').checked = s.notify_online !== 'false';
    document.getElementById('setNotifyOffSchedule').checked = s.notify_off_schedule !== 'false';
    document.getElementById('setNotifyStartup').checked = s.notify_startup !== 'false';
    document.getElementById('setNotifyApiError').checked = s.notify_api_error !== 'false';

    document.getElementById('btnImportMounted').classList.toggle('hidden', !intg.ssh_config_import);
}

// ───────────────── MODALS & CRUD ─────────────────

function openModal(id) {
    document.getElementById(id).classList.remove('hidden');
}

function closeModal(id) {
    if (id === 'hostCheckModal') {
        closeHostCheckModal();
        return;
    }
    document.getElementById(id).classList.add('hidden');
    if (id === 'hostDetailModal') {
        state.detailHostId = null;
    }
}

function getRunningJobForHost(hostId) {
    return Object.values(state.checkJobs).find(j => j && j.host_id === hostId && j.status === 'running') || null;
}

function closeModalOnBackdrop(ev, id) {
    if (ev.target.id === id) closeModal(id);
}

function toggleSshFields() {
    document.getElementById('sshFieldsGroup').classList.remove('hidden');
}

function updateHostLocationHint() {
    const hint = document.getElementById('hostLocationNetHint');
    if (!hint) return;
    const locId = document.getElementById('hostLocation').value;
    const loc = state.locations.find(l => String(l.id) === locId);
    if (loc && loc.network_name) {
        hint.textContent = `(Red: ${loc.network_name})`;
    } else if (loc) {
        hint.textContent = '(Sin red asociada)';
    } else {
        hint.textContent = '';
    }
}

function openHostModal(hostId = null, prefill = null) {
    const form = document.getElementById('hostForm');
    form.reset();
    document.getElementById('hostId').value = '';
    document.getElementById('hostSshPort').value = 22;
    document.getElementById('hostSchedule').value = 'libre';
    document.getElementById('hostEnabled').checked = true;
    document.getElementById('hostMute').checked = false;

    const h = hostId ? state.hosts.find(x => x.id === hostId) : prefill;
    document.getElementById('hostModalTitle').textContent = hostId ? `Editar ${h.name}` : 'Nuevo Host';

    if (h) {
        if (hostId) document.getElementById('hostId').value = h.id;
        document.getElementById('hostName').value = h.name || '';
        document.getElementById('hostDesc').value = h.description || '';
        document.getElementById('hostLocation').value = h.location_id || '';
        document.getElementById('hostIpLocal').value = h.ip_local || '';
        document.getElementById('hostIpZt').value = h.ip_zerotier || '';
        document.getElementById('hostIpTs').value = h.ip_tailscale || '';
        document.getElementById('hostIpWg').value = h.ip_wireguard || '';
        document.getElementById('hostMethod').value = h.monitor_method || 'ping';
        document.getElementById('hostTarget').value = h.monitor_target || 'auto';
        document.getElementById('hostSshUser').value = h.ssh_user || '';
        document.getElementById('hostSshPort').value = h.ssh_port || 22;
        document.getElementById('hostSchedule').value = h.schedule || 'libre';
        document.getElementById('hostMac').value = h.mac || '';
        document.getElementById('hostEnabled').checked = h.enabled !== false;
        document.getElementById('hostMute').checked = Boolean(h.mute);
    }
    updateHostLocationHint();
    toggleSshFields();
    openModal('hostModal');
}

async function openHostDetail(hostId, options = {}) {
    const silent = Boolean(options.silent);
    state.detailHostId = hostId;
    if (!silent) {
        openModal('hostDetailModal');
    }
    const body = document.getElementById('hostDetailBody');
    const subtitleEl = document.getElementById('detailSubtitle');
    if (!silent) {
        subtitleEl.textContent = '';
        subtitleEl.classList.add('hidden');
        body.innerHTML = '<p class="muted">Cargando detalles...</p>';
    }

    try {
        const data = await apiFetch(`/api/hosts/${hostId}`);
        if (state.detailHostId !== hostId) return;
        const h = data.host;
        const lastEvent = (data.events || [])[0];
        document.getElementById('detailTitle').textContent = h.name;
        if (h.description) {
            subtitleEl.textContent = h.description;
            subtitleEl.classList.remove('hidden');
        } else {
            subtitleEl.textContent = '';
            subtitleEl.classList.add('hidden');
        }

        const lastChangeText = lastEvent ? lastEvent.created_at : 'Nunca';

        const usesJump = hostUsesJump(h);
        const jumpBadgeTitle = h.last_jump_host ? `Jump Host: ${h.last_jump_host}` : 'Jump Host dinámico (ZT/TS)';
        const js = (h.jump_status || 'none').toLowerCase();
        const missingDeps = Array.isArray(h.jump_missing_deps) ? h.jump_missing_deps : [];
        const missingDepsText = missingDeps.join(', ');
        const jumpRoleBadge = js === 'ok'
            ? '<span class="badge badge-status-ONLINE">🔀 Jump Host OK</span>'
            : (js === 'fail'
                ? '<span class="badge badge-status-OFFLINE">🔀 Jump Host no operativo</span>'
                : (js === 'offline' ? '<span class="badge">🔀 Jump Host desconectado</span>' : ''));
        const jumpDepsBadge = (['ok', 'fail'].includes(js) && missingDeps.length > 0)
            ? `<span class="badge badge-status-OFFLINE_CORTESIA" title="Dependencias faltantes en esta máquina de salto">📦 Falta: ${esc(missingDepsText)}</span>`
            : '';
        const jumpRoleRow = js === 'ok'
            ? '<div><strong>Rol Jump Host (ZT/TS):</strong> Operativo (SSH y comprobación de red correctos)</div>'
            : (js === 'fail'
                ? '<div style="color:#fca5a5"><strong>Rol Jump Host (ZT/TS):</strong> Host activo, pero falla SSH o no puede comprobar otras máquinas</div>'
                : (js === 'offline'
                    ? '<div class="muted"><strong>Rol Jump Host (ZT/TS):</strong> Potencial Jump Host (desconectado)</div>'
                    : ''));
        const depHints = {
            ping: 'ping (iputils-ping, monitorización)',
            wakeonlan: 'wakeonlan o python3 (Wake-on-LAN)',
            'nmap/fping': 'nmap o fping (descubrimiento de red)',
        };
        const jumpDepsRow = (['ok', 'fail'].includes(js) && missingDeps.length > 0)
            ? `<div style="color:#fcd34d"><strong>📦 Dependencias Jump faltantes:</strong> ${esc(missingDeps.map(d => depHints[d] || d).join(' · '))}</div>`
            : '';

        body.innerHTML = `
            <div class="form-stack">
                <div class="badges-row">
                    <span class="badge badge-status-${statusKey(h.status)}">${esc(h.status)}</span>
                    <span class="badge badge-method">${esc(METHOD_LABELS[h.monitor_method] || h.monitor_method)}</span>
                    ${usesJump ? `<span class="badge" title="${esc(jumpBadgeTitle)}">🔀 Jump</span>` : ''}
                    ${jumpRoleBadge}
                    ${jumpDepsBadge}
                    ${h.latency_ms !== null && h.latency_ms !== undefined ? `<span class="badge badge-latency">${h.latency_ms} ms</span>` : ''}
                    ${h.location_name ? `<span class="badge" style="border-color:${esc(h.location_color || '#3b82f6')}55">${esc(h.location_icon || '📍')} ${esc(h.location_name)}</span>` : ''}
                    ${h.network_name ? `<span class="badge" style="border-color:${esc(h.network_color || '#10b981')}55">🌐 ${esc(h.network_name)}</span>` : ''}
                    <span class="badge">🕒 ${esc(h.schedule || 'libre')}</span>
                    ${h.mac_mismatch ? `<span class="badge badge-status-OFFLINE_CORTESIA" title="MAC detectada: ${esc(h.detected_mac)}">⚠️ MAC no coincide</span>` : ''}
                    ${h.mute ? '<span class="badge">🔇 Silenciado</span>' : ''}
                    ${h.enabled === false ? '<span class="badge">⏸️ Pausado</span>' : ''}
                </div>
                <div class="panel-card" style="padding:11px">
                    <div><strong>IP Local / Pública:</strong> ${esc(h.ip_local || '-')}</div>
                    <div><strong>IP ZeroTier:</strong> ${esc(h.ip_zerotier || '-')}</div>
                    <div><strong>IP Tailscale:</strong> ${esc(h.ip_tailscale || '-')}</div>
                    <div><strong>IP WireGuard:</strong> ${esc(h.ip_wireguard || '-')}</div>
                    <div><strong>MAC:</strong> ${esc(h.mac || '-')}${h.can_wol && h.mac ? `<button type="button" class="ip-chip wol-inline-btn" onclick="wakeHost(event, ${h.id}, this)" title="Encender por Wake-on-LAN (${esc(h.mac)})">⚡ Encender</button>` : ''}</div>
                    ${h.mac_mismatch ? `<div style="color:#fcd34d"><strong>⚠️ MAC detectada:</strong> ${esc(h.detected_mac)} (no coincide con la guardada)</div>` : ''}
                    <div><strong>Usuario SSH:</strong> ${esc(h.ssh_user || '-')} (puerto ${h.ssh_port || 22})</div>
                    ${jumpRoleRow}
                    ${jumpDepsRow}
                    ${h.last_jump_host ? `<div><strong>Último Jump Host:</strong> ${esc(h.last_jump_host)}</div>` : ''}
                    <div><strong>Horario:</strong> ${esc(h.schedule || 'libre')} · <strong>Mute:</strong> ${h.mute ? 'Sí' : 'No'}</div>
                    <div><strong>Último chequeo:</strong> ${esc(h.last_checked_at || 'Nunca')}</div>
                    <div><strong>Última vez online:</strong> ${esc(h.last_online_at || 'Nunca')}</div>
                    <div><strong>Último cambio de estado:</strong> ${esc(lastChangeText)}</div>
                    ${h.last_error ? `<div style="color:#fca5a5"><strong>Detalle:</strong> ${esc(h.last_error)}</div>` : ''}
                </div>
                <div class="btn-row">
                    ${(() => {
                        const rJob = getRunningJobForHost(h.id);
                        return rJob
                            ? `<button class="primary-btn" onclick="openHostCheckModal('${esc(rJob.job_id)}')">↻ Viendo progreso (${rJob.progress || 0}%)</button>`
                            : `<button class="primary-btn" onclick="checkSingleHost(${h.id})">Comprobar ahora</button>`;
                    })()}
                    <button class="secondary-btn" onclick="closeModal('hostDetailModal'); openHostModal(${h.id})">Editar</button>
                    <button class="danger-btn" onclick="deleteHost(${h.id}, '${esc(h.name)}')">Eliminar</button>
                </div>
            </div>
        `;
    } catch (err) {
        if (!silent) {
            body.innerHTML = `<p class="muted">${esc(err.message)}</p>`;
        }
    }
}

function stepStatusIcon(status) {
    if (status === 'running') return '<span class="step-spinner"></span>';
    if (status === 'ok') return '✓';
    if (status === 'fail') return '✕';
    if (status === 'skipped') return '—';
    return '○';
}

function stepStatusLabel(status) {
    if (status === 'running') return 'Probando';
    if (status === 'ok') return 'OK';
    if (status === 'fail') return 'Fallo';
    if (status === 'skipped') return 'Omitido';
    return 'En cola';
}

function openHostCheckModal(jobId) {
    const job = state.checkJobs[jobId];
    if (!job) return;
    state.activeCheckModalJobId = jobId;
    renderHostCheckModal(job);
    openModal('hostCheckModal');
}

function closeHostCheckModal() {
    const jobId = state.activeCheckModalJobId;
    const job = jobId ? state.checkJobs[jobId] : null;
    state.activeCheckModalJobId = null;
    document.getElementById('hostCheckModal').classList.add('hidden');
    if (job && job.status === 'running') {
        showToast(`Comprobando ${job.host_name} en segundo plano...`);
        if (state.detailHostId === job.host_id) {
            openHostDetail(job.host_id, { silent: true });
        }
    }
}

function renderHostCheckModal(job) {
    if (!job) return;
    const isRunning = job.status === 'running';
    const titleEl = document.getElementById('hostCheckTitle');
    const spinnerEl = document.getElementById('hostCheckSpinner');
    const subtitleEl = document.getElementById('hostCheckSubtitle');
    const phaseEl = document.getElementById('hostCheckPhase');
    const pctEl = document.getElementById('hostCheckPct');
    const barEl = document.getElementById('hostCheckBar');
    const stepsEl = document.getElementById('hostCheckSteps');
    const summaryEl = document.getElementById('hostCheckSummary');
    const dismissBtn = document.getElementById('hostCheckDismissBtn');

    titleEl.textContent = isRunning ? `Comprobando ${job.host_name}` : `Resultado · ${job.host_name}`;
    spinnerEl.classList.toggle('hidden', !isRunning);

    const methodLbl = METHOD_LABELS[job.monitor_method] || job.monitor_method || '';
    if (methodLbl) {
        subtitleEl.textContent = `Método: ${methodLbl}`;
        subtitleEl.classList.remove('hidden');
    } else {
        subtitleEl.classList.add('hidden');
    }

    const pct = Math.max(0, Math.min(100, Number(job.progress || 0)));
    phaseEl.textContent = job.current_step || (isRunning ? 'Comprobando...' : 'Completado');
    pctEl.textContent = `${pct}%`;
    barEl.style.width = `${pct}%`;
    barEl.classList.remove('is-online', 'is-offline', 'is-warn', 'is-error');
    if (job.status === 'error') {
        barEl.classList.add('is-error');
    } else if (job.status === 'done' && job.host) {
        const st = job.host.status || '';
        if (st === 'ONLINE') barEl.classList.add('is-online');
        else if (st === 'OFFLINE') barEl.classList.add('is-offline');
        else barEl.classList.add('is-warn');
    }

    const steps = Array.isArray(job.steps) ? job.steps : [];
    stepsEl.innerHTML = steps.map(s => {
        const latBadge = (s.latency_ms !== null && s.latency_ms !== undefined)
            ? `<span class="check-step-lat">${s.latency_ms} ms</span>`
            : `<span class="check-step-state">${esc(stepStatusLabel(s.status))}</span>`;
        return `
            <div class="check-step-row step-${esc(s.status || 'pending')}">
                <span class="check-step-icon">${stepStatusIcon(s.status)}</span>
                <div class="check-step-main">
                    <div class="check-step-top">
                        <span class="check-step-label">${esc(s.label)}</span>
                        ${s.is_primary ? '<span class="check-step-primary">Principal</span>' : ''}
                        ${s.target ? `<span class="check-step-target">${esc(s.target)}</span>` : ''}
                        ${s.method_hint ? `<span class="check-step-hint">${esc(s.method_hint)}</span>` : ''}
                    </div>
                    <div class="check-step-detail">${esc(s.detail || '')}</div>
                </div>
                <div class="check-step-right">${latBadge}</div>
            </div>
        `;
    }).join('');

    if (job.status === 'done' && job.host) {
        const h = job.host;
        const sk = statusKey(h.status);
        summaryEl.classList.remove('hidden');
        summaryEl.innerHTML = `
            <div class="badges-row">
                <span class="badge badge-status-${sk}">${esc(h.status)}</span>
                ${h.latency_ms !== null && h.latency_ms !== undefined ? `<span class="badge badge-latency">${h.latency_ms} ms</span>` : ''}
                ${h.last_jump_host ? `<span class="badge">↪ ${esc(h.last_jump_host)}</span>` : ''}
            </div>
            ${h.mac_mismatch && h.detected_mac ? `<div style="color:#fcd34d">⚠️ MAC detectada: ${esc(h.detected_mac)}</div>` : ''}
            ${h.last_error ? `<div style="color:#fca5a5">${esc(h.last_error)}</div>` : ''}
        `;
    } else if (job.status === 'error') {
        summaryEl.classList.remove('hidden');
        summaryEl.innerHTML = `<div style="color:#fca5a5"><strong>Error:</strong> ${esc(job.error || 'Error inesperado')}</div>`;
    } else {
        summaryEl.classList.add('hidden');
        summaryEl.innerHTML = '';
    }

    dismissBtn.textContent = isRunning ? 'Segundo plano' : 'Cerrar';
    dismissBtn.className = isRunning ? 'secondary-btn' : 'primary-btn';
}

function schedulePollHostCheckJob(jobId, errCount = 0) {
    if (state.checkPollTimers[jobId]) return;
    const isModalOpen = state.activeCheckModalJobId === jobId;
    const delay = isModalOpen ? 350 : 750;
    state.checkPollTimers[jobId] = setTimeout(async () => {
        delete state.checkPollTimers[jobId];
        try {
            const job = await apiFetch(`/api/check-jobs/${jobId}`);
            state.checkJobs[jobId] = job;

            if (state.activeCheckModalJobId === jobId) {
                renderHostCheckModal(job);
            } else {
                const pillPct = document.querySelector(`.host-checking-pill[data-job-id="${jobId}"] .host-checking-pct`);
                if (pillPct) pillPct.textContent = `${job.progress || 0}%`;
            }

            if (job.status === 'running') {
                schedulePollHostCheckJob(jobId, 0);
                return;
            }

            await loadDashboard();
            if (state.detailHostId === job.host_id) {
                await openHostDetail(job.host_id, { silent: true });
            }
            if (state.activeCheckModalJobId !== jobId) {
                if (job.status === 'done' && job.host) {
                    const lat = (job.host.latency_ms !== null && job.host.latency_ms !== undefined)
                        ? ` (${job.host.latency_ms} ms)`
                        : '';
                    showToast(`${job.host.name}: ${job.host.status}${lat}`);
                } else if (job.error) {
                    showToast(`Error comprobando ${job.host_name}: ${job.error}`);
                }
            }
        } catch (err) {
            if (errCount < 4) {
                schedulePollHostCheckJob(jobId, errCount + 1);
            } else {
                delete state.checkJobs[jobId];
                renderHosts();
                if (state.activeCheckModalJobId === jobId) {
                    closeHostCheckModal();
                }
                showToast(err.message);
            }
        }
    }, delay);
}

async function checkSingleHost(hostId) {
    try {
        const job = await apiFetch(`/api/hosts/${hostId}/check/start`, { method: 'POST' });
        state.checkJobs[job.job_id] = job;
        openHostCheckModal(job.job_id);
        renderHosts();
        if (job.status === 'running') {
            schedulePollHostCheckJob(job.job_id);
        } else {
            await loadDashboard();
            if (state.detailHostId === hostId) {
                await openHostDetail(hostId, { silent: true });
            }
        }
    } catch (err) {
        showToast(err.message);
    }
}

async function wakeHost(ev, hostId, btn) {
    if (ev) ev.stopPropagation();
    const prevHtml = btn ? btn.innerHTML : '';
    if (btn) {
        btn.disabled = true;
        btn.textContent = 'Enviando...';
    }
    try {
        const res = await apiFetch(`/api/hosts/${hostId}/wake`, { method: 'POST' });
        showToast(res.message || `Wake-on-LAN enviado (${res.mac || ''})`);
    } catch (err) {
        showToast(err.message);
    } finally {
        if (btn) {
            btn.disabled = false;
            btn.innerHTML = prevHtml;
        }
    }
}

async function deleteHost(hostId, name) {
    if (!confirm(`¿Eliminar el host "${name}"?`)) return;
    try {
        await apiFetch(`/api/hosts/${hostId}`, { method: 'DELETE' });
        closeModal('hostDetailModal');
        showToast('Host eliminado');
        await loadDashboard();
    } catch (err) {
        showToast(err.message);
    }
}

function openNetworkModal(netId = null) {
    document.getElementById('networkForm').reset();
    document.getElementById('netId').value = '';
    document.getElementById('netType').value = 'remote';
    document.getElementById('netColor').value = '#10b981';
    document.getElementById('networkModalTitle').textContent = netId ? 'Editar Red' : 'Nueva Red';
    if (netId) {
        const n = state.networks.find(x => x.id === netId);
        if (n) {
            document.getElementById('netId').value = n.id;
            document.getElementById('netName').value = n.name;
            document.getElementById('netType').value = n.type;
            document.getElementById('netCidr').value = n.cidr || '';
            document.getElementById('netColor').value = n.color || '#10b981';
            document.getElementById('netDesc').value = n.description || '';
        }
    }
    openModal('networkModal');
}

async function deleteNetwork(netId, name) {
    if (!confirm(`¿Eliminar la red "${name}"? Los hosts asignados quedarán sin red.`)) return;
    try {
        await apiFetch(`/api/networks/${netId}`, { method: 'DELETE' });
        showToast('Red eliminada');
        await loadDashboard();
    } catch (err) {
        showToast(err.message);
    }
}

const LOCATION_ICONS = [
    ['🏡', '🏡 Casa de pueblo'],
    ['🏢', '🏢 Piso de ciudad'],
    ['☁️', '☁️ Alojamiento en la nube'],
    ['📱', '📱 Aparatos en movilidad'],
    ['📍', '📍 Otra ubicación'],
];

// Desplegable de icono; si la ubicación ya tenía un emoji distinto, se
// conserva como opción "actual" para no cambiarlo sin querer al editar.
function setLocationIcon(icon) {
    const select = document.getElementById('locIcon');
    const current = icon || '📍';
    const options = LOCATION_ICONS.some(([value]) => value === current)
        ? LOCATION_ICONS
        : [[current, `${current} Icono actual`], ...LOCATION_ICONS];
    select.innerHTML = options
        .map(([value, label]) => `<option value="${esc(value)}">${esc(label)}</option>`)
        .join('');
    select.value = current;
}

function openLocationModal(locId = null) {
    document.getElementById('locationForm').reset();
    document.getElementById('locId').value = '';
    setLocationIcon('📍');
    document.getElementById('locColor').value = '#3b82f6';
    document.getElementById('locNetwork').value = '';
    document.getElementById('locationModalTitle').textContent = locId ? 'Editar Ubicación' : 'Nueva Ubicación';
    if (locId) {
        const l = state.locations.find(x => x.id === locId);
        if (l) {
            document.getElementById('locId').value = l.id;
            document.getElementById('locName').value = l.name;
            setLocationIcon(l.icon || '📍');
            document.getElementById('locColor').value = l.color || '#3b82f6';
            document.getElementById('locDesc').value = l.description || '';
            document.getElementById('locNetwork').value = l.network_id || '';
        }
    }
    openModal('locationModal');
}

async function deleteLocation(locId, name) {
    if (!confirm(`¿Eliminar la ubicación "${name}"? Los hosts asignados quedarán sin ubicación.`)) return;
    try {
        await apiFetch(`/api/locations/${locId}`, { method: 'DELETE' });
        showToast('Ubicación eliminada');
        await loadDashboard();
    } catch (err) {
        showToast(err.message);
    }
}

// ───────────────── DISCOVERY & IMPORT & SETTINGS ─────────────────

async function runDiscovery() {
    const btn = document.getElementById('btnDiscover');
    const container = document.getElementById('discoverResults');
    btn.disabled = true;
    btn.textContent = 'Escaneando...';
    container.innerHTML = '<p class="muted">Escaneando redes y APIs...</p>';

    try {
        const res = await apiFetch('/api/discover');
        state.discovered = res.devices || [];
        const newOnly = state.discovered.filter(d => !d.already_exists);
        if (newOnly.length === 0) {
            container.innerHTML = '<p class="muted">No se encontraron dispositivos nuevos sin registrar.</p>';
        } else {
            container.innerHTML = newOnly.map((d, idx) => `
                <div class="discover-item">
                    <div>
                        <strong>${esc(d.name)}</strong>
                        <div class="muted">${esc(d.ip || 'Sin IP')} · ${esc(d.network_name)} · ${esc(d.monitor_method.toUpperCase())}</div>
                    </div>
                    <button class="primary-btn" onclick="quickPrefillDiscovered(${idx})">Añadir</button>
                </div>
            `).join('');
        }
        state._discoveredNew = newOnly;
    } catch (err) {
        container.innerHTML = `<p class="muted">${esc(err.message)}</p>`;
    } finally {
        btn.disabled = false;
        btn.textContent = 'Escanear';
    }
}

function quickPrefillDiscovered(idx) {
    const d = (state._discoveredNew || [])[idx];
    if (!d) return;
    const prefill = {
        name: d.name,
        description: d.description || '',
        network_id: d.network_id || '',
        monitor_method: d.monitor_method || 'ping',
        ip_local: d.ip_field === 'ip_local' ? d.ip : '',
        ip_zerotier: d.ip_field === 'ip_zerotier' ? d.ip : '',
        ip_tailscale: d.ip_field === 'ip_tailscale' ? d.ip : '',
        ip_wireguard: d.ip_field === 'ip_wireguard' ? d.ip : '',
    };
    openHostModal(null, prefill);
}

async function importSshText() {
    const content = document.getElementById('importSshContent').value.trim();
    if (!content) {
        showToast('Pega el contenido de tu SSH config');
        return;
    }
    await _runImport({ content });
}

async function importMountedSsh() {
    await _runImport({});
}

async function _runImport(body) {
    const locVal = document.getElementById('importLocationId').value;
    try {
        const res = await apiFetch('/api/import-ssh', {
            method: 'POST',
            body: JSON.stringify({
                ...body,
                location_id: locVal ? Number(locVal) : null,
                network_id: null,
            }),
        });
        showToast(`Importados ${res.created} hosts (${res.skipped} omitidos)`);
        await loadDashboard();
    } catch (err) {
        showToast(err.message);
    }
}

async function testTelegram() {
    try {
        await apiFetch('/api/telegram/test', { method: 'POST' });
        showToast('Mensaje de prueba enviado');
    } catch (err) {
        showToast(err.message);
    }
}

// ───────────────── EVENT LISTENERS ─────────────────

document.querySelectorAll('[data-tab]').forEach(btn => {
    btn.addEventListener('click', () => switchTab(btn.dataset.tab));
});

document.querySelectorAll('[data-status-filter]').forEach(btn => {
    btn.addEventListener('click', () => {
        state.statusFilter = btn.dataset.statusFilter;
        document.querySelectorAll('[data-status-filter]').forEach(b => b.classList.remove('active'));
        btn.classList.add('active');
        renderHosts();
    });
});

document.getElementById('btnCheckAll').addEventListener('click', async () => {
    try {
        const btn = document.getElementById('btnCheckAll');
        btn.classList.add('spinning');
        await apiFetch('/api/check-all', { method: 'POST' });
        showToast('Chequeo global lanzado');
        setTimeout(loadDashboard, 2500);
    } catch (err) {
        showToast(err.message);
    }
});

document.getElementById('hostForm').addEventListener('submit', async ev => {
    ev.preventDefault();
    const id = document.getElementById('hostId').value;
    const payload = {
        name: document.getElementById('hostName').value.trim(),
        description: document.getElementById('hostDesc').value.trim(),
        location_id: document.getElementById('hostLocation').value ? Number(document.getElementById('hostLocation').value) : null,
        network_id: null,
        ip_local: document.getElementById('hostIpLocal').value.trim(),
        ip_zerotier: document.getElementById('hostIpZt').value.trim(),
        ip_tailscale: document.getElementById('hostIpTs').value.trim(),
        ip_wireguard: document.getElementById('hostIpWg').value.trim(),
        monitor_method: document.getElementById('hostMethod').value,
        monitor_target: document.getElementById('hostTarget').value,
        ssh_user: document.getElementById('hostSshUser').value.trim(),
        ssh_port: Number(document.getElementById('hostSshPort').value || 22),
        schedule: document.getElementById('hostSchedule').value.trim() || 'libre',
        mac: document.getElementById('hostMac').value.trim(),
        enabled: document.getElementById('hostEnabled').checked,
        mute: document.getElementById('hostMute').checked,
    };

    try {
        if (id) {
            await apiFetch(`/api/hosts/${id}`, { method: 'PUT', body: JSON.stringify(payload) });
            showToast('Host actualizado');
        } else {
            await apiFetch('/api/hosts', { method: 'POST', body: JSON.stringify(payload) });
            showToast('Host creado');
        }
        closeModal('hostModal');
        await loadDashboard();
    } catch (err) {
        showToast(err.message);
    }
});

document.getElementById('networkForm').addEventListener('submit', async ev => {
    ev.preventDefault();
    const id = document.getElementById('netId').value;
    const payload = {
        name: document.getElementById('netName').value.trim(),
        type: document.getElementById('netType').value,
        cidr: document.getElementById('netCidr').value.trim(),
        color: document.getElementById('netColor').value,
        description: document.getElementById('netDesc').value.trim(),
    };
    try {
        if (id) {
            await apiFetch(`/api/networks/${id}`, { method: 'PUT', body: JSON.stringify(payload) });
            showToast('Red actualizada');
        } else {
            await apiFetch('/api/networks', { method: 'POST', body: JSON.stringify(payload) });
            showToast('Red creada');
        }
        closeModal('networkModal');
        await loadDashboard();
    } catch (err) {
        showToast(err.message);
    }
});

document.getElementById('hostLocation').addEventListener('change', updateHostLocationHint);

document.getElementById('locationForm').addEventListener('submit', async ev => {
    ev.preventDefault();
    const id = document.getElementById('locId').value;
    const netVal = document.getElementById('locNetwork').value;
    const payload = {
        name: document.getElementById('locName').value.trim(),
        icon: document.getElementById('locIcon').value.trim() || '📍',
        color: document.getElementById('locColor').value,
        description: document.getElementById('locDesc').value.trim(),
        network_id: netVal ? Number(netVal) : null,
    };
    try {
        if (id) {
            await apiFetch(`/api/locations/${id}`, { method: 'PUT', body: JSON.stringify(payload) });
            showToast('Ubicación actualizada');
        } else {
            await apiFetch('/api/locations', { method: 'POST', body: JSON.stringify(payload) });
            showToast('Ubicación creada');
        }
        closeModal('locationModal');
        await loadDashboard();
    } catch (err) {
        showToast(err.message);
    }
});

document.getElementById('settingsForm').addEventListener('submit', async ev => {
    ev.preventDefault();
    const payload = {
        check_interval: Number(document.getElementById('setCheckInterval').value),
        check_retries: Number(document.getElementById('setCheckRetries').value),
        check_retry_delay: Number(document.getElementById('setRetryDelay').value),
        notify_offline: document.getElementById('setNotifyOffline').checked,
        notify_online: document.getElementById('setNotifyOnline').checked,
        notify_off_schedule: document.getElementById('setNotifyOffSchedule').checked,
        notify_startup: document.getElementById('setNotifyStartup').checked,
        notify_api_error: document.getElementById('setNotifyApiError').checked,
    };
    try {
        await apiFetch('/api/settings', { method: 'PUT', body: JSON.stringify(payload) });
        showToast('Ajustes guardados');
        await loadDashboard();
    } catch (err) {
        showToast(err.message);
    }
});

// ───────────────── ZEROTIER NETWORK SWITCH ─────────────────

function renderZtSwitch(data) {
    const statusEl = document.getElementById('ztSwitchStatus');
    const toggle = document.getElementById('ztSwitchToggle');
    if (!statusEl || !toggle) return;
    if (!data || !data.configured) {
        statusEl.textContent = 'No configurado: define ZT_TOKEN y ZT_SWITCH_NETWORK en el .env.';
        toggle.checked = false;
        toggle.disabled = true;
        return;
    }
    toggle.disabled = false;
    toggle.checked = Boolean(data.enabled);
    const stateText = data.enabled ? 'Habilitada' : 'Deshabilitada';
    statusEl.textContent = `${stateText} · ${data.authorized}/${data.total} miembros autorizados · red …${String(data.network_id || '').slice(-4)}`;
}

async function loadZtSwitch() {
    try {
        renderZtSwitch(await apiFetch('/api/zerotier/switch'));
    } catch (err) {
        const statusEl = document.getElementById('ztSwitchStatus');
        if (statusEl) statusEl.textContent = `Error consultando ZeroTier: ${err.message}`;
    }
}

async function toggleZtSwitch(toggle) {
    const enabling = toggle.checked;
    if (!enabling) {
        const ok = confirm(
            '¿Deshabilitar la red ZeroTier configurada?\n\n' +
            'Se desautorizarán todos sus miembros (la red no se borra) y perderás el puente ' +
            'a los equipos que solo se alcancen por esa red. Podrás rehabilitarla al momento ' +
            'con este mismo interruptor.'
        );
        if (!ok) {
            toggle.checked = true;
            return;
        }
    }
    toggle.disabled = true;
    try {
        const data = await apiFetch(
            enabling ? '/api/zerotier/switch/enable' : '/api/zerotier/switch/disable',
            { method: 'POST' }
        );
        renderZtSwitch(data);
        showToast(enabling
            ? `Red ZeroTier habilitada (${data.authorized}/${data.total} autorizados)`
            : 'Red ZeroTier deshabilitada (0 autorizados)');
    } catch (err) {
        showToast(err.message);
        await loadZtSwitch();
    } finally {
        toggle.disabled = false;
    }
}

switchTab('hosts');
loadDashboard();
loadZtSwitch();
setInterval(loadDashboard, 30000);
