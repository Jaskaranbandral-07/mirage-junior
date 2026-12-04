(function (global) {
    const STORAGE_KEY = 'mirage_saved_sites_v1';
    const FULL_STATE_KEY = 'mirage_full_state_v1';
    const SNAP_PREFIX = 'mirage_site_snap_';

    let _hydratePromise = null;
    let _hashSyncPromise = null;
    let _backupTimer = null;

    function emptyState() {
        return {
            sites: [],
            attackers: [],
            site_attackers: [],
            events: [],
            credentials: [],
            quarantine_log: [],
        };
    }

    function readJson(key, fallback) {
        try {
            const raw = localStorage.getItem(key);
            if (!raw) return fallback;
            const parsed = JSON.parse(raw);
            return parsed && typeof parsed === 'object' ? parsed : fallback;
        } catch {
            return fallback;
        }
    }

    function writeJson(key, value) {
        try {
            localStorage.setItem(key, JSON.stringify(value));
        } catch {}
    }

    function readFullState() {
        const s = readJson(FULL_STATE_KEY, emptyState());
        return {
            sites: Array.isArray(s.sites) ? s.sites.slice(0, 50) : [],
            attackers: Array.isArray(s.attackers) ? s.attackers.slice(0, 200) : [],
            site_attackers: Array.isArray(s.site_attackers) ? s.site_attackers.slice(0, 300) : [],
            events: Array.isArray(s.events) ? s.events.slice(-150) : [],
            credentials: Array.isArray(s.credentials) ? s.credentials.slice(-100) : [],
            quarantine_log: Array.isArray(s.quarantine_log) ? s.quarantine_log.slice(-100) : [],
        };
    }

    function writeFullState(state) {
        if (!state || typeof state !== 'object') return;
        const clean = {
            sites: Array.isArray(state.sites) ? state.sites.slice(0, 50) : [],
            attackers: Array.isArray(state.attackers) ? state.attackers.slice(0, 200) : [],
            site_attackers: Array.isArray(state.site_attackers) ? state.site_attackers.slice(0, 300) : [],
            events: Array.isArray(state.events) ? state.events.slice(-150) : [],
            credentials: Array.isArray(state.credentials) ? state.credentials.slice(-100) : [],
            quarantine_log: Array.isArray(state.quarantine_log) ? state.quarantine_log.slice(-100) : [],
        };
        writeJson(FULL_STATE_KEY, clean);
        if (clean.sites.length) {
            writeSaved(clean.sites);
        }
    }

    function readSaved() {
        const raw = readJson(STORAGE_KEY, []);
        return Array.isArray(raw) ? raw : [];
    }

    function writeSaved(list) {
        try {
            localStorage.setItem(STORAGE_KEY, JSON.stringify((list || []).slice(0, 50)));
        } catch {}
    }

    function saveSite(site) {
        if (!site || !site.site_id || !site.target_url) return;
        const normalized = {
            site_id: site.site_id,
            domain: site.domain || '',
            target_url: site.target_url,
            owner_name: site.owner_name || 'Customer',
            api_key: site.api_key || '',
            dashboard_key: site.dashboard_key || '',
            total_absorbed: Number(site.total_absorbed || site.event_count || 0),
            fake_records_served: Number(site.fake_records_served || 0),
            cred_count: Number(site.cred_count || 0),
            event_count: Number(site.event_count || site.total_absorbed || 0),
            active_blocks: Number(site.active_blocks || 0),
        };
        const list = readSaved().filter((s) => s.site_id !== site.site_id);
        list.unshift(normalized);
        writeSaved(list);

        // Also keep full_state.sites aligned without clobbering higher stored metrics
        const st = readFullState();
        const prev = st.sites.find((s) => s.site_id === site.site_id);
        if (prev) {
            normalized.total_absorbed = Math.max(normalized.total_absorbed, Number(prev.total_absorbed || 0));
            normalized.fake_records_served = Math.max(normalized.fake_records_served, Number(prev.fake_records_served || 0));
            normalized.cred_count = Math.max(normalized.cred_count, Number(prev.cred_count || 0));
            normalized.event_count = Math.max(normalized.event_count, Number(prev.event_count || 0));
        }
        st.sites = [normalized].concat(st.sites.filter((s) => s.site_id !== site.site_id)).slice(0, 50);
        writeJson(FULL_STATE_KEY, st);
    }

    function saveMany(sites) {
        if (!Array.isArray(sites)) return;
        sites.forEach(saveSite);
    }

    function removeSite(siteId) {
        writeSaved(readSaved().filter((s) => s.site_id !== siteId));
        try { localStorage.removeItem(SNAP_PREFIX + siteId); } catch {}
        try { sessionStorage.removeItem(SNAP_PREFIX + siteId); } catch {}
        const st = readFullState();
        st.sites = st.sites.filter((s) => s.site_id !== siteId);
        st.site_attackers = st.site_attackers.filter((sa) => sa.site_id !== siteId);
        st.events = st.events.filter((e) => e.site_id !== siteId);
        st.credentials = st.credentials.filter((c) => c.site_id !== siteId);
        st.quarantine_log = st.quarantine_log.filter((q) => q.site_id !== siteId);
        writeJson(FULL_STATE_KEY, st);
    }

    function readSiteSnapshot(siteId) {
        if (!siteId) return null;
        try {
            let raw = localStorage.getItem(SNAP_PREFIX + siteId);
            if (!raw) {
                raw = sessionStorage.getItem(SNAP_PREFIX + siteId);
                if (raw) localStorage.setItem(SNAP_PREFIX + siteId, raw);
            }
            return raw ? JSON.parse(raw) : null;
        } catch {
            return null;
        }
    }

    function saveSiteSnapshot(siteId, data) {
        if (!siteId || !data || data.error) return;
        try {
            localStorage.setItem(SNAP_PREFIX + siteId, JSON.stringify(data));
            if (data.site) {
                const siteCopy = Object.assign({}, data.site, {
                    total_absorbed: Number(data.site.total_absorbed || data.total_hits || 0),
                    fake_records_served: Number(data.site.fake_records_served || 0),
                    cred_count: Number(data.creds_captured || 0),
                    event_count: Number(data.total_hits || data.site.total_absorbed || 0),
                    active_blocks: Number(data.ips_quarantined || 0),
                });
                const list = readSaved().filter((s) => s.site_id !== siteId);
                list.unshift(siteCopy);
                writeSaved(list);

                const st = readFullState();
                st.sites = [siteCopy].concat(st.sites.filter((s) => s.site_id !== siteId)).slice(0, 50);
                writeJson(FULL_STATE_KEY, st);
            }
        } catch {}
    }

    function clearSiteSnapshot(siteId) {
        if (!siteId) return;
        try { localStorage.removeItem(SNAP_PREFIX + siteId); } catch {}
        try { sessionStorage.removeItem(SNAP_PREFIX + siteId); } catch {}
        const st = readFullState();
        st.sites = st.sites.map((s) => (
            s.site_id === siteId
                ? Object.assign({}, s, { total_absorbed: 0, fake_records_served: 0, event_count: 0, cred_count: 0, active_blocks: 0 })
                : s
        ));
        st.site_attackers = st.site_attackers.filter((sa) => sa.site_id !== siteId);
        st.events = st.events.filter((e) => e.site_id !== siteId);
        st.credentials = st.credentials.filter((c) => c.site_id !== siteId);
        st.quarantine_log = st.quarantine_log.filter((q) => q.site_id !== siteId);
        writeJson(FULL_STATE_KEY, st);
    }

    function clearAllTelemetry() {
        const st = readFullState();
        st.attackers = [];
        st.site_attackers = [];
        st.events = [];
        st.credentials = [];
        st.quarantine_log = [];
        st.sites = st.sites.map((s) => Object.assign({}, s, {
            total_absorbed: 0, fake_records_served: 0, event_count: 0, cred_count: 0, active_blocks: 0,
        }));
        writeJson(FULL_STATE_KEY, st);
        writeSaved(st.sites);
        try {
            Object.keys(localStorage).forEach((k) => {
                if (k.startsWith(SNAP_PREFIX)) localStorage.removeItem(k);
            });
            Object.keys(sessionStorage).forEach((k) => {
                if (k.startsWith(SNAP_PREFIX)) sessionStorage.removeItem(k);
            });
        } catch {}
    }

    function markIpUnblocked(ip, siteId) {
        if (!ip) return;
        const st = readFullState();
        st.quarantine_log = st.quarantine_log.map((q) => {
            if (q.ip_address === ip && (!siteId || q.site_id === siteId) && q.is_active) {
                return Object.assign({}, q, { is_active: 0, unblocked_by: 'manual' });
            }
            return q;
        });
        st.attackers = st.attackers.map((a) => (
            a.ip_address === ip ? Object.assign({}, a, { is_quarantined: 0 }) : a
        ));
        st.site_attackers = st.site_attackers.map((sa) => (
            sa.ip_address === ip && (!siteId || sa.site_id === siteId)
                ? Object.assign({}, sa, { is_quarantined: 0 })
                : sa
        ));
        writeJson(FULL_STATE_KEY, st);
        if (siteId) {
            const snap = readSiteSnapshot(siteId);
            if (snap) {
                snap.active_quarantines = (snap.active_quarantines || []).filter((q) => q.ip_address !== ip);
                snap.ips_quarantined = snap.active_quarantines.length;
                saveSiteSnapshot(siteId, snap);
            }
        }
    }

    function needsRestore(localState, serverState) {
        if (!localState || !serverState) return false;
        const sIds = new Set((serverState.sites || []).map((s) => s.site_id));
        const sSiteMap = {};
        (serverState.sites || []).forEach((s) => { sSiteMap[s.site_id] = s; });

        for (const ls of (localState.sites || [])) {
            if (!ls.site_id) continue;
            if (!sIds.has(ls.site_id)) return true;
            const ss = sSiteMap[ls.site_id];
            if (Number(ls.total_absorbed || 0) > Number(ss.total_absorbed || 0)) return true;
            if (Number(ls.fake_records_served || 0) > Number(ss.fake_records_served || 0)) return true;
        }
        if ((localState.events || []).length > (serverState.events || []).length) return true;
        if ((localState.credentials || []).length > (serverState.credentials || []).length) return true;
        if ((localState.quarantine_log || []).length > (serverState.quarantine_log || []).length) return true;
        if ((localState.site_attackers || []).length > (serverState.site_attackers || []).length) return true;
        return false;
    }

    function hasLocalData(localState) {
        if (!localState) return false;
        return Boolean(
            (localState.sites && localState.sites.length) ||
            (localState.events && localState.events.length) ||
            (localState.credentials && localState.credentials.length) ||
            (localState.quarantine_log && localState.quarantine_log.length)
        );
    }

    async function ensureHydrated(force = false) {
        if (_hydratePromise && !force) return _hydratePromise;

        _hydratePromise = (async () => {
            await importSyncFromHash();
            const localState = readFullState();
            const savedList = readSaved();
            if (savedList.length && (!localState.sites || !localState.sites.length)) {
                localState.sites = savedList;
                writeJson(FULL_STATE_KEY, localState);
            }

            try {
                const expRes = await fetch('/api/state/export', { cache: 'no-store' });
                if (!expRes.ok) return { restored: false, state: localState };
                const expJson = await expRes.json();
                const serverState = (expJson && expJson.state) || emptyState();

                if (hasLocalData(localState) && needsRestore(localState, serverState)) {
                    const rstRes = await fetch('/api/state/restore', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ state: localState }),
                        cache: 'no-store',
                    });
                    if (rstRes.ok) {
                        const rstJson = await rstRes.json();
                        if (rstJson && rstJson.state) {
                            writeFullState(rstJson.state);
                            return { restored: true, state: rstJson.state, sites: rstJson.sites || rstJson.state.sites || [] };
                        }
                    }
                } else if (hasLocalData(serverState)) {
                    writeFullState(serverState);
                    return { restored: false, state: serverState, sites: serverState.sites || [] };
                }
                return { restored: false, state: localState, sites: localState.sites || [] };
            } catch {
                return { restored: false, state: localState, sites: localState.sites || [] };
            }
        })();

        return _hydratePromise;
    }

    function scheduleBackup(delayMs = 250) {
        if (_backupTimer) clearTimeout(_backupTimer);
        _backupTimer = setTimeout(async () => {
            try {
                const res = await fetch('/api/state/export', { cache: 'no-store' });
                if (!res.ok) return;
                const json = await res.json();
                if (json && json.state && hasLocalData(json.state)) {
                    writeFullState(json.state);
                }
            } catch {}
        }, delayMs);
    }

    async function backupNow(allowEmpty = false) {
        try {
            const res = await fetch('/api/state/export', { cache: 'no-store' });
            if (!res.ok) return null;
            const json = await res.json();
            if (json && json.state && (allowEmpty || hasLocalData(json.state))) {
                writeFullState(json.state);
                return json.state;
            }
        } catch {}
        return null;
    }

    async function restoreMissingSites(serverSites) {
        const result = await ensureHydrated();
        if (result && Array.isArray(result.sites) && result.sites.length) {
            return result.sites;
        }
        if (Array.isArray(serverSites) && serverSites.length) {
            saveMany(serverSites);
            return serverSites;
        }
        return readSaved();
    }

    function getCachedSites() {
        const st = readFullState();
        if (st.sites && st.sites.length) return st.sites;
        return readSaved();
    }

    function escapeHtml(val) {
        return String(val ?? '')
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;');
    }

    function encodeStateToken(stateObj) {
        const jsonStr = JSON.stringify(stateObj);
        const bytes = new TextEncoder().encode(jsonStr);
        let bin = '';
        for (let i = 0; i < bytes.length; i += 0x8000) {
            bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
        }
        return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    }

    function decodeSyncToken(rawInput) {
        let token = String(rawInput || '').trim();
        if (!token) throw new Error('Empty sync link or code');
        const hashIdx = token.indexOf('#sync=');
        if (hashIdx !== -1) token = token.slice(hashIdx + 6);
        else if (token.startsWith('sync=')) token = token.slice(5);
        token = token.split('&')[0].trim();
        const b64 = token.replace(/-/g, '+').replace(/_/g, '/');
        const pad = b64 + '==='.slice((b64.length + 3) % 4);
        const bin = atob(pad);
        const bytes = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
        const parsed = JSON.parse(new TextDecoder().decode(bytes));
        if (!parsed || typeof parsed !== 'object' || !Array.isArray(parsed.sites)) {
            throw new Error('Invalid MIRAGE sync payload');
        }
        return parsed;
    }

    function compactStateForShare(state) {
        const st = state || emptyState();
        const compactEvents = (st.events || []).slice(-35).map((ev) => {
            const copy = Object.assign({}, ev);
            if (typeof copy.details === 'string' && copy.details.length > 320) {
                copy.details = copy.details.slice(0, 320);
            }
            return copy;
        });
        return {
            sites: (st.sites || []).slice(0, 50),
            attackers: (st.attackers || []).slice(0, 60),
            site_attackers: (st.site_attackers || []).slice(0, 100),
            events: compactEvents,
            credentials: (st.credentials || []).slice(-35),
            quarantine_log: (st.quarantine_log || []).slice(-35),
        };
    }

    function mergeStateSnapshots(base, incoming) {
        const a = base || emptyState();
        const b = incoming || emptyState();
        const siteMap = new Map();
        for (const s of (a.sites || []).concat(b.sites || [])) {
            if (!s || !s.site_id) continue;
            const prev = siteMap.get(s.site_id);
            if (!prev) siteMap.set(s.site_id, s);
            else {
                siteMap.set(s.site_id, Object.assign({}, prev, s, {
                    total_absorbed: Math.max(Number(prev.total_absorbed || 0), Number(s.total_absorbed || 0)),
                    fake_records_served: Math.max(Number(prev.fake_records_served || 0), Number(s.fake_records_served || 0)),
                }));
            }
        }
        return {
            sites: Array.from(siteMap.values()).slice(0, 50),
            attackers: (b.attackers || []).concat(a.attackers || []).slice(0, 200),
            site_attackers: (b.site_attackers || []).concat(a.site_attackers || []).slice(0, 300),
            events: (a.events || []).concat(b.events || []).slice(-150),
            credentials: (a.credentials || []).concat(b.credentials || []).slice(-100),
            quarantine_log: (a.quarantine_log || []).concat(b.quarantine_log || []).slice(-100),
        };
    }

    async function buildSyncLink() {
        const fresh = await backupNow();
        const state = fresh || readFullState();
        const compact = compactStateForShare(state);
        const token = encodeStateToken(compact);
        const url = `${window.location.origin}/sites#sync=${token}`;
        return {
            url,
            token,
            siteCount: compact.sites.length,
            eventCount: compact.events.length,
        };
    }

    async function importSyncPayload(rawInput) {
        const decoded = decodeSyncToken(rawInput);
        const mergedLocal = mergeStateSnapshots(readFullState(), decoded);
        writeFullState(mergedLocal);
        _hydratePromise = null;

        try {
            const res = await fetch('/api/state/restore', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ state: decoded }),
                cache: 'no-store',
            });
            if (res.ok) {
                const json = await res.json();
                if (json && json.state) {
                    writeFullState(json.state);
                    const detail = { imported: true, summary: json.summary, sites: json.sites || json.state.sites || [], state: json.state };
                    window.dispatchEvent(new CustomEvent('mirage:synced', { detail }));
                    return detail;
                }
            }
        } catch {}

        const detail = { imported: true, summary: { sites: (decoded.sites || []).length }, sites: mergedLocal.sites, state: mergedLocal };
        window.dispatchEvent(new CustomEvent('mirage:synced', { detail }));
        return detail;
    }

    function importSyncFromHash() {
        const hash = window.location.hash || '';
        const match = hash.match(/[#&]sync=([A-Za-z0-9\-_]+)/);
        if (!match) return Promise.resolve(null);
        if (_hashSyncPromise) return _hashSyncPromise;

        const token = match[1];
        try {
            const cleanUrl = window.location.pathname + window.location.search;
            window.history.replaceState(null, '', cleanUrl);
        } catch {}

        _hashSyncPromise = importSyncPayload(token).catch(() => null);
        return _hashSyncPromise;
    }

    global.MirageSiteSync = {
        saveSite,
        saveMany,
        removeSite,
        getSavedSites: readSaved,
        getCachedSites,
        readFullState,
        writeFullState,
        readSiteSnapshot,
        saveSiteSnapshot,
        clearSiteSnapshot,
        clearAllTelemetry,
        markIpUnblocked,
        ensureHydrated,
        scheduleBackup,
        backupNow,
        restoreMissingSites,
        buildSyncLink,
        importSyncPayload,
        importSyncFromHash,
        escapeHtml,
    };
})(window);
