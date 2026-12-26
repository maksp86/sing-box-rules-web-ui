(function () {
    'use strict';

    // ------------------------------------------------------------ helpers
    const $ = (selector, root = document) => root.querySelector(selector);
    const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));

    const HTML_ESCAPES = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };

    function esc(value) {
        return String(value === null || value === undefined ? '' : value)
            .replace(/[&<>"']/g, (ch) => HTML_ESCAPES[ch]);
    }

    async function api(url, options = {}) {
        const opts = Object.assign({ headers: {} }, options);
        if (opts.body && typeof opts.body !== 'string') {
            opts.headers['Content-Type'] = 'application/json';
            opts.body = JSON.stringify(opts.body);
        }
        let response;
        let text;
        try {
            response = await fetch(url, opts);
            text = await response.text();
        } catch (err) {
            throw new Error('Network error: ' + err.message);
        }
        let data = {};
        if (text) {
            try {
                data = JSON.parse(text);
            } catch (err) {
                data = { ok: false, error: text.slice(0, 300) };
            }
        }
        if (!response.ok) {
            const error = new Error((data && data.error) || `HTTP ${response.status}`);
            error.status = response.status;
            error.data = data;
            throw error;
        }
        return data;
    }

    function toast(message, type = 'success', delay = 4500) {
        const container = $('#toast-container');
        if (!container) return;
        const el = document.createElement('div');
        el.className = `toast align-items-center text-bg-${type} border-0`;
        el.setAttribute('role', 'alert');
        el.innerHTML = `<div class="d-flex"><div class="toast-body">${esc(message)}</div>` +
            '<button type="button" class="btn-close btn-close-white me-2 m-auto" data-bs-dismiss="toast" aria-label="Close"></button></div>';
        container.appendChild(el);
        const instance = new bootstrap.Toast(el, { delay });
        el.addEventListener('hidden.bs.toast', () => el.remove());
        instance.show();
    }

    function showOutputModal(title, text) {
        const modalEl = $('#output-modal');
        if (!modalEl) return;
        $('#output-modal-title').textContent = title;
        $('#output-modal-body').textContent = text || '(no output)';
        bootstrap.Modal.getOrCreateInstance(modalEl).show();
    }

    function formatBytes(value) {
        const bytes = Number(value) || 0;
        if (bytes < 1024) return `${bytes} B`;
        const units = ['KB', 'MB', 'GB', 'TB'];
        let size = bytes;
        let unit = 'B';
        for (const next of units) {
            if (size < 1024) break;
            size /= 1024;
            unit = next;
        }
        return `${size >= 100 ? size.toFixed(0) : size.toFixed(1)} ${unit}`;
    }

    function formatAge(seconds) {
        let rest = Math.max(0, Math.floor(Number(seconds) || 0));
        const days = Math.floor(rest / 86400); rest %= 86400;
        const hours = Math.floor(rest / 3600); rest %= 3600;
        const minutes = Math.floor(rest / 60);
        const secs = rest % 60;
        if (days > 0) return `${days}d ${hours}h`;
        if (hours > 0) return `${hours}h ${minutes}m`;
        if (minutes > 0) return `${minutes}m ${secs}s`;
        return `${secs}s`;
    }

    // ------------------------------------------------------- reload button
    function initReloadButton() {
        const btn = $('#reload-singbox-btn');
        if (!btn) return;
        btn.addEventListener('click', async () => {
            const spinner = $('#reload-spinner');
            const icon = $('#reload-icon');
            btn.disabled = true;
            spinner.classList.remove('d-none');
            icon.classList.add('d-none');
            try {
                const res = await api('/api/reload', { method: 'POST' });
                const lines = [];
                if (res.command) lines.push(`$ ${res.command}`);
                if (res.stdout) lines.push(res.stdout.trim());
                if (res.stderr) lines.push(res.stderr.trim());
                if (res.message) lines.push(res.message);
                if (res.ok) {
                    toast(res.message || 'sing-box reloaded', 'success');
                } else {
                    toast(res.message || 'Reload failed', 'danger', 7000);
                }
                showOutputModal(res.ok ? 'sing-box reloaded' : 'Reload failed', lines.join('\n'));
            } catch (err) {
                toast('Reload failed: ' + err.message, 'danger', 7000);
            } finally {
                btn.disabled = false;
                spinner.classList.add('d-none');
                icon.classList.remove('d-none');
            }
        });
    }

    // ------------------------------------------------------------- editor
    function initEditor() {
        const root = $('#editor-root');
        if (!root) return;

        const state = {
            data: null,
            config: 'ruleset',
            scope: 'domain',
            filter: '',
            sort: 'default',
            overlapsOnly: false,
        };
        try {
            const savedSort = window.localStorage.getItem('sb-editor-sort');
            if (savedSort === 'asc' || savedSort === 'desc' || savedSort === 'default') {
                state.sort = savedSort;
            }
        } catch (err) { /* localStorage may be unavailable */ }

        const SCOPE_DESCRIPTIONS = {
            domain: 'Exact domain match.',
            domain_keyword: 'Matches any domain containing this keyword.',
            domain_regex: 'RE2-compatible regular expression.',
            domain_suffix: 'Matches the domain and its subdomains.',
            ip_cidr: 'IP address or CIDR range.',
        };

        function parseHash() {
            const raw = (window.location.hash || '').replace(/^#\/?/, '');
            const parts = raw.split('/').filter(Boolean);
            if (parts[0] === 'exclude' || parts[0] === 'ruleset') {
                state.config = parts[0];
                if (parts[1]) state.scope = decodeURIComponent(parts[1]);
            } else if (parts[0]) {
                state.config = 'ruleset';
                state.scope = decodeURIComponent(parts[0]);
            }
        }

        function writeHash() {
            const hash = state.config === 'exclude'
                ? `#exclude/${state.scope}`
                : `#${state.scope}`;
            if (window.location.hash !== hash) {
                window.history.replaceState(null, '', window.location.pathname + window.location.search + hash);
            }
        }

        function scopeMeta(name) {
            return (state.data.scopes || []).find((item) => item.name === name) || { name, label: name, placeholder: '' };
        }

        function currentFields() {
            return state.data.configs[state.config].fields || {};
        }

        function currentOverlapMap() {
            const overlaps = (state.data && state.data.overlaps) || {};
            return ((overlaps[state.config] || {})[state.scope]) || {};
        }

        function compareValues(a, b) {
            return String(a).localeCompare(String(b), undefined, { numeric: true, sensitivity: 'base' });
        }

        function renderConfigSwitch() {
            $$('#config-switch [data-config]').forEach((btn) => {
                const active = btn.dataset.config === state.config;
                btn.classList.toggle('active', active);
            });
            $('#count-ruleset').textContent = state.data.configs.ruleset.count;
            $('#count-exclude').textContent = state.data.configs.exclude.count;
        }

        function renderTabs() {
            const fields = currentFields();
            const container = $('#scope-tabs');
            container.innerHTML = (state.data.scopes || []).map((scope) => {
                const count = (fields[scope.name] || []).length;
                const active = scope.name === state.scope;
                return `<li class="nav-item" role="presentation">
                    <button class="nav-link ${active ? 'active' : ''}" type="button" role="tab"
                        data-scope="${esc(scope.name)}" aria-selected="${active}">
                        ${esc(scope.label)}
                        <span class="badge text-bg-secondary ms-1">${count}</span>
                    </button>
                </li>`;
            }).join('');
        }

        function renderScopeControls() {
            const meta = scopeMeta(state.scope);
            $('#scope-hint').textContent = meta.hint || SCOPE_DESCRIPTIONS[state.scope] || '';
            $('#add-scope-label').textContent = state.scope;
            const input = $('#add_input');
            input.placeholder = meta.placeholder || '';
            input.classList.toggle('is-invalid', false);

            const overlapCount = Object.keys(currentOverlapMap()).length;
            const wrap = $('#overlap-filter-wrap');
            const checkbox = $('#only-overlaps');
            $('#overlap-count').textContent = overlapCount;
            wrap.classList.toggle('d-none', overlapCount === 0);
            if (overlapCount === 0) state.overlapsOnly = false;
            checkbox.checked = state.overlapsOnly;
            $('#sort-select').value = state.sort;
        }

        function renderList() {
            const allValues = currentFields()[state.scope] || [];
            const overlapMap = currentOverlapMap();
            const query = state.filter.trim().toLowerCase();
            let values = allValues.slice();
            if (query) {
                values = values.filter((value) => String(value).toLowerCase().includes(query));
            }
            if (state.overlapsOnly) {
                values = values.filter((value) => Boolean(overlapMap[value]));
            }
            if (state.sort === 'asc') values.sort(compareValues);
            else if (state.sort === 'desc') values.sort((a, b) => compareValues(b, a));

            const container = $('#rules-list');
            if (!values.length) {
                let emptyText = 'Empty — add a value using the field below.';
                if (query || state.overlapsOnly) emptyText = 'No entries match the filter.';
                container.innerHTML = `<div class="text-center text-body-secondary py-4">${emptyText}</div>`;
                return;
            }
            const otherLabel = state.config === 'ruleset' ? 'Exclude' : 'Ruleset';
            container.innerHTML = values.map((value) => {
                const overlap = overlapMap[value];
                let badge = '';
                if (overlap) {
                    if (overlap.type === 'exact') {
                        badge = `<span class="badge text-bg-warning overlap-badge" title="Same entry exists in ${otherLabel}">in ${otherLabel}</span>`;
                    } else {
                        badge = `<span class="badge text-bg-warning overlap-badge" title="Covered by ${otherLabel} rule (${esc(overlap.by_scope)}: ${esc(overlap.by_value)})">covered by ${otherLabel}: ${esc(overlap.by_value)}</span>`;
                    }
                }
                return `
                <div class="rule-row ${overlap ? 'rule-row-overlap' : ''} d-flex align-items-center gap-2 px-2 py-1 border-bottom">
                    <code class="rule-value flex-grow-1 text-break">${esc(value)}</code>
                    ${badge}
                    <button class="btn btn-sm btn-outline-danger rule-remove" type="button"
                        data-value="${esc(value)}" title="Remove ${esc(value)}" aria-label="Remove ${esc(value)}">
                        <i class="bi bi-trash3"></i>
                    </button>
                </div>`;
            }).join('');
        }

        function renderExcludeBanner() {
            const banner = $('#exclude-banner');
            if (state.config !== 'exclude') {
                banner.classList.add('d-none');
                return;
            }
            banner.classList.remove('d-none');
            const wiring = state.data.exclude_wiring || {};
            const text = $('#exclude-wiring-text');
            const applyBtn = $('#apply-exclude-btn');
            banner.classList.toggle('alert-success', !!wiring.wired);
            banner.classList.toggle('alert-warning', !wiring.wired);
            if (wiring.wired) {
                text.innerHTML = `<i class="bi bi-check-circle-fill me-1"></i>${esc(wiring.message)}`;
                applyBtn.classList.add('d-none');
            } else if (!wiring.configured) {
                text.innerHTML = '<i class="bi bi-info-circle me-1"></i>Set the sing-box config path in Settings to wire this rule-set automatically, or copy the route snippet.';
                applyBtn.classList.add('d-none');
            } else {
                const commentNote = wiring.has_comments
                    ? ' Config contains comments/JSONC: automatic wiring rewrites it as plain JSON without comments (a <code>.bak</code> backup is created).'
                    : ' You can wire it automatically (a <code>.bak</code> backup is created).';
                text.innerHTML = `<i class="bi bi-exclamation-triangle-fill me-1"></i>${esc(wiring.message || 'Not wired yet')}. ` + commentNote;
                applyBtn.classList.remove('d-none');
            }
        }

        function renderUpdated() {
            const updated = state.data.configs[state.config].updated || 'never';
            $('#updated-time').textContent = updated;
        }

        function renderAll() {
            renderConfigSwitch();
            renderTabs();
            renderScopeControls();
            renderList();
            renderExcludeBanner();
            renderUpdated();
        }

        function applyFieldsResponse(res) {
            const config = state.data.configs[state.config];
            config.fields = res.fields;
            config.updated = res.updated;
            config.updated_ts = res.updated_ts;
            config.count = Object.values(res.fields).reduce((sum, list) => sum + list.length, 0);
            if (res.overlaps) state.data.overlaps = res.overlaps;
        }

        async function loadState() {
            state.data = await api('/api/state');
            const scopeNames = (state.data.scopes || []).map((item) => item.name);
            if (!scopeNames.includes(state.scope)) state.scope = scopeNames[0] || 'domain';
            if (!state.data.configs[state.config]) state.config = 'ruleset';
            renderAll();
        }

        // ---------------- autocomplete
        const acInput = $('#add_input');
        const acList = $('#autocomplete-list');
        let acItems = [];
        let acIndex = -1;
        let acTimer = null;

        const SOURCE_LABELS = { config: 'config', live: 'live', common: 'common' };

        function hideAutocomplete() {
            acList.classList.add('d-none');
            acList.innerHTML = '';
            acItems = [];
            acIndex = -1;
            acInput.setAttribute('aria-expanded', 'false');
        }

        function renderAutocomplete() {
            if (!acItems.length) {
                hideAutocomplete();
                return;
            }
            acList.innerHTML = acItems.map((item, index) => `
                <button type="button" class="dropdown-item d-flex justify-content-between align-items-center ${index === acIndex ? 'active' : ''}"
                    data-index="${index}" role="option">
                    <span class="text-truncate font-monospace">${esc(item.value)}</span>
                    <span class="badge text-bg-secondary ms-2">${esc(SOURCE_LABELS[item.source] || item.source)}</span>
                </button>`).join('');
            acList.classList.remove('d-none');
            acInput.setAttribute('aria-expanded', 'true');
        }

        function selectAutocomplete(index) {
            const item = acItems[index];
            if (!item) return;
            acInput.value = item.value;
            hideAutocomplete();
            acInput.focus();
        }

        async function fetchAutocomplete() {
            const query = acInput.value.trim();
            try {
                const res = await api(`/api/autocomplete?scope=${encodeURIComponent(state.scope)}&q=${encodeURIComponent(query)}&config=${encodeURIComponent(state.config)}`);
                if (document.activeElement !== acInput) return;
                acItems = res.suggestions || [];
                acIndex = -1;
                renderAutocomplete();
            } catch (err) {
                hideAutocomplete();
            }
        }

        acInput.addEventListener('input', () => {
            clearTimeout(acTimer);
            acTimer = setTimeout(fetchAutocomplete, 120);
        });
        acInput.addEventListener('focus', () => {
            clearTimeout(acTimer);
            acTimer = setTimeout(fetchAutocomplete, 80);
        });
        acInput.addEventListener('blur', () => {
            setTimeout(hideAutocomplete, 120);
        });
        acInput.addEventListener('keydown', (event) => {
            if (event.key === 'ArrowDown') {
                if (!acItems.length) return;
                event.preventDefault();
                acIndex = (acIndex + 1) % acItems.length;
                renderAutocomplete();
            } else if (event.key === 'ArrowUp') {
                if (!acItems.length) return;
                event.preventDefault();
                acIndex = (acIndex - 1 + acItems.length) % acItems.length;
                renderAutocomplete();
            } else if (event.key === 'Enter' && acIndex >= 0) {
                event.preventDefault();
                selectAutocomplete(acIndex);
            } else if (event.key === 'Escape') {
                hideAutocomplete();
            }
        });
        acList.addEventListener('mousedown', (event) => {
            const item = event.target.closest('[data-index]');
            if (!item) return;
            event.preventDefault();
            selectAutocomplete(Number(item.dataset.index));
        });

        // ---------------- actions
        $('#add-form').addEventListener('submit', async (event) => {
            event.preventDefault();
            const value = acInput.value.trim();
            if (!value) {
                toast('Enter a value first', 'warning', 2500);
                acInput.focus();
                return;
            }
            hideAutocomplete();
            try {
                const res = await api(`/api/rules/${encodeURIComponent(state.config)}/add`, {
                    method: 'POST',
                    body: { scope: state.scope, value },
                });
                applyFieldsResponse(res);
                acInput.value = '';
                state.filter = '';
                $('#filter-input').value = '';
                renderAll();
                const targetLabel = state.config === 'exclude' ? 'Exclude (direct)' : 'Ruleset';
                toast(`Added ${res.value} to ${targetLabel}`, 'success', 2200);
            } catch (err) {
                toast(err.message, err.status === 409 ? 'warning' : 'danger');
                if (err.status === 409) acInput.select();
            }
        });

        $('#rules-list').addEventListener('click', async (event) => {
            const btn = event.target.closest('.rule-remove');
            if (!btn) return;
            const value = btn.dataset.value;
            btn.disabled = true;
            try {
                const res = await api(`/api/rules/${encodeURIComponent(state.config)}/remove`, {
                    method: 'POST',
                    body: { scope: state.scope, value },
                });
                applyFieldsResponse(res);
                renderAll();
                toast(`Removed ${value}`, 'success', 2000);
            } catch (err) {
                btn.disabled = false;
                toast(err.message, 'danger');
            }
        });

        $('#scope-tabs').addEventListener('click', (event) => {
            const btn = event.target.closest('[data-scope]');
            if (!btn) return;
            state.scope = btn.dataset.scope;
            state.filter = '';
            state.overlapsOnly = false;
            $('#filter-input').value = '';
            acInput.value = '';
            hideAutocomplete();
            writeHash();
            renderAll();
        });

        $('#config-switch').addEventListener('click', (event) => {
            const btn = event.target.closest('[data-config]');
            if (!btn) return;
            state.config = btn.dataset.config;
            state.filter = '';
            state.overlapsOnly = false;
            $('#filter-input').value = '';
            acInput.value = '';
            hideAutocomplete();
            writeHash();
            renderAll();
        });

        $('#filter-input').addEventListener('input', (event) => {
            state.filter = event.target.value;
            renderList();
        });

        $('#only-overlaps').addEventListener('change', (event) => {
            state.overlapsOnly = event.target.checked;
            renderList();
        });

        $('#sort-select').addEventListener('change', (event) => {
            state.sort = event.target.value;
            try {
                window.localStorage.setItem('sb-editor-sort', state.sort);
            } catch (err) { /* ignore */ }
            renderList();
        });

        $('#clear-add-btn').addEventListener('click', () => {
            acInput.value = '';
            hideAutocomplete();
            acInput.focus();
        });

        async function saveNow() {
            try {
                const res = await api(`/api/rules/${encodeURIComponent(state.config)}/save`, { method: 'POST' });
                applyFieldsResponse(res);
                renderAll();
                toast('Saved to disk', 'success', 2200);
            } catch (err) {
                toast('Save failed: ' + err.message, 'danger');
            }
        }

        $('#save_button').addEventListener('click', saveNow);

        document.addEventListener('keydown', (event) => {
            if (event.ctrlKey && event.key.toLowerCase() === 's') {
                event.preventDefault();
                saveNow();
            }
        });

        // ---------------- exclude tools
        $('#show-snippet-btn').addEventListener('click', () => {
            const snippet = state.data.exclude_snippet || {};
            $('#snippet-pre').textContent = JSON.stringify(snippet, null, 2);
            bootstrap.Modal.getOrCreateInstance($('#snippet-modal')).show();
        });

        $('#copy-snippet-btn').addEventListener('click', async () => {
            const text = $('#snippet-pre').textContent;
            try {
                await navigator.clipboard.writeText(text);
                toast('Snippet copied to clipboard', 'success', 2000);
            } catch (err) {
                toast('Clipboard is not available; select and copy manually', 'warning');
            }
        });

        $('#apply-exclude-btn').addEventListener('click', async (event) => {
            const wiring = state.data.exclude_wiring || {};
            let confirmText = `Insert rule_set '${wiring.tag}' and a first direct route rule into:\n${wiring.config_path}\n\n`;
            if (wiring.has_comments) {
                confirmText += 'Warning: the config contains comments or trailing commas. It will be rewritten as plain JSON without comments.\n';
            }
            confirmText += 'A backup will be saved next to the config as .bak. Continue?';
            const ok = window.confirm(confirmText);
            if (!ok) return;
            const btn = event.currentTarget;
            btn.disabled = true;
            try {
                const res = await api('/api/exclude/apply', {
                    method: 'POST',
                    body: { allow_comment_loss: !!wiring.has_comments },
                });
                toast(res.changed ? 'sing-box config updated' : 'sing-box config is already wired', 'success');
                if (res.changed) {
                    const lines = [
                        `Updated: ${res.config_path}`,
                        `Backup:  ${res.backup_path}`,
                        '',
                        'Reload sing-box to apply the change.',
                    ];
                    showOutputModal('Exclude rule-set wired', lines.join('\n'));
                }
                await loadState();
            } catch (err) {
                toast(err.message, 'danger', 7000);
            } finally {
                btn.disabled = false;
            }
        });

        // ---------------- boot
        parseHash();
        const legacyParams = new URLSearchParams(window.location.search);
        const legacyError = legacyParams.get('error');
        const legacyLastValue = legacyParams.get('lastvalue');
        if (legacyError) {
            toast(legacyError, legacyParams.get('error_type') === 'success' ? 'success' : 'danger');
        }
        if (legacyLastValue) {
            acInput.value = legacyLastValue;
        }
        if (legacyParams.toString()) {
            window.history.replaceState(null, '', window.location.pathname + window.location.hash);
        }
        writeHash();
        loadState().catch((err) => toast('Failed to load state: ' + err.message, 'danger', 8000));
    }

    // --------------------------------------------------------- connections
    function initConnections() {
        const root = $('#connections-root');
        if (!root) return;

        const state = {
            data: null,
            filter: 'all',
            search: '',
            selected: new Set(),
            edits: new Map(),
            loading: false,
            timer: null,
            suggestionSort: 'recommended',
        };
        const AUTO_REFRESH_MS = 5000;
        const MAX_CONNECTION_ROWS = 400;

        const keyOf = (item) => `${item.scope}:${item.value}`;
        const scopeNames = ['domain', 'domain_keyword', 'domain_regex', 'domain_suffix', 'ip_cidr'];

        function scopeOptions(selected) {
            return scopeNames.map((name) => `<option value="${name}" ${name === selected ? 'selected' : ''}>${name}</option>`).join('');
        }

        function scopeLabel(name) {
            return name;
        }

        function suggestionPrimary(suggestion) {
            if (suggestion.kind === 'suffix_variant') return suggestion.value;
            const sample = suggestion.sample || {};
            return sample.host || suggestion.value;
        }

        function suggestionDestinations(suggestion) {
            const parts = [];
            const sample = suggestion.sample || {};
            if (suggestion.kind === 'suffix_variant') {
                const hosts = suggestion.hosts || [];
                if (hosts.length) {
                    const shownHosts = hosts.slice(0, 3).join(', ');
                    parts.push(`hosts: ${shownHosts}${hosts.length > 3 ? ` +${hosts.length - 3} more` : ''}`);
                }
            }
            const dests = suggestion.destinations || [];
            if (dests.length) parts.push(dests.slice(0, 3).join(', '));
            if (dests.length > 3) parts.push(`+${dests.length - 3} more`);
            if (sample.rule) parts.push(`rule: ${sample.rule}${sample.rule_payload ? ' ' + sample.rule_payload : ''}`);
            return parts.join(' · ');
        }

        function sortedSuggestions() {
            const list = ((state.data && state.data.suggestions) || []).slice();
            const mode = state.suggestionSort || 'recommended';
            if (mode === 'age') {
                list.sort((a, b) => b.age - a.age || b.count - a.count);
            } else if (mode === 'count') {
                list.sort((a, b) => b.count - a.count || b.age - a.age);
            } else if (mode === 'traffic') {
                list.sort((a, b) => ((b.upload + b.download) - (a.upload + a.download)) || b.age - a.age);
            } else if (mode === 'name') {
                list.sort((a, b) => a.value.localeCompare(b.value, undefined, { numeric: true, sensitivity: 'base' }));
            }
            return list;
        }

        function currentSuggestionValues(suggestion) {
            const key = keyOf(suggestion);
            const edit = state.edits.get(key);
            return {
                scope: (edit && edit.scope) || suggestion.scope,
                value: edit && edit.value !== undefined ? edit.value : suggestion.value,
            };
        }

        function updateFooter() {
            const suggestions = (state.data && state.data.suggestions) || [];
            const selectedCount = state.selected.size;
            $('#selected-suggestions-count').textContent = `${selectedCount} selected`;
            $('#add-selected-btn').disabled = selectedCount === 0;
            const allSelected = suggestions.length > 0 && selectedCount === suggestions.length;
            const selectAllBtn = $('#select-all-suggestions');
            selectAllBtn.textContent = allSelected ? 'Clear selection' : 'Select all';
            selectAllBtn.disabled = suggestions.length === 0;
            const master = $('#select-all-checkbox');
            master.checked = allSelected;
            master.indeterminate = selectedCount > 0 && !allSelected;
            master.disabled = suggestions.length === 0;
        }

        function renderSummary() {
            const data = state.data;
            const counts = data.counts || {};
            const totals = data.totals || {};
            const cards = [
                { label: 'Active connections', value: counts.total || 0, icon: 'bi-diagram-3', cls: 'text-info' },
                { label: 'Direct', value: counts.direct || 0, icon: 'bi-shield-check', cls: 'text-success' },
                { label: 'Stalled direct', value: counts.stalled || 0, icon: 'bi-hourglass-split', cls: 'text-warning' },
                { label: 'Suggested exclusions', value: counts.suggestions || 0, icon: 'bi-lightbulb', cls: 'text-warning' },
            ];
            let html = cards.map((card) => `
                <div class="col-6 col-lg-3">
                    <div class="card bg-body-tertiary h-100">
                        <div class="card-body py-2 px-3 d-flex align-items-center gap-3">
                            <i class="bi ${card.icon} fs-4 ${card.cls}"></i>
                            <div>
                                <div class="fs-5 fw-semibold lh-1">${card.value}</div>
                                <div class="small text-body-secondary">${card.label}</div>
                            </div>
                        </div>
                    </div>
                </div>`).join('');
            if (data.connected) {
                html += `<div class="col-12 small text-body-secondary">Total traffic since start: ↑ ${formatBytes(totals.upload)} · ↓ ${formatBytes(totals.download)}</div>`;
            }
            $('#summary-cards').innerHTML = html;

            const stalledCount = counts.stalled || 0;
            const closeStalledBtn = $('#close-stalled-btn');
            if (closeStalledBtn) {
                $('#close-stalled-count').textContent = stalledCount;
                closeStalledBtn.disabled = stalledCount === 0 || !data.connected;
            }

            const badge = $('#nav-suggestion-badge');
            if (badge) {
                const count = counts.suggestions || 0;
                badge.textContent = count;
                badge.classList.toggle('d-none', count === 0);
            }
        }

        function renderHeader() {
            const data = state.data;
            const thresholds = data.thresholds || {};
            const tags = (thresholds.direct_tags || []).join(', ');
            const subtitle = $('#connections-subtitle');
            if (data.connected) {
                subtitle.innerHTML = `Clash API: <code>${esc(data.api_url)}</code> · direct tag: <code>${esc(tags)}</code> · ` +
                    `stalled = open ≥ ${thresholds.min_age}s and ≤ ${formatBytes(thresholds.max_bytes)} transferred`;
            } else {
                subtitle.innerHTML = `Clash API: <code>${esc(data.api_url)}</code> · not connected`;
            }
            const alertBox = $('#clash-error');
            if (!data.connected) {
                alertBox.classList.remove('d-none');
                alertBox.innerHTML = `<div class="d-flex gap-2">
                    <i class="bi bi-exclamation-triangle-fill flex-shrink-0"></i>
                    <div>
                        <div class="fw-semibold">Connections are unavailable</div>
                        <div class="small">${esc(data.error || 'Unknown error')}</div>
                        <div class="small mt-1">Check that <code>experimental.clash_api.external_controller</code> is enabled in sing-box
                        and that the URL/secret in <a href="/settings" class="alert-link">Settings</a> are correct.</div>
                    </div>
                </div>`;
            } else {
                alertBox.classList.add('d-none');
                alertBox.innerHTML = '';
            }
            const desc = $('#suggestions-desc');
            desc.textContent = `Direct connections open ≥ ${thresholds.min_age}s that transferred ≤ ${formatBytes(thresholds.max_bytes)} ` +
                'and are not covered by existing rules. Add them to Exclude to route them directly first.';
        }

        function renderSuggestions() {
            const allSuggestions = (state.data && state.data.suggestions) || [];
            const suggestions = sortedSuggestions();
            $('#suggestions-count').textContent = allSuggestions.length;
            const table = $('#suggestions-table');
            const empty = $('#suggestions-empty');
            const tbody = $('#suggestions-body');
            if (!suggestions.length) {
                table.classList.add('d-none');
                empty.classList.remove('d-none');
                tbody.innerHTML = '';
                updateFooter();
                return;
            }
            table.classList.remove('d-none');
            empty.classList.add('d-none');
            tbody.innerHTML = suggestions.map((suggestion) => {
                const key = keyOf(suggestion);
                const current = currentSuggestionValues(suggestion);
                const checked = state.selected.has(key);
                const isVariant = suggestion.kind === 'suffix_variant';
                const kindBadge = isVariant
                    ? ' <span class="badge text-bg-info align-middle" title="Alternative: one suffix rule covers all subdomains in this group">suffix</span>'
                    : '';
                return `<tr data-key="${esc(key)}">
                    <td class="ps-3">
                        <input class="form-check-input suggestion-check" type="checkbox" ${checked ? 'checked' : ''}
                            aria-label="Select ${esc(current.value)}">
                    </td>
                    <td>
                        <div class="fw-semibold text-break">${esc(suggestionPrimary(suggestion))}${kindBadge}</div>
                        <div class="small text-body-secondary text-break">${esc(suggestionDestinations(suggestion))}</div>
                    </td>
                    <td>
                        <div class="d-flex gap-1 flex-wrap">
                            <select class="form-select form-select-sm suggestion-scope w-auto" aria-label="Scope">
                                ${scopeOptions(current.scope)}
                            </select>
                            <input class="form-control form-control-sm suggestion-value font-monospace" type="text"
                                value="${esc(current.value)}" spellcheck="false" aria-label="Value">
                        </div>
                    </td>
                    <td class="text-nowrap">${suggestion.count} <span class="small text-body-secondary">conn.</span></td>
                    <td class="text-nowrap">${formatAge(suggestion.age)}</td>
                    <td class="text-nowrap small">↑ ${formatBytes(suggestion.upload)}<br>↓ ${formatBytes(suggestion.download)}</td>
                    <td class="text-end pe-3">
                        <button class="btn btn-sm btn-outline-success suggestion-add-one" type="button" title="Add this entry">
                            <i class="bi bi-plus-lg"></i>
                        </button>
                    </td>
                </tr>`;
            }).join('');
            updateFooter();
        }

        function excludeActionHtml(conn) {
            if (!conn.candidate) return '';
            const candidate = conn.candidate;
            const parts = [];
            if (conn.covered_by === 'exclude') {
                parts.push('<span class="badge text-bg-success" title="Already covered by exclude config">excluded</span>');
            } else {
                parts.push(`<button class="btn btn-sm btn-outline-success conn-add" type="button"
                    data-target="exclude" data-scope="${esc(candidate.scope)}" data-value="${esc(candidate.value)}"
                    title="Add ${esc(candidate.value)} to Exclude (direct)">
                    <i class="bi bi-shield-plus"></i><span class="d-none d-xl-inline ms-1">Exclude</span></button>`);
                if (conn.covered_by === 'ruleset') {
                    parts.push('<span class="badge text-bg-info" title="Already covered by ruleset">in ruleset</span>');
                } else {
                    parts.push(`<button class="btn btn-sm btn-outline-primary conn-add" type="button"
                        data-target="ruleset" data-scope="${esc(candidate.scope)}" data-value="${esc(candidate.value)}"
                        title="Add ${esc(candidate.value)} to Ruleset (proxied)">
                        <i class="bi bi-broadcast"></i><span class="d-none d-xl-inline ms-1">Proxy</span></button>`);
                }
            }
            return parts.join(' ') + ' ';
        }

        function renderConnections() {
            const connections = (state.data && state.data.connections) || [];
            const query = state.search.trim().toLowerCase();
            const filtered = connections.filter((conn) => {
                if (state.filter === 'direct' && !conn.is_direct) return false;
                if (state.filter === 'proxied' && conn.is_direct) return false;
                if (state.filter === 'stalled' && !conn.is_stalled) return false;
                if (!query) return true;
                const haystack = [
                    conn.host,
                    conn.destination_ip,
                    conn.destination_port,
                    conn.rule,
                    conn.rule_payload,
                    conn.process_path,
                    (conn.chains || []).join(' '),
                    conn.candidate ? conn.candidate.value : '',
                ].join(' ').toLowerCase();
                return haystack.includes(query);
            });

            const table = $('#connections-table');
            const empty = $('#connections-empty');
            const footer = $('#connections-footer');
            if (!filtered.length) {
                table.classList.add('d-none');
                empty.classList.remove('d-none');
                footer.classList.add('d-none');
                $('#connections-body').innerHTML = '';
                return;
            }
            table.classList.remove('d-none');
            empty.classList.add('d-none');
            const shown = filtered.slice(0, MAX_CONNECTION_ROWS);
            $('#connections-body').innerHTML = shown.map((conn) => {
                const destParts = [];
                if (conn.destination_ip) destParts.push(`${conn.destination_ip}${conn.destination_port ? ':' + conn.destination_port : ''}`);
                if (conn.network) destParts.push(conn.network);
                const badges = [];
                if (conn.is_direct) badges.push('<span class="badge text-bg-success">direct</span>');
                else badges.push('<span class="badge text-bg-primary">proxied</span>');
                if (conn.is_stalled) badges.push('<span class="badge text-bg-warning">stalled</span>');
                if (conn.covered_by === 'exclude') badges.push('<span class="badge text-bg-success">excluded</span>');
                return `<tr>
                    <td class="ps-3">
                        <div class="fw-semibold text-break">${esc(conn.host || '—')}</div>
                        <div class="small text-body-secondary text-break">${esc(destParts.join(' · '))}</div>
                    </td>
                    <td class="text-nowrap">${badges.join(' ')}</td>
                    <td class="small text-break">${esc((conn.chains || []).join(' → ') || '—')}</td>
                    <td class="small text-break">${esc(conn.rule || '—')}${conn.rule_payload ? ` <span class="text-body-secondary">${esc(conn.rule_payload)}</span>` : ''}</td>
                    <td class="small text-nowrap">↑ ${formatBytes(conn.upload)}<br>↓ ${formatBytes(conn.download)}</td>
                    <td class="small text-nowrap">${formatAge(conn.age)}</td>
                    <td class="text-end pe-3 text-nowrap">
                        ${excludeActionHtml(conn)}
                        <button class="btn btn-sm btn-outline-danger conn-close" type="button"
                            data-id="${esc(conn.id)}" title="Close connection">
                            <i class="bi bi-x-circle"></i>
                        </button>
                    </td>
                </tr>`;
            }).join('');
            if (filtered.length > shown.length) {
                footer.classList.remove('d-none');
                footer.textContent = `Showing first ${shown.length} of ${filtered.length} matching connections. Use the filter to narrow the list.`;
            } else {
                footer.classList.add('d-none');
            }
        }

        function render() {
            renderHeader();
            renderSummary();
            // Do not re-render the suggestion table while the user is editing it
            // (auto-refresh would otherwise steal focus / close a dropdown).
            const active = document.activeElement;
            const editingSuggestions = active && active.closest && active.closest('#suggestions-body');
            if (!editingSuggestions) {
                renderSuggestions();
            } else {
                $('#suggestions-count').textContent = ((state.data && state.data.suggestions) || []).length;
                updateFooter();
            }
            renderConnections();
        }

        async function load(silent = false) {
            if (state.loading) return;
            state.loading = true;
            try {
                const data = await api('/api/connections');
                state.data = data;
                const validKeys = new Set((data.suggestions || []).map(keyOf));
                for (const key of Array.from(state.selected)) {
                    if (!validKeys.has(key)) state.selected.delete(key);
                }
                for (const key of Array.from(state.edits.keys())) {
                    if (!validKeys.has(key)) state.edits.delete(key);
                }
                render();
            } catch (err) {
                if (!silent) toast('Failed to load connections: ' + err.message, 'danger', 7000);
            } finally {
                state.loading = false;
            }
        }

        function startAutoRefresh() {
            stopAutoRefresh();
            state.timer = setInterval(() => {
                if (document.hidden) return;
                load(true);
            }, AUTO_REFRESH_MS);
        }

        function stopAutoRefresh() {
            if (state.timer) {
                clearInterval(state.timer);
                state.timer = null;
            }
        }

        async function addItems(items, closeIds) {
            if (!items.length) return;
            const target = $('#suggestion-target').value;
            try {
                const res = await api('/api/suggestions/add', {
                    method: 'POST',
                    body: { items, target, close_ids: closeIds || [] },
                });
                const added = (res.added || []).length;
                const skipped = (res.skipped || []).length;
                let message = added
                    ? `Added ${added} ${added === 1 ? 'entry' : 'entries'} to ${target === 'exclude' ? 'Exclude (direct)' : 'Ruleset'}`
                    : 'Nothing added';
                if (skipped) message += `, ${skipped} already present`;
                toast(message, added ? 'success' : 'info');
                if (res.close_errors && res.close_errors.length) {
                    toast(`${res.close_errors.length} connection(s) could not be closed`, 'warning', 6000);
                }
                if (added && target === 'exclude') {
                    // Remind that sing-box needs to pick up the new exclude entries.
                    toast('Reload sing-box to apply the new exclude rules.', 'info', 5000);
                }
                state.selected.clear();
                state.edits.clear();
                await load();
            } catch (err) {
                toast(err.message, 'danger', 7000);
            }
        }

        // ---------------- suggestion table events
        $('#suggestions-body').addEventListener('change', (event) => {
            const row = event.target.closest('tr[data-key]');
            if (!row) return;
            const key = row.dataset.key;
            if (event.target.classList.contains('suggestion-check')) {
                if (event.target.checked) state.selected.add(key);
                else state.selected.delete(key);
                updateFooter();
            } else if (event.target.classList.contains('suggestion-scope')) {
                const valueInput = $('.suggestion-value', row);
                const previous = state.edits.get(key) || {};
                state.edits.set(key, { scope: event.target.value, value: valueInput ? valueInput.value : previous.value });
            }
        });

        $('#suggestions-body').addEventListener('input', (event) => {
            if (!event.target.classList.contains('suggestion-value')) return;
            const row = event.target.closest('tr[data-key]');
            if (!row) return;
            const key = row.dataset.key;
            const scopeSelect = $('.suggestion-scope', row);
            const previous = state.edits.get(key) || {};
            state.edits.set(key, {
                scope: scopeSelect ? scopeSelect.value : previous.scope,
                value: event.target.value,
            });
        });

        $('#suggestions-body').addEventListener('click', async (event) => {
            const btn = event.target.closest('.suggestion-add-one');
            if (!btn) return;
            const row = btn.closest('tr[data-key]');
            const key = row.dataset.key;
            const suggestion = (state.data.suggestions || []).find((item) => keyOf(item) === key);
            if (!suggestion) return;
            const current = currentSuggestionValues(suggestion);
            const closeIds = $('#close-after-add').checked ? (suggestion.connection_ids || []) : [];
            btn.disabled = true;
            await addItems([current], closeIds);
        });

        $('#select-all-suggestions').addEventListener('click', () => {
            const suggestions = (state.data && state.data.suggestions) || [];
            if (state.selected.size === suggestions.length) {
                state.selected.clear();
            } else {
                suggestions.forEach((suggestion) => state.selected.add(keyOf(suggestion)));
            }
            renderSuggestions();
        });

        $('#select-all-checkbox').addEventListener('change', (event) => {
            const suggestions = (state.data && state.data.suggestions) || [];
            state.selected.clear();
            if (event.target.checked) {
                suggestions.forEach((suggestion) => state.selected.add(keyOf(suggestion)));
            }
            renderSuggestions();
        });

        $('#add-selected-btn').addEventListener('click', async (event) => {
            const suggestions = (state.data && state.data.suggestions) || [];
            const selected = suggestions.filter((suggestion) => state.selected.has(keyOf(suggestion)));
            if (!selected.length) return;
            const items = selected.map((suggestion) => currentSuggestionValues(suggestion));
            let closeIds = [];
            if ($('#close-after-add').checked) {
                closeIds = selected.flatMap((suggestion) => suggestion.connection_ids || []);
            }
            const btn = event.currentTarget;
            btn.disabled = true;
            await addItems(items, closeIds);
            updateFooter();
        });

        // ---------------- connections table events
        $('#conn-filters').addEventListener('click', (event) => {
            const btn = event.target.closest('[data-filter]');
            if (!btn) return;
            state.filter = btn.dataset.filter;
            $$('#conn-filters [data-filter]').forEach((item) => {
                item.classList.toggle('active', item === btn);
            });
            renderConnections();
        });

        $('#conn-search').addEventListener('input', (event) => {
            state.search = event.target.value;
            renderConnections();
        });

        $('#connections-body').addEventListener('click', async (event) => {
            const addBtn = event.target.closest('.conn-add');
            if (addBtn) {
                const target = addBtn.dataset.target === 'ruleset' ? 'ruleset' : 'exclude';
                const targetLabel = target === 'exclude' ? 'Exclude (direct)' : 'Ruleset (proxied)';
                const scope = addBtn.dataset.scope;
                const value = addBtn.dataset.value;
                addBtn.disabled = true;
                try {
                    const res = await api(`/api/rules/${target}/add`, {
                        method: 'POST',
                        body: { scope, value },
                    });
                    toast(`Added ${res.value} to ${targetLabel}`, 'success', 3000);
                    toast('Reload sing-box to apply the change.', 'info', 4000);
                    await load();
                } catch (err) {
                    if (err.status === 409) {
                        toast(`${value} is already in ${targetLabel}`, 'warning', 3000);
                        await load();
                    } else {
                        toast(err.message, 'danger', 6000);
                        addBtn.disabled = false;
                    }
                }
                return;
            }
            const closeBtn = event.target.closest('.conn-close');
            if (closeBtn) {
                const id = closeBtn.dataset.id;
                closeBtn.disabled = true;
                try {
                    await api(`/api/connections/${encodeURIComponent(id)}/close`, { method: 'POST' });
                    toast('Connection closed', 'success', 2000);
                    await load();
                } catch (err) {
                    toast('Failed to close connection: ' + err.message, 'danger', 6000);
                    closeBtn.disabled = false;
                }
            }
        });

        // ---------------- controls
        $('#suggestion-sort').addEventListener('change', (event) => {
            state.suggestionSort = event.target.value;
            renderSuggestions();
        });
        $('#close-stalled-btn').addEventListener('click', async (event) => {
            const stalled = (state.data && state.data.counts && state.data.counts.stalled) || 0;
            if (!stalled) return;
            const ok = window.confirm(`Close ${stalled} stalled direct connection(s)?`);
            if (!ok) return;
            const btn = event.currentTarget;
            btn.disabled = true;
            try {
                const res = await api('/api/connections/close-stalled', { method: 'POST' });
                toast(res.message || `Closed ${(res.closed || []).length} stalled connection(s)`, res.errors && res.errors.length ? 'warning' : 'success');
                if (res.errors && res.errors.length) {
                    toast(`${res.errors.length} connection(s) could not be closed`, 'warning', 6000);
                }
                await load();
            } catch (err) {
                toast('Failed to close stalled connections: ' + err.message, 'danger', 7000);
                btn.disabled = false;
            }
        });
        $('#refresh-connections-btn').addEventListener('click', () => load());
        $('#auto-refresh').addEventListener('change', (event) => {
            if (event.target.checked) startAutoRefresh();
            else stopAutoRefresh();
        });
        document.addEventListener('visibilitychange', () => {
            if (!document.hidden && $('#auto-refresh').checked) load(true);
        });

        load();
        if ($('#auto-refresh').checked) startAutoRefresh();
    }

    // ----------------------------------------------------------- settings
    function initSettings() {
        const form = $('#settings-form');
        if (!form) return;

        const fields = [
            'clash_api_url',
            'clash_api_secret',
            'stalled_min_age',
            'stalled_max_bytes',
            'direct_outbound_tag',
            'singbox_config_path',
            'exclude_rule_set_tag',
            'reload_command',
        ];

        function fill(settings) {
            fields.forEach((name) => {
                const input = form.elements[name];
                if (!input) return;
                const value = settings[name];
                input.value = value === null || value === undefined ? '' : value;
            });
        }

        async function load() {
            try {
                const res = await api('/api/settings');
                fill(res.settings || {});
            } catch (err) {
                toast('Failed to load settings: ' + err.message, 'danger', 7000);
            }
        }

        form.addEventListener('submit', async (event) => {
            event.preventDefault();
            const body = {};
            fields.forEach((name) => {
                const input = form.elements[name];
                if (input) body[name] = input.value;
            });
            const btn = $('#settings-save-btn');
            btn.disabled = true;
            try {
                const res = await api('/api/settings', { method: 'POST', body });
                fill(res.settings || {});
                toast('Settings saved', 'success', 2500);
            } catch (err) {
                toast(err.message, 'danger', 7000);
            } finally {
                btn.disabled = false;
            }
        });

        load();
    }

    // --------------------------------------------------------------- boot
    document.addEventListener('DOMContentLoaded', () => {
        initReloadButton();
        initEditor();
        initConnections();
        initSettings();
    });
})();
