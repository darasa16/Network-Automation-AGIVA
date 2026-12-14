(function () {
    if (document.getElementById('aiFloatingBtn') || document.getElementById('aiChatWidget')) {
        return;
    }

    const HISTORY_KEY = 'agiva_ai_chat_history_v1';
    const MODEL_KEY = 'agiva_ai_selected_model_v1';
    const FE_TELEMETRY_KEY = 'agiva_ai_fe_telemetry_v1';
    const MAX_FE_EVENTS = 12;
    const SLOW_API_THRESHOLD_MS = 1500;

    function loadFrontendStore() {
        try {
            const raw = sessionStorage.getItem(FE_TELEMETRY_KEY);
            if (raw) {
                const parsed = JSON.parse(raw);
                if (parsed && typeof parsed === 'object') {
                    return {
                        runtime_errors: Array.isArray(parsed.runtime_errors) ? parsed.runtime_errors.slice(-MAX_FE_EVENTS) : [],
                        failed_api_calls: Array.isArray(parsed.failed_api_calls) ? parsed.failed_api_calls.slice(-MAX_FE_EVENTS) : [],
                        slow_api_calls: Array.isArray(parsed.slow_api_calls) ? parsed.slow_api_calls.slice(-MAX_FE_EVENTS) : []
                    };
                }
            }
        } catch (err) {}
        return { runtime_errors: [], failed_api_calls: [], slow_api_calls: [] };
    }

    const feStore = loadFrontendStore();
    let feSyncTimer = null;

    function saveFrontendStore() {
        try {
            sessionStorage.setItem(FE_TELEMETRY_KEY, JSON.stringify(feStore));
        } catch (err) {}
    }

    function buildFrontendTelemetrySnapshot() {
        const missingCanvases = [];
        ['cpuMemChart', 'trafficChart'].forEach((id) => {
            if (document.querySelector('.charts-row') && !document.getElementById(id)) {
                missingCanvases.push(id);
            }
        });
        let loadTimeMs = null;
        try {
            const nav = performance.getEntriesByType && performance.getEntriesByType('navigation')[0];
            if (nav && nav.loadEventEnd > 0) {
                loadTimeMs = Math.round(nav.loadEventEnd - nav.startTime);
            }
        } catch (err) {}
        const chartNeeded = Boolean(document.querySelector('canvas'));
        return {
            path: window.location.pathname || '/',
            title: document.title || '',
            chartjs_loaded: chartNeeded ? (typeof window.Chart !== 'undefined') : true,
            missing_canvases: missingCanvases,
            load_time_ms: loadTimeMs,
            runtime_errors: feStore.runtime_errors.slice(-MAX_FE_EVENTS),
            failed_api_calls: feStore.failed_api_calls.slice(-MAX_FE_EVENTS),
            slow_api_calls: feStore.slow_api_calls.slice(-MAX_FE_EVENTS)
        };
    }

    function scheduleFrontendTelemetrySync(origFetch) {
        if (feSyncTimer) return;
        feSyncTimer = setTimeout(() => {
            feSyncTimer = null;
            try {
                origFetch('/api/ai/client-telemetry', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(buildFrontendTelemetrySnapshot())
                }).catch(() => {});
            } catch (err) {}
        }, 1200);
    }

    (function installFrontendTelemetryHooks() {
        const origFetch = window.fetch ? window.fetch.bind(window) : null;
        const nowStr = () => new Date().toISOString().slice(0, 19).replace('T', ' ');

        window.addEventListener('error', (event) => {
            const target = event && event.target;
            let msg = (event && event.message) ? String(event.message) : '';
            let src = (event && event.filename) ? String(event.filename) : '';
            if (!msg && target && target.tagName) {
                src = target.src || target.href || '';
                msg = `Failed to load <${String(target.tagName).toLowerCase()}> resource`;
            }
            if (!msg) return;
            feStore.runtime_errors.push({
                kind: 'js_error',
                path: window.location.pathname || '/',
                message: msg.slice(0, 240),
                source: src.slice(0, 160),
                lineno: (event && typeof event.lineno === 'number') ? event.lineno : null,
                timestamp: nowStr()
            });
            feStore.runtime_errors = feStore.runtime_errors.slice(-MAX_FE_EVENTS);
            saveFrontendStore();
            if (origFetch) scheduleFrontendTelemetrySync(origFetch);
        }, true);

        window.addEventListener('unhandledrejection', (event) => {
            const reason = event && event.reason;
            const msg = (reason && reason.message) ? String(reason.message) : String(reason || 'Unhandled Promise rejection');
            feStore.runtime_errors.push({
                kind: 'js_error',
                path: window.location.pathname || '/',
                message: msg.slice(0, 240),
                source: 'unhandledrejection',
                lineno: null,
                timestamp: nowStr()
            });
            feStore.runtime_errors = feStore.runtime_errors.slice(-MAX_FE_EVENTS);
            saveFrontendStore();
            if (origFetch) scheduleFrontendTelemetrySync(origFetch);
        });

        if (origFetch && !window.__agivaFetchWrapped) {
            window.__agivaFetchWrapped = true;
            window.fetch = async function (resource, init) {
                const urlStr = typeof resource === 'string'
                    ? resource
                    : (resource && resource.url ? String(resource.url) : '');
                if (urlStr.includes('/api/ai/client-telemetry')) {
                    return origFetch(resource, init);
                }
                const t0 = (window.performance && performance.now) ? performance.now() : Date.now();
                try {
                    const response = await origFetch(resource, init);
                    const dur = Math.round(((window.performance && performance.now) ? performance.now() : Date.now()) - t0);
                    if (!urlStr.includes('/api/ai/')) {
                        if (response && response.status >= 400) {
                            feStore.failed_api_calls.push({
                                kind: 'api_error',
                                path: window.location.pathname || '/',
                                endpoint: urlStr.slice(0, 160),
                                status: response.status,
                                message: response.statusText || `HTTP ${response.status}`,
                                duration_ms: dur,
                                timestamp: nowStr()
                            });
                            feStore.failed_api_calls = feStore.failed_api_calls.slice(-MAX_FE_EVENTS);
                            saveFrontendStore();
                            scheduleFrontendTelemetrySync(origFetch);
                        } else if (dur >= SLOW_API_THRESHOLD_MS) {
                            feStore.slow_api_calls.push({
                                kind: 'api_slow',
                                path: window.location.pathname || '/',
                                endpoint: urlStr.slice(0, 160),
                                status: response ? response.status : 200,
                                message: `Slow API response (${dur} ms)`,
                                duration_ms: dur,
                                timestamp: nowStr()
                            });
                            feStore.slow_api_calls = feStore.slow_api_calls.slice(-MAX_FE_EVENTS);
                            saveFrontendStore();
                            scheduleFrontendTelemetrySync(origFetch);
                        }
                    }
                    return response;
                } catch (err) {
                    const dur = Math.round(((window.performance && performance.now) ? performance.now() : Date.now()) - t0);
                    if (!urlStr.includes('/api/ai/')) {
                        feStore.failed_api_calls.push({
                            kind: 'api_error',
                            path: window.location.pathname || '/',
                            endpoint: urlStr.slice(0, 160),
                            status: null,
                            message: (err && err.message ? String(err.message) : 'Network error').slice(0, 200),
                            duration_ms: dur,
                            timestamp: nowStr()
                        });
                        feStore.failed_api_calls = feStore.failed_api_calls.slice(-MAX_FE_EVENTS);
                        saveFrontendStore();
                        scheduleFrontendTelemetrySync(origFetch);
                    }
                    throw err;
                }
            };
        }
    })();

    const chatIconSvg = `
        <svg viewBox="0 0 24 24" width="25" height="25" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"></path>
            <path d="M9.5 9.5h.01"></path>
            <path d="M14.5 9.5h.01"></path>
            <path d="M9.5 13a3.5 3.5 0 0 0 5 0"></path>
        </svg>
    `;

    const closeIconSvg = `
        <svg viewBox="0 0 24 24" width="23" height="23" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round">
            <line x1="18" y1="6" x2="6" y2="18"></line>
            <line x1="6" y1="6" x2="18" y2="18"></line>
        </svg>
    `;

    const fab = document.createElement('button');
    fab.type = 'button';
    fab.id = 'aiFloatingBtn';
    fab.className = 'ai-fab';
    fab.title = 'Tanya Network Operations Virtual Assistant (DeepSeek)';
    fab.setAttribute('aria-label', 'Buka Network Operations Virtual Assistant Chat');
    fab.innerHTML = `<span class="ai-fab-icon ai-fab-icon-chat">${chatIconSvg}</span><span class="ai-fab-icon ai-fab-icon-close" style="display:none;">${closeIconSvg}</span>`;

    const widget = document.createElement('aside');
    widget.id = 'aiChatWidget';
    widget.className = 'ai-chat-widget';
    widget.setAttribute('aria-label', 'Network Operations Virtual Assistant Chat');
    widget.innerHTML = `
        <div class="ai-drawer-header">
            <div>
                <div class="ai-drawer-title">Network Operations Virtual Assistant</div>
                <div class="ai-drawer-status">
                    <span id="aiStatusDot" class="ai-dot"></span>
                    <span id="aiStatusLabel">Memeriksa status DeepSeek...</span>
                </div>
            </div>
            <div class="ai-drawer-actions">
                <select id="aiModelSelect" class="ai-model-select" title="Pilih Model DeepSeek" aria-label="Pilih Model DeepSeek">
                    <option value="deepseek-flash">Flash (Basic)</option>
                    <option value="deepseek-v4-pro">V4 Pro</option>
                </select>
                <button type="button" id="clearAiChatBtn" class="ai-icon-btn" title="Reset Percakapan">Reset</button>
            </div>
        </div>

        <div id="aiMessages" class="ai-messages"></div>

        <form id="aiPromptForm" class="ai-input-bar">
            <textarea id="aiPromptInput" rows="2" placeholder="Ask anything"></textarea>
            <div class="ai-input-actions">
                <div id="aiFuncDropdown" class="ai-func-dropdown">
                    <button type="button" id="aiFuncToggleBtn" class="ai-func-btn" title="Fungsi AI" aria-label="Fungsi AI" aria-haspopup="true" aria-expanded="false">
                        <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                            <polyline points="6 9 12 15 18 9"></polyline>
                        </svg>
                    </button>
                    <div id="aiFuncMenu" class="ai-func-menu" role="menu" hidden>
                        <button type="button" class="ai-func-item" role="menuitem" data-prompt="Jalankan Otomatisasi Pemantauan: periksa status 3 perangkat inti, link WAN Biznet, 6 AP nirkabel, jadwal backup harian 02:00 WIB, dan retensi log 30 hari.">Otomatisasi Pemantauan</button>
                        <button type="button" class="ai-func-item" role="menuitem" data-prompt="Jalankan Pengambilan Data Telemetri: periksa metrik SNMP v2c, ICMP Ping, WAN Biznet, klien AP &amp; aplikasi L7 Palo Alto XML API, serta snapshot backup.">Pengambilan Data Telemetri</button>
                        <button type="button" class="ai-func-item" role="menuitem" data-prompt="Jalankan Deteksi Anomali: evaluasi Rule Engine (5 threshold: HOST_DOWN, CPU, Memory, Latency, Packet Loss), alert aktif, dan state machine cooldown 10 menit.">Deteksi Anomali</button>
                        <button type="button" class="ai-func-item" role="menuitem" data-prompt="Lakukan analisis prediksi kondisi jaringan ke depan berdasarkan tren data perangkat &amp; pola harian, lalu berikan hasil prediksinya beserta solusi dan tindakan yang bisa kita lakukan secara singkat, jelas, dan mudah dipahami.">Analisis Prediktif</button>
                        <button type="button" class="ai-func-item" role="menuitem" data-prompt="Jalankan Optimasi Performa &amp; Keamanan Adaptif (read-only): analisa issue performa dan keamanan jaringan saat ini berdasarkan telemetri nyata, jelaskan penyebabnya, prediksi risikonya, dan berikan saran optimasi adaptif.">Optimasi Performa &amp; Keamanan Adaptif</button>
                        <button type="button" class="ai-func-item" role="menuitem" data-prompt="Jalankan Self-Diagnosis Sistem AGIVA (Backend &amp; Frontend): periksa kesehatan collector, bot Telegram, log error aplikasi, status API/database, serta error/performa frontend browser, lalu jelaskan penyebabnya dan saran perbaikan yang adaptif.">Self-Diagnosis AGIVA (Backend &amp; Frontend)</button>
                    </div>
                </div>
                <button type="submit" id="aiSendBtn" class="ai-send-btn">Kirim</button>
            </div>
        </form>
    `;

    document.body.appendChild(widget);
    document.body.appendChild(fab);

    const clearBtn = document.getElementById('clearAiChatBtn');
    const modelSelect = document.getElementById('aiModelSelect');
    const messagesEl = document.getElementById('aiMessages');
    const form = document.getElementById('aiPromptForm');
    const input = document.getElementById('aiPromptInput');
    const sendBtn = document.getElementById('aiSendBtn');
    const funcDropdown = document.getElementById('aiFuncDropdown');
    const funcToggleBtn = document.getElementById('aiFuncToggleBtn');
    const funcMenu = document.getElementById('aiFuncMenu');
    const statusDot = document.getElementById('aiStatusDot');
    const statusLabel = document.getElementById('aiStatusLabel');

    let conversationHistory = [];
    let isSubmitting = false;
    let activeAbortController = null;

    function loadSavedModel() {
        try {
            return localStorage.getItem(MODEL_KEY) || sessionStorage.getItem(MODEL_KEY) || 'deepseek-flash';
        } catch (err) {
            return 'deepseek-flash';
        }
    }

    function saveSelectedModel(modelId) {
        try {
            localStorage.setItem(MODEL_KEY, modelId);
        } catch (err) {}
        try {
            sessionStorage.setItem(MODEL_KEY, modelId);
        } catch (err) {}
    }

    function getSelectedModel() {
        return (modelSelect && modelSelect.value) ? modelSelect.value : loadSavedModel();
    }

    function formatCompactModelLabel(item) {
        if (!item || typeof item !== 'object') return 'Flash (Basic)';
        if (item.id === 'deepseek-flash') return 'Flash (Basic)';
        if (item.id === 'deepseek-v4-pro') return 'V4 Pro';
        return item.label || item.name || item.id || 'DeepSeek';
    }

    function populateModelSelect(models, defaultModel) {
        if (!modelSelect || !Array.isArray(models) || !models.length) return;
        const preferred = loadSavedModel() || defaultModel || 'deepseek-flash';
        modelSelect.innerHTML = '';
        let matched = false;
        models.forEach((m) => {
            if (!m || !m.id) return;
            const opt = document.createElement('option');
            opt.value = m.id;
            opt.textContent = formatCompactModelLabel(m);
            if (m.label && m.name) {
                opt.title = `${m.label} (${m.name})`;
            }
            if (m.id === preferred) {
                opt.selected = true;
                matched = true;
            }
            modelSelect.appendChild(opt);
        });
        if (!matched) {
            const fallbackId = defaultModel || models[0].id;
            if (fallbackId) {
                modelSelect.value = fallbackId;
            }
        }
    }

    if (modelSelect) {
        const initialModel = loadSavedModel();
        if (Array.from(modelSelect.options).some((o) => o.value === initialModel)) {
            modelSelect.value = initialModel;
        }
        modelSelect.addEventListener('change', () => {
            saveSelectedModel(modelSelect.value);
        });
    }

    function escapeHtml(str) {
        return String(str || '')
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#039;');
    }

    function formatInlineMarkdown(rawText) {
        const codeTokens = [];
        let working = String(rawText || '').replace(/`([^`\n]+)`/g, (_, codeText) => {
            const idx = codeTokens.length;
            codeTokens.push(`<code>${escapeHtml(codeText)}</code>`);
            return `\u0000CODE${idx}\u0000`;
        });
        working = escapeHtml(working);
        working = working.replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>');
        working = working.replace(/(^|[\s(])\*([^*\n]+?)\*(?=[\s).,!?:;]|$)/g, '$1<em>$2</em>');
        working = working.replace(/\u0000CODE(\d+)\u0000/g, (_, idx) => codeTokens[Number(idx)] || '');
        return working;
    }

    function splitTableCells(line) {
        let trimmed = String(line || '').trim();
        if (trimmed.startsWith('|')) trimmed = trimmed.slice(1);
        if (trimmed.endsWith('|') && !trimmed.endsWith('\\|')) trimmed = trimmed.slice(0, -1);

        const cells = [];
        let current = '';
        let inCode = false;
        for (let i = 0; i < trimmed.length; i += 1) {
            const ch = trimmed[i];
            if (ch === '`') {
                inCode = !inCode;
                current += ch;
            } else if (ch === '\\' && trimmed[i + 1] === '|') {
                current += '|';
                i += 1;
            } else if (ch === '|' && !inCode) {
                cells.push(current.trim());
                current = '';
            } else {
                current += ch;
            }
        }
        cells.push(current.trim());
        return cells;
    }

    function isTableSeparatorLine(line) {
        const trimmed = String(line || '').trim();
        if (!trimmed.includes('-')) return false;
        if (trimmed.includes('|')) {
            return /^\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)+\|?$/.test(trimmed)
                || /^\|?\s*:?-{2,}:?\s*\|$/.test(trimmed)
                || /^\|\s*:?-{2,}:?\s*\|?$/.test(trimmed);
        }
        return false;
    }

    function parseTableAlignments(sepLine, colCount) {
        const parts = splitTableCells(sepLine);
        const aligns = [];
        for (let i = 0; i < colCount; i += 1) {
            const cell = (parts[i] || '').trim();
            if (cell.startsWith(':') && cell.endsWith(':')) {
                aligns.push('center');
            } else if (cell.endsWith(':')) {
                aligns.push('right');
            } else {
                aligns.push('left');
            }
        }
        return aligns;
    }

    function renderMarkdownLite(rawText) {
        const lines = String(rawText || '').replace(/\r\n/g, '\n').split('\n');
        const out = [];
        let i = 0;

        while (i < lines.length) {
            const line = lines[i];
            const trimmed = line.trim();

            if (!trimmed) {
                i += 1;
                continue;
            }

            if (trimmed.startsWith('```')) {
                const lang = trimmed.slice(3).trim();
                const codeLines = [];
                i += 1;
                while (i < lines.length && !lines[i].trim().startsWith('```')) {
                    codeLines.push(lines[i]);
                    i += 1;
                }
                if (i < lines.length && lines[i].trim().startsWith('```')) {
                    i += 1;
                }
                const langAttr = lang ? ` data-lang="${escapeHtml(lang)}"` : '';
                out.push(`<pre class="ai-md-pre"${langAttr}><code>${escapeHtml(codeLines.join('\n'))}</code></pre>`);
                continue;
            }

            if (
                i + 1 < lines.length
                && line.includes('|')
                && isTableSeparatorLine(lines[i + 1])
            ) {
                const headers = splitTableCells(line);
                const aligns = parseTableAlignments(lines[i + 1], headers.length);
                i += 2;
                const bodyRows = [];
                while (i < lines.length) {
                    const rowLine = lines[i];
                    const rowTrim = rowLine.trim();
                    if (!rowTrim || !rowLine.includes('|') || rowTrim.startsWith('```')) {
                        break;
                    }
                    if (/^#{1,4}\s+/.test(rowTrim)) {
                        break;
                    }
                    bodyRows.push(splitTableCells(rowLine));
                    i += 1;
                }
                const theadHtml = headers
                    .map((h, idx) => `<th style="text-align:${aligns[idx] || 'left'}">${formatInlineMarkdown(h)}</th>`)
                    .join('');
                const tbodyHtml = bodyRows
                    .map((cells) => {
                        const tds = headers
                            .map((_, idx) => `<td style="text-align:${aligns[idx] || 'left'}">${formatInlineMarkdown(cells[idx] || '')}</td>`)
                            .join('');
                        return `<tr>${tds}</tr>`;
                    })
                    .join('');
                out.push(
                    `<div class="ai-table-wrap"><table class="ai-md-table"><thead><tr>${theadHtml}</tr></thead>`
                    + `${tbodyHtml ? `<tbody>${tbodyHtml}</tbody>` : ''}</table></div>`
                );
                continue;
            }

            if (/^(-{3,}|\*{3,})$/.test(trimmed)) {
                out.push('<hr class="ai-md-hr">');
                i += 1;
                continue;
            }

            const hMatch = trimmed.match(/^(#{1,4})\s+(.+)$/);
            if (hMatch) {
                const level = hMatch[1].length;
                const cls = level <= 2 ? 'ai-md-h2' : (level === 3 ? 'ai-md-h3' : 'ai-md-h4');
                out.push(`<div class="${cls}">${formatInlineMarkdown(hMatch[2])}</div>`);
                i += 1;
                continue;
            }

            if (trimmed.startsWith('>')) {
                const quoteLines = [];
                while (i < lines.length && lines[i].trim().startsWith('>')) {
                    quoteLines.push(formatInlineMarkdown(lines[i].trim().replace(/^>\s?/, '')));
                    i += 1;
                }
                out.push(`<blockquote class="ai-md-quote">${quoteLines.join('<br>')}</blockquote>`);
                continue;
            }

            const ulMatch = line.match(/^(\s*)[-*•]\s+(.+)$/);
            if (ulMatch) {
                const items = [];
                while (i < lines.length) {
                    const m = lines[i].match(/^(\s*)[-*•]\s+(.+)$/);
                    if (!m) break;
                    const subCls = m[1].length >= 2 ? ' class="ai-md-subli"' : '';
                    items.push(`<li${subCls}>${formatInlineMarkdown(m[2])}</li>`);
                    i += 1;
                }
                out.push(`<ul class="ai-md-list">${items.join('')}</ul>`);
                continue;
            }

            const olMatch = line.match(/^(\s*)\d+[.)]\s+(.+)$/);
            if (olMatch) {
                const items = [];
                while (i < lines.length) {
                    const m = lines[i].match(/^(\s*)\d+[.)]\s+(.+)$/);
                    if (!m) break;
                    const subCls = m[1].length >= 2 ? ' class="ai-md-subli"' : '';
                    items.push(`<li${subCls}>${formatInlineMarkdown(m[2])}</li>`);
                    i += 1;
                }
                out.push(`<ol class="ai-md-list">${items.join('')}</ol>`);
                continue;
            }

            const paraLines = [];
            while (i < lines.length) {
                const cur = lines[i];
                const curTrim = cur.trim();
                if (
                    !curTrim
                    || curTrim.startsWith('```')
                    || /^#{1,4}\s+/.test(curTrim)
                    || /^(-{3,}|\*{3,})$/.test(curTrim)
                    || curTrim.startsWith('>')
                    || /^(\s*)[-*•]\s+/.test(cur)
                    || /^(\s*)\d+[.)]\s+/.test(cur)
                    || (i + 1 < lines.length && cur.includes('|') && isTableSeparatorLine(lines[i + 1]))
                ) {
                    break;
                }
                paraLines.push(formatInlineMarkdown(cur));
                i += 1;
            }
            if (paraLines.length) {
                out.push(`<p class="ai-md-p">${paraLines.join('<br>')}</p>`);
            } else {
                out.push(`<p class="ai-md-p">${formatInlineMarkdown(line)}</p>`);
                i += 1;
            }
        }

        return out.join('');
    }

    function scrollToBottom(force) {
        if (force) {
            messagesEl.scrollTop = messagesEl.scrollHeight;
            return;
        }
        const distanceFromBottom = messagesEl.scrollHeight - messagesEl.scrollTop - messagesEl.clientHeight;
        if (distanceFromBottom < 90) {
            messagesEl.scrollTop = messagesEl.scrollHeight;
        }
    }

    function appendMessage(role, text, metaText) {
        const bubble = document.createElement('div');
        bubble.className = `ai-msg ai-msg-${role}`;

        const contentHtml = role === 'assistant'
            ? renderMarkdownLite(text)
            : escapeHtml(text).replace(/\n/g, '<br>');

        const metaHtml = metaText
            ? `<div class="ai-msg-meta">${escapeHtml(metaText)}</div>`
            : '';

        bubble.innerHTML = `
            <div class="ai-msg-body">${contentHtml}</div>
            ${metaHtml}
        `;
        messagesEl.appendChild(bubble);
        scrollToBottom(true);
        return bubble;
    }

    function createStreamingAssistantBubble() {
        const bubble = document.createElement('div');
        bubble.className = 'ai-msg ai-msg-assistant ai-msg-streaming';
        bubble.innerHTML = '<div class="ai-msg-body"><div class="ai-typing-dots" aria-label="Memproses"><span></span><span></span><span></span></div></div>';
        messagesEl.appendChild(bubble);
        scrollToBottom(true);
        return {
            bubble,
            bodyEl: bubble.querySelector('.ai-msg-body')
        };
    }

    function buildMetaText(data, suffixNote) {
        const info = data || {};
        const stats = info.stats || {};
        const filesRead = (info.project_files && Array.isArray(info.project_files.read_files))
            ? info.project_files.read_files
            : [];
        const filesSuffix = filesRead.length > 0 ? ` • Files: ${filesRead.join(', ')}` : '';
        const noteSuffix = suffixNote ? ` • ${suffixNote}` : '';
        return `Model: ${info.model || getSelectedModel() || 'deepseek-flash'} • Snapshot: ${stats.timestamp || '-'} • Devices: ${stats.total_devices || 0} • Alerts: ${stats.active_alerts || 0}${filesSuffix}${noteSuffix}`;
    }

    function finalizeAssistantBubble(bubble, bodyEl, text, metaText) {
        if (!bubble || !bodyEl) return;
        bubble.classList.remove('ai-msg-streaming');
        bodyEl.innerHTML = renderMarkdownLite(text);
        let metaEl = bubble.querySelector('.ai-msg-meta');
        if (metaText) {
            if (!metaEl) {
                metaEl = document.createElement('div');
                metaEl.className = 'ai-msg-meta';
                bubble.appendChild(metaEl);
            }
            metaEl.textContent = metaText;
        }
        scrollToBottom(false);
    }

    function parseSseFrames(chunkText, state, flush) {
        state.buffer += chunkText.replace(/\r\n/g, '\n');
        const rawFrames = state.buffer.split('\n\n');
        if (!flush) {
            state.buffer = rawFrames.pop() || '';
        } else {
            state.buffer = '';
        }

        const events = [];
        rawFrames.forEach((frame) => {
            if (!frame.trim()) return;
            let eventType = 'message';
            const dataLines = [];
            frame.split('\n').forEach((line) => {
                if (!line || line.startsWith(':')) return;
                if (line.startsWith('event:')) {
                    eventType = line.slice(6).trim() || 'message';
                } else if (line.startsWith('data:')) {
                    dataLines.push(line.slice(5).trimStart());
                }
            });
            if (!dataLines.length) return;
            const rawData = dataLines.join('\n');
            try {
                const parsed = JSON.parse(rawData);
                events.push({ event: eventType, data: parsed });
            } catch (err) {
                // Ignore malformed SSE payload
            }
        });
        return events;
    }

    function stopStreaming() {
        if (activeAbortController) {
            activeAbortController.abort();
        }
    }

    function appendError(msg) {
        const box = document.createElement('div');
        box.className = 'ai-msg ai-msg-error';
        box.innerHTML = `
            <div class="ai-msg-role">System Notice</div>
            <div class="ai-msg-body">${escapeHtml(msg)}</div>
        `;
        messagesEl.appendChild(box);
        scrollToBottom(true);
    }

    function saveHistory() {
        try {
            sessionStorage.setItem(HISTORY_KEY, JSON.stringify(conversationHistory.slice(-12)));
        } catch (err) {
            // Ignore storage quota errors
        }
    }

    function restoreHistory() {
        try {
            const raw = sessionStorage.getItem(HISTORY_KEY);
            if (!raw) return;
            const parsed = JSON.parse(raw);
            if (!Array.isArray(parsed)) return;
            conversationHistory = parsed.filter(
                (item) => item && (item.role === 'user' || item.role === 'assistant') && item.content
            );
            conversationHistory.forEach((item) => {
                appendMessage(
                    item.role,
                    item.content,
                    item.meta || ''
                );
            });
        } catch (err) {
            conversationHistory = [];
        }
    }

    async function refreshAiStatus() {
        try {
            const res = await fetch('/api/ai/status');
            if (!res.ok) return;
            const data = await res.json();
            if (Array.isArray(data.available_models) && data.available_models.length > 0) {
                populateModelSelect(data.available_models, data.default_model || data.model);
            }
            if (data.configured) {
                if (statusDot) statusDot.className = 'ai-dot ai-dot-ready';
                fab.title = 'Tanya Network Operations Virtual Assistant (DeepSeek)';
                if (statusLabel) {
                    statusLabel.textContent = 'DeepSeek Ready';
                }
            } else {
                if (statusDot) statusDot.className = 'ai-dot ai-dot-warn';
                if (statusLabel) statusLabel.textContent = 'DeepSeek Not Ready';
            }
        } catch (err) {
            if (statusDot) statusDot.className = 'ai-dot ai-dot-warn';
            if (statusLabel) statusLabel.textContent = 'DeepSeek Not Ready';
        }
    }

    function updateFabIcon(isOpen) {
        const chatIcon = fab.querySelector('.ai-fab-icon-chat');
        const closeIcon = fab.querySelector('.ai-fab-icon-close');
        if (chatIcon) chatIcon.style.display = isOpen ? 'none' : 'inline-flex';
        if (closeIcon) closeIcon.style.display = isOpen ? 'inline-flex' : 'none';
    }

    function openWidget() {
        widget.classList.add('open');
        updateFabIcon(true);
        refreshAiStatus();
        scrollToBottom();
        setTimeout(() => input.focus(), 100);
    }

    function closeFuncMenu() {
        if (!funcMenu || !funcToggleBtn) return;
        funcMenu.hidden = true;
        funcToggleBtn.setAttribute('aria-expanded', 'false');
    }

    function toggleFuncMenu() {
        if (!funcMenu || !funcToggleBtn) return;
        const willOpen = funcMenu.hidden;
        funcMenu.hidden = !willOpen;
        funcToggleBtn.setAttribute('aria-expanded', willOpen ? 'true' : 'false');
    }

    function closeWidget() {
        closeFuncMenu();
        widget.classList.remove('open');
        updateFabIcon(false);
    }

    function toggleWidget() {
        if (widget.classList.contains('open')) {
            closeWidget();
        } else {
            openWidget();
        }
    }

    fab.addEventListener('click', toggleWidget);

    if (funcToggleBtn) {
        funcToggleBtn.addEventListener('click', (e) => {
            e.stopPropagation();
            toggleFuncMenu();
        });
    }

    document.addEventListener('click', (e) => {
        if (funcDropdown && !funcDropdown.contains(e.target)) {
            closeFuncMenu();
        }
    });

    document.addEventListener('keydown', (e) => {
        if (e.key === 'Escape') {
            if (funcMenu && !funcMenu.hidden) {
                closeFuncMenu();
                return;
            }
            if (widget.classList.contains('open')) {
                closeWidget();
            }
        }
    });

    if (clearBtn) {
        clearBtn.addEventListener('click', () => {
            stopStreaming();
            conversationHistory = [];
            try {
                sessionStorage.removeItem(HISTORY_KEY);
            } catch (err) {}
            messagesEl.innerHTML = '';
        });
    }

    widget.querySelectorAll('.ai-func-item').forEach((btn) => {
        btn.addEventListener('click', () => {
            const qPrompt = btn.getAttribute('data-prompt') || '';
            closeFuncMenu();
            if (!qPrompt || isSubmitting) return;
            input.value = qPrompt;
            submitPrompt();
        });
    });

    input.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' && !e.shiftKey) {
            e.preventDefault();
            submitPrompt();
        }
    });

    form.addEventListener('submit', (e) => {
        e.preventDefault();
        if (isSubmitting) {
            stopStreaming();
            return;
        }
        submitPrompt();
    });

    async function submitPrompt() {
        const promptText = input.value.trim();
        if (!promptText || isSubmitting) return;

        isSubmitting = true;
        activeAbortController = new AbortController();
        sendBtn.textContent = 'Stop';
        sendBtn.title = 'Hentikan respons AI';
        input.value = '';

        appendMessage('user', promptText);

        const { bubble, bodyEl } = createStreamingAssistantBubble();
        let streamedText = '';
        let latestMeta = null;
        let streamCompleted = false;
        let streamErrored = false;
        let rafId = null;

        const renderStreamingText = () => {
            rafId = null;
            bodyEl.innerHTML = `${renderMarkdownLite(streamedText)}<span class="ai-stream-cursor" aria-hidden="true"></span>`;
            scrollToBottom(false);
        };

        const scheduleRender = () => {
            if (rafId !== null) return;
            if (typeof window.requestAnimationFrame === 'function') {
                rafId = window.requestAnimationFrame(renderStreamingText);
            } else {
                renderStreamingText();
            }
        };

        const cancelPendingRender = () => {
            if (rafId !== null && typeof window.cancelAnimationFrame === 'function') {
                window.cancelAnimationFrame(rafId);
                rafId = null;
            }
        };

        const handleSseEvent = (evt) => {
            if (!evt || !evt.data) return;
            const kind = evt.data.type || evt.event;
            if (kind === 'meta') {
                latestMeta = evt.data;
            } else if (kind === 'delta') {
                const token = typeof evt.data.content === 'string' ? evt.data.content : '';
                if (!token) return;
                streamedText += token;
                scheduleRender();
            } else if (kind === 'done') {
                cancelPendingRender();
                const finalReply = (evt.data.reply || streamedText || '').trim() || 'AI tidak mengembalikan isi jawaban.';
                const meta = buildMetaText(evt.data || latestMeta || {});
                finalizeAssistantBubble(bubble, bodyEl, finalReply, meta);
                conversationHistory.push({ role: 'user', content: promptText });
                conversationHistory.push({ role: 'assistant', content: finalReply, meta });
                saveHistory();
                streamCompleted = true;
            } else if (kind === 'error') {
                cancelPendingRender();
                streamErrored = true;
                if (!streamedText.trim()) {
                    bubble.remove();
                } else {
                    const meta = buildMetaText(evt.data || latestMeta || {}, 'Terputus');
                    finalizeAssistantBubble(bubble, bodyEl, streamedText.trim(), meta);
                }
                appendError(evt.data.error || 'Gagal memproses respons AI.');
            }
        };

        try {
            const payload = {
                prompt: promptText,
                model: getSelectedModel(),
                history: conversationHistory.slice(-8).map((m) => ({ role: m.role, content: m.content })),
                frontend_telemetry: buildFrontendTelemetrySnapshot()
            };
            const res = await fetch('/api/ai/prompt/stream', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'Accept': 'text/event-stream'
                },
                body: JSON.stringify(payload),
                signal: activeAbortController.signal
            });

            const contentType = (res.headers.get('content-type') || '').toLowerCase();
            if (!res.ok || !res.body || contentType.includes('application/json')) {
                let errData = {};
                try {
                    errData = await res.json();
                } catch (parseErr) {}
                bubble.remove();
                appendError(errData.error || `Gagal memproses prompt (HTTP ${res.status}).`);
                return;
            }

            const reader = res.body.getReader();
            const decoder = new TextDecoder('utf-8');
            const sseState = { buffer: '' };

            while (true) {
                const { value, done } = await reader.read();
                if (done) {
                    const remainingEvents = parseSseFrames(decoder.decode(), sseState, true);
                    remainingEvents.forEach(handleSseEvent);
                    break;
                }
                const chunkText = decoder.decode(value, { stream: true });
                const events = parseSseFrames(chunkText, sseState, false);
                events.forEach(handleSseEvent);
                if (streamCompleted || streamErrored) {
                    break;
                }
            }

            if (!streamCompleted && !streamErrored) {
                cancelPendingRender();
                if (streamedText.trim()) {
                    const finalReply = streamedText.trim();
                    const meta = buildMetaText(latestMeta || {});
                    finalizeAssistantBubble(bubble, bodyEl, finalReply, meta);
                    conversationHistory.push({ role: 'user', content: promptText });
                    conversationHistory.push({ role: 'assistant', content: finalReply, meta });
                    saveHistory();
                } else {
                    bubble.remove();
                    appendError('Koneksi streaming terputus sebelum respons diterima.');
                }
            }
        } catch (err) {
            cancelPendingRender();
            if (err && err.name === 'AbortError') {
                if (streamedText.trim()) {
                    const partialReply = streamedText.trim();
                    const meta = buildMetaText(latestMeta || {}, 'Dihentikan');
                    finalizeAssistantBubble(bubble, bodyEl, partialReply, meta);
                    conversationHistory.push({ role: 'user', content: promptText });
                    conversationHistory.push({ role: 'assistant', content: partialReply, meta });
                    saveHistory();
                } else {
                    bubble.remove();
                }
                return;
            }
            if (!streamedText.trim()) {
                bubble.remove();
            } else {
                finalizeAssistantBubble(bubble, bodyEl, streamedText.trim(), buildMetaText(latestMeta || {}, 'Terputus'));
            }
            appendError('Gagal menghubungi server dashboard untuk analisis AI.');
        } finally {
            activeAbortController = null;
            isSubmitting = false;
            sendBtn.disabled = false;
            sendBtn.textContent = 'Kirim';
            sendBtn.removeAttribute('title');
            input.focus();
        }
    }

    restoreHistory();
    refreshAiStatus();
})();
