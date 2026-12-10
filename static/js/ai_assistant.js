(function () {
    if (document.getElementById('aiFloatingBtn') || document.getElementById('aiChatWidget')) {
        return;
    }

    const HISTORY_KEY = 'agiva_ai_chat_history_v1';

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
    fab.title = 'Tanya AGIVA AI NOC (DeepSeek)';
    fab.setAttribute('aria-label', 'Buka AI NOC Chat');
    fab.innerHTML = `<span class="ai-fab-icon ai-fab-icon-chat">${chatIconSvg}</span><span class="ai-fab-icon ai-fab-icon-close" style="display:none;">${closeIconSvg}</span><span id="aiFabStatusBadge" class="ai-fab-status-badge" title="Status AI"></span>`;

    const widget = document.createElement('aside');
    widget.id = 'aiChatWidget';
    widget.className = 'ai-chat-widget';
    widget.setAttribute('aria-label', 'AGIVA AI NOC Chat');
    widget.innerHTML = `
        <div class="ai-drawer-header">
            <div>
                <div class="ai-drawer-title">AGIVA AI NOC</div>
                <div class="ai-drawer-status">
                    <span id="aiStatusDot" class="ai-dot"></span>
                    <span id="aiStatusLabel">Memeriksa status DeepSeek...</span>
                </div>
            </div>
            <div class="ai-drawer-actions">
                <button type="button" id="clearAiChatBtn" class="ai-icon-btn" title="Reset Percakapan">Reset</button>
                <button type="button" id="closeAiWidgetBtn" class="ai-icon-btn" title="Tutup">&times;</button>
            </div>
        </div>

        <div class="ai-quick-prompts">
            <button type="button" class="ai-quick-chip" data-prompt="Uji otomatisasi pemantauan 3 perangkat inti, link WAN Biznet, 6 AP nirkabel, jadwal backup harian 02:00 WIB, dan retensi log 30 hari.">Tes Pemantauan &amp; Backup</button>
            <button type="button" class="ai-quick-chip" data-prompt="Uji pengambilan data telemetri SNMP v2c, ICMP Ping, WAN Biznet, klien AP &amp; aplikasi L7 Palo Alto XML API, serta snapshot backup.">Tes Telemetri</button>
            <button type="button" class="ai-quick-chip" data-prompt="Uji deteksi anomali Rule Engine (5 threshold: HOST_DOWN, CPU, Memory, Latency, Packet Loss) dan state machine cooldown 10 menit.">Tes Deteksi Anomali</button>
            <button type="button" class="ai-quick-chip" data-prompt="Jalankan analisis prediktif berbasis LLM (DeepSeek) menggunakan tren historis perangkat (CPU, Memory, Latency, Packet Loss, Host Down) &amp; baseline siklik harian untuk memperkirakan risiko overload atau gangguan ke depan.">Tes Prediktif LLM</button>
            <button type="button" class="ai-quick-chip" data-prompt="Lakukan pengujian menyeluruh untuk 5 pilar AGIVA: Otomatisasi Pemantauan, Pengambilan Data Telemetri, Deteksi Anomali, Analisis Prediktif LLM, serta Optimasi Performa &amp; Keamanan Adaptif (read-only).">Audit 5 Pilar NOC</button>
            <button type="button" class="ai-quick-chip" data-prompt="Analisa issue performa dan keamanan jaringan saat ini berdasarkan telemetri nyata, jelaskan penyebabnya, prediksi risikonya, dan berikan saran optimasi adaptif read-only.">Tes Adaptif &amp; Saran</button>
        </div>

        <div id="aiDetectedIssuesBar" class="ai-detected-issues-bar" style="display:none;"></div>

        <div id="aiMessages" class="ai-messages"></div>

        <form id="aiPromptForm" class="ai-input-bar">
            <textarea id="aiPromptInput" rows="2" placeholder="Tulis prompt pengujian atau tanyakan issue (contoh: Kenapa latency naik &amp; apa saran optimasi/keamanannya?)..."></textarea>
            <button type="submit" id="aiSendBtn" class="ai-send-btn">Kirim</button>
        </form>
    `;

    document.body.appendChild(widget);
    document.body.appendChild(fab);

    const closeBtn = document.getElementById('closeAiWidgetBtn');
    const clearBtn = document.getElementById('clearAiChatBtn');
    const detectedIssuesBar = document.getElementById('aiDetectedIssuesBar');
    const messagesEl = document.getElementById('aiMessages');
    const form = document.getElementById('aiPromptForm');
    const input = document.getElementById('aiPromptInput');
    const sendBtn = document.getElementById('aiSendBtn');
    const statusDot = document.getElementById('aiStatusDot');
    const statusLabel = document.getElementById('aiStatusLabel');
    const fabBadge = document.getElementById('aiFabStatusBadge');

    let conversationHistory = [];
    let isSubmitting = false;

    function escapeHtml(str) {
        return String(str || '')
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#039;');
    }

    function renderMarkdownLite(rawText) {
        let safe = escapeHtml(rawText);
        safe = safe.replace(/^###\s+(.+)$/gm, '<div class="ai-md-h3">$1</div>');
        safe = safe.replace(/^##\s+(.+)$/gm, '<div class="ai-md-h2">$1</div>');
        safe = safe.replace(/^#\s+(.+)$/gm, '<div class="ai-md-h2">$1</div>');
        safe = safe.replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>');
        safe = safe.replace(/`([^`\n]+)`/g, '<code>$1</code>');
        safe = safe.replace(/^\-\s+(.+)$/gm, '<div class="ai-md-li">• $1</div>');
        safe = safe.replace(/\n/g, '<br>');
        return safe;
    }

    function scrollToBottom() {
        messagesEl.scrollTop = messagesEl.scrollHeight;
    }

    function renderWelcomeBox() {
        const box = document.createElement('div');
        box.className = 'ai-welcome-box';
        box.innerHTML = `
            <strong>AI NOC siap menguji &amp; menganalisis 5 pilar sistem AGIVA.</strong>
            <p>Setiap prompt menjalankan pengujian live <em>read-only</em> (Pemantauan &amp; Backup, Pengambilan Telemetri, Deteksi Anomali 10 Menit, Analisis Prediktif berbasis tren LLM, dan Optimasi Performa &amp; Keamanan Adaptif) + membaca kode &amp; histori DB sebelum dirangkum oleh DeepSeek AI.</p>
        `;
        messagesEl.appendChild(box);
    }

    function renderLiveTestsStrip(liveTests) {
        if (!liveTests || !Array.isArray(liveTests.checks) || liveTests.checks.length === 0) {
            return '';
        }
        const itemsHtml = liveTests.checks.map((c) => {
            const st = String(c.status || 'WARN').toUpperCase();
            const cls = st === 'PASS' ? 'pass' : (st === 'FAIL' ? 'fail' : 'warn');
            return `<div class="ai-test-pill ai-test-${cls}" title="${escapeHtml(c.detail || '')}">
                <span class="ai-test-badge">${escapeHtml(st)}</span>
                <span class="ai-test-name">${escapeHtml(c.name || 'Check')}</span>
            </div>`;
        }).join('');
        return `
            <div class="ai-live-tests-box">
                <div class="ai-live-tests-title">Live Testing Executed (${liveTests.duration_ms || 0} ms)</div>
                <div class="ai-live-tests-list">${itemsHtml}</div>
            </div>
        `;
    }

    function renderPredictiveStrip(predictiveAnalysis) {
        if (!predictiveAnalysis || !Array.isArray(predictiveAnalysis.signals) || predictiveAnalysis.signals.length === 0) {
            return '';
        }
        const risky = predictiveAnalysis.signals.filter((s) => s.risk_level === 'HIGH' || s.risk_level === 'MEDIUM');
        const list = (risky.length > 0 ? risky : predictiveAnalysis.signals).slice(0, 3);
        const modeLabel = predictiveAnalysis.cyclic_baseline_ready
            ? `Siklik ${predictiveAnalysis.cyclic_lookback_days || 30}h + Linear`
            : 'Linear Jangka Pendek';
        const itemsHtml = list.map((sig) => {
            const risk = String(sig.risk_level || 'LOW').toUpperCase();
            const cls = risk === 'HIGH' ? 'crit' : 'warn';
            const cb = sig.cyclic_baseline || null;
            const zNum = cb && typeof cb.z_score === 'number' ? cb.z_score : null;
            const zSign = zNum !== null && zNum >= 0 ? '+' : '';
            const cyclicMeta = cb
                ? ` • Z=${zSign}${zNum !== null ? zNum.toFixed(2) : '0.00'}σ (base ${cb.avg}${sig.unit || ''})`
                : '';
            return `
                <div class="ai-cause-item ai-cause-${cls}">
                    <div class="ai-cause-top">
                        <span class="ai-cause-badge">${escapeHtml(risk)} RISK</span>
                        <strong>${escapeHtml(sig.target || '-')} • ${escapeHtml(sig.metric || '')}</strong>
                        <span class="ai-cause-cat">${escapeHtml(String(sig.samples || 0))} sampel${escapeHtml(cyclicMeta)}</span>
                    </div>
                    <div class="ai-cause-desc">${escapeHtml(sig.summary || '')}</div>
                </div>
            `;
        }).join('');
        return `
            <div class="ai-cause-box">
                <div class="ai-live-tests-title">Proyeksi Tren Prediktif (${escapeHtml(modeLabel)}: ${predictiveAnalysis.high_risk_count || 0} High, ${predictiveAnalysis.medium_risk_count || 0} Med)</div>
                ${itemsHtml}
            </div>
        `;
    }

    function renderIssueAnalysisStrip(issueAnalysis) {
        if (!issueAnalysis || !Array.isArray(issueAnalysis.issues) || issueAnalysis.issues.length === 0) {
            return '';
        }
        const itemsHtml = issueAnalysis.issues.slice(0, 3).map((item) => {
            const sev = String(item.severity || 'WARNING').toUpperCase();
            const cls = sev === 'CRITICAL' ? 'crit' : 'warn';
            return `
                <div class="ai-cause-item ai-cause-${cls}">
                    <div class="ai-cause-top">
                        <span class="ai-cause-badge">${escapeHtml(sev)}</span>
                        <strong>${escapeHtml(item.target || 'Issue')}</strong>
                        <span class="ai-cause-cat">${escapeHtml(item.cause_category || '')}</span>
                    </div>
                    <div class="ai-cause-desc">${escapeHtml(item.probable_cause || '')}</div>
                </div>
            `;
        }).join('');
        return `
            <div class="ai-cause-box">
                <div class="ai-live-tests-title">Korelasi Penyebab &amp; Rekomendasi Adaptif (${issueAnalysis.issue_count || issueAnalysis.issues.length} issue)</div>
                ${itemsHtml}
            </div>
        `;
    }

    function renderDetectedIssuesBar(issueAnalysis) {
        if (!detectedIssuesBar) return;
        const issues = (issueAnalysis && Array.isArray(issueAnalysis.issues)) ? issueAnalysis.issues : [];
        if (issues.length === 0) {
            detectedIssuesBar.style.display = 'none';
            detectedIssuesBar.innerHTML = '';
            return;
        }
        const pills = issues.slice(0, 4).map((item, idx) => {
            const sev = String(item.severity || 'WARNING').toUpperCase();
            const cls = sev === 'CRITICAL' ? 'crit' : 'warn';
            return `<button type="button" class="ai-detected-pill ai-detected-${cls}" data-issue-idx="${idx}" title="${escapeHtml(item.symptom || '')}">
                <span class="ai-detected-sev">${escapeHtml(sev)}</span>
                <span>${escapeHtml(item.target)} • ${escapeHtml(item.issue_type)}</span>
            </button>`;
        }).join('');
        detectedIssuesBar.innerHTML = `
            <div class="ai-detected-title">Issue Terdeteksi — Klik untuk Analisa &amp; Saran Adaptif:</div>
            <div class="ai-detected-list">${pills}</div>
        `;
        detectedIssuesBar.style.display = 'block';
        detectedIssuesBar.querySelectorAll('.ai-detected-pill').forEach((btn) => {
            btn.addEventListener('click', () => {
                const idx = parseInt(btn.getAttribute('data-issue-idx') || '-1', 10);
                const item = issues[idx];
                if (!item || isSubmitting) return;
                analyzeIssue({
                    source_type: item.source_type || 'issue',
                    device_name: item.target,
                    device_ip: item.device_ip || '-',
                    severity: item.severity || 'WARNING',
                    issue_type: item.issue_type || 'ISSUE',
                    message: item.symptom || ''
                });
            });
        });
    }

    function appendMessage(role, text, metaText, liveTests, issueAnalysis, predictiveAnalysis) {
        const bubble = document.createElement('div');
        bubble.className = `ai-msg ai-msg-${role}`;

        const contentHtml = role === 'assistant'
            ? renderMarkdownLite(text)
            : escapeHtml(text).replace(/\n/g, '<br>');

        const testsHtml = role === 'assistant' ? renderLiveTestsStrip(liveTests) : '';
        const predHtml = role === 'assistant' ? renderPredictiveStrip(predictiveAnalysis) : '';
        const causeHtml = role === 'assistant' ? renderIssueAnalysisStrip(issueAnalysis) : '';
        const metaHtml = metaText
            ? `<div class="ai-msg-meta">${escapeHtml(metaText)}</div>`
            : '';

        bubble.innerHTML = `
            <div class="ai-msg-role">${role === 'user' ? 'Operator NOC' : 'AGIVA AI (DeepSeek)'}</div>
            ${testsHtml}
            ${predHtml}
            ${causeHtml}
            <div class="ai-msg-body">${contentHtml}</div>
            ${metaHtml}
        `;
        messagesEl.appendChild(bubble);
        scrollToBottom();
        return bubble;
    }

    function appendError(msg) {
        const box = document.createElement('div');
        box.className = 'ai-msg ai-msg-error';
        box.innerHTML = `
            <div class="ai-msg-role">System Notice</div>
            <div class="ai-msg-body">${escapeHtml(msg)}</div>
        `;
        messagesEl.appendChild(box);
        scrollToBottom();
    }

    function saveHistory() {
        try {
            sessionStorage.setItem(HISTORY_KEY, JSON.stringify(conversationHistory.slice(-12)));
        } catch (err) {
            // Ignore storage quota errors
        }
    }

    function restoreHistory() {
        renderWelcomeBox();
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
                    item.meta || '',
                    item.liveTests || null,
                    item.issueAnalysis || null,
                    item.predictiveAnalysis || null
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
            if (data.configured) {
                if (statusDot) statusDot.className = 'ai-dot ai-dot-ready';
                const issueCount = (data.issue_analysis && data.issue_analysis.issue_count) ? data.issue_analysis.issue_count : 0;
                if (fabBadge) {
                    if (issueCount > 0) {
                        fabBadge.className = 'ai-fab-status-badge issue';
                        fabBadge.textContent = issueCount > 9 ? '9+' : String(issueCount);
                        fab.title = `${issueCount} issue terdeteksi — Klik untuk Analisa & Saran Adaptif`;
                    } else {
                        fabBadge.className = 'ai-fab-status-badge';
                        fabBadge.textContent = '';
                        fab.title = 'Tanya AGIVA AI NOC (DeepSeek)';
                    }
                }
                if (statusLabel) {
                    const stats = data.stats || {};
                    statusLabel.textContent = `DeepSeek Ready (${data.model}) • ${stats.total_devices || 0} Devices • ${stats.active_alerts || 0} Alerts`;
                }
                renderDetectedIssuesBar(data.issue_analysis || null);
            } else {
                if (statusDot) statusDot.className = 'ai-dot ai-dot-warn';
                if (fabBadge) {
                    fabBadge.className = 'ai-fab-status-badge warn';
                    fabBadge.textContent = '';
                }
                if (statusLabel) statusLabel.textContent = 'DEEPSEEK_API_KEY belum diisi di .env';
            }
        } catch (err) {
            if (statusDot) statusDot.className = 'ai-dot ai-dot-warn';
            if (fabBadge) fabBadge.className = 'ai-fab-status-badge warn';
            if (statusLabel) statusLabel.textContent = 'Gagal cek status AI';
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

    function closeWidget() {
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
    if (closeBtn) closeBtn.addEventListener('click', closeWidget);

    document.addEventListener('keydown', (e) => {
        if (e.key === 'Escape' && widget.classList.contains('open')) {
            closeWidget();
        }
    });

    if (clearBtn) {
        clearBtn.addEventListener('click', () => {
            conversationHistory = [];
            try {
                sessionStorage.removeItem(HISTORY_KEY);
            } catch (err) {}
            messagesEl.innerHTML = '';
            renderWelcomeBox();
        });
    }

    widget.querySelectorAll('.ai-quick-chip').forEach((btn) => {
        btn.addEventListener('click', () => {
            const qPrompt = btn.getAttribute('data-prompt') || '';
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
        submitPrompt();
    });

    function buildIssuePrompt(ctx) {
        const target = (ctx && (ctx.device_name || ctx.target || ctx.hostname)) || 'jaringan AGIVA';
        const ip = ctx && (ctx.device_ip || ctx.ip || ctx.client_ip);
        const targetLabel = ip && ip !== '-' ? `${target} (${ip})` : target;
        const issueType = (ctx && (ctx.issue_type || ctx.alert_type)) || 'ISSUE';
        const msg = (ctx && (ctx.message || ctx.symptom)) || '';
        const symptomPart = msg ? `: "${msg}"` : '';
        return `Analisa issue ${issueType} pada ${targetLabel}${symptomPart}. Jelaskan penyebabnya (kenapanya) berdasarkan korelasi telemetri nyata, lalu berikan rekomendasi optimasi performa & keamanan read-only yang menyesuaikan penyebab tersebut.`;
    }

    function analyzeIssue(issueContext, customPrompt) {
        openWidget();
        if (isSubmitting) return;
        const prompt = (customPrompt || '').trim() || buildIssuePrompt(issueContext || {});
        input.value = prompt;
        submitPrompt(issueContext || null);
    }

    async function submitPrompt(issueContext) {
        const promptText = input.value.trim();
        if (!promptText || isSubmitting) return;

        isSubmitting = true;
        sendBtn.disabled = true;
        sendBtn.textContent = '...';
        input.value = '';

        appendMessage('user', promptText);

        const loadingEl = document.createElement('div');
        loadingEl.className = 'ai-msg ai-msg-assistant ai-msg-loading';
        loadingEl.innerHTML = '<div class="ai-msg-role">AGIVA AI (DeepSeek)</div><div class="ai-msg-body">Mengkorelasikan telemetri, mencari penyebab issue, &amp; menyusun rekomendasi adaptif...</div>';
        messagesEl.appendChild(loadingEl);
        scrollToBottom();

        try {
            const payload = {
                prompt: promptText,
                history: conversationHistory.slice(-8).map((m) => ({ role: m.role, content: m.content }))
            };
            if (issueContext && typeof issueContext === 'object') {
                payload.issue_context = issueContext;
            }
            const res = await fetch('/api/ai/prompt', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload)
            });

            const data = await res.json();
            loadingEl.remove();

            if (!res.ok || !data.success) {
                appendError(data.error || `Gagal memproses prompt (HTTP ${res.status}).`);
                return;
            }

            const stats = data.stats || {};
            const liveTests = data.live_tests || null;
            const predictiveAnalysis = data.predictive_analysis || null;
            const issueAnalysis = data.issue_analysis || null;
            const filesRead = (data.project_files && Array.isArray(data.project_files.read_files)) ? data.project_files.read_files : [];
            const filesSuffix = filesRead.length > 0 ? ` • Files: ${filesRead.join(', ')}` : '';
            const meta = `Model: ${data.model || 'deepseek-chat'} • Snapshot: ${stats.timestamp || '-'} • Devices: ${stats.total_devices || 0} • Alerts: ${stats.active_alerts || 0}${filesSuffix}`;
            appendMessage('assistant', data.reply, meta, liveTests, issueAnalysis, predictiveAnalysis);
            if (issueAnalysis) {
                renderDetectedIssuesBar(issueAnalysis);
            }

            conversationHistory.push({ role: 'user', content: promptText });
            conversationHistory.push({ role: 'assistant', content: data.reply, meta, liveTests, issueAnalysis, predictiveAnalysis });
            saveHistory();
        } catch (err) {
            loadingEl.remove();
            appendError('Gagal menghubungi server dashboard untuk analisis AI.');
        } finally {
            isSubmitting = false;
            sendBtn.disabled = false;
            sendBtn.textContent = 'Kirim';
            input.focus();
        }
    }

    restoreHistory();
    refreshAiStatus();
})();
