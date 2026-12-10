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
                    </div>
                </div>
                <button type="submit" id="aiSendBtn" class="ai-send-btn">Kirim</button>
            </div>
        </form>
    `;

    document.body.appendChild(widget);
    document.body.appendChild(fab);

    const clearBtn = document.getElementById('clearAiChatBtn');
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
        submitPrompt();
    });

    async function submitPrompt() {
        const promptText = input.value.trim();
        if (!promptText || isSubmitting) return;

        isSubmitting = true;
        sendBtn.disabled = true;
        sendBtn.textContent = '...';
        input.value = '';

        appendMessage('user', promptText);

        const loadingEl = document.createElement('div');
        loadingEl.className = 'ai-msg ai-msg-assistant ai-msg-loading';
        loadingEl.innerHTML = '<div class="ai-typing-dots" aria-label="Memproses"><span></span><span></span><span></span></div>';
        messagesEl.appendChild(loadingEl);
        scrollToBottom();

        try {
            const payload = {
                prompt: promptText,
                history: conversationHistory.slice(-8).map((m) => ({ role: m.role, content: m.content }))
            };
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
            const filesRead = (data.project_files && Array.isArray(data.project_files.read_files)) ? data.project_files.read_files : [];
            const filesSuffix = filesRead.length > 0 ? ` • Files: ${filesRead.join(', ')}` : '';
            const meta = `Model: ${data.model || 'deepseek-chat'} • Snapshot: ${stats.timestamp || '-'} • Devices: ${stats.total_devices || 0} • Alerts: ${stats.active_alerts || 0}${filesSuffix}`;
            appendMessage('assistant', data.reply, meta);

            conversationHistory.push({ role: 'user', content: promptText });
            conversationHistory.push({ role: 'assistant', content: data.reply, meta });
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
