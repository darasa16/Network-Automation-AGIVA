(function () {
    let arubaData = window.INITIAL_ARUBA_CENTRAL || null;
    let activeTab = 'overview';
    let clientFilterType = 'all';
    let clientSearchQuery = '';
    let portFilterType = 'all';
    let securitySubTab = 'rogue';
    let securitySearchQuery = '';
    let fwSearchQuery = '';

    function escapeHtml(str) {
        if (str === null || str === undefined) return '';
        return String(str)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#039;');
    }

    function statusBadge(status) {
        const up = String(status || '').toUpperCase() === 'UP';
        if (up) {
            return '<span class="status-badge badge-up"><span class="badge-dot-green"></span> UP</span>';
        }
        return '<span class="status-badge badge-down"><span class="badge-dot-red"></span> DOWN</span>';
    }

    function miniBars(cpu, mem) {
        const c = Math.max(0, Math.min(100, Number(cpu || 0)));
        const m = Math.max(0, Math.min(100, Number(mem || 0)));
        return `
            <div class="metric-bars">
                <div class="mini-bar-row">
                    <span class="mini-lbl">C:</span>
                    <div class="progress-bar-bg"><div class="progress-bar-fill fill-cpu" style="width:${c}%;"></div></div>
                    <span class="mini-val">${c}%</span>
                </div>
                <div class="mini-bar-row">
                    <span class="mini-lbl">M:</span>
                    <div class="progress-bar-bg"><div class="progress-bar-fill fill-mem" style="width:${m}%;"></div></div>
                    <span class="mini-val">${m}%</span>
                </div>
            </div>
        `;
    }

    function renderHeaderAndKpis() {
        const data = arubaData || {};
        const sum = data.summary || {};
        const token = data.token_status || {};

        const syncTimeEl = document.getElementById('arubaLastSyncLabel');
        if (syncTimeEl) {
            syncTimeEl.textContent = data.last_synced_at && data.last_synced_at !== '-'
                ? `Synced: ${data.last_synced_at}`
                : 'Not synced yet';
        }

        const tokenBadgeEl = document.getElementById('arubaTokenBadge');
        if (tokenBadgeEl) {
            if (!token.configured) {
                tokenBadgeEl.className = 'aruba-pill pill-warn';
                tokenBadgeEl.textContent = 'Not Configured';
            } else if (token.auto_refresh_ready) {
                const mins = Math.floor((token.expires_in_sec || 0) / 60);
                tokenBadgeEl.className = 'aruba-pill pill-ok';
                tokenBadgeEl.textContent = `Auto-Refresh Ready (${mins}m left)`;
            } else {
                const mins = Math.floor((token.expires_in_sec || 0) / 60);
                tokenBadgeEl.className = 'aruba-pill pill-warn';
                tokenBadgeEl.textContent = `Token Only (${mins}m left)`;
            }
        }

        const bannerEl = document.getElementById('arubaStatusBanner');
        if (bannerEl) {
            if (!token.configured) {
                bannerEl.style.display = 'block';
                bannerEl.innerHTML = `
                    <strong>Aruba Central is not configured yet.</strong>
                    Add <code>ARUBA_CENTRAL_BASE_URL</code>, <code>ARUBA_CENTRAL_CLIENT_ID</code>,
                    <code>ARUBA_CENTRAL_CLIENT_SECRET</code>, <code>ARUBA_CENTRAL_ACCESS_TOKEN</code>, and
                    <code>ARUBA_CENTRAL_REFRESH_TOKEN</code> to <code>.env</code>, then click <strong>Sync Now</strong>.
                `;
            } else if (data.sync_errors && Object.keys(data.sync_errors).length > 0) {
                const errs = Object.entries(data.sync_errors)
                    .map(([k, v]) => `<code>${escapeHtml(k)}</code>: ${escapeHtml(v)}`)
                    .join(' &bull; ');
                bannerEl.style.display = 'block';
                bannerEl.innerHTML = `<strong>Some endpoints returned notices:</strong> ${errs}`;
            } else {
                bannerEl.style.display = 'none';
            }
        }

        const kpiMap = {
            arubaKpiSites: `${sum.sites_count || 0}`,
            arubaKpiSitesSub: `${sum.topology_devices || 0} nodes &bull; ${sum.topology_edges || 0} links`,
            arubaKpiAps: `${sum.aps_up || 0} / ${sum.aps_total || 0}`,
            arubaKpiApsSub: `${sum.aps_down || 0} offline &bull; ${sum.ssids_count || 0} SSID`,
            arubaKpiSwitches: `${sum.switches_up || 0} / ${sum.switches_total || 0}`,
            arubaKpiSwitchesSub: `${sum.ports_up || 0}/${sum.ports_total || 0} ports up &bull; ${sum.poe_watts || 0} W PoE`,
            arubaKpiClients: `${sum.clients_total || 0}`,
            arubaKpiClientsSub: `${sum.clients_wireless || 0} wireless &bull; ${sum.clients_wired || 0} wired`,
            arubaKpiSecurity: `${sum.rogue_total || 0} Rogue / ${sum.wids_total || 0} WIDS`,
            arubaKpiSecuritySub: `${sum.interfering_total || 0} interfering &bull; ${sum.suspect_total || 0} suspect`,
            arubaKpiSubs: `${sum.subscriptions_active || 0} / ${sum.subscriptions_total || 0}`,
            arubaKpiSubsSub: `${sum.subscriptions_expiring_soon || 0} expiring &le;60d &bull; ${sum.firmware_versions_count || 0} FW refs`,
        };
        Object.entries(kpiMap).forEach(([id, val]) => {
            const el = document.getElementById(id);
            if (el) el.innerHTML = val;
        });

        const tabCounts = {
            aps: sum.aps_total || 0,
            switches: `${sum.switches_total || 0}/${sum.ports_total || 0}`,
            clients: sum.clients_total || 0,
            security: (sum.rogue_total || 0) + (sum.wids_total || 0),
            licensing: sum.subscriptions_total || 0,
        };
        Object.entries(tabCounts).forEach(([tabKey, cnt]) => {
            const el = document.getElementById(`arubaCount-${tabKey}`);
            if (el) el.textContent = cnt;
        });
    }

    function renderTopologySvg(topoSites) {
        if (!topoSites || topoSites.length === 0) {
            return '<div style="color: var(--text-muted); font-size: 12.5px; padding: 30px;">No topology data from Aruba Central yet.</div>';
        }
        const site = topoSites[0];
        const devices = site.devices || [];
        const edges = site.edges || [];
        if (devices.length === 0) {
            return '<div style="color: var(--text-muted); font-size: 12.5px; padding: 30px;">No device nodes found in this site topology.</div>';
        }

        const width = 620;
        const height = 270;
        const switches = devices.filter(d => String(d.elementType || d.role || '').toUpperCase().includes('SWITCH'));
        const others = devices.filter(d => !switches.includes(d));

        const coords = {};
        switches.forEach((d, idx) => {
            const x = ((idx + 1) / (switches.length + 1)) * width;
            coords[d.serial || d.macAddress || d.name] = { x, y: 70, dev: d, kind: 'SWITCH' };
        });
        others.forEach((d, idx) => {
            const x = ((idx + 1) / (others.length + 1)) * width;
            coords[d.serial || d.macAddress || d.name] = { x, y: switches.length ? 195 : 135, dev: d, kind: 'AP' };
        });

        const findCoord = (ref) => {
            if (!ref) return null;
            if (coords[ref]) return coords[ref];
            return Object.values(coords).find(c =>
                c.dev.serial === ref || c.dev.macAddress === ref || c.dev.name === ref || c.dev.cid === ref
            ) || null;
        };

        let edgesSvg = '';
        edges.forEach(e => {
            const src = findCoord(e.source || e.from || e.src || e.deviceA || e.a);
            const dst = findCoord(e.target || e.to || e.dst || e.deviceB || e.b);
            if (src && dst) {
                const label = escapeHtml(e.port || e.sourcePort || e.label || '');
                const mx = (src.x + dst.x) / 2;
                const my = (src.y + dst.y) / 2 - 5;
                edgesSvg += `<line x1="${src.x}" y1="${src.y}" x2="${dst.x}" y2="${dst.y}" stroke="#38bdf8" stroke-opacity="0.55" stroke-width="2" stroke-dasharray="4 3" />`;
                if (label) {
                    edgesSvg += `<text x="${mx}" y="${my}" fill="#94a3b8" font-size="10" text-anchor="middle" font-family="Inter, sans-serif">${label}</text>`;
                }
            }
        });

        // Fallback visual links if edge property names differ but switch + APs exist
        if (!edgesSvg && switches.length === 1 && others.length > 0) {
            const swC = findCoord(switches[0].serial || switches[0].name);
            others.forEach(o => {
                const oC = findCoord(o.serial || o.name);
                if (swC && oC) {
                    edgesSvg += `<line x1="${swC.x}" y1="${swC.y}" x2="${oC.x}" y2="${oC.y}" stroke="#38bdf8" stroke-opacity="0.4" stroke-width="1.8" stroke-dasharray="4 3" />`;
                }
            });
        }

        let nodesSvg = '';
        Object.values(coords).forEach(({ x, y, dev, kind }) => {
            const isUp = String(dev.status || dev.health || '').toLowerCase().includes('up') || String(dev.health || '').toLowerCase() === 'good';
            const strokeColor = isUp ? '#08C58F' : '#FF454A';
            const fillColor = kind === 'SWITCH' ? '#251e45' : '#18243d';
            const title = escapeHtml(dev.name || dev.serial || 'Device');
            const sub = escapeHtml(`${dev.model || kind} • ${dev.ipAddress || '-'}`);
            nodesSvg += `
                <g transform="translate(${x}, ${y})">
                    <rect x="-78" y="-26" width="156" height="52" rx="10" fill="${fillColor}" stroke="${strokeColor}" stroke-width="1.8" />
                    <circle cx="-62" cy="-6" r="4" fill="${strokeColor}" />
                    <text x="-52" y="-2" fill="#f8fafc" font-size="11.5" font-weight="700" font-family="Inter, sans-serif">${title.slice(0, 18)}</text>
                    <text x="0" y="15" fill="#94a3b8" font-size="9.5" text-anchor="middle" font-family="Inter, sans-serif">${sub.slice(0, 24)}</text>
                </g>
            `;
        });

        return `
            <svg viewBox="0 0 ${width} ${height}" width="100%" style="max-height: 270px;">
                ${edgesSvg}
                ${nodesSvg}
            </svg>
        `;
    }

    function renderOverviewTab(container) {
        const sites = arubaData?.sites || [];
        const ssids = arubaData?.ssids || [];
        const topo = arubaData?.topology || [];
        const notifs = arubaData?.notifications || [];

        const sitesHtml = sites.length
            ? sites.map(s => `
                <div class="aruba-kv-grid" style="margin-bottom: 10px;">
                    <div class="aruba-kv-item"><span class="aruba-kv-lbl">Site Name</span><span class="aruba-kv-val">${escapeHtml(s.site_name || '-')}</span></div>
                    <div class="aruba-kv-item"><span class="aruba-kv-lbl">Devices</span><span class="aruba-kv-val">${escapeHtml(s.associated_device_count ?? '-')}</span></div>
                    <div class="aruba-kv-item"><span class="aruba-kv-lbl">Location</span><span class="aruba-kv-val">${escapeHtml([s.city, s.country].filter(Boolean).join(', ') || s.address || '-')}</span></div>
                    <div class="aruba-kv-item"><span class="aruba-kv-lbl">Coordinates</span><span class="aruba-kv-val">${s.latitude && s.longitude ? `${escapeHtml(s.latitude)}, ${escapeHtml(s.longitude)}` : '-'}</span></div>
                </div>
            `).join('')
            : '<div style="color: var(--text-muted); font-size: 12.5px;">No site data available yet.</div>';

        const ssidsHtml = ssids.length
            ? `<div class="table-responsive"><table class="data-table">
                <thead><tr><th>SSID / Network</th><th>BSSIDs</th><th>APs</th><th>Clients</th></tr></thead>
                <tbody>${ssids.map(s => `
                    <tr>
                        <td><strong>${escapeHtml(s.ssid)}</strong></td>
                        <td>${s.bssid_count}</td>
                        <td>${s.ap_count}</td>
                        <td><span class="aruba-pill pill-ok">${s.client_count}</span></td>
                    </tr>
                `).join('')}</tbody>
               </table></div>`
            : '<div style="color: var(--text-muted); font-size: 12.5px;">No SSIDs/BSSIDs detected yet.</div>';

        const notifsHtml = notifs.length
            ? notifs.slice(0, 8).map(n => `
                <div style="padding: 8px 10px; border-bottom: 1px solid var(--border-color); font-size: 12px;">
                    <strong>${escapeHtml(n.title || n.type || 'Notification')}</strong>
                    <div style="color: var(--text-muted);">${escapeHtml(n.description || n.message || JSON.stringify(n))}</div>
                </div>
            `).join('')
            : '<div style="color: var(--text-muted); font-size: 12.5px;">No active notifications from Aruba Central (<code>count=0</code>).</div>';

        container.innerHTML = `
            <div class="aruba-overview-grid">
                <div class="aruba-subcard">
                    <div class="aruba-subcard-title">
                        <span>Topology Map (AP &harr; Switch)</span>
                        <span class="aruba-pill">${topo[0] ? escapeHtml(topo[0].site_name) : 'Site Topology'}</span>
                    </div>
                    <div class="aruba-topo-wrap">${renderTopologySvg(topo)}</div>
                    <div style="margin-top: 14px;">
                        <div class="aruba-subcard-title"><span>Site Information</span></div>
                        ${sitesHtml}
                    </div>
                </div>

                <div style="display: flex; flex-direction: column; gap: 16px;">
                    <div class="aruba-subcard">
                        <div class="aruba-subcard-title">
                            <span>Active SSIDs &amp; BSSID Distribution</span>
                            <span class="aruba-pill">${ssids.length} SSIDs</span>
                        </div>
                        ${ssidsHtml}
                    </div>
                    <div class="aruba-subcard">
                        <div class="aruba-subcard-title">
                            <span>Central Notifications</span>
                            <span class="aruba-pill">${notifs.length}</span>
                        </div>
                        ${notifsHtml}
                    </div>
                </div>
            </div>
        `;
    }

    function renderApsTab(container) {
        const aps = arubaData?.aps || [];
        if (!aps.length) {
            container.innerHTML = '<div style="padding: 32px; text-align: center; color: var(--text-muted);">No Access Point data available yet.</div>';
            return;
        }
        container.innerHTML = `
            <div class="table-responsive" style="padding: 12px 20px 20px;">
                <table class="data-table">
                    <thead>
                        <tr>
                            <th>AP Name &amp; Serial</th>
                            <th>IP / Public IP</th>
                            <th>Model &amp; Firmware</th>
                            <th>Site / Group</th>
                            <th>Status</th>
                            <th>Clients</th>
                            <th>CPU &amp; RAM</th>
                            <th>Uptime</th>
                            <th class="text-center">Action</th>
                        </tr>
                    </thead>
                    <tbody>
                        ${aps.map((ap, idx) => `
                            <tr>
                                <td>
                                    <strong>${escapeHtml(ap.name)}</strong>
                                    <span style="display:block; font-size:11px; color:var(--text-muted);">${escapeHtml(ap.serial)} &bull; ${escapeHtml(ap.macaddr)}</span>
                                </td>
                                <td>
                                    <code>${escapeHtml(ap.ip_address)}</code>
                                    <span style="display:block; font-size:11px; color:var(--text-muted);">Pub: ${escapeHtml(ap.public_ip_address)}</span>
                                </td>
                                <td>
                                    <div>${escapeHtml(ap.model)}</div>
                                    <span style="font-size:11px; color:var(--text-muted);">${escapeHtml(ap.firmware_version)}</span>
                                </td>
                                <td>
                                    <div>${escapeHtml(ap.site)}</div>
                                    <span style="font-size:11px; color:var(--text-muted);">${escapeHtml(ap.group_name)}</span>
                                </td>
                                <td>${statusBadge(ap.status)}</td>
                                <td><span class="aruba-pill pill-ok">${ap.client_count}</span></td>
                                <td>${ap.status === 'UP' ? miniBars(ap.cpu, ap.mem) : '<span class="text-muted">-</span>'}</td>
                                <td>${escapeHtml(ap.uptime)}</td>
                                <td class="text-center">
                                    <button type="button" class="btn-action btn-detail" onclick="window.openArubaApModal(${idx})">Details</button>
                                </td>
                            </tr>
                        `).join('')}
                    </tbody>
                </table>
            </div>
        `;
    }

    function renderSwitchesTab(container) {
        const switches = arubaData?.switches || [];
        const ports = arubaData?.switch_ports || [];

        const swCardsHtml = switches.length
            ? `<div class="aruba-switch-grid">
                ${switches.map(sw => `
                    <div class="aruba-switch-card">
                        <div style="display:flex; justify-content:space-between; align-items:flex-start; gap:10px;">
                            <div>
                                <strong style="font-size:14px;">${escapeHtml(sw.name)}</strong>
                                <div style="font-size:11.5px; color:var(--text-muted);">
                                    ${escapeHtml(sw.model)} &bull; ${escapeHtml(sw.ip_address)} &bull; SN: ${escapeHtml(sw.serial)}
                                </div>
                            </div>
                            ${statusBadge(sw.status)}
                        </div>
                        <div class="aruba-kv-grid">
                            <div class="aruba-kv-item"><span class="aruba-kv-lbl">CPU / RAM</span><span class="aruba-kv-val">${sw.cpu}% / ${sw.mem}%</span></div>
                            <div class="aruba-kv-item"><span class="aruba-kv-lbl">PoE Used / Max</span><span class="aruba-kv-val">${sw.poe_consumption}W / ${sw.max_power || '-'}W</span></div>
                            <div class="aruba-kv-item"><span class="aruba-kv-lbl">Temperature</span><span class="aruba-kv-val">${sw.temperature !== null && sw.temperature !== undefined ? `${escapeHtml(sw.temperature)} °C` : '-'}</span></div>
                            <div class="aruba-kv-item"><span class="aruba-kv-lbl">Fan Speed</span><span class="aruba-kv-val">${escapeHtml(sw.fan_speed)}</span></div>
                            <div class="aruba-kv-item"><span class="aruba-kv-lbl">Firmware</span><span class="aruba-kv-val">${escapeHtml(sw.firmware_version)}</span></div>
                            <div class="aruba-kv-item"><span class="aruba-kv-lbl">Ports Up / Uptime</span><span class="aruba-kv-val">${sw.ports_up}/${sw.ports_total} &bull; ${escapeHtml(sw.uptime)}</span></div>
                        </div>
                    </div>
                `).join('')}
               </div>`
            : '<div style="padding: 20px; color: var(--text-muted);">No Switch data available yet.</div>';

        const filteredPorts = ports.filter(p => {
            if (portFilterType === 'up') return p.status === 'UP';
            if (portFilterType === 'poe') return p.has_poe && (p.power_consumption > 0 || String(p.poe_state).toLowerCase().includes('deliver'));
            if (portFilterType === 'uplink') return p.is_uplink;
            if (portFilterType === 'errors') return (p.in_errors + p.out_errors) > 0;
            return true;
        });

        const filterButtons = [
            ['all', `All (${ports.length})`],
            ['up', 'Up Only'],
            ['poe', 'PoE Active'],
            ['uplink', 'Uplink'],
            ['errors', 'Has Errors'],
        ].map(([k, lbl]) => `
            <button type="button" class="client-tab-btn ${portFilterType === k ? 'active' : ''}" onclick="window.setArubaPortFilter('${k}')">${lbl}</button>
        `).join('');

        const portsTableHtml = filteredPorts.length
            ? `<div class="table-responsive" style="padding: 0 20px 20px;">
                <table class="data-table">
                    <thead>
                        <tr>
                            <th>Switch &amp; Port</th>
                            <th>Status</th>
                            <th>Mode &amp; VLAN</th>
                            <th>Speed / Duplex</th>
                            <th>PoE</th>
                            <th>Rx / Tx</th>
                            <th>Errors (In/Out)</th>
                        </tr>
                    </thead>
                    <tbody>
                        ${filteredPorts.map(p => `
                            <tr>
                                <td>
                                    <strong>Port ${escapeHtml(p.port)}</strong>
                                    ${p.is_uplink ? '<span class="aruba-pill" style="margin-left:6px;">Uplink</span>' : ''}
                                    <span style="display:block; font-size:11px; color:var(--text-muted);">${escapeHtml(p.switch_name)}</span>
                                </td>
                                <td>${statusBadge(p.status)} <span style="font-size:11px; color:var(--text-muted);">${escapeHtml(p.oper_state)}</span></td>
                                <td>${escapeHtml(p.mode)} &bull; VLAN ${escapeHtml(p.vlan)}</td>
                                <td>${escapeHtml(p.speed)} / ${escapeHtml(p.duplex_mode)}</td>
                                <td>${p.has_poe ? `${escapeHtml(p.poe_state)} (${p.power_consumption}W)` : '<span class="text-muted">No PoE</span>'}</td>
                                <td>${p.rx_usage} / ${p.tx_usage}</td>
                                <td>${(p.in_errors + p.out_errors) > 0 ? `<span class="aruba-pill pill-crit">${p.in_errors} / ${p.out_errors}</span>` : `${p.in_errors} / ${p.out_errors}`}</td>
                            </tr>
                        `).join('')}
                    </tbody>
                </table>
               </div>`
            : '<div style="padding: 24px 20px; color: var(--text-muted);">No ports match this filter.</div>';

        container.innerHTML = `
            ${swCardsHtml}
            <div class="aruba-toolbar">
                <div style="font-size:13px; font-weight:700;">Switch Port Matrix</div>
                <div class="table-actions">${filterButtons}</div>
            </div>
            ${portsTableHtml}
        `;
    }

    function renderClientsTab(container) {
        const allClients = arubaData?.clients || [];
        const q = clientSearchQuery.trim().toLowerCase();
        const filtered = allClients.filter(c => {
            if (clientFilterType === 'wireless' && c.type !== 'Wireless') return false;
            if (clientFilterType === 'wired' && c.type !== 'Wired') return false;
            if (!q) return true;
            return [c.hostname, c.ip_address, c.macaddr, c.network, c.connected_device, c.os_type, c.manufacturer]
                .some(v => String(v || '').toLowerCase().includes(q));
        });

        const wCount = allClients.filter(c => c.type === 'Wireless').length;
        const dCount = allClients.filter(c => c.type === 'Wired').length;

        const filterBtns = [
            ['all', `All (${allClients.length})`],
            ['wireless', `Wireless (${wCount})`],
            ['wired', `Wired (${dCount})`],
        ].map(([k, lbl]) => `
            <button type="button" class="client-tab-btn ${clientFilterType === k ? 'active' : ''}" onclick="window.setArubaClientFilter('${k}')">${lbl}</button>
        `).join('');

        container.innerHTML = `
            <div class="aruba-toolbar">
                <div class="table-actions">${filterBtns}</div>
                <input type="text" class="aruba-search-input" id="arubaClientSearchInput" placeholder="Search hostname, IP, MAC, SSID, AP/Switch..." value="${escapeHtml(clientSearchQuery)}" oninput="window.setArubaClientSearch(this.value)" />
            </div>
            <div class="table-responsive" style="padding: 0 20px 20px;">
                <table class="data-table">
                    <thead>
                        <tr>
                            <th>Client &amp; OS</th>
                            <th>IP &amp; MAC</th>
                            <th>Type</th>
                            <th>SSID / VLAN</th>
                            <th>Connected Device</th>
                            <th>Signal / Radio or Port</th>
                            <th>Speed / Auth</th>
                        </tr>
                    </thead>
                    <tbody>
                        ${filtered.length ? filtered.map(c => `
                            <tr>
                                <td>
                                    <strong>${escapeHtml(c.hostname)}</strong>
                                    <span style="display:block; font-size:11px; color:var(--text-muted);">${escapeHtml(c.os_type)} &bull; ${escapeHtml(c.manufacturer)}</span>
                                </td>
                                <td>
                                    <code>${escapeHtml(c.ip_address)}</code>
                                    <span style="display:block; font-size:11px; color:var(--text-muted);">${escapeHtml(c.macaddr)}</span>
                                </td>
                                <td><span class="aruba-pill ${c.type === 'Wireless' ? 'pill-ok' : ''}">${escapeHtml(c.type)}</span></td>
                                <td>
                                    <strong>${escapeHtml(c.network)}</strong>
                                    <span style="display:block; font-size:11px; color:var(--text-muted);">VLAN ${escapeHtml(c.vlan)}</span>
                                </td>
                                <td>${escapeHtml(c.connected_device)}</td>
                                <td>
                                    <div>${escapeHtml(c.port_or_radio)}</div>
                                    <span style="font-size:11px; color:var(--text-muted);">
                                        ${c.signal_db !== null && c.signal_db !== undefined ? `${c.signal_db} dBm &bull; SNR ${c.snr ?? '-'} &bull; Health ${c.health ?? '-'}` : escapeHtml(c.signal_strength)}
                                    </span>
                                </td>
                                <td>
                                    <div>${c.speed ? `${escapeHtml(c.speed)} Mbps` : '-'}</div>
                                    <span style="font-size:11px; color:var(--text-muted);">${escapeHtml(c.auth_type)} / ${escapeHtml(c.user_role)}</span>
                                </td>
                            </tr>
                        `).join('') : '<tr><td colspan="7" style="text-align:center; padding:28px; color:var(--text-muted);">No clients match the selected filter.</td></tr>'}
                    </tbody>
                </table>
            </div>
        `;
    }

    function renderSecurityTab(container) {
        const rapids = arubaData?.rapids || {};
        const rogue = rapids.rogue || [];
        const interfering = rapids.interfering || [];
        const suspect = rapids.suspect || [];
        const wids = rapids.wids_events || [];

        const btns = [
            ['rogue', `Rogue APs (${rogue.length})`],
            ['wids', `WIDS Events (${wids.length})`],
            ['interfering', `Interfering (${interfering.length})`],
            ['suspect', `Suspect (${suspect.length})`],
        ].map(([k, lbl]) => `
            <button type="button" class="client-tab-btn ${securitySubTab === k ? 'active' : ''}" onclick="window.setArubaSecurityTab('${k}')">${lbl}</button>
        `).join('');

        const q = securitySearchQuery.trim().toLowerCase();
        let bodyHtml = '';
        if (securitySubTab === 'wids') {
            const rows = wids.filter(w => !q || [w.attack_type, w.description, w.detected_ap, w.macaddr].some(v => String(v || '').toLowerCase().includes(q)));
            bodyHtml = `
                <table class="data-table">
                    <thead><tr><th>Attack / Event Type</th><th>Level</th><th>Detected By AP</th><th>MAC &amp; Band</th><th>Description</th><th>Event Time</th></tr></thead>
                    <tbody>
                        ${rows.length ? rows.map(w => `
                            <tr>
                                <td><strong>${escapeHtml(w.attack_type)}</strong></td>
                                <td><span class="aruba-pill pill-crit">${escapeHtml(w.level)}</span></td>
                                <td>${escapeHtml(w.detected_ap)}</td>
                                <td>${escapeHtml(w.macaddr)} <span style="font-size:11px; color:var(--text-muted);">${escapeHtml(w.radio_band)}</span></td>
                                <td style="font-size:12px;">${escapeHtml(w.description)}</td>
                                <td style="font-size:12px; color:var(--text-secondary);">${escapeHtml(w.event_time)}</td>
                            </tr>
                        `).join('') : '<tr><td colspan="6" style="text-align:center; padding:24px; color:var(--text-muted);">No WIDS events found.</td></tr>'}
                    </tbody>
                </table>
            `;
        } else {
            const map = { rogue, interfering, suspect };
            const rows = (map[securitySubTab] || []).filter(r => !q || [r.ssid, r.id, r.mac_vendor, r.detected_by, r.classification].some(v => String(v || '').toLowerCase().includes(q)));
            bodyHtml = `
                <table class="data-table">
                    <thead><tr><th>SSID / BSSID</th><th>Vendor</th><th>Classification</th><th>Signal &amp; Encryption</th><th>Detected By</th><th>Last Seen</th></tr></thead>
                    <tbody>
                        ${rows.length ? rows.map(r => `
                            <tr>
                                <td><strong>${escapeHtml(r.ssid)}</strong><span style="display:block; font-size:11px; color:var(--text-muted);">${escapeHtml(r.id)}</span></td>
                                <td>${escapeHtml(r.mac_vendor)}</td>
                                <td><span class="aruba-pill ${securitySubTab === 'rogue' ? 'pill-crit' : 'pill-warn'}">${escapeHtml(r.classification)}</span></td>
                                <td>${r.signal ?? '-'} dBm &bull; ${escapeHtml(r.encryption)}</td>
                                <td>${escapeHtml(r.detected_by)}</td>
                                <td style="font-size:12px; color:var(--text-secondary);">${escapeHtml(r.last_seen)}</td>
                            </tr>
                        `).join('') : '<tr><td colspan="6" style="text-align:center; padding:24px; color:var(--text-muted);">No entries in this category.</td></tr>'}
                    </tbody>
                </table>
            `;
        }

        container.innerHTML = `
            <div class="aruba-toolbar">
                <div class="table-actions">${btns}</div>
                <input type="text" class="aruba-search-input" id="arubaSecuritySearchInput" placeholder="Search SSID, MAC, vendor, attack..." value="${escapeHtml(securitySearchQuery)}" oninput="window.setArubaSecuritySearch(this.value)" />
            </div>
            <div class="table-responsive" style="padding: 0 20px 20px;">${bodyHtml}</div>
        `;
    }

    function renderLicensingTab(container) {
        const subs = arubaData?.subscriptions || [];
        const fws = arubaData?.firmware_versions || [];
        const q = fwSearchQuery.trim().toLowerCase();
        const filteredFw = fws.filter(f => !q || String(f.firmware_version || '').toLowerCase().includes(q) || String(f.release_status || '').toLowerCase().includes(q));

        container.innerHTML = `
            <div style="padding: 14px 20px 20px; display: flex; flex-direction: column; gap: 20px;">
                <div>
                    <div class="aruba-subcard-title">
                        <span>Subscriptions &amp; Licensing</span>
                        <span class="aruba-pill">${subs.length} Subscriptions</span>
                    </div>
                    <div class="table-responsive">
                        <table class="data-table">
                            <thead><tr><th>App / License Type</th><th>SKU</th><th>Qty / Avail</th><th>Status</th><th>Start Date</th><th>End Date</th><th>Key</th></tr></thead>
                            <tbody>
                                ${subs.length ? subs.map(s => {
                                    const expBadge = s.days_left !== null && s.days_left <= 60
                                        ? `<span class="aruba-pill pill-warn">${s.days_left}d left</span>`
                                        : (s.days_left !== null ? `<span class="aruba-pill pill-ok">${s.days_left}d left</span>` : '');
                                    return `
                                        <tr>
                                            <td><strong>${escapeHtml(s.app_name)}</strong><span style="display:block; font-size:11px; color:var(--text-muted);">${escapeHtml(s.license_type)}</span></td>
                                            <td>${escapeHtml(s.sku)}</td>
                                            <td>${s.quantity} / ${s.available}</td>
                                            <td><span class="aruba-pill ${s.active ? 'pill-ok' : 'pill-crit'}">${escapeHtml(s.status)}</span></td>
                                            <td style="font-size:12px;">${escapeHtml(s.start_date)}</td>
                                            <td style="font-size:12px;">${escapeHtml(s.end_date)} ${expBadge}</td>
                                            <td>${escapeHtml(s.subscription_key_masked)}</td>
                                        </tr>
                                    `;
                                }).join('') : '<tr><td colspan="7" style="text-align:center; padding:24px; color:var(--text-muted);">No subscription data available yet.</td></tr>'}
                            </tbody>
                        </table>
                    </div>
                </div>

                <div>
                    <div class="aruba-subcard-title">
                        <span>IAP Firmware Versions Reference</span>
                        <input type="text" class="aruba-search-input" id="arubaFwSearchInput" placeholder="Filter firmware version..." value="${escapeHtml(fwSearchQuery)}" oninput="window.setArubaFwSearch(this.value)" />
                    </div>
                    <div class="table-responsive" style="max-height: 260px; overflow-y: auto;">
                        <table class="data-table">
                            <thead><tr><th>Firmware Version</th><th>Release Status</th><th>Create Date</th></tr></thead>
                            <tbody>
                                ${filteredFw.length ? filteredFw.map(f => `
                                    <tr>
                                        <td>${escapeHtml(f.firmware_version || '-')}</td>
                                        <td><span class="aruba-pill">${escapeHtml(f.release_status || '-')}</span></td>
                                        <td style="font-size:12px;">${escapeHtml(f.create_date || '-')}</td>
                                    </tr>
                                `).join('') : '<tr><td colspan="3" style="text-align:center; padding:20px; color:var(--text-muted);">No firmware version data available.</td></tr>'}
                            </tbody>
                        </table>
                    </div>
                </div>
            </div>
        `;
    }

    function renderAppRfTab(container) {
        const apprf = arubaData?.apprf || {};
        const result = apprf.result;
        const hasItems = Array.isArray(result) ? result.length > 0 : (result && typeof result === 'object' && Object.keys(result).length > 0);

        container.innerHTML = `
            <div style="padding: 16px 20px 20px;">
                <div class="aruba-subcard">
                    <div class="aruba-subcard-title">
                        <span>AppRF TopStats (/apprf/v1/topstats)</span>
                        <span class="aruba-pill">HTTP 200</span>
                    </div>
                    ${hasItems
                        ? `<pre style="background:rgba(10,8,20,0.6); padding:12px; border-radius:8px; overflow:auto; font-size:12px; color:#cbd5e1;">${escapeHtml(JSON.stringify(result, null, 2))}</pre>`
                        : `<div style="color: var(--text-muted); font-size: 12.5px;">Endpoint <code>/apprf/v1/topstats</code> responded with <code>200 OK</code>, but the <code>result</code> payload is currently empty (DPI/AppRF has not generated top stats yet or requires additional filter parameters).</div>`}
                </div>
            </div>
        `;
    }

    function renderActiveTab() {
        const body = document.getElementById('arubaTabContent');
        if (!body) return;

        document.querySelectorAll('.aruba-tab-btn').forEach(btn => {
            btn.classList.toggle('active', btn.getAttribute('data-aruba-tab') === activeTab);
        });

        if (activeTab === 'overview') renderOverviewTab(body);
        else if (activeTab === 'aps') renderApsTab(body);
        else if (activeTab === 'switches') renderSwitchesTab(body);
        else if (activeTab === 'clients') renderClientsTab(body);
        else if (activeTab === 'security') renderSecurityTab(body);
        else if (activeTab === 'licensing') renderLicensingTab(body);
        else if (activeTab === 'apprf') renderAppRfTab(body);
    }

    function renderAll() {
        renderHeaderAndKpis();
        renderActiveTab();
    }

    window.switchArubaTab = function (tab) {
        activeTab = tab;
        renderActiveTab();
    };
    window.setArubaPortFilter = function (f) {
        portFilterType = f;
        renderActiveTab();
    };
    window.setArubaClientFilter = function (f) {
        clientFilterType = f;
        renderActiveTab();
    };
    window.setArubaClientSearch = function (val) {
        clientSearchQuery = val;
        renderActiveTab();
        const inp = document.getElementById('arubaClientSearchInput');
        if (inp) {
            inp.focus();
            inp.setSelectionRange(val.length, val.length);
        }
    };
    window.setArubaSecurityTab = function (t) {
        securitySubTab = t;
        renderActiveTab();
    };
    window.setArubaSecuritySearch = function (val) {
        securitySearchQuery = val;
        renderActiveTab();
        const inp = document.getElementById('arubaSecuritySearchInput');
        if (inp) {
            inp.focus();
            inp.setSelectionRange(val.length, val.length);
        }
    };
    window.setArubaFwSearch = function (val) {
        fwSearchQuery = val;
        renderActiveTab();
        const inp = document.getElementById('arubaFwSearchInput');
        if (inp) {
            inp.focus();
            inp.setSelectionRange(val.length, val.length);
        }
    };

    window.openArubaApModal = function (idx) {
        const ap = (arubaData?.aps || [])[idx];
        const modal = document.getElementById('arubaDeviceModal');
        const body = document.getElementById('arubaDeviceModalBody');
        const title = document.getElementById('arubaDeviceModalTitle');
        if (!ap || !modal || !body || !title) return;

        title.textContent = `AP Detail: ${ap.name}`;
        const radiosHtml = (ap.radios || []).length
            ? ap.radios.map(r => `
                <tr>
                    <td>Radio ${escapeHtml(r.index ?? '-')}</td>
                    <td>${escapeHtml(r.band)}</td>
                    <td>Ch ${escapeHtml(r.channel)}</td>
                    <td>${escapeHtml(r.status)}</td>
                    <td>${r.tx_power ?? '-'} dBm</td>
                    <td>${r.utilization ?? '-'}%</td>
                </tr>
            `).join('')
            : '<tr><td colspan="6" style="text-align:center; color:var(--text-muted);">No radio entries</td></tr>';

        body.innerHTML = `
            <div class="aruba-kv-grid">
                <div class="aruba-kv-item"><span class="aruba-kv-lbl">Serial</span><span class="aruba-kv-val">${escapeHtml(ap.serial)}</span></div>
                <div class="aruba-kv-item"><span class="aruba-kv-lbl">MAC</span><span class="aruba-kv-val">${escapeHtml(ap.macaddr)}</span></div>
                <div class="aruba-kv-item"><span class="aruba-kv-lbl">Model</span><span class="aruba-kv-val">${escapeHtml(ap.model)}</span></div>
                <div class="aruba-kv-item"><span class="aruba-kv-lbl">Firmware</span><span class="aruba-kv-val">${escapeHtml(ap.firmware_version)}</span></div>
                <div class="aruba-kv-item"><span class="aruba-kv-lbl">Swarm Master</span><span class="aruba-kv-val">${ap.swarm_master ? 'Yes' : 'No'} (${escapeHtml(ap.swarm_name)})</span></div>
                <div class="aruba-kv-item"><span class="aruba-kv-lbl">Deployment</span><span class="aruba-kv-val">${escapeHtml(ap.deployment_mode)}</span></div>
            </div>
            <div style="margin-top:14px;">
                <div style="font-size:12.5px; font-weight:700; margin-bottom:6px;">Active SSIDs</div>
                <div style="display:flex; gap:6px; flex-wrap:wrap;">
                    ${(ap.ssids || []).length ? ap.ssids.map(s => `<span class="aruba-pill pill-ok">${escapeHtml(s)}</span>`).join('') : '<span class="text-muted">-</span>'}
                </div>
            </div>
            <div style="margin-top:14px;">
                <div style="font-size:12.5px; font-weight:700; margin-bottom:6px;">Radios</div>
                <table class="data-table">
                    <thead><tr><th>Radio</th><th>Band</th><th>Channel</th><th>Status</th><th>Tx Power</th><th>Util</th></tr></thead>
                    <tbody>${radiosHtml}</tbody>
                </table>
            </div>
        `;
        modal.style.display = 'flex';
    };

    window.closeArubaDeviceModal = function () {
        const modal = document.getElementById('arubaDeviceModal');
        if (modal) modal.style.display = 'none';
    };

    window.syncArubaCentralNow = async function () {
        const btn = document.getElementById('btnArubaSyncNow');
        if (btn) {
            btn.disabled = true;
            btn.textContent = 'Syncing...';
        }
        try {
            const res = await fetch('/api/aruba/sync', { method: 'POST', cache: 'no-store' });
            const json = await res.json();
            if (json && json.data) {
                arubaData = json.data;
                renderAll();
            }
        } catch (err) {
            console.error('Aruba Central sync error:', err);
        } finally {
            if (btn) {
                btn.disabled = false;
                btn.textContent = 'Sync Now';
            }
        }
    };

    async function refreshOverviewBackground() {
        try {
            const res = await fetch('/api/aruba/overview', { cache: 'no-store' });
            if (!res.ok) return;
            const json = await res.json();
            if (json && json.success && json.data) {
                arubaData = json.data;
                renderAll();
            }
        } catch (err) {
            console.debug('Aruba background overview refresh skipped:', err);
        }
    }

    document.addEventListener('DOMContentLoaded', () => {
        renderAll();
        setInterval(refreshOverviewBackground, 60000);
    });
})();
