(() => {
  const $ = (id) => document.getElementById(id);

  const state = {
    subscriptions: [],
    servers: [],
    settings: {},
    vpn: { connected: false, mode: "vpn_tun" },
    capabilities: {},
    filter: "all",
    search: "",
    sortByPing: false,
    collapsed: new Set(),
    testing: false,
    testAbort: false,
    connecting: false,
    editingSubId: null,
    qrServerId: null,
    qrServerUri: "",
    rawLogs: [],
    chartDown: new Array(40).fill(0),
    chartUp: new Array(40).fill(0),
    trafficTimer: null,
  };

  async function api(path, opts = {}) {
    const headers = Object.assign(
      { "X-PD-Token": window.__PD_TOKEN__ || "" },
      opts.body ? { "Content-Type": "application/json" } : {},
      opts.headers || {}
    );
    const res = await fetch(path, Object.assign({}, opts, { headers }));
    let data = null;
    try { data = await res.json(); } catch (_) {}
    if (!res.ok) {
      throw new Error((data && data.error) || `HTTP ${res.status}`);
    }
    return data || {};
  }

  function toast(msg, kind = "") {
    const host = $("toastHost");
    const el = document.createElement("div");
    el.className = `toast ${kind}`;
    el.textContent = msg;
    host.appendChild(el);
    setTimeout(() => el.remove(), 3400);
  }

  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function fmtBytes(b) {
    if (!b || b < 0) return "0 B";
    const u = ["B", "KB", "MB", "GB", "TB"];
    let i = 0;
    let v = b;
    while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
    return `${v.toFixed(i > 1 ? 2 : i === 1 ? 1 : 0)} ${u[i]}`;
  }

  function fmtSpeed(bps) {
    return `${fmtBytes(bps)}/s`;
  }

  function fmtUptime(startedAt) {
    if (!startedAt) return "";
    const diff = Math.max(0, Math.floor(Date.now() / 1000) - startedAt);
    const h = String(Math.floor(diff / 3600)).padStart(2, "0");
    const m = String(Math.floor((diff % 3600) / 60)).padStart(2, "0");
    const s = String(diff % 60).padStart(2, "0");
    return `${h}:${m}:${s}`;
  }

  function modeLabel(m) {
    return m === "local_proxy" || m === "system_proxy" ? "Local Proxy" : "VPN (TUN)";
  }

  async function copyText(text) {
    if (window.AndroidBridge && typeof window.AndroidBridge.copyToClipboard === "function") {
      window.AndroidBridge.copyToClipboard(String(text));
      toast("Link copied", "ok");
      return;
    }
    try {
      await navigator.clipboard.writeText(text);
      toast("Link copied", "ok");
    } catch (_) {}
  }

  async function readClipboardText() {
    if (window.AndroidBridge && typeof window.AndroidBridge.readClipboard === "function") {
      return window.AndroidBridge.readClipboard() || "";
    }
    return await navigator.clipboard.readText();
  }

  function applyTheme(theme) {
    const t = theme === "dark" ? "dark" : "light";
    document.documentElement.setAttribute("data-theme", t);
    $("themeIconSun").style.display = t === "dark" ? "" : "none";
    $("themeIconMoon").style.display = t === "dark" ? "none" : "";
  }

  function renderModeSwitcher() {
    const activeMode = state.vpn.connected ? state.vpn.mode : (state.settings.connection_mode || "vpn_tun");
    document.querySelectorAll("#modeSwitcher .mode-btn").forEach((btn) => {
      const m = btn.dataset.mode;
      btn.classList.toggle("active", m === activeMode);
      btn.disabled = false;
    });
    $("adminBanner").style.display = "none";
    $("ksBanner").style.display = state.vpn && state.vpn.kill_switch_tripped ? "flex" : "none";
  }

  function renderHero() {
    const v = state.vpn || {};
    const card = $("heroCard");
    const btn = $("btnPower");
    card.classList.toggle("connected", !!v.connected);
    btn.classList.toggle("connected", !!v.connected);
    btn.classList.toggle("connecting", state.connecting);

    $("statusLabel").textContent = state.connecting
      ? "Connecting..."
      : v.connected
      ? "Connected"
      : "Disconnected";
    $("enginePill").textContent = modeLabel(v.connected ? v.mode : (state.settings.connection_mode || "vpn_tun"));
    $("uptimeLabel").textContent = v.connected ? fmtUptime(v.connected_at) : "";

    const pingBtn = $("livePingBtn");
    const pingText = $("livePingText");
    if (v.connected) {
      $("heroServerName").textContent = v.server_name || "Active Server";
      pingBtn.style.display = "";
      pingBtn.classList.remove("good", "mid", "bad");
      if (typeof v.ping_ms === "number" && v.ping_ms > 0) {
        pingText.textContent = `${v.ping_ms} ms`;
        pingBtn.classList.add(v.ping_ms < 250 ? "good" : v.ping_ms < 550 ? "mid" : "bad");
      } else {
        pingText.textContent = "Ping";
      }
    } else {
      const last = state.servers.find((s) => s.id === state.settings.last_server_id);
      $("heroServerName").textContent = last ? last.name : "Select a server or click Connect";
      pingBtn.style.display = "none";
    }
    renderModeSwitcher();
  }

  function isGeminiOk(s) {
    return (s.gemini || "").toUpperCase() === "OK";
  }

  function isGeminiBlocked(s) {
    const g = (s.gemini || "").toLowerCase();
    return g === "blocked" || g === "fail";
  }

  function filteredServers(list) {
    const q = state.search.trim().toLowerCase();
    let out = list.filter((s) => {
      if (state.filter === "gemini" && !isGeminiOk(s)) return false;
      if (state.filter === "favorites" && !s.favorite) return false;
      if (q && !`${s.name} ${s.protocol} ${s.country || ""}`.toLowerCase().includes(q)) return false;
      return true;
    });
    if (state.sortByPing) {
      out = out.slice().sort((a, b) => {
        const pa = typeof a.ping_ms === "number" ? a.ping_ms : 999999;
        const pb = typeof b.ping_ms === "number" ? b.ping_ms : 999999;
        return pa - pb;
      });
    }
    return out;
  }

  function pingClass(s) {
    if (typeof s.ping_ms === "number") {
      return s.ping_ms < 250 ? "good" : s.ping_ms < 550 ? "mid" : "bad";
    }
    return s.tested_at ? "bad" : "none";
  }

  function pingLabel(s) {
    if (typeof s.ping_ms === "number") return `${s.ping_ms} ms`;
    if (s.tested_at) return "Down";
    return "—";
  }

  function geminiHtml(s) {
    if (isGeminiOk(s)) return `<span class="gemini-badge ok">Gemini OK</span>`;
    if (isGeminiBlocked(s)) return `<span class="gemini-badge no">Blocked</span>`;
    return `<span class="gemini-badge none">—</span>`;
  }

  function renderServerRowHtml(s) {
    const isActive = state.vpn.connected && state.vpn.server_id === s.id;
    const noteHtml = s.note ? `<span class="srv-note" title="${esc(s.note)}">${esc(s.note)}</span>` : "";
    return `
      <div class="server-row ${isActive ? "active" : ""}" data-id="${esc(s.id)}">
        <div class="srv-main">
          <span class="srv-flag">${esc(s.country || "—")}</span>
          <span class="srv-name" title="${esc(s.name)}">${esc(s.name)}</span>
          ${noteHtml}
        </div>
        <span class="proto-tag">${esc(s.protocol)}</span>
        ${geminiHtml(s)}
        <span class="ping-badge ${pingClass(s)}">${pingLabel(s)}</span>
        <div class="row-actions">
          <button class="row-act" data-act="test" title="Test Ping & Gemini">⚡</button>
          <button class="row-act" data-act="qr" title="QR Code & Note">⊞</button>
          <button class="row-act ${s.favorite ? "fav" : ""}" data-act="fav" title="Star">${s.favorite ? "★" : "☆"}</button>
          <button class="row-act" data-act="copy" title="Copy Link">⧉</button>
          <button class="row-act" data-act="del" title="Delete">✕</button>
        </div>
      </div>`;
  }

  function updateServerRowInPlace(s) {
    const row = document.querySelector(`.server-row[data-id="${CSS.escape(s.id)}"]`);
    if (!row) return;
    const flag = row.querySelector(".srv-flag");
    if (flag) flag.textContent = s.country || "—";
    const gem = row.querySelector(".gemini-badge");
    if (gem) {
      gem.className = `gemini-badge ${isGeminiOk(s) ? "ok" : isGeminiBlocked(s) ? "no" : "none"}`;
      gem.textContent = isGeminiOk(s) ? "Gemini OK" : isGeminiBlocked(s) ? "Blocked" : "—";
    }
    const ping = row.querySelector(".ping-badge");
    if (ping) {
      ping.className = `ping-badge ${pingClass(s)}`;
      ping.textContent = pingLabel(s);
    }
  }

  function setRowTesting(id) {
    const row = document.querySelector(`.server-row[data-id="${CSS.escape(id)}"]`);
    if (!row) return;
    const ping = row.querySelector(".ping-badge");
    if (ping) {
      ping.className = "ping-badge none";
      ping.textContent = "...";
    }
  }

  function renderGroups() {
    const container = $("groupsContainer");
    const manualAll = state.servers.filter((s) => !s.source_id);
    const manualList = filteredServers(manualAll);

    const blocks = [];

    if (manualAll.length > 0 || state.subscriptions.length === 0) {
      const collapsed = state.collapsed.has("manual") ? "collapsed" : "";
      blocks.push(`
        <div class="group-card ${collapsed}" data-group="manual">
          <div class="group-head" data-toggle="manual">
            <div class="group-head-left">
              <svg class="chevron" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><polyline points="6 9 12 15 18 9"/></svg>
              <span class="group-title">Manual Servers</span>
              <span class="group-count">${manualList.length}</span>
            </div>
            <div class="group-head-right">
              <button class="btn btn-ghost btn-sm" data-gact="add-manual">+ Add</button>
              ${manualAll.length ? `<button class="btn btn-ghost btn-sm" data-gact="clear-manual">Clear</button>` : ""}
            </div>
          </div>
          <div class="group-body">
            ${manualList.length ? manualList.map(renderServerRowHtml).join("") : `<div class="empty-state">No manual servers yet. Click <b>Paste</b> or <b>+ Server</b> to add one.</div>`}
          </div>
        </div>`);
    }

    for (const sub of state.subscriptions) {
      const subAll = state.servers.filter((s) => s.source_id === sub.id);
      const subList = filteredServers(subAll);
      const collapsed = state.collapsed.has(sub.id) ? "collapsed" : "";
      let quotaHtml = "";
      if (sub.usage && sub.usage.total > 0) {
        const used = (sub.usage.upload || 0) + (sub.usage.download || 0);
        const pct = Math.min(100, Math.round((used / sub.usage.total) * 100));
        quotaHtml = `
          <div class="sub-quota">
            <span>${fmtBytes(used)} / ${fmtBytes(sub.usage.total)}</span>
            <div class="quota-bar"><div class="quota-fill" style="width:${pct}%"></div></div>
          </div>`;
      }
      blocks.push(`
        <div class="group-card ${collapsed}" data-group="${esc(sub.id)}">
          <div class="group-head" data-toggle="${esc(sub.id)}">
            <div class="group-head-left">
              <svg class="chevron" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><polyline points="6 9 12 15 18 9"/></svg>
              <span class="group-title">${esc(sub.name)}</span>
              <span class="group-count">${subList.length}</span>
              ${quotaHtml}
            </div>
            <div class="group-head-right">
              <button class="btn btn-ghost btn-sm" data-gact="update-sub" data-sub="${esc(sub.id)}">↻ Update</button>
              <button class="btn btn-ghost btn-sm" data-gact="edit-sub" data-sub="${esc(sub.id)}">Edit</button>
              <button class="btn btn-ghost btn-sm" data-gact="del-sub" data-sub="${esc(sub.id)}">Delete</button>
            </div>
          </div>
          <div class="group-body">
            ${subList.length ? subList.map(renderServerRowHtml).join("") : `<div class="empty-state">No matching servers in this subscription.</div>`}
          </div>
        </div>`);
    }

    container.innerHTML = blocks.join("");
  }

  function populateSettings() {
    const s = state.settings || {};
    $("setMode").value = (s.connection_mode === "local_proxy" || s.connection_mode === "system_proxy") ? "local_proxy" : "vpn_tun";
    $("setRouting").value = s.routing_mode || "bypass_iran";
    $("setBlockQuic").checked = s.block_quic !== false;
    $("setBlockAds").checked = !!s.block_ads;
    $("setAllowLan").checked = !!s.allow_lan;
    $("setIpv6").checked = !!s.enable_ipv6;
    $("setAutoStart").checked = !!s.auto_start;
    $("setAutoConnect").checked = !!s.auto_connect;
    $("setRemoteDns").value = s.remote_dns || "1.1.1.1";
    $("setDirectDns").value = s.direct_dns || "auto";
    $("setDomainStrategy").value = s.domain_strategy || "AsIs";
    $("setSniffing").checked = s.sniffing_enabled !== false;
    $("setMux").checked = !!s.mux_enabled;
    $("setMuxConc").value = s.mux_concurrency || 8;
    $("setFragment").checked = !!s.fragment_enabled;
    $("setFragLen").value = s.fragment_length || "10-20";
    $("setFragInt").value = s.fragment_interval || "10-20";
    $("setMtu").value = s.tun_mtu || 1500;
    $("setSocksPort").value = s.socks_port || 10828;
    $("setHttpPort").value = s.http_port || 10829;
    $("setTestUrl").value = s.test_url || "http://www.gstatic.com/generate_204";
    $("setTestConc").value = s.test_concurrency || 10;
    $("setGeoSource").value = s.geo_source || "iran";
    $("setKillSwitch").checked = !!s.kill_switch;
    $("setHotkey").checked = s.hotkey_enabled !== false;
    $("setSubAutoUpdate").value = String(s.sub_auto_update_hours || 0);
    $("setSplitMode").value = s.split_tunnel_mode || "off";
    $("setSplitApps").value = (s.split_tunnel_apps || []).join("\n");
    $("setCustomDirect").value = (s.custom_direct_domains || []).join("\n");
    $("setCustomProxy").value = (s.custom_proxy_domains || []).join("\n");
  }

  function renderStatsDetails() {
    const v = state.vpn || {};
    const s = state.settings || {};
    $("statsEngineSummary").textContent = v.connected
      ? `${v.server_name || "Connected"} • ${modeLabel(v.mode)}`
      : "Disconnected";
    $("statsKvGrid").innerHTML = `
      <div class="kv-item"><span class="kv-k">Engine</span><span class="kv-v">${esc(modeLabel(v.connected ? v.mode : s.connection_mode))}</span></div>
      <div class="kv-item"><span class="kv-k">Routing</span><span class="kv-v">${esc(s.routing_mode || "bypass_iran")}</span></div>
      <div class="kv-item"><span class="kv-k">SOCKS5 / HTTP</span><span class="kv-v">${s.socks_port || 10828} / ${s.http_port || 10829}</span></div>
      <div class="kv-item"><span class="kv-k">Block QUIC</span><span class="kv-v">${s.block_quic !== false ? "Enabled" : "Disabled"}</span></div>
      <div class="kv-item"><span class="kv-k">Remote DNS</span><span class="kv-v">${esc(s.remote_dns || "1.1.1.1")}</span></div>
      <div class="kv-item"><span class="kv-k">Uptime</span><span class="kv-v">${v.connected ? fmtUptime(v.connected_at) : "—"}</span></div>
    `;
  }

  function drawChart() {
    const canvas = $("trafficChart");
    if (!canvas || !canvas.offsetWidth) return;
    const dpr = window.devicePixelRatio || 1;
    const w = canvas.offsetWidth;
    const h = 160;
    if (canvas.width !== w * dpr) {
      canvas.width = w * dpr;
      canvas.height = h * dpr;
    }
    const ctx = canvas.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);

    const maxVal = Math.max(10240, ...state.chartDown, ...state.chartUp);
    const drawLine = (arr, color, fill) => {
      ctx.beginPath();
      arr.forEach((v, i) => {
        const x = (i / (arr.length - 1)) * w;
        const y = h - 8 - (v / maxVal) * (h - 20);
        if (i === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      });
      ctx.strokeStyle = color;
      ctx.lineWidth = 2;
      ctx.stroke();
      ctx.lineTo(w, h);
      ctx.lineTo(0, h);
      ctx.closePath();
      ctx.fillStyle = fill;
      ctx.fill();
    };
    drawLine(state.chartDown, "#16a34a", "rgba(22, 163, 74, 0.13)");
    drawLine(state.chartUp, "#0d9488", "rgba(13, 148, 136, 0.10)");
  }

  async function refreshState() {
    try {
      const data = await api("/api/state");
      state.subscriptions = data.subscriptions || [];
      state.servers = data.servers || [];
      state.settings = data.settings || {};
      state.vpn = data.vpn || { connected: false };
      state.capabilities = data.capabilities || {};
      applyTheme(state.settings.theme);
      renderHero();
      renderGroups();
      populateSettings();
      renderStatsDetails();
    } catch (e) {
      toast(e.message || "Failed to load app state", "err");
    }
  }

  async function pollTraffic() {
    if (document.hidden) return;
    try {
      const t = await api("/api/traffic");
      if (t.vpn) state.vpn = t.vpn;
      const rx = t.rx_bps || 0;
      const tx = t.tx_bps || 0;
      $("heroDown").textContent = fmtSpeed(rx);
      $("heroUp").textContent = fmtSpeed(tx);
      $("statDownSpeed").textContent = fmtSpeed(rx);
      $("statUpSpeed").textContent = fmtSpeed(tx);
      $("statDownTotal").textContent = fmtBytes(t.rx_total || 0);
      $("statUpTotal").textContent = fmtBytes(t.tx_total || 0);
      if (state.vpn.connected) {
        $("uptimeLabel").textContent = fmtUptime(state.vpn.connected_at);
      }
      state.chartDown.push(rx); state.chartDown.shift();
      state.chartUp.push(tx); state.chartUp.shift();
      if ($("view-stats").classList.contains("active")) {
        drawChart();
        renderStatsDetails();
      }
    } catch (_) {}
  }

  async function loadCoreInfo() {
    try {
      const r = await api("/api/core/info");
      const c = r.core_info || {};
      $("infoXray").textContent = c.xray_version || "Not found";
      $("infoSingbox").textContent = c.singbox_version || "Not found";
      $("infoGeo").textContent = `${c.geoip_exists ? fmtBytes(c.geoip_size) : "Missing"} / ${c.geosite_exists ? fmtBytes(c.geosite_size) : "Missing"}`;
    } catch (_) {}
  }

  function renderLogs() {
    const q = ($("logSearchInput").value || "").trim().toLowerCase();
    const filtered = q ? state.rawLogs.filter((l) => l.toLowerCase().includes(q)) : state.rawLogs;
    $("logBox").textContent = filtered.length ? filtered.join("\n") : "No logs yet.";
    $("logBox").scrollTop = $("logBox").scrollHeight;
  }

  async function loadLogs() {
    try {
      const r = await api("/api/logs");
      state.rawLogs = r.logs || [];
      renderLogs();
    } catch (_) {}
  }

  async function openQrModal(sid) {
    try {
      const r = await api(`/api/servers/${encodeURIComponent(sid)}/qr`);
      if (!r.ok) return toast(r.error || "QR error", "err");
      state.qrServerId = sid;
      state.qrServerUri = r.uri || "";
      $("modalQrTitle").textContent = r.name || "Server QR & Note";
      $("qrSvgHost").innerHTML = r.svg || "";
      $("qrNoteInput").value = r.note || "";
      $("modalQr").style.display = "grid";
    } catch (e) { toast(e.message || "QR error", "err"); }
  }

  async function connectServer(serverId) {
    if (state.connecting) return;
    state.connecting = true;
    renderHero();
    try {
      const r = await api("/api/vpn/connect", {
        method: "POST",
        body: JSON.stringify({ id: serverId }),
      });
      if (!r.ok) {
        toast(r.error || "Connection failed", "err");
      } else {
        state.vpn = r.vpn;
        state.settings.last_server_id = serverId;
        toast(`Connected to ${r.vpn.server_name}`, "ok");
      }
    } catch (e) {
      toast(e.message || "Connection failed", "err");
    } finally {
      state.connecting = false;
      renderHero();
      renderGroups();
    }
  }

  async function disconnectVpn() {
    try {
      const r = await api("/api/vpn/disconnect", { method: "POST" });
      state.vpn = r.vpn || { connected: false, mode: state.settings.connection_mode };
      toast("Disconnected");
      renderHero();
      renderGroups();
    } catch (e) {
      toast(e.message || "Disconnect failed", "err");
    }
  }

  async function quickConnectBest() {
    if (state.connecting) return;
    state.connecting = true;
    renderHero();
    try {
      const r = await api("/api/vpn/quick-connect", {
        method: "POST",
        body: JSON.stringify({ prefer_best: true }),
      });
      if (!r.ok) toast(r.error || "No server available", "err");
      else {
        state.vpn = r.vpn;
        if (r.last_server_id) state.settings.last_server_id = r.last_server_id;
        toast(`Connected to ${r.vpn.server_name}`, "ok");
      }
    } catch (e) {
      toast(e.message || "Quick connect failed", "err");
    } finally {
      state.connecting = false;
      renderHero();
      renderGroups();
    }
  }

  async function pingActiveVpn() {
    if (!state.vpn.connected) return;
    $("livePingText").textContent = "...";
    try {
      const r = await api("/api/vpn/ping", { method: "POST" });
      if (r.ok && typeof r.ping_ms === "number") {
        state.vpn.ping_ms = r.ping_ms;
        const srv = state.servers.find((s) => s.id === state.vpn.server_id);
        if (srv) { srv.ping_ms = r.ping_ms; updateServerRowInPlace(srv); }
      } else {
        state.vpn.ping_ms = null;
        toast(r.error || "Ping failed", "err");
      }
    } catch (e) {
      toast(e.message || "Ping failed", "err");
    }
    renderHero();
  }

  async function testOneServer(id) {
    setRowTesting(id);
    try {
      const r = await api("/api/test", {
        method: "POST",
        body: JSON.stringify({ id, ping_only: false }),
      });
      if (r.ok && r.server) {
        const idx = state.servers.findIndex((s) => s.id === id);
        if (idx >= 0) state.servers[idx] = r.server;
        updateServerRowInPlace(r.server);
        if (state.vpn.connected && state.vpn.server_id === id) {
          state.vpn.ping_ms = r.server.ping_ms;
          renderHero();
        }
      }
    } catch (e) {
      toast(e.message || "Test failed", "err");
    }
  }

  async function testAllServers() {
    if (state.testing) {
      state.testAbort = true;
      return;
    }
    const targets = filteredServers(state.servers);
    if (!targets.length) return toast("No servers to test");

    state.testing = true;
    state.testAbort = false;
    $("btnTestAllLabel").textContent = "Stop";
    $("testProgressStrip").style.display = "flex";

    const conc = Math.min(Math.max(1, state.settings.test_concurrency || 10), 15);
    let done = 0;
    let cursor = 0;
    const updateProg = () => {
      const pct = Math.round((done / targets.length) * 100);
      $("testProgressFill").style.width = `${pct}%`;
      $("testProgressText").textContent = `Testing ${done} / ${targets.length}`;
    };
    updateProg();

    const worker = async () => {
      while (!state.testAbort) {
        const i = cursor++;
        if (i >= targets.length) break;
        await testOneServer(targets[i].id);
        done++;
        updateProg();
      }
    };
    await Promise.all(Array.from({ length: Math.min(conc, targets.length) }, worker));

    state.testing = false;
    $("btnTestAllLabel").textContent = "Test";
    $("testProgressStrip").style.display = "none";
    if (state.sortByPing) renderGroups();
    toast(`Tested ${done} servers`, "ok");
  }

  async function switchMode(mode) {
    try {
      const r = await api("/api/mode", {
        method: "POST",
        body: JSON.stringify({ mode }),
      });
      if (!r.ok) {
        toast(r.error || "Failed to switch mode", "err");
        return;
      }
      if (r.settings) state.settings = r.settings;
      if (r.vpn) state.vpn = r.vpn;
      renderHero();
      populateSettings();
      toast(`Mode: ${modeLabel(mode)}`, "ok");
    } catch (e) {
      toast(e.message || "Failed to switch mode", "err");
    }
  }

  async function saveSettings() {
    const payload = {
      theme: state.settings.theme || "light",
      connection_mode: $("setMode").value,
      routing_mode: $("setRouting").value,
      bypass_iran: $("setRouting").value === "bypass_iran",
      block_quic: $("setBlockQuic").checked,
      block_ads: $("setBlockAds").checked,
      allow_lan: $("setAllowLan").checked,
      enable_ipv6: $("setIpv6").checked,
      auto_start: $("setAutoStart").checked,
      auto_connect: $("setAutoConnect").checked,
      remote_dns: $("setRemoteDns").value.trim(),
      direct_dns: $("setDirectDns").value.trim(),
      domain_strategy: $("setDomainStrategy").value,
      sniffing_enabled: $("setSniffing").checked,
      mux_enabled: $("setMux").checked,
      mux_concurrency: Number($("setMuxConc").value) || 8,
      fragment_enabled: $("setFragment").checked,
      fragment_length: $("setFragLen").value.trim() || "10-20",
      fragment_interval: $("setFragInt").value.trim() || "10-20",
      tun_mtu: Number($("setMtu").value) || 1500,
      socks_port: Number($("setSocksPort").value) || 10828,
      http_port: Number($("setHttpPort").value) || 10829,
      test_url: $("setTestUrl").value.trim(),
      test_concurrency: Number($("setTestConc").value) || 10,
      geo_source: $("setGeoSource").value,
      kill_switch: $("setKillSwitch").checked,
      hotkey_enabled: $("setHotkey").checked,
      sub_auto_update_hours: Number($("setSubAutoUpdate").value) || 0,
      split_tunnel_mode: $("setSplitMode").value,
      split_tunnel_apps: $("setSplitApps").value.split(/\r?\n/).map((x) => x.trim()).filter(Boolean),
      custom_direct_domains: $("setCustomDirect").value.split(/\r?\n/).map((x) => x.trim()).filter(Boolean),
      custom_proxy_domains: $("setCustomProxy").value.split(/\r?\n/).map((x) => x.trim()).filter(Boolean),
      last_server_id: state.settings.last_server_id || null,
    };
    try {
      const r = await api("/api/settings", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      if (!r.ok) return toast(r.error || "Failed to save settings", "err");
      if (r.settings) state.settings = r.settings;
      if (r.vpn) state.vpn = r.vpn;
      renderHero();
      populateSettings();
      toast(r.reconnected ? "Settings saved & reconnected" : "Settings saved", "ok");
    } catch (e) {
      toast(e.message || "Failed to save settings", "err");
    }
  }

  function bindEvents() {
    document.querySelectorAll(".nav-tab").forEach((tab) => {
      tab.addEventListener("click", () => {
        document.querySelectorAll(".nav-tab").forEach((t) => t.classList.remove("active"));
        document.querySelectorAll(".view").forEach((v) => v.classList.remove("active"));
        tab.classList.add("active");
        const viewId = tab.dataset.view;
        $(`view-${viewId}`).classList.add("active");
        if (viewId === "stats") { drawChart(); renderStatsDetails(); }
        if (viewId === "settings") loadCoreInfo();
      });
    });

    document.querySelectorAll(".stab").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll(".stab").forEach((b) => b.classList.remove("active"));
        document.querySelectorAll(".stab-panel").forEach((p) => p.classList.remove("active"));
        btn.classList.add("active");
        $(`stab-${btn.dataset.stab}`).classList.add("active");
        if (btn.dataset.stab === "core") { loadCoreInfo(); loadLogs(); }
      });
    });

    $("btnKsReconnect").addEventListener("click", quickConnectBest);

    $("btnCleanServers").addEventListener("click", async () => {
      try {
        const r = await api("/api/servers/clean", {
          method: "POST",
          body: JSON.stringify({ remove_dead: true, remove_duplicates: true }),
        });
        await refreshState();
        toast(r.removed > 0 ? `Cleaned ${r.removed} dead/duplicate server(s)` : "List is already clean", r.removed > 0 ? "ok" : "");
      } catch (e) { toast(e.message || "Clean failed", "err"); }
    });

    $("btnCheckServices").addEventListener("click", async () => {
      const btn = $("btnCheckServices");
      btn.disabled = true; btn.textContent = "Checking...";
      try {
        const r = await api("/api/vpn/check-services", { method: "POST" });
        if (!r.ok) return toast(r.error || "Check failed", "err");
        const res = r.result || {};
        $("toolExitIp").textContent = `${res.ip || "?"} (${res.country_code || res.country || "?"}) • ${res.isp || ""}`;
        const svcs = res.services || {};
        const names = [["gemini", "Gemini"], ["chatgpt", "ChatGPT"], ["claude", "Claude"], ["youtube", "YouTube"], ["netflix", "Netflix"]];
        $("servicePills").innerHTML = names.map(([k, label]) => {
          const val = svcs[k] || "—";
          const cls = val.toUpperCase() === "OK" ? "ok" : (val === "Blocked" || val === "Fail") ? "no" : "";
          return `<span class="svc-pill ${cls}">${label}: ${esc(val)}</span>`;
        }).join("");
      } catch (e) { toast(e.message || "Check failed", "err"); }
      finally { btn.disabled = false; btn.textContent = "Check IP & Services"; }
    });

    $("btnRunSpeedtest").addEventListener("click", async () => {
      const btn = $("btnRunSpeedtest");
      btn.disabled = true; btn.textContent = "Testing...";
      $("toolSpeedtest").textContent = "Downloading 5 MB...";
      try {
        const r = await api("/api/vpn/speedtest", { method: "POST" });
        if (!r.ok) { $("toolSpeedtest").textContent = "Failed"; return toast(r.error || "Speedtest failed", "err"); }
        const res = r.result || {};
        $("toolSpeedtest").textContent = `${res.mbps} Mbps (${res.elapsed_ms} ms)`;
        toast(`Speed: ${res.mbps} Mbps`, "ok");
      } catch (e) { $("toolSpeedtest").textContent = "Failed"; toast(e.message || "Speedtest failed", "err"); }
      finally { btn.disabled = false; btn.textContent = "Run Speedtest"; }
    });

    $("btnSaveNote").addEventListener("click", async () => {
      if (!state.qrServerId) return;
      const note = $("qrNoteInput").value.trim();
      try {
        const r = await api(`/api/servers/${encodeURIComponent(state.qrServerId)}/note`, {
          method: "POST",
          body: JSON.stringify({ note }),
        });
        if (r.ok) { await refreshState(); toast("Note saved", "ok"); }
      } catch (e) { toast(e.message || "Failed to save note", "err"); }
    });

    $("btnCopyQrUri").addEventListener("click", () => {
      if (state.qrServerUri) {
        copyText(state.qrServerUri);
      }
    });

    $("btnUpdateSingbox").addEventListener("click", async () => {
      const btn = $("btnUpdateSingbox");
      btn.disabled = true; btn.textContent = "Updating...";
      try {
        const r = await api("/api/core/update-singbox", {
          method: "POST",
          body: JSON.stringify({ use_proxy: !!state.vpn.connected }),
        });
        toast(r.ok ? `sing-box updated (${r.tag || "latest"})` : (r.error || "Update failed"), r.ok ? "ok" : "err");
        await loadCoreInfo();
      } catch (e) { toast(e.message || "sing-box update failed", "err"); }
      finally { btn.disabled = false; btn.textContent = "Update sing-box"; }
    });

    $("btnExportBackup").addEventListener("click", async () => {
      try {
        const r = await api("/api/backup/export");
        const jsonStr = JSON.stringify(r.backup, null, 2);
        if (window.AndroidBridge && typeof window.AndroidBridge.saveBackupJson === "function") {
          const ok = window.AndroidBridge.saveBackupJson("shindesk-vpn-backup.json", jsonStr);
          toast(ok ? "Backup saved to Downloads" : "Failed to save backup", ok ? "ok" : "err");
          return;
        }
        const blob = new Blob([jsonStr], { type: "application/json" });
        const a = document.createElement("a");
        a.href = URL.createObjectURL(blob);
        a.download = "shindesk-vpn-backup.json";
        a.click();
        URL.revokeObjectURL(a.href);
        toast("Backup exported", "ok");
      } catch (e) { toast(e.message || "Export failed", "err"); }
    });

    $("btnImportBackup").addEventListener("click", () => $("backupFileInput").click());
    $("backupFileInput").addEventListener("change", async (e) => {
      const file = e.target.files && e.target.files[0];
      if (!file) return;
      try {
        const text = await file.text();
        const r = await api("/api/backup/import", { method: "POST", body: text });
        if (!r.ok) return toast(r.error || "Import failed", "err");
        await refreshState();
        toast("Backup restored", "ok");
      } catch (err) { toast(err.message || "Import failed", "err"); }
      e.target.value = "";
    });

    $("logSearchInput").addEventListener("input", renderLogs);
    $("btnRefreshLogs").addEventListener("click", loadLogs);
    $("btnClearLogs").addEventListener("click", async () => {
      try { await api("/api/logs/clear", { method: "POST" }); state.rawLogs = []; renderLogs(); } catch (_) {}
    });

    $("modeSwitcher").addEventListener("click", (e) => {
      const btn = e.target.closest(".mode-btn");
      if (!btn || btn.disabled) return;
      switchMode(btn.dataset.mode);
    });

    $("btnTheme").addEventListener("click", async () => {
      const next = state.settings.theme === "dark" ? "light" : "dark";
      state.settings.theme = next;
      applyTheme(next);
      try { await api("/api/theme", { method: "POST", body: JSON.stringify({ theme: next }) }); } catch (_) {}
    });

    $("btnElevate").addEventListener("click", async () => {
      try {
        const r = await api("/api/elevate", { method: "POST" });
        if (!r.ok) toast(r.error || "Elevation failed", "err");
      } catch (e) { toast(e.message || "Elevation failed", "err"); }
    });

    $("btnPower").addEventListener("click", () => {
      if (state.vpn.connected) {
        disconnectVpn();
      } else {
        const target = state.servers.find((s) => s.id === state.settings.last_server_id) || state.servers[0];
        if (!target) return toast("Add a server first");
        connectServer(target.id);
      }
    });

    $("btnBest").addEventListener("click", quickConnectBest);
    $("livePingBtn").addEventListener("click", pingActiveVpn);
    $("btnTestAll").addEventListener("click", testAllServers);

    $("btnSortPing").addEventListener("click", () => {
      state.sortByPing = !state.sortByPing;
      $("btnSortPing").classList.toggle("btn-soft", state.sortByPing);
      renderGroups();
    });

    $("searchInput").addEventListener("input", (e) => {
      state.search = e.target.value;
      renderGroups();
    });

    $("filterPills").addEventListener("click", (e) => {
      const pill = e.target.closest(".pill");
      if (!pill) return;
      document.querySelectorAll("#filterPills .pill").forEach((p) => p.classList.remove("active"));
      pill.classList.add("active");
      state.filter = pill.dataset.filter;
      renderGroups();
    });

    $("btnPaste").addEventListener("click", async () => {
      try {
        const text = await readClipboardText();
        if (!text || !text.trim()) return toast("Clipboard is empty");
        const r = await api("/api/servers/manual", {
          method: "POST",
          body: JSON.stringify({ text }),
        });
        await refreshState();
        toast(r.added > 0 ? `Added ${r.added} server(s)` : "No new valid server links found", r.added > 0 ? "ok" : "");
      } catch (_) {
        toast("Clipboard access denied — use + Server", "err");
      }
    });

    $("btnAddManual").addEventListener("click", () => {
      $("manualInput").value = "";
      $("modalManual").style.display = "grid";
      $("manualInput").focus();
    });
    $("btnAddSub").addEventListener("click", () => {
      state.editingSubId = null;
      $("modalSubTitle").textContent = "Add Subscription";
      $("subNameInput").value = "";
      $("subUrlInput").value = "";
      $("modalSub").style.display = "grid";
      $("subUrlInput").focus();
    });

    document.querySelectorAll("[data-close]").forEach((el) => {
      el.addEventListener("click", () => {
        $(el.dataset.close).style.display = "none";
      });
    });

    $("btnSubmitManual").addEventListener("click", async () => {
      const text = $("manualInput").value.trim();
      if (!text) return;
      try {
        const r = await api("/api/servers/manual", {
          method: "POST",
          body: JSON.stringify({ text }),
        });
        $("modalManual").style.display = "none";
        await refreshState();
        toast(r.added > 0 ? `Added ${r.added} server(s)` : "No new valid server links found", r.added > 0 ? "ok" : "");
      } catch (e) { toast(e.message || "Failed to add servers", "err"); }
    });

    $("btnSubmitSub").addEventListener("click", async () => {
      const name = $("subNameInput").value.trim();
      const url = $("subUrlInput").value.trim();
      if (!url) return toast("Subscription URL is required", "err");
      try {
        const endpoint = state.editingSubId
          ? `/api/subscriptions/${encodeURIComponent(state.editingSubId)}/edit`
          : "/api/subscriptions";
        const r = await api(endpoint, {
          method: "POST",
          body: JSON.stringify({ name, url }),
        });
        if (!r.ok) return toast(r.error || "Subscription error", "err");
        $("modalSub").style.display = "none";
        await refreshState();
        toast(state.editingSubId ? "Subscription updated" : "Subscription added", "ok");
      } catch (e) { toast(e.message || "Subscription request failed", "err"); }
    });

    $("btnUpdateAllSubs").addEventListener("click", async () => {
      toast("Updating subscriptions...");
      try {
        const r = await api("/api/subscriptions/update-all", { method: "POST" });
        await refreshState();
        toast(r.ok ? "Subscriptions updated" : (r.error || "Update failed"), r.ok ? "ok" : "err");
      } catch (e) { toast(e.message || "Update failed", "err"); }
    });

    $("groupsContainer").addEventListener("click", async (e) => {
      const gact = e.target.closest("[data-gact]");
      if (gact) {
        e.stopPropagation();
        const act = gact.dataset.gact;
        const subId = gact.dataset.sub;
        if (act === "add-manual") {
          $("manualInput").value = "";
          $("modalManual").style.display = "grid";
        } else if (act === "clear-manual") {
          await api("/api/servers/clear", { method: "POST", body: JSON.stringify({ source_id: null }) });
          await refreshState();
          toast("Manual servers cleared");
        } else if (act === "update-sub") {
          toast("Updating subscription...");
          const r = await api(`/api/subscriptions/${encodeURIComponent(subId)}/update`, { method: "POST" });
          await refreshState();
          toast(r.ok ? "Subscription updated" : (r.error || "Update failed"), r.ok ? "ok" : "err");
        } else if (act === "edit-sub") {
          const sub = state.subscriptions.find((x) => x.id === subId);
          if (!sub) return;
          state.editingSubId = subId;
          $("modalSubTitle").textContent = "Edit Subscription";
          $("subNameInput").value = sub.name || "";
          $("subUrlInput").value = sub.url || "";
          $("modalSub").style.display = "grid";
        } else if (act === "del-sub") {
          await api(`/api/subscriptions/${encodeURIComponent(subId)}`, { method: "DELETE" });
          await refreshState();
          toast("Subscription removed");
        }
        return;
      }

      const toggle = e.target.closest("[data-toggle]");
      if (toggle) {
        const gid = toggle.dataset.toggle;
        if (state.collapsed.has(gid)) state.collapsed.delete(gid);
        else state.collapsed.add(gid);
        toggle.closest(".group-card").classList.toggle("collapsed");
        return;
      }

      const row = e.target.closest(".server-row");
      if (!row) return;
      const sid = row.dataset.id;
      const actBtn = e.target.closest("[data-act]");
      if (actBtn) {
        e.stopPropagation();
        const act = actBtn.dataset.act;
        if (act === "test") {
          await testOneServer(sid);
        } else if (act === "qr") {
          await openQrModal(sid);
        } else if (act === "fav") {
          await api(`/api/servers/${encodeURIComponent(sid)}/favorite`, { method: "POST" });
          await refreshState();
        } else if (act === "copy") {
          const srv = state.servers.find((s) => s.id === sid);
          if (srv) {
            copyText(srv.uri);
          }
        } else if (act === "del") {
          await api(`/api/servers/${encodeURIComponent(sid)}`, { method: "DELETE" });
          await refreshState();
        }
        return;
      }

      connectServer(sid);
    });

    $("btnSaveSettings").addEventListener("click", saveSettings);
    $("btnRefreshCore").addEventListener("click", loadCoreInfo);

    $("btnUpdateCore").addEventListener("click", async () => {
      const btn = $("btnUpdateCore");
      btn.disabled = true;
      btn.textContent = "Updating...";
      try {
        const r = await api("/api/core/update", {
          method: "POST",
          body: JSON.stringify({ use_proxy: !!state.vpn.connected }),
        });
        toast(r.ok ? `Xray core updated (${r.tag || "latest"})` : (r.error || "Update failed"), r.ok ? "ok" : "err");
        await loadCoreInfo();
      } catch (e) { toast(e.message || "Core update failed", "err"); }
      finally { btn.disabled = false; btn.textContent = "Update Xray Core"; }
    });

    $("btnUpdateGeo").addEventListener("click", async () => {
      const btn = $("btnUpdateGeo");
      btn.disabled = true;
      btn.textContent = "Updating...";
      try {
        const r = await api("/api/geo/update", {
          method: "POST",
          body: JSON.stringify({
            source: $("setGeoSource").value,
            use_proxy: !!state.vpn.connected,
          }),
        });
        toast(r.ok ? "GeoIP & GeoSite updated" : (r.error || "Update failed"), r.ok ? "ok" : "err");
        await loadCoreInfo();
      } catch (e) { toast(e.message || "Geo update failed", "err"); }
      finally { btn.disabled = false; btn.textContent = "Update GeoIP & GeoSite"; }
    });

    document.addEventListener("visibilitychange", () => {
      if (!document.hidden) pollTraffic();
    });
  }

  bindEvents();
  refreshState();
  state.trafficTimer = setInterval(pollTraffic, 1000);
})();
