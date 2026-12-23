(() => {
  const $ = (id) => document.getElementById(id);

  const state = {
    servers: [],
    subscriptions: [],
    settings: {},
    vpn: { connected: false, mode: "vpn_tun" },
    connecting: false,
    testing: false,
    testAbort: false,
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
    if (!res.ok) throw new Error((data && data.error) || `HTTP ${res.status}`);
    return data || {};
  }

  function toast(msg, kind = "") {
    const host = $("toastHost");
    const el = document.createElement("div");
    el.className = `toast ${kind}`;
    el.textContent = msg;
    host.appendChild(el);
    setTimeout(() => el.remove(), 3000);
  }

  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function fmtSpeed(bps) {
    if (!bps || bps < 0) return "0 B/s";
    const u = ["B/s", "KB/s", "MB/s", "GB/s"];
    let i = 0, v = bps;
    while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
    return `${v.toFixed(i > 1 ? 1 : 0)} ${u[i]}`;
  }

  function applyTheme(theme) {
    const dark = theme === "dark";
    document.documentElement.setAttribute("data-theme", dark ? "dark" : "light");
    $("iconSun").style.display = dark ? "" : "none";
    $("iconMoon").style.display = dark ? "none" : "";
  }

  function renderHero() {
    const v = state.vpn || {};
    const btn = $("btnPower");
    const st = $("statusText");

    btn.classList.toggle("connected", !!v.connected && !state.connecting);
    btn.classList.toggle("connecting", state.connecting);

    st.className = "status-text" + (state.connecting ? " connecting" : v.connected ? " connected" : "");
    st.textContent = state.connecting ? "در حال اتصال..." : v.connected ? "متصل" : "قطع";

    if (v.connected) {
      $("activeServerName").textContent = v.server_name || "سرور فعال";
      $("speedPill").style.display = "inline-flex";
      if (typeof v.ping_ms === "number" && v.ping_ms > 0) {
        $("pingSep").style.display = "";
        $("livePing").style.display = "";
        $("livePing").textContent = `${v.ping_ms} ms`;
      } else {
        $("pingSep").style.display = "none";
        $("livePing").style.display = "none";
      }
    } else {
      const last = state.servers.find((s) => s.id === state.settings.last_server_id);
      $("activeServerName").textContent = last ? last.name : "برای اتصال دکمه بالا را بزنید";
      $("speedPill").style.display = "none";
    }
  }

  function renderServers() {
    const list = $("serverList");
    $("serverCount").textContent = state.servers.length;

    const hasDead = state.servers.some((s) => s.tested_at && !s.ping_ms);
    $("btnClearDead").style.display = hasDead ? "" : "none";

    if (!state.servers.length) {
      list.innerHTML = `
        <div class="empty-box">
          <p>هنوز سروری اضافه نکرده‌اید.<br/>لینک کانفیگ را کپی کنید و «پیست لینک» را بزنید.</p>
        </div>`;
      return;
    }

    const sorted = [...state.servers].sort((a, b) => {
      if (a.id === state.vpn.server_id) return -1;
      if (b.id === state.vpn.server_id) return 1;
      const pa = a.ping_ms || 999999;
      const pb = b.ping_ms || 999999;
      return pa - pb;
    });

    list.innerHTML = sorted.map((s) => {
      const active = state.vpn.connected && state.vpn.server_id === s.id;
      const pingText = s.ping_ms ? `${s.ping_ms} ms` : (s.tested_at ? "خطا" : "—");
      const pingCls = !s.ping_ms
        ? (s.tested_at ? "bad" : "")
        : (s.ping_ms < 250 ? "good" : s.ping_ms < 550 ? "mid" : "bad");
      const gemOk = (s.gemini || "").toUpperCase() === "OK";

      return `
        <div class="srv-card ${active ? "active" : ""}" data-id="${esc(s.id)}">
          <div class="srv-main">
            <div class="srv-name">${esc(s.name)}</div>
            <div class="srv-meta">
              <span class="proto-tag">${esc(s.protocol)}</span>
              ${s.country ? `<span>${esc(s.country)}</span>` : ""}
              ${gemOk ? `<span class="gem-tag">Gemini ✓</span>` : ""}
            </div>
          </div>
          <div class="srv-right">
            <span class="ping-badge ${pingCls}">${pingText}</span>
            <button class="del-btn" data-del="${esc(s.id)}" aria-label="حذف">✕</button>
          </div>
        </div>`;
    }).join("");
  }

  function renderSettings() {
    $("chkBypassIran").checked = state.settings.routing_mode === "bypass_iran";
    $("chkBlockQuic").checked = state.settings.block_quic !== false;

    const host = $("subsList");
    if (!state.subscriptions.length) {
      host.innerHTML = `<div style="color:var(--text-2);font-size:13px">سابسکریپشنی ثبت نشده است.</div>`;
      return;
    }
    host.innerHTML = state.subscriptions.map((sub) => `
      <div class="sub-row">
        <span>${esc(sub.name)} (${sub.server_count || 0})</span>
        <button class="text-btn" style="color:var(--red)" data-del-sub="${esc(sub.id)}">حذف</button>
      </div>
    `).join("");
  }

  async function refreshState() {
    const data = await api("/api/state");
    state.servers = data.servers || [];
    state.subscriptions = data.subscriptions || [];
    state.settings = data.settings || {};
    state.vpn = data.vpn || { connected: false, mode: "vpn_tun" };
    applyTheme(state.settings.theme);
    renderHero();
    renderServers();
    renderSettings();
  }

  function triggerAndroidVpnStart(vpnParams) {
    if (vpnParams && window.AndroidBridge && typeof window.AndroidBridge.startVpn === "function") {
      window.AndroidBridge.startVpn(JSON.stringify(vpnParams));
    }
  }

  function triggerAndroidVpnStop() {
    if (window.AndroidBridge && typeof window.AndroidBridge.stopVpn === "function") {
      window.AndroidBridge.stopVpn();
    }
  }

  async function connectById(id) {
    if (state.connecting) return;
    state.connecting = true;
    renderHero();
    try {
      const r = await api("/api/vpn/connect", {
        method: "POST",
        body: JSON.stringify({ id }),
      });
      if (!r.ok) {
        toast(r.error || "اتصال ناموفق بود", "err");
      } else {
        state.vpn = r.vpn;
        if (r.last_server_id) state.settings.last_server_id = r.last_server_id;
        triggerAndroidVpnStart(r.vpn_params);
        toast("متصل شد", "ok");
      }
    } catch (e) {
      toast(e.message || "خطا در اتصال", "err");
    } finally {
      state.connecting = false;
      renderHero();
      renderServers();
    }
  }

  async function togglePower() {
    if (state.connecting) return;
    if (state.vpn.connected) {
      triggerAndroidVpnStop();
      try {
        const r = await api("/api/vpn/disconnect", { method: "POST" });
        state.vpn = r.vpn || { connected: false, mode: "vpn_tun" };
      } catch (_) {}
      renderHero();
      renderServers();
      toast("قطع شد");
      return;
    }

    if (!state.servers.length) {
      toast("اول یک سرور اضافه یا پیست کنید", "err");
      return;
    }

    state.connecting = true;
    renderHero();
    try {
      const r = await api("/api/vpn/quick-connect", {
        method: "POST",
        body: JSON.stringify({ prefer_best: false }),
      });
      if (!r.ok) {
        toast(r.error || "اتصال ناموفق بود", "err");
      } else {
        state.vpn = r.vpn;
        if (r.last_server_id) state.settings.last_server_id = r.last_server_id;
        triggerAndroidVpnStart(r.vpn_params);
        toast("متصل شد", "ok");
      }
    } catch (e) {
      toast(e.message || "خطا در اتصال", "err");
    } finally {
      state.connecting = false;
      renderHero();
      renderServers();
    }
  }

  async function testAllServers() {
    if (state.testing) {
      state.testAbort = true;
      return;
    }
    if (!state.servers.length) return toast("سروری برای تست وجود ندارد");

    state.testing = true;
    state.testAbort = false;
    const ids = state.servers.map((s) => s.id);
    let done = 0;
    $("btnTestLabel").textContent = `0 / ${ids.length}`;

    const concurrency = 4;
    let idx = 0;
    const worker = async () => {
      while (idx < ids.length && !state.testAbort) {
        const id = ids[idx++];
        try {
          const r = await api("/api/test", {
            method: "POST",
            body: JSON.stringify({ id, ping_only: false }),
          });
          if (r.ok && r.server) {
            const target = state.servers.find((x) => x.id === r.server.id);
            if (target) Object.assign(target, r.server);
          }
        } catch (_) {}
        done++;
        $("btnTestLabel").textContent = `${done} / ${ids.length}`;
        renderServers();
      }
    };

    await Promise.all(Array.from({ length: concurrency }, worker));
    state.testing = false;
    $("btnTestLabel").textContent = "تست پینگ";
    toast("تست سرورها انجام شد", "ok");
  }

  async function saveSimpleSettings() {
    const next = Object.assign({}, state.settings, {
      routing_mode: $("chkBypassIran").checked ? "bypass_iran" : "global",
      bypass_iran: $("chkBypassIran").checked,
      block_quic: $("chkBlockQuic").checked,
    });
    try {
      const r = await api("/api/settings", {
        method: "POST",
        body: JSON.stringify(next),
      });
      if (r.settings) state.settings = r.settings;
      toast("تنظیمات ذخیره شد", "ok");
    } catch (e) {
      toast(e.message || "خطا در ذخیره", "err");
    }
  }

  async function pollTraffic() {
    try {
      const r = await api("/api/traffic");
      const wasConnected = state.vpn.connected;
      if (r.vpn) state.vpn = r.vpn;
      if (state.vpn.connected) {
        $("valDown").textContent = fmtSpeed(r.rx_bps || 0);
        $("valUp").textContent = fmtSpeed(r.tx_bps || 0);
      }
      if (wasConnected !== state.vpn.connected) {
        renderHero();
        renderServers();
      }
    } catch (_) {}
  }

  // Event listeners
  $("btnPower").addEventListener("click", togglePower);

  $("btnTheme").addEventListener("click", async () => {
    const next = state.settings.theme === "dark" ? "light" : "dark";
    state.settings.theme = next;
    applyTheme(next);
    try {
      await api("/api/theme", { method: "POST", body: JSON.stringify({ theme: next }) });
    } catch (_) {}
  });

  $("btnPaste").addEventListener("click", async () => {
    try {
      let text = "";
      if (window.AndroidBridge && typeof window.AndroidBridge.readClipboard === "function") {
        text = window.AndroidBridge.readClipboard() || "";
      } else {
        text = await navigator.clipboard.readText();
      }
      text = text.trim();
      if (!text) return toast("کلیپ‌بورد خالی است");

      if ((text.startsWith("http://") || text.startsWith("https://")) && !text.includes("\n")) {
        toast("در حال دریافت سابسکریپشن...");
        const r = await api("/api/subscriptions", {
          method: "POST",
          body: JSON.stringify({ name: "", url: text }),
        });
        if (!r.ok) return toast(r.error || "خطا در دریافت ساب", "err");
        await refreshState();
        toast(`${r.added || 0} سرور از ساب اضافه شد`, "ok");
        return;
      }

      const r = await api("/api/servers/manual", {
        method: "POST",
        body: JSON.stringify({ text }),
      });
      await refreshState();
      toast(r.added > 0 ? `${r.added} سرور اضافه شد` : "لینک معتبری پیدا نشد", r.added > 0 ? "ok" : "err");
    } catch (_) {
      toast("دسترسی به کلیپ‌بورد ممکن نشد", "err");
    }
  });

  $("btnTestAll").addEventListener("click", testAllServers);

  $("btnAdd").addEventListener("click", () => {
    $("inputManual").value = "";
    $("inputSubName").value = "";
    $("inputSubUrl").value = "";
    $("modalAdd").style.display = "flex";
  });

  $("btnSettings").addEventListener("click", () => {
    renderSettings();
    $("modalSettings").style.display = "flex";
  });

  document.querySelectorAll("[data-close]").forEach((btn) => {
    btn.addEventListener("click", () => {
      $(btn.dataset.close).style.display = "none";
    });
  });

  document.querySelectorAll(".sheet-backdrop").forEach((bg) => {
    bg.addEventListener("click", (e) => {
      if (e.target === bg) bg.style.display = "none";
    });
  });

  document.querySelectorAll(".stab").forEach((tab) => {
    tab.addEventListener("click", () => {
      document.querySelectorAll(".stab").forEach((t) => t.classList.remove("active"));
      tab.classList.add("active");
      const which = tab.dataset.tab;
      $("tab-link").style.display = which === "link" ? "" : "none";
      $("tab-sub").style.display = which === "sub" ? "" : "none";
    });
  });

  $("btnSubmitManual").addEventListener("click", async () => {
    const text = $("inputManual").value.trim();
    if (!text) return toast("لینک سرور را وارد کنید", "err");
    const r = await api("/api/servers/manual", {
      method: "POST",
      body: JSON.stringify({ text }),
    });
    $("modalAdd").style.display = "none";
    await refreshState();
    toast(r.added > 0 ? `${r.added} سرور اضافه شد` : "لینک معتبری پیدا نشد", r.added > 0 ? "ok" : "err");
  });

  $("btnSubmitSub").addEventListener("click", async () => {
    const name = $("inputSubName").value.trim();
    const url = $("inputSubUrl").value.trim();
    if (!url) return toast("لینک سابسکریپشن را وارد کنید", "err");
    $("btnSubmitSub").disabled = true;
    $("btnSubmitSub").textContent = "در حال دریافت...";
    try {
      const r = await api("/api/subscriptions", {
        method: "POST",
        body: JSON.stringify({ name, url }),
      });
      if (!r.ok) return toast(r.error || "خطا در دریافت ساب", "err");
      $("modalAdd").style.display = "none";
      await refreshState();
      toast(`${r.added || 0} سرور اضافه شد`, "ok");
    } catch (e) {
      toast(e.message || "خطا در دریافت ساب", "err");
    } finally {
      $("btnSubmitSub").disabled = false;
      $("btnSubmitSub").textContent = "دریافت و افزودن ساب";
    }
  });

  $("serverList").addEventListener("click", async (e) => {
    const delBtn = e.target.closest("[data-del]");
    if (delBtn) {
      e.stopPropagation();
      const id = delBtn.dataset.del;
      await api(`/api/servers/${encodeURIComponent(id)}`, { method: "DELETE" });
      await refreshState();
      return;
    }
    const card = e.target.closest(".srv-card");
    if (card) {
      connectById(card.dataset.id);
    }
  });

  $("btnClearDead").addEventListener("click", async () => {
    const r = await api("/api/servers/clean", {
      method: "POST",
      body: JSON.stringify({ remove_dead: true, remove_duplicates: true }),
    });
    await refreshState();
    toast(`${r.removed || 0} سرور خراب حذف شد`, "ok");
  });

  $("chkBypassIran").addEventListener("change", saveSimpleSettings);
  $("chkBlockQuic").addEventListener("change", saveSimpleSettings);

  $("btnUpdateSubs").addEventListener("click", async () => {
    toast("در حال بروزرسانی ساب‌ها...");
    const r = await api("/api/subscriptions/update-all", { method: "POST" });
    await refreshState();
    toast(`${r.updated_count || 0} ساب بروزرسانی شد`, "ok");
  });

  $("subsList").addEventListener("click", async (e) => {
    const btn = e.target.closest("[data-del-sub]");
    if (!btn) return;
    await api(`/api/subscriptions/${encodeURIComponent(btn.dataset.delSub)}`, { method: "DELETE" });
    await refreshState();
    toast("ساب حذف شد");
  });

  refreshState().catch(() => {});
  setInterval(pollTraffic, 1500);
})();
