// LAN page: lmice lan -o json.

    // LAN: who is on the local network and whether the router agrees (lmice lan).
    function renderLanForm(force) {
      $("cards").innerHTML = "";
      $("meta").textContent = "";
      $("view").innerHTML = `<div class="panel"><div class="toolbar"><input id="lanDevice" placeholder="device (empty: the one the server runs on)" value="${esc(state.lanDevice || "")}" style="min-width:20em"><button class="primary" id="lanGo" type="button">Sweep the network</button><span class="muted" id="lanMessage" role="status"></span></div>
        <p class="muted">Two views of one network: what the device sees after pinging every address (its neighbour table) and what the router handed out (pool, leases, reservations, read through the reader in <code>lan.toml</code>). Every disagreement is a finding with its why. <code>lmice lan</code></p></div><div id="lanResult"></div>`;
      $("lanGo").addEventListener("click", () => runLan(true));
      $("lanDevice").addEventListener("keydown", (e) => { if (e.key === "Enter") runLan(true); });
      if (state.lanResult && !force) showLan(state.lanResult); else runLan(false);
    }

    // A sweep that is no longer the latest, or lands after the page was
    // left, drops its answer.
    let lanTicket = 0;
    async function runLan(explicit) {
      const ticket = ++lanTicket;
      const device = state.lanDevice = ($("lanDevice").value || "").trim();
      const current = () => ticket === lanTicket && state.tab === "lan" && $("lanResult");
      $("lanMessage").textContent = "sweeping the network and reading the router…";
      try {
        const view = await api(`/v1/linuxmice/lan?${new URLSearchParams(Object.assign(device ? { device } : {}, explicit ? { refresh: "1" } : {}))}`);
        if (!current()) return;
        if (view.error) throw viewError(view);
        state.lanResult = view.data; showLan(view.data); $("lanMessage").textContent = "";
      } catch (error) {
        if (!current()) return;
        $("lanMessage").textContent = explicit ? `failed: ${error.message}` : error.message; $("lanResult").innerHTML = "";
      }
    }

    function renderLan(data) { showLan(data); }

    function showLan(d) {
      const hours = (s) => !s ? "?" : s % 86400 === 0 ? `${s / 86400} day${s === 86400 ? "" : "s"}` : s % 3600 === 0 ? `${s / 3600} h` : `${Math.round(s / 60)} min`;
      const pool = d.router?.pool;
      const poolWord = (x) => x.reserved ? "fixed" : x.in_pool == null ? "-" : x.in_pool ? "yes" : "no";
      $("cards").innerHTML = [
        `<div class="card"><strong>${esc(d.device)}</strong><span>${esc(d.address)} on ${esc(d.interface)}, router ${esc(d.gateway || "?")}</span></div>`,
        d.lease ? `<div class="card"><strong>lease ${esc(hours(d.lease.seconds))}</strong><span>${esc(d.lease.address)} from ${esc(d.lease.server)}</span></div>` : "",
        d.router_status === "ok" ? `<div class="card"><strong>router's view</strong><span>${esc(d.router?.model || "")} ${(d.router?.hosts || []).length} hosts, ${(d.router?.reservations || []).length} reservations${pool ? `, pool ${esc(pool.start)}-${esc(pool.end)}, lease ${esc(hours(pool.lease_seconds))}` : ""}</span></div>` : `<div class="card"><strong>router's view</strong><span>${d.router_status === "none" ? "no reader in ~/.config/linuxmice/lan.toml" : esc(d.router_detail)}</span></div>`,
        `<div class="card"><strong>${(d.devices || []).length} devices</strong><span>${esc(d.sweep || "")}</span></div>`,
      ].join("");
      $("lanResult").innerHTML = `<div class="panel"><h3>Findings</h3>${(d.findings || []).length ? (d.findings || []).map((f) => `<p>${pill(f.severity)} <b>${esc(f.text)}</b><br><span class="muted">${esc(f.why)}</span>${f.fix ? `<br><code>${esc(personText(f.fix))}</code>` : ""}</p>`).join("") : `<div class="empty">Nothing to say about this network.</div>`}</div>
        <div class="panel"><h3>Devices</h3><div class="scroll"><table><thead><tr><th>Address</th><th>Hardware</th><th>Name</th><th>Seen by</th><th>Source</th><th>Pool</th><th>Link</th></tr></thead><tbody>${(d.devices || []).map((x) => `<tr><td class="mono">${esc(x.ip)}${x.this_device ? ` <span class="muted">this device</span>` : ""}</td><td class="mono">${esc(x.mac || "-")}</td><td>${esc(x.name || "-")}</td><td>${esc((x.seen_by || []).join("+"))}</td><td>${esc(x.source || "-")}</td><td>${esc(poolWord(x))}</td><td>${esc(x.link || "-")}</td></tr>`).join("")}</tbody></table></div></div>`;
    }
