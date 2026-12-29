// Compare page: lmice inventory compare -o json.

    async function renderCompareForm() {
      $("cards").innerHTML = "";
      $("meta").textContent = "";
      if (!fleetDevices().length) {
        $("view").innerHTML = `<div class="panel muted" role="status">Reading the fleet's devices…</div>`;
        try { state.views.devices = await api("/v1/linuxmice/devices"); } catch (_) { /* checked below */ }
        if (state.tab !== "compare") return;
      }
      const devices = fleetDevices();
      if (devices.length < 2) {
        const list = state.views.devices;
        if (!devices.length && (!list || list.error || !list.data?.devices)) {
          $("view").innerHTML = failBox("Compare", viewError(list, "could not read the device list"));
        } else {
          $("view").innerHTML = `<div class="empty">Compare needs at least two devices in the fleet.</div>`;
        }
        return;
      }
      const pick = (id, value) => `<select id="${id}" aria-label="${id === "cmpA" ? "First device" : "Second device"}">${devices.map((d) => `<option ${d === value ? "selected" : ""}>${esc(d)}</option>`).join("")}</select>`;
      // Two devices that answer, where the fleet status says which do.
      const answering = answeringFirst(devices, state.views.devices?.data?.devices);
      const first = state.cmpA && devices.includes(state.cmpA) ? state.cmpA : (answering[0] || devices[0]);
      const second = state.cmpB && devices.includes(state.cmpB) && state.cmpB !== first ? state.cmpB : (answering.find((d) => d !== first) || devices.find((d) => d !== first) || first);
      $("view").innerHTML = `<div class="panel"><div class="toolbar">${pick("cmpA", first)}<span>with</span>${pick("cmpB", second)}<button class="primary" id="cmpGo" type="button">Compare</button><span class="muted" id="cmpMessage" role="status"></span></div></div><div id="cmpResult"></div>`;
      $("cmpGo").addEventListener("click", runCompare);
      if (state.cmpResult) showCompare(state.cmpResult);
    }

    async function runCompare() {
      state.cmpA = $("cmpA")?.value || ""; state.cmpB = $("cmpB")?.value || "";
      $("cards").innerHTML = "";
      $("cmpResult").innerHTML = "";
      state.cmpResult = null;
      if (!state.cmpA || !state.cmpB || state.cmpA === state.cmpB) {
        $("cmpMessage").textContent = "Pick two different devices.";
        return;
      }
      $("cmpMessage").textContent = "reading both machines…";
      try {
        const view = await api(`/v1/linuxmice/compare?a=${encodeURIComponent(state.cmpA)}&b=${encodeURIComponent(state.cmpB)}&refresh=1`);
        if (state.tab !== "compare") return;
        if (view.error) throw viewError(view);
        state.cmpResult = view.data; showCompare(view.data); $("cmpMessage").textContent = "";
      } catch (error) {
        if (state.tab !== "compare") return;
        $("cmpMessage").textContent = "";
        $("cmpResult").innerHTML = failBox("Compare", error);
      }
    }

    function showCompare(d) {
      const list = (items) => items.length ? items.slice(0, 40).map(esc).join(", ") + (items.length > 40 ? ` <span class="muted">+${items.length - 40} more</span>` : "") : `<span class="muted">none</span>`;
      $("cards").innerHTML = `<div class="card"><strong>${d.alike_pct}% alike</strong><span>${esc(d.a)} and ${esc(d.b)}</span></div><div class="card"><strong>${d.b_has_of_a_pct}%</strong><span>of ${esc(d.a)}'s things are on ${esc(d.b)}</span></div><div class="card"><strong>${d.a_has_of_b_pct}%</strong><span>of ${esc(d.b)}'s things are on ${esc(d.a)}</span></div>`;
      const rows = d.categories.map((c) => `<tr><td><b>${esc(c.category)}</b></td><td>${c.a_count}</td><td>${c.b_count}</td><td>${c.both}</td><td>${c.alike_pct}%</td></tr>`).join("");
      const details = d.categories.filter((c) => c.only_a.length || c.only_b.length || c.versions_differ.length).map((c) => `<div class="panel"><h3>${esc(c.category)}</h3><table><tbody>
        <tr><th>Only on ${esc(d.a)}</th><td>${list(c.only_a)}</td></tr>
        <tr><th>Only on ${esc(d.b)}</th><td>${list(c.only_b)}</td></tr>
        ${c.versions_differ.length ? `<tr><th>Other versions</th><td>${c.versions_differ.slice(0, 30).map(([n, a, b]) => `${esc(n)} <span class="muted">${esc(a)} vs ${esc(b)}</span>`).join("<br>")}</td></tr>` : ""}
      </tbody></table></div>`).join("");
      $("cmpResult").innerHTML = `<div class="scroll"><table><thead><tr><th>Category</th><th>${esc(d.a)}</th><th>${esc(d.b)}</th><th>Both</th><th>Alike</th></tr></thead><tbody>${rows}</tbody></table></div>${details}<div class="panel"><p><code>lmice inventory compare ${esc(d.a)} ${esc(d.b)}</code></p></div>`;
    }
