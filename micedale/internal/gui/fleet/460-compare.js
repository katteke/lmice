// Compare page: lmice inventory compare -o json.

    function renderCompareForm() {
      const devices = fleetDevices();
      const pick = (id, value) => `<select id="${id}">${devices.map((d) => `<option ${d === value ? "selected" : ""}>${esc(d)}</option>`).join("")}</select>`;
      // Two devices that answer, where the fleet status says which do.
      const answering = answeringFirst(devices, state.views.devices?.data?.devices);
      $("cards").innerHTML = "";
      $("meta").textContent = "";
      $("view").innerHTML = `<div class="panel"><div class="toolbar">${pick("cmpA", state.cmpA || answering[0] || "")}<span>with</span>${pick("cmpB", state.cmpB || answering.find((d) => d !== (state.cmpA || answering[0])) || answering[0] || "")}<button class="primary" id="cmpGo" type="button">Compare</button><span class="muted" id="cmpMessage" role="status"></span></div></div><div id="cmpResult"></div>`;
      $("cmpGo").addEventListener("click", runCompare);
      if (state.cmpResult) showCompare(state.cmpResult);
    }

    async function runCompare() {
      state.cmpA = $("cmpA").value; state.cmpB = $("cmpB").value;
      $("cmpMessage").textContent = "reading both machines…";
      try {
        const view = await api(`/v1/linuxmice/compare?a=${encodeURIComponent(state.cmpA)}&b=${encodeURIComponent(state.cmpB)}&refresh=1`);
        if (view.error) throw viewError(view);
        state.cmpResult = view.data; showCompare(view.data); $("cmpMessage").textContent = "";
      } catch (error) { $("cmpMessage").textContent = `failed: ${error.message}`; }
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
