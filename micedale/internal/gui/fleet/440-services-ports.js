// Services and Ports pages: lmice services (-d D or --fleet) and lmice ports -d D -o json.

    // service-state:begin (read by devices_page_test.go through node)
    function serviceRank(s) {
      if (/failed|unhealthy|dead|restarting/.test(s.state)) return 0;
      return s.state === "exited" ? 1 : 2;
    }
    function servicesInOrder(services) {
      return [...services].sort((a, b) => serviceRank(a) - serviceRank(b));
    }
    function serviceTimers(services) {
      return new Set(services.filter(s => s.name.endsWith(".timer")).map(s => s.kind + ":" + s.name.replace(/\.timer$/, ".service")));
    }
    function serviceStateCell(s, timers) {
      if (s.state === "inactive") {
        if (timers.has(s.kind + ":" + s.name)) return '<span class="muted">waits for its timer</span>';
        if (s.name.endsWith(".service") && s.detail === "static") return '<span class="muted">waits to be started</span>';
        if (s.detail === "disabled" || s.detail === "masked") return `<span class="muted">off (${esc(personText(s.detail))})</span>`;
      }
      const level = ["critical", "warn"][serviceRank(s)] || (["active", "running", "healthy"].includes(s.state) ? "ok" : "unknown");
      return `${pill(level)} <span class="muted">${esc(s.state)}</span>`;
    }
    function showServices(d) {
      const services = d.services || [], timers = serviceTimers(services);
      const ro = typeof isDeviceReadOnly === "function" && isDeviceReadOnly(state.opsDevice);
      $("opsResult").innerHTML = servicesInOrder(services).map(s => {
        const name = esc(s.name);
        return `<details class="panel ops-row"${serviceRank(s) < 2 ? " open" : ""}>
          <summary><b>${name}</b><span class="muted">${esc(s.kind)}</span><span>${serviceStateCell(s, timers)}</span></summary>
          <div class="toolbar">
            <button type="button" data-logs="${name}"${ro ? ' disabled title="Logs are not available on read-only (lmice-reader) nodes"' : ""}>Logs</button>
            <button type="button" data-restart="${name}" ${state.caps?.actions_enabled && !ro ? "" : "disabled"}>Restart…</button>
            ${ro ? `<span class="muted">Read-only node (logs and restarts disabled)</span>` : ""}
            <span class="mono">${esc(personText(s.detail))}</span>
          </div><pre role="status" tabindex="0" hidden></pre></details>`;
      }).join("") || '<div class="empty">No services reported.</div>';
    }

    function opsFindings(findings) {
      return (findings || []).map(f => `<div class="panel">${pill(f.severity === "critical" ? "critical" : "warn")} <b>${esc(personText(f.title))}</b>
        <p class="mono">${esc(personText(f.detail))}</p><p class="muted">${esc(personText(f.fix))}</p></div>`).join("");
    }

    function formatPortOwner(owner) {
      if (!owner) return "";
      if (typeof owner === "string") return owner;
      if (typeof owner !== "object") return String(owner);
      const proc = owner.name && owner.pid ? `${owner.name} (PID ${owner.pid})` : (owner.name || (owner.pid ? `PID ${owner.pid}` : ""));
      const parts = [
        proc,
        owner.path || "",
        owner.agent ? `started by ${owner.agent}` : "",
        Array.isArray(owner.chain) && owner.chain.length ? `via ${owner.chain.join(" <- ")}` : "",
      ].filter(Boolean);
      return parts.join(" · ");
    }

    function showPorts(d) {
      $("cards").innerHTML = `<div class="card"><strong>Firewall</strong><span>${esc(d.firewall)}</span></div>`;
      const ports = [...(d.ports || [])].sort((a,b) => Number(!!b.open_to_anyone) - Number(!!a.open_to_anyone));
      const rows = ports.map(p => {
        const local = ["this device", "tailnet", "wireguard", "docker"].includes(p.reach);
        const rules = (p.rules || []).map(esc).join("<br>");
        const ownerText = formatPortOwner(p.owner);
        const winInfo = !rules ? [
          ownerText ? `Owner: ${esc(ownerText)}` : "",
          p.expected ? `Expected: ${esc(String(p.expected))}` : "",
          p.let_in != null && p.let_in !== "" ? `Inbound: ${esc(Array.isArray(p.let_in) ? p.let_in.join(", ") : String(p.let_in))}` : "",
          p.let_in_by && (!Array.isArray(p.let_in_by) || p.let_in_by.length) ? `Allowed by: ${esc(Array.isArray(p.let_in_by) ? p.let_in_by.join(", ") : p.let_in_by)}` : "",
        ].filter(Boolean).join("<br>") : "";
        return `<details class="panel ops-row"${p.open_to_anyone ? " open" : ""}>
          <summary><b>${esc(p.port)}/${esc(p.proto)} · ${esc(p.process || "Unknown program")}</b>
            <span class="mono">${esc(p.address)}</span>
            <span>${pill(local && !p.open_to_anyone ? "ok" : "warn")} ${esc(p.reach)}</span></summary>
          ${p.open_to_anyone ? `<p>Host firewall allows any source. ${esc(p.open_why)}</p>` : ""}
          <p class="mono">${rules || winInfo || "No matching firewall rules reported."}</p></details>`;
      }).join("");
      $("opsResult").innerHTML = opsFindings(d.findings) + (rows || '<div class="empty">No listeners reported.</div>');
    }
    // service-state:end

    // lmice services --fleet: one row per service with the devices it runs
    // on, a warning for a self-hosted service running on more than one, and
    // what each device declares (the services of the integrations it runs,
    // the fleet file's services and checks): a stopped one or a check that does not answer
    // is critical, and what is off on purpose says where that is recorded.
    function showServicesFleet(d) {
      const read = d.devices.filter((x) => x.status === "ok").length;
      $("opsMessage").textContent = personText(`${(d.services || []).length} service(s) on ${read} of ${d.devices.length} machine(s) read`);
      const where = (g) => g.on.map((i) => {
        const inner = [];
        if (g.kinds.length > 1) inner.push(i.kind);
        if (i.names.length > 1 || (i.names[0] !== g.name && i.names[0]?.replace(/\.service$/, "") !== g.name)) inner.push(i.names.join(", "));
        if ((i.ports || []).length) inner.push(`listens ${i.ports.join("; ")}`);
        return `<b>${esc(i.device)}</b>${inner.length ? ` <span class="muted">(${esc(inner.join("; "))})</span>` : ""}`;
      }).join(", ");
      const twice = new Set((d.findings || []).map((f) => f.key));
      const rows = (d.services || []).map((g) => `<tr><td>${twice.has(g.name) ? pill("warn") + " " : ""}<b>${esc(g.name)}</b></td><td>${esc(g.kinds.join(", "))}</td><td class="detail">${where(g)}</td></tr>`).join("");
      const unread = d.devices.filter((x) => x.status !== "ok").map((x) => `${esc(x.device)} (${esc(x.status)})`).join(", ");
      const partial = d.devices.filter((x) => x.status === "ok" && /listener|not read|limited|partial/i.test(x.detail || "")).map((x) => `<b>${esc(x.device)}</b>: ${esc(personText(x.detail))}`).join("; ");
      const declared = d.declared || [], checks = d.checks || [];
      const tag = (label, level) => `<span class="pill ${level}">${esc(label)}</span>`;
      const verdict = { stopped: ["stopped", "bad"], off: ["off on purpose", ""], optional: ["optional, off", ""], finished: ["ran and finished", "ok"], unjudged: ["not judged", ""] };
      const notRunning = declared.filter((s) => s.verdict !== "runs");
      const declaredRows = notRunning.map((s) => `<tr><td>${tag(...(verdict[s.verdict] || [s.verdict, ""]))}</td><td><b>${esc(s.device)}</b> ${esc(s.name)} <span class="muted">(${esc(s.from === "fleet-file" ? "the fleet file's services" : (s.from_name || s.from) + "'s " + s.id)}, ${esc(s.kind)})</span></td><td class="detail">${esc([s.how || s.detail || s.state, s.since ? "since " + s.since : ""].filter(Boolean).join("; "))}</td><td class="detail">${esc(s.why || "")}</td></tr>`).join("");
      const checkRows = checks.filter((c) => !c.answered).map((c) => `<tr><td>${c.code ? tag("not answering", "bad") : tag("not asked", "")}</td><td><b>${esc(c.device)}</b> <code>${esc(c.url)}</code>${c.service ? ` <span class="muted">(${esc(c.service)})</span>` : ""}</td><td class="detail">${esc(c.code ? (c.code === "000" ? "nothing answered within 5 s" : "HTTP " + c.code) : "")}</td><td class="detail">${esc(c.why || "")}</td></tr>`).join("");
      const running = declared.length - notRunning.length, answered = checks.filter((c) => c.answered).length;
      const declaredPanel = declared.length + checks.length ? `<div class="panel"><h3>What the devices declare</h3><p class="muted">${running} of ${declared.length} running · ${answered} of ${checks.length} checks answered</p>${declaredRows || checkRows ? `<div class="scroll"><table><thead><tr><th></th><th>Service</th><th>State</th><th>Why</th></tr></thead><tbody>${declaredRows}${checkRows}</tbody></table></div>` : ""}</div>` : "";
      $("opsResult").innerHTML = `${unread ? `<p class="muted">Not read: ${unread}</p>` : ""}${partial ? `<p class="muted">${partial}</p>` : ""}${opsFindings(d.findings)}${declaredPanel}
        <div class="scroll"><table><thead><tr><th>Service</th><th>Kind</th><th>Runs on</th></tr></thead><tbody>${rows}</tbody></table></div>`;
    }
