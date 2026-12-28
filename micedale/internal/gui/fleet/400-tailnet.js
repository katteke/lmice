// Tailscale page: lmice tailnet -o json.

    function renderTailnet(data) {
      const yn = (v) => v == null ? "?" : v ? "on" : "off";
      // Where its DNS goes: lmice tailnet's own sentence (dns), never worded here a second time.
      const dns = (n) => n.dns || "";
      const key = (n) => n.key_expiry == null ? "" : n.key_expired ? `KEY EXPIRED ${n.key_expiry}` : n.key_expiry === "off" ? "key expiry off" : `key expires ${n.key_expiry}`;
      const notesOf = (n) => !n.device ? `not in the fleet${(n.tags || []).length ? `; ${n.tags.join(", ")}` : ""}` : n.status === "ok" ? [(n.tags || []).join(", "), n.exit_node ? "via exit node" : "", (n.advertised_routes || []).length ? `routes ${n.advertised_routes.join(", ")}` : "", n.lock == null ? "" : `Tailnet Lock ${yn(n.lock)}`, dns(n)].filter(Boolean).join("; ") : `${n.status}: ${n.detail}`;
      const notes = (n) => [notesOf(n), key(n)].filter(Boolean).join("; ");
      const rows = (data.nodes || []).map((n) => `<tr><td><b>${esc(n.name)}</b>${n.device && n.device !== n.name ? `<br><span class="muted">${esc(n.device)}</span>` : ""}</td><td>${esc(n.os || "-")}</td><td class="mono">${esc(n.address || "-")}</td><td>${pill(n.online ? "online" : "offline")}${!n.online && n.last_seen ? ` <span class="muted">seen ${esc(n.last_seen)}</span>` : ""}</td><td>${esc(n.version || "-")}</td><td>${n.status === "ok" ? `${pill(n.ssh ? "warn" : "ok")} ${yn(n.ssh)}` : "-"}</td><td>${n.status === "ok" ? ((n.serve || []).length ? `${n.serve.length} site(s)${n.funnel ? ` ${pill("warn")} Funnel` : ", tailnet only"}` : "none") : "-"}</td><td class="detail">${esc(notes(n))}</td></tr>`).join("");
      const findings = (data.findings || []).map((f) => `<li>${pill(f.severity)} <b>${esc(f.node)}</b>: ${esc(f.text)}${f.fix ? ` <code>${esc(personText(f.fix))}</code>` : ""}</li>`).join("");
      $("cards").innerHTML = `<div class="card"><strong>Tailnet</strong><span>${esc(data.tailnet || "?")}</span></div><div class="card"><strong>Newest Tailscale</strong><span>${esc(data.newest_version || "?")}</span></div><div class="card"><strong>Findings</strong><span>${(data.findings || []).length}</span></div>`;
      $("view").innerHTML = `<div class="panel"><p>${esc(personText(data.detail))}</p></div><div class="scroll"><table><thead><tr><th>Node</th><th>OS</th><th>Address</th><th>Online</th><th>Tailscale</th><th>Tailscale SSH</th><th>Serve</th><th>Notes</th></tr></thead><tbody>${rows}</tbody></table></div>
        <div class="panel"><h3>Findings</h3>${findings ? `<ul>${findings}</ul>` : `<p class="muted">Nothing out of line on the devices that answered: Tailscale SSH off, no Funnel, one version.</p>`}
        <p>The posture: devices are reached over OpenSSH on the tailnet, never Tailscale SSH; nothing is published with Funnel; Serve only proxies local ports; one Tailscale version everywhere. The access policy itself (who may reach whom, tags) lives in the Tailscale admin console. Attention carries these findings. <code>lmice tailnet</code></p></div>`;
    }
