// Self-hosting and Checkouts pages: lmice selfhost and lmice checkouts -o json.

    function renderSelfhost(data) {
      const text = filterText();
      const services = data.services.filter((s) => !text || `${s.id} ${s.name}`.toLowerCase().includes(text));
      const checks = data.checks.filter((c) => c.severity !== "ok");
      $("cards").innerHTML = `<div class="card"><strong>${esc(data.device)} ${pill(data.status)}</strong><span>${esc(personText(data.detail))}</span></div>`;
      $("view").innerHTML = (services.length ? `<div class="scroll"><table><thead><tr><th>Service</th><th>State</th><th>Address</th><th>Kind</th><th>Ports</th><th>Detail</th></tr></thead><tbody>${services.map((s) => `<tr data-section="svc-${esc(s.id)}"><td>${s.url ? `<a href="${esc(httpURL(s.url))}">${esc(s.name || s.id)}</a>` : esc(s.name || s.id)}${s.optional ? ` <span class="muted">optional</span>` : ""}</td><td>${pill(s.state)}</td><td class="mono">${s.url ? esc(s.url) : `<span class="muted">-</span>`}</td><td>${esc(s.kind)}</td><td class="detail">${esc(s.ports.join(", "))}</td><td class="detail">${esc(personText(s.detail))}</td></tr>`).join("")}</tbody></table></div>` : `<div class="empty">No self-hosted services on this device. Pick a server above.</div>`) +
        (checks.length ? `<h3>Its own checks</h3><div class="scroll"><table><tbody>${checks.map((c) => `<tr><td>${pill(c.severity)}</td><td>${esc(c.check)}</td><td class="detail">${esc(c.message)}</td></tr>`).join("")}</tbody></table></div>` : "") +
        `<p class="muted">The services integration owns these services; manage them with its own command on the device.</p>`;
    }

    function renderCheckouts(data) {
      const canChange = state.caps?.actions_enabled;
      const level = (c) => c === "current" ? "ok" : c === "behind" || c === "off" ? "warn" : c === "unreachable" ? "unreachable" : c === "missing" || c === "error" ? "critical" : "unknown";
      const rows = offLast(data.checkouts, (c) => c.state === "unreachable").map((c) => `<tr><td>${esc(c.device)}</td><td class="mono">${esc(c.entry)}</td><td>${pill(level(c.state))}${c.state === "unreachable" ? "" : ` <span class="muted">${esc(c.state)}</span>`}</td><td class="detail">${esc(personText(c.detail))}${c.upstream ? `<br><span class="muted">newest: ${esc(c.upstream)}</span>` : ""}</td><td>${c.state === "behind" && !c.changed && !c.not_fetched ? `<button data-checkout-update="${esc(c.device)}" type="button" ${canChange ? "" : "disabled"}>Update…</button>` : ""}</td></tr>`).join("");
      const behind = data.checkouts.some((c) => c.state === "behind" && !c.changed && !c.not_fetched);
      $("cards").innerHTML = `<div class="card"><strong>Checkouts</strong><span>${esc(personText(data.detail))}</span></div>`;
      $("view").innerHTML = `<div class="scroll"><table><thead><tr><th>Device</th><th>Checkout</th><th>State</th><th>Detail</th><th></th></tr></thead><tbody>${rows}</tbody></table></div>
        <div class="panel"><p>Git checkouts the fleet file keeps up to date, on each device (a native Windows PC is read without fetching: behind as of its last fetch there, and updated at the PC) and on the Windows side of WSL devices. The git integration does the git work on each device; where it is not installed, the checkouts there say git management is off and how to install it. Updating only fast-forwards: never over local changes or local commits. A browser extension loaded from a checkout picks up the new version when it is reloaded.</p>
        <button data-checkout-update="" type="button" ${canChange && behind ? "" : "disabled"}>Update all that are behind…</button>
        <p><code>lmice checkouts</code> · <code>lmice checkouts update [--device D]</code> · add <code>checkouts = ["~/path", "windows:~/path"]</code> to a device in the fleet file</p></div>`;
    }
