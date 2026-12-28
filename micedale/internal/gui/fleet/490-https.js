// HTTPS page: lmice https -o json.

    function renderHttps(data) {
      const canChange = state.caps?.actions_enabled;
      $("cards").innerHTML = `<div class="card"><strong>${esc(data.host)}</strong><span>${esc(personText(data.detail))}</span></div>` +
        `<div class="card"><strong>Certificate authority</strong><span>${data.ca_days_left == null ? "not created yet" : `valid ${esc(data.ca_days_left)} days · ${esc(data.ca_fingerprint.slice(0, 23))}…`}</span></div>` +
        `<div class="card"><strong>Certificate</strong><span>${data.source === "letsencrypt" ? `Let's Encrypt${data.staging ? " staging (trusted by nothing)" : ""} · renewal ${pill(data.renewal === "active" ? "ok" : "warn")} certbot.timer ${esc(data.renewal || "unknown")}${data.renewal_result ? `, last run ${esc(data.renewal_result)}` : ""}` : "the fleet's own authority"}</span></div>` +
        `<div class="card"><strong>nginx</strong><span>${pill(data.nginx === "active" ? "ok" : data.nginx || "unknown")}</span></div>`;
      const rows = data.sites.map((s) => `<tr><td><b>${esc(s.name)}</b></td><td><a href="${esc(httpURL(s.url))}" target="_blank" rel="noopener">${esc(s.url)}</a></td><td class="detail">${esc(s.to)}</td><td>${pill(s.state === "ok" ? "ok" : "warn")} <span class="muted">${esc(personText(s.detail))}</span></td><td><button data-https-remove="${esc(s.name)}" type="button" ${canChange ? "" : "disabled"}>Remove…</button></td></tr>`).join("");
      $("view").innerHTML = (rows ? `<div class="scroll"><table><thead><tr><th>Site</th><th>Address</th><th>Forwards to</th><th>State</th><th></th></tr></thead><tbody>${rows}</tbody></table></div>` : `<div class="empty">No HTTPS sites yet: add one with the form below.</div>`) +
        `<div class="panel"><h3>Serve another service</h3><form class="vault-form" id="httpsForm">
          <label>Name <input name="name" required pattern="[a-z][a-z0-9-]{0,31}" placeholder="myapp"></label>
          <label>Port <input name="port" required type="number" min="1024" max="65535" placeholder="7443"></label>
          <label>Forwards to <input name="to" required placeholder="http://127.0.0.1:7345"></label>
          <div class="toolbar"><button class="primary" data-https-add type="button" ${canChange ? "" : "disabled"}>Add site…</button><button data-https-apply type="button" ${canChange ? "" : "disabled"}>Renew and re-apply…</button><span class="muted" id="httpsMessage" role="status"></span></div>
        </form></div>` +
        `<div class="panel"><h3>Set up a device to use these addresses</h3><div class="toolbar"><select id="httpsDevice">${fleetDevices().map((d) => `<option>${esc(d)}</option>`).join("")}</select><button data-https-setup="trust" type="button" ${canChange ? "" : "disabled"}>Trust the certificate authority…</button><button data-https-setup="names" type="button" ${canChange ? "" : "disabled"}>Add the names…</button></div></div>` +
        `<div class="panel"><h3>Certificate from Let's Encrypt</h3>${data.source === "letsencrypt" ? `<p>For ${data.acme_names.map((n) => `<code>${esc(n)}</code>`).join(" ")}, served as <b>${esc(data.host)}</b>. Debian's certbot renews it as root under 30 days left and reloads nginx; every device trusts it without importing anything.</p><div class="toolbar"><button data-https-acme-off type="button" ${canChange ? "" : "disabled"}>Back to the fleet's own authority…</button></div>` : `<p class="muted">A certificate every device already trusts, for a domain of your own whose DNS is at Cloudflare (DNS-01: the server needs no port open to the internet). Put a Cloudflare API token with Zone / DNS / Edit on that one zone in the vault first. A root step: it runs here when lmice has root; otherwise run the same <code>lmice https acme</code> line in a terminal on this server. Refused until the zone answers at Cloudflare.</p>
          <form class="vault-form" id="httpsAcmeForm">
          <label>Names <input name="names" required placeholder="*.example.com example.com"></label>
          <label>Address for Let's Encrypt <input name="email" required type="email" placeholder="it@example.com"></label>
          <label>Token in the vault <input name="token" required pattern="[A-Za-z0-9._-]+/[A-Za-z0-9._-]+" placeholder="company/cloudflare-dns"></label>
          <label class="choice"><input name="staging" type="checkbox" checked> <b>Staging first</b><br><span class="muted">a test certificate nobody trusts, then the same without it</span></label>
          <div class="toolbar"><button class="primary" type="submit" ${canChange ? "" : "disabled"}>Get the certificate…</button><span class="muted" id="httpsAcmeMessage" role="status"></span></div>
        </form>`}</div>` +
        `<div class="panel"><p>Devices trust these addresses once they trust your certificate authority: <code>lmice https trust</code> on Linux; on a Mac and on phones it asks for your password once. Names come from <code>lmice https names</code>. The certificate renews itself under 30 days left. <code>lmice https</code> · <code>lmice https acme</code></p></div>`;
      $("httpsAcmeForm")?.addEventListener("submit", (event) => {
        event.preventDefault();
        const f = new FormData(event.target);
        const names = String(f.get("names")).split(/[\s,]+/).filter(Boolean);
        const staging = f.get("staging") === "on";
        askConfirm(`lmice https acme ${names.join(" ")}${staging ? " --staging" : ""}`, staging ? "Asks Let's Encrypt's staging for a test certificate; the real one is the same form without Staging." : "Asks Let's Encrypt for the certificate; certbot renews it from then on.", async () => {
          $("httpsAcmeMessage").textContent = "asking…";
          const job = await startJob({ kind: "https-acme", id: staging ? "staging" : "production", a: String(f.get("email")).trim(), b: String(f.get("token")).trim(), items: names });
          $("httpsAcmeMessage").textContent = job.state === "done" ? "done" : `failed: ${job.view.error || ""}`;
          state.views.https = null; load(true);
        });
      });
      // Enter in a field adds nothing: Add site… asks first (httpsAddSite).
      $("httpsForm").addEventListener("submit", (event) => event.preventDefault());
    }
    // https-add:begin (read by pagescript_test.go through node)
    // Add site…: the form checked, then the confirmation with the exact
    // command, then the job; nothing runs from a field's Enter.
    function httpsAddSite(form, confirm, run, host = "this host") {
      if (!form.reportValidity()) return false;
      const field = (n) => String(form.elements[n]?.value ?? "").trim();
      const name = field("name"), port = field("port"), to = field("to");
      confirm(`lmice https add ${name} --port ${port} --to ${to}`, `Serves ${to} at https://${host}:${port} with the fleet's certificate, reachable over the tailnet and lmice's WireGuard; the service itself is not touched. lmice https remove ${name} takes it away again.`, () => run({ kind: "https-add", id: name, a: port, b: to }));
      return true;
    }
    // https-add:end
