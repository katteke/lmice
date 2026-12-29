// Network page: lmice net -o json, with each device's internet from health, vpn and attention.

    // internet-page:begin (read by network_page_test.go through node)
    // The Network page opens with each device's internet, from what lmice
    // already reads: health --fleet (online, a default route, a link
    // without an address), vpn --fleet (on or off, which way the internet
    // goes) and Attention's record (the items marked network: a VPN that
    // broke, a gateway the default route's adapter cannot reach). No probe
    // of its own.
    function internetRows(health, vpn, attention) {
      const vpnOf = new Map((vpn?.devices || []).map((r) => [r.device, r]));
      const netOf = new Map();
      // Attention's items about the home internet line and the router
      // (a subject with a router part) count beside the items lmice marks
      // network, in the row of the device that watches them.
      for (const i of (attention?.items || []).filter((i) => i.network || /(^|\/)router(\/|$)/.test(String(i.subject || "")))) {
        const d = String(i.subject || "").split(/[:/]/)[0];
        netOf.set(d, [...(netOf.get(d) || []), i]);
      }
      const rows = (health?.devices || []).map((h) => {
        const v = vpnOf.get(h.device), net = netOf.get(h.device) || [];
        const off = h.status === "offline";
        const down = net.some((i) => i.severity === "critical") || h.no_default_route;
        const seen = (String(h.detail || "").match(/last seen (\d{4}-\d{2}-\d{2})/) || [])[1] || "";
        const internet = off ? `<span class="dev-off">off${seen ? ` · last seen ${esc(seen)}` : ""}</span>`
          : down ? `${pill("critical")} no internet` : `${pill("ok")} online`;
        const linux = /linux/i.test(h.os || "") || h.wsl;
        // With the VPN on, its checks say which way: the route, and the
        // adapter the LAN is reached on.
        const check = (name) => v && v.status !== "off" ? (v.checks || []).find((c) => c.name === name) : null;
        const routeCheck = check("route"), lanCheck = check("lan");
        const route = off ? "" : [
          h.no_default_route ? `${pill("critical")} none${h.network_service ? ` <span class="muted">(${esc(h.network_service)} brings it up)</span>` : ""}`
            : routeCheck ? esc(routeCheck.detail) + (lanCheck ? `<br><span class="muted">${esc(lanCheck.detail)}</span>` : "")
            : linux ? "yes" : `<span class="muted">not read on ${esc(h.os || "this system")}</span>`,
          (h.links_without_address || []).length ? `${pill("warn")} ${esc(h.links_without_address.join(", "))} connected without an address` : "",
        ].filter(Boolean).join("<br>");
        const vpnCell = !v || ["n/a", "offline", "error"].includes(v.status) ? `<span class="muted">${v?.status === "error" ? "not read" : "none"}</span>`
          : v.status === "other" ? `<span class="muted">another VPN</span>`
          : `${pill(v.status)}${v.interface ? ` <span class="muted mono">${esc(v.interface)}</span>` : ""}${v.kill_switch ? ` <span class="muted">kill switch on</span>` : ""}`;
        const says = net.map((i) => `${pill(i.severity)} ${esc(String(i.title || "").replace(h.device + ": ", ""))}`).join("<br>");
        return { off, down, html: `<tr${off ? ` class="dev-off"` : ""}><td><b>${esc(h.device)}</b></td><td>${internet}</td><td class="detail">${route}</td><td>${off ? "" : vpnCell}</td><td class="detail">${says}</td></tr>` };
      });
      // Trouble first, then the devices that answer, the ones that are off last.
      const rank = (r) => r.down ? 0 : r.off ? 2 : 1;
      return rows.map((r, i) => [r, i]).sort((a, b) => rank(a[0]) - rank(b[0]) || a[1] - b[1]).map(([r]) => r.html).join("");
    }
    // internet-page:end
    // The three answers, each in the background; the table is drawn again
    // as each arrives (a kept answer at once, a fresh one when made).
    function loadInternet(tries = 0) {
      state.internet = state.internet || {};
      if (!tries && Date.now() - (state.internet.at || 0) < 60000) return;
      state.internet.at = Date.now();
      const parts = { health: "/v1/linuxmice/health", vpn: "/v1/linuxmice/vpn", attention: "/v1/linuxmice/attention" };
      let stale = false;
      Promise.allSettled(Object.entries(parts).map(([name, path]) => api(path).then((view) => {
        state.internet[name] = view;
        stale = stale || view.stale;
        showInternet();
      }).catch((error) => { state.internet[name] = { error: error.message }; showInternet(); }))).then(() => {
        if (stale && tries < 10) setTimeout(() => { if (state.tab === "net") loadInternet(tries + 1); }, 3000);
      });
    }
    function internetPanel() {
      return `<h3 data-section="internet">Internet on each device</h3><div id="internetResult"><p class="muted">reading…</p></div>`;
    }
    function showInternet() {
      const box = $("internetResult"), i = state.internet || {};
      if (!box) return;
      if (!i.health?.data) { box.innerHTML = i.health?.error ? failBox("Internet on each device", i.health.error) : `<p class="muted">reading health…</p>`; return; }
      const waiting = [!i.vpn ? "the VPNs" : "", !i.attention ? "Attention's record" : ""].filter(Boolean);
      const failed = [i.vpn?.error && !i.vpn?.data ? `the VPNs (${i.vpn.error})` : "", i.attention?.error && !i.attention?.data ? `Attention's record (${i.attention.error})` : ""].filter(Boolean);
      box.innerHTML = `<div class="scroll"><table><thead><tr><th>Device</th><th>Internet</th><th>Default route</th><th>VPN</th><th>Attention says</th></tr></thead><tbody>${internetRows(i.health.data, i.vpn?.data, i.attention?.data)}</tbody></table></div>` +
        `<p class="muted">${waiting.length ? `Still reading ${waiting.join(" and ")}. ` : ""}${failed.length ? `Not read: ${esc(failed.join("; "))}. ` : ""}Online and the default route from each device's health probe (the route on Linux), the VPN and which way the internet goes from the VPN check, problems from Attention's last run. A device that is off is not read. Fixes are on <a href="#attention">Attention</a>, the VPN's on <a href="#vpn">VPN</a>. <code>lmice health --fleet</code> · <code>lmice vpn --fleet</code> · <code>lmice attention last</code></p>`;
    }
    // The heading of the part below: lmice's own WireGuard network.
    const OWN_NET_HEAD = `<h3 data-section="own" class="own-net">lmice's own network (when Tailscale is down)</h3>`;

    function renderNet(data) {
      const canChange = state.caps?.actions_enabled;
      const age = (s) => s == null ? "no handshake since the hub started" : s < 120 ? `${s} s ago` : `${attOpenFor(s)} ago`;
      const size = (n) => !n ? "" : bytes(n);
      const local = data.members.find((m) => m.name === data.this_device);
      const ssh = local ? jobButton("Allow fallback SSH…", "net-ssh-allow", `lmice net ssh-allow ${local.name}`,
        `Allow configured operators to reach ${local.name} on ${local.address}, TCP port 22, through WireGuard. This adds a rule to the local UFW firewall. Earlier rules keep their priority.`,
        {device: local.name}) : "";
      const rows = data.members.map((m) => `<tr><td><b>${esc(m.name)}</b>${m.name === data.this_device ? ` <span class="muted">(this device)</span>` : ""}</td><td>${esc(m.address)}</td><td>${pill(m.seen_seconds_ago != null && m.seen_seconds_ago < 180 ? "ok" : "unknown")} ${esc(age(m.seen_seconds_ago))}</td><td class="detail">${esc(m.from)}</td><td class="detail">${(m.received_bytes || m.sent_bytes) ? `${esc(size(m.received_bytes))} in, ${esc(size(m.sent_bytes))} out` : ""}</td><td><button data-net-remove="${esc(m.name)}" type="button" ${canChange ? "" : "disabled"}>Remove…</button></td></tr>`).join("");
      const devices = data.could_join || fleetDevices().filter((d) => !data.members.some((m) => m.name === d));
      const wgUp = normalizedOS(state.caps?.os) === "windows"
        ? `on Windows: open the WireGuard app and activate the <code>lmice0</code> tunnel (or import <code>%USERPROFILE%\\.config\\linuxmice\\wireguard\\lmice0.conf</code>); on macOS or Linux: <code>sudo wg-quick up ~/.config/linuxmice/wireguard/lmice0.conf</code>; on a phone: its WireGuard app`
        : `a Mac or Linux: <code>sudo wg-quick up ~/.config/linuxmice/wireguard/lmice0.conf</code>; on Windows: activate <code>lmice0</code> in the WireGuard app; a phone: its WireGuard app`;
      $("view").innerHTML = internetPanel() + OWN_NET_HEAD +
        `<p class="muted own-net-lead">WireGuard through the hub ${esc(data.hub)} at ${esc(data.endpoint || "")} (${esc(data.hub_address)}): ${esc(personText(data.detail))}. The way in when Tailscale is down; it carries no internet.</p>` +
        `<div class="scroll"><table><thead><tr><th>Member</th><th>Address</th><th>Last handshake</th><th>From</th><th>Traffic</th><th></th></tr></thead><tbody>${rows}</tbody></table></div>
        <div class="panel"><p>lmice's own network, the way in when Tailscale is down: plain WireGuard through the hub, no Tailscale account or approval clicks. A device makes its own key; the hub only learns the public key. Members reach each other through the hub. ${devices.length ? `Not members yet: ${devices.map(esc).join(", ")}.` : ""}</p>
        <p><b>When Tailscale is down:</b> turn this network on (${wgUp}) and reach a member at its address above, for SSH, <code>lmice open</code> or RustDesk. The steps are in recovery.md, "Tailscale is down".</p>
        <p><b>A phone:</b> <code>lmice net add iphone --phone -y</code> in your own terminal. Its key is made there and shown once as a QR code for the official WireGuard app, so it is never shown here (this page keeps what its jobs print). Only this network goes through the phone's tunnel.</p>
        <div class="toolbar"><select id="netDevice">${devices.map((d) => `<option>${esc(d)}</option>`).join("")}</select><button data-net-join type="button" ${canChange && devices.length ? "" : "disabled"}>Join this device…</button></div>
        <p><code>lmice net</code> · <code>lmice net join --device D</code> · <code>lmice net remove NAME</code></p></div>
        <div class="panel"><h3>Add a device that made its own key</h3><p class="muted">A WSL laptop's join prints its public key; paste it here.</p>
        <div class="toolbar"><input id="netAddName" placeholder="name, e.g. work-laptop-wsl"><input id="netAddKey" placeholder="public key (44 characters)" size="46"><input id="netAddAddress" placeholder="address (optional)"><button data-net-add type="button" ${canChange ? "" : "disabled"}>Add…</button></div>
        <p>${jobButton("Apply the access policy…", "net-policy", "lmice net policy", "On the hub: only the operator devices may open SSH to members; nothing else between members.")} ${ssh}</p></div>`;
      showInternet();
      loadInternet();
    }
