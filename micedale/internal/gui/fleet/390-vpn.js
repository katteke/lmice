// VPN page: lmice vpn --fleet -o json.

    // vpn-page:begin (read by vpn_page_test.go through node)
    // Each device's VPN (lmice vpn --fleet): its state and each check of
    // the ways beside it, ok, warn (not known) or broken; on a VPN lmice set
    // up, the kill switch as an on/off switch (lmice vpn kill-switch on|off
    // -d D -y, after the confirmation says the VPN restarts for a few
    // seconds) and Turn the VPN off (lmice vpn off -d D -y). A provider's
    // app on Windows has its steps instead.
    const VPN_CHECKS = { route: "The internet's route", rules: "lmice's rules", handshake: "The VPN server's handshake", server: "The VPN server", port: "Forwarded port", lan: "The LAN", inbound: "Forwarded ports", tailnet: "The tailnet", dns: "DNS", exit: "The address the internet sees" };
    function vpnCheckState(state) { return state === "ok" ? "ok" : state === "broken" ? "broken" : "warn"; }
    function vpnCheckName(name) { return String(name || "").startsWith("link:") ? `The link ${name.slice(5)}` : VPN_CHECKS[name] || name; }
    function vpnKillSwitch(row) {
      const on = !!row.kill_switch, next = on ? "off" : "on";
      const command = `lmice vpn kill-switch ${next} -d ${row.device} -y`;
      const note = `${row.interface || "The VPN"} on ${row.device} restarts for a few seconds to take the change: the internet pauses, the tailnet, the LAN and incoming connections do not. ` + (on
        ? "With the kill switch off, the internet goes the direct way whenever the VPN is down."
        : "With the kill switch on, the internet stays off while the VPN is down and at boot until it is up; the tailnet, the LAN and incoming connections are never cut.");
      // The switch says what it does now, not only on or off; a click asks first.
      const does = on ? "on: no internet while the VPN is down" : "off: the internet goes the direct way while the VPN is down";
      if (!state.caps?.actions_enabled) return `${pill(on ? "on" : "off")} <span class="muted">${esc(does.slice(does.indexOf(":") + 2))}</span> ${attCommandLine(command)}`;
      return `<button type="button" class="switch" role="switch" aria-checked="${on}" aria-label="Kill switch on ${esc(row.device)}: ${esc(does)}; turn it ${next}" title="Turn the kill switch ${next} (asks first)" data-job="vpn-kill-switch" data-id="${next}" data-device="${esc(row.device)}" data-command="${esc(command)}" data-note="${esc(note)}"><span class="track" aria-hidden="true"></span>${esc(does)}…</button>`;
    }
    function vpnDevice(row) {
      const isNs = !!row.namespace;
      const checks = (row.checks || []).map((c) => `<tr><th>${esc(vpnCheckName(c.name))}</th><td>${pill(vpnCheckState(c.state))}</td><td class="detail">${esc(personText(c.detail))}</td></tr>`).join("");
      const routes = (row.routes || []).length ? `<p class="muted"><b>Routes</b> <code>${esc(row.routes.join("; "))}</code></p>` : "";
      const saved = (row.saved || []).length ? `<p class="muted"><b>Saved</b> ${esc(row.saved.join(", "))}</p>` : "";
      const own = !!row.interface && !isNs;
      const kill = own ? `<p><b>Kill switch</b> ${vpnKillSwitch(row)}</p>` : "";
      const off = own && row.status !== "off" ? jobButton("Turn the VPN off…", "vpn-off", `lmice vpn off -d ${row.device} -y`, `Stops ${row.interface} on ${row.device} and keeps its files: the internet goes the direct way again, without the VPN. lmice vpn on -d ${row.device} brings it back.`, { device: row.device }, "danger") : "";
      const steps = (row.steps || []).length ? `<ol class="next-steps">${row.steps.map((s) => `<li>${esc(s)}</li>`).join("")}</ol>` : "";
      return `<div class="panel" data-section="vpn-${esc(row.device)}${isNs ? `-${esc(row.namespace)}` : ""}"><h3>${esc(row.device)}${isNs ? `, namespace ${esc(row.namespace)}` : ""} ${pill(row.status)}${row.interface ? ` <span class="muted mono">${esc(row.interface)}</span>` : ""}</h3>` +
        (row.detail ? `<p>${esc(personText(row.detail))}</p>` : "") +
        (checks ? `<div class="scroll"><table><tbody>${checks}</tbody></table></div>` : "") + routes + saved + kill + steps +
        `<div class="toolbar"><button type="button" data-vpn-read="${esc(row.device)}">Read again</button>${off}</div><p class="muted"><code>lmice vpn -d ${esc(row.device)}</code></p></div>`;
    }
    function renderVpn(data) {
      const rows = data.devices || [];
      const broken = rows.filter((r) => r.status === "broken" || r.status === "held").length;
      $("cards").innerHTML = `<div class="card"><strong>Devices with a VPN</strong><span>${rows.length}</span></div><div class="card"><strong>Not working with the fleet</strong><span class="${broken ? "bad" : ""}">${broken}</span></div>`;
      $("view").innerHTML = (rows.length ? rows.map(vpnDevice).join("") : `<div class="empty">No device has a VPN lmice set up. It is set up from the provider's WireGuard config on the device, in a terminal, so the config never leaves it: <code>lmice vpn on -d D --config PATH -n</code>, then <code>-y</code>.</div>`) +
        `<div class="panel"><p class="muted">The internet goes through the VPN while the tailnet, the LAN, lmice's own network, the other WireGuard links and every port the router forwards keep their own way; a broken one is on Attention, with Turn the VPN off as the way back to plain internet. <code>lmice vpn --fleet</code> · <code>lmice vpn -d D --exit</code> · <code>lmice vpn kill-switch on|off -d D -y</code> · <code>lmice vpn off -d D -y</code></p></div>`;
    }
    // vpn-page:end
