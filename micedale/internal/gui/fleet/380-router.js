// Router page: lmice router -o json.

    // Router: the home router now and the watch's last 24 hours (lmice router, ADR 0119).
    // router-line:begin (read by pagescript_test.go through node)
    // The router's internet line in one word for its card, as bad as the
    // worst row below says: down is failed; a drop in the last 24 hours or
    // spikes past the router in the newest hour are a warning.
    function routerLine(wan, day, lastHour) {
      if ((wan || {}).state !== "up") return { level: "failed", why: "" };
      const drops = (day?.wan?.drops || []).length, spikes = lastHour?.spikes_past_router || 0;
      const why = [spikes ? `${spikes} spike${spikes === 1 ? "" : "s"} past the router in the newest hour` : "", drops ? `${drops} drop${drops === 1 ? "" : "s"} in 24 hours` : ""].filter(Boolean).join(", ");
      return { level: why ? "warn" : "ok", why };
    }
    // router-line:end
    function renderRouter(d) {
      const span = (s) => !s ? "?" : attOpenFor(s);
      const sig = (dbm) => !dbm ? "-" : `${dbm} dBm <span class="muted">${dbm >= -60 ? "good" : dbm >= -70 ? "fair" : dbm >= -80 ? "weak" : "too weak for a call"}</span>`;
      const who = (name, mac, priv) => `${name ? `<b>${esc(name)}</b>` : `<span class="mono">${esc(mac)}</span>`}${priv ? ` <span class="muted">private address ${esc(mac.slice(0, 8))}:…</span>` : ""}`;
      const range = (r, unit) => !r ? "-" : r.min === r.max ? `${r.min} ${unit}` : `${r.min}..${r.max} ${unit}`;
      const r = d.router || {}, w = d.wan || {}, wifi = d.wifi || {}, watch = d.watch || {}, h = d.last_24h;
      const anchor = (w.cells || []).find((c) => c.role === "anchor");
      // The internet card follows the worst of what the page shows about
      // the line: down, a drop in the last day, or spikes past the router
      // in the newest hour.
      const lastHour = (h?.latency || []).slice(-1)[0];
      const line = routerLine(w, h, lastHour);
      $("cards").innerHTML = [
        `<div class="card"><strong>${esc(r.model || "router")}</strong><span>${esc(r.address || "")}, up ${esc(span(r.uptime_seconds))}${r.firmware ? `, ${esc(r.firmware)}` : ""}</span></div>`,
        `<div class="card"><strong>internet ${pill(line.level)}</strong><span>${esc([w.link, w.technology].filter(Boolean).join(" "))}${anchor ? `, ${esc(anchor.band)} ${anchor.rsrp_dbm} dBm (${esc(w.quality || "")})` : ""}${line.why ? `; ${esc(line.why)}` : ""}</span></div>`,
        `<div class="card"><strong>Wi-Fi</strong><span>mesh ${wifi.mesh ? "on" : "off"}, band steering ${wifi.band_steering ? "on" : "off"}, ${wifi.one_name ? "one name for both bands" : "a name per band"}</span></div>`,
        `<div class="card"><strong>${(d.stations || []).length} connected</strong><span>${(d.steering || []).length} steering attempts remembered</span></div>`,
        `<div class="card"><strong>watch ${pill(watch.on ? "on" : "off")}</strong><span>${watch.on ? `every ${watch.every_minutes} min, last ${esc(watch.last_sample || "-")}` : "lmice router watch on"}</span></div>`,
      ].join("");
      const findings = (d.findings || []).map((f) => `<p>${pill(f.severity)} <b>${esc(personText(f.title))}</b><br><span class="muted">${esc(personText(f.detail))}</span>${f.fix ? `<br>${esc(personText(f.fix))}` : ""}</p>`).join("");
      const cells = (w.cells || []).map((c) => `<tr><td>${esc(c.role === "5g" ? "5G leg" : c.role)}</td><td>${esc(c.band)}</td><td>${c.rsrp_dbm} dBm</td><td>${c.rsrq_db} dB</td><td>${c.sinr_db} dB</td></tr>`).join("");
      const radios = (wifi.radios || []).filter((x) => x.role === "main" || x.on).map((x) => `<tr><td>${esc(x.band)}</td><td>${x.role === "backhaul" ? `<span class="muted">the mesh's hidden backhaul</span>` : esc(x.ssid)}${x.role === "guest" ? ` <span class="muted">guest</span>` : ""}</td><td>${pill(x.on ? "on" : "off")}</td><td>${x.channel}${x.auto_channel ? ` <span class="muted">auto</span>` : ""}</td><td>${esc(x.width)}</td><td>${esc(x.security || "")}</td></tr>`).join("");
      const stations = (d.stations || []).map((s) => `<tr><td>${who(s.name, s.mac, s.private_address)}</td><td>${esc(s.link)}</td><td>${esc(s.access_point || "-")}</td><td>${s.link === "cable" ? "-" : sig(s.signal_dbm)}</td><td>${s.rate_mbps ? `${s.rate_mbps} Mb/s` : "-"}</td><td>${esc(s.steering || "")}</td></tr>`).join("");
      const recent = (d.steering || []).slice(-12).reverse().map((s) => `<tr><td class="mono">${esc(s.at)}</td><td>${who(s.name, s.mac, s.mac && parseInt(s.mac.slice(0, 2), 16) & 2)}</td><td>${esc(s.from)} → ${esc(s.to)}</td><td>${pill(s.result === "accepted" ? "ok" : s.result === "rejected" ? "warn" : "unknown")} ${esc(s.result)}</td></tr>`).join("");
      let day = `<div class="panel"><h3>Last 24 hours</h3><p class="muted">The watch is off, so there is no history yet. <code>lmice router watch on</code> reads the router every 5 minutes over the cable and keeps only what changed (about 50 KB a day, at most 10 MB, 30 days).</p></div>`;
      if (h) {
        const drops = (h.wan?.drops || []).map((x) => `${esc(x.at.slice(11))} ${esc(x.kinds.join(" + "))}`).join(", ");
        const busy = (h.stations || []).filter((s) => s.band_changes + s.steering.attempts + s.joins + s.leaves + s.ap_changes > 0);
        day = `<div class="panel"><h3>Last 24 hours</h3><p>${h.samples} samples of ${h.expected_samples} expected${h.failed_samples ? `, ${h.failed_samples} without an answer` : ""}. Internet: ${drops ? `${(h.wan.drops || []).length} ${(h.wan.drops || []).length === 1 ? "drop" : "drops"}: ${drops}` : "no drops"}; anchor ${esc((h.wan?.bands || []).join("/") || "-")}, RSRP ${range(h.wan?.rsrp_dbm, "dBm")}, SINR ${range(h.wan?.sinr_db, "dB")}, 5G RSRP ${range(h.wan?.nr_rsrp_dbm, "dBm")}.</p>
          ${busy.length ? `<div class="scroll"><table><thead><tr><th>Station</th><th>Band changes</th><th>Joined / left</th><th>Steering</th><th>Most in an hour</th><th>Signal</th></tr></thead><tbody>${busy.map((s) => `<tr><td>${who(s.name, s.mac, s.private_address)}</td><td>${s.band_changes}</td><td>${s.joins} / ${s.leaves}</td><td>${s.steering.attempts ? `${s.steering.attempts}: ${s.steering.rejected} rejected, ${s.steering.accepted} accepted<br><span class="muted">${Object.entries(s.steering.ways || {}).map(([way, n]) => `${n}× ${esc(way)}`).join(", ")}</span>` : "-"}</td><td>${s.steering.most_in_an_hour || "-"}</td><td>${range(s.signal_dbm, "dBm")}</td></tr>`).join("")}</tbody></table></div>` : `<p class="muted">No station changed band, left or was steered.</p>`}
          ${(h.settings || []).map((x) => `<p class="muted">${esc(x.at)} ${x.first ? "settings at the watch's first run" : "settings changed"}: mesh ${x.mesh ? "on" : "off"}; ${(x.radios || []).map((y) => `${esc(y.band)} “${esc(y.ssid)}” channel ${y.channel} ${esc(y.width)}`).join(", ")}</p>`).join("")}</div>`;
        // The latency watch (router_latency.go): per hour, the router and the
        // internet; spikes past the router are the home line, not the Wi-Fi.
        const ms = (s) => !s ? "-" : `${s.typical_ms} / ${s.p95_ms} / ${s.worst_ms}${s.lost && s.sent ? ` <span class="muted">${(100 * s.lost / s.sent).toFixed(1)}% lost</span>` : ""}`;
        const hours = (h.latency || []).slice(-12).reverse();
        day += `<div class="panel"><h3>Latency</h3>${hours.length
          ? `<div class="scroll"><table><thead><tr><th>Hour</th><th class="num">To the router</th><th class="num">To the internet (${esc(hours[0].internet_host || "")})</th><th class="num">Spikes past the router</th><th class="num">At the router</th></tr></thead><tbody>${hours.map((x) => `<tr><td class="mono">${esc((x.hour || "").slice(11, 16))}</td><td class="num">${ms(x.router)}</td><td class="num">${ms(x.internet)}</td><td class="num">${x.spikes_past_router ? `${pill("warn")} ` : ""}${x.spikes_past_router}</td><td class="num">${x.spikes_at_router}</td></tr>`).join("")}</tbody></table></div>
            <p class="muted">Typical / p95 / worst in ms, pinged from ${esc(d.device || "this device")} over its cable; a spike is a reply over 100 ms, or none. Spikes past the router while the router answers fast are the home internet line, not the Wi-Fi.</p>`
          : `<p class="muted">No pings kept yet: between its reads the watch pings the router and the internet once its timer runs (<code>lmice router watch on</code> writes it; <code>lmice router sample --ping</code> is one such read by hand).</p>`}</div>`;
      }
      $("view").innerHTML = (findings ? `<div class="panel"><h3>Findings</h3>${findings}</div>` : "") +
        `<div class="panel"><h3>Internet</h3><div class="scroll"><table><thead><tr><th>Cell</th><th>Band</th><th>RSRP</th><th>RSRQ</th><th>SINR</th></tr></thead><tbody>${cells}</tbody></table></div><p class="muted">${esc(w.network || "")}${w.address ? ` · address ${esc(w.address)}` : ""} · RSRP above −85 dBm is good, −85 to −100 fair, below −100 weak.</p></div>` +
        `<div class="panel"><h3>Wi-Fi</h3><div class="scroll"><table><thead><tr><th>Band</th><th>Name</th><th>On</th><th>Channel</th><th>Width</th><th>Security</th></tr></thead><tbody>${radios}</tbody></table></div><p class="muted">${esc(wifi.note || "")}. Access points: ${(wifi.access_points || []).map((a) => `${esc(a.name)} (${esc(a.role)}${a.up ? "" : ", not reached"})`).join(", ")}.</p>
        <p><b>Now:</b> mesh ${wifi.mesh ? "on" : "off"}, ${wifi.one_name ? "one name for both bands" : "a name per band"}. ${wifi.mesh || wifi.one_name
          ? `The documented remedy for band steering is mesh off and a name per band. In a terminal on ${esc(d.device)}: <code>lmice router wifi split -n</code> shows the plan (a config backup first; the current name stays on 2.4 GHz, NAME-5G on 5 GHz), <code>lmice router wifi split -y</code> does it, <code>lmice router wifi revert -y</code> goes back.`
          : `Split. To go back, in a terminal on ${esc(d.device)}: <code>lmice router wifi revert -n</code> shows the plan, <code>-y</code> does it.`} The steps and the ways back are in the handbook, home network, Router. This page never changes the router.</p></div>` +
        `<div class="panel"><h3>Connected now</h3><div class="scroll"><table><thead><tr><th>Station</th><th>Band</th><th>Access point</th><th>Signal</th><th>Rate</th><th>Steering</th></tr></thead><tbody>${stations}</tbody></table></div></div>` +
        day +
        `<div class="panel"><h3>The watch and its last 7 days</h3><div class="toolbar">${watch.on
          ? jobButton("Watch off…", "router-watch-off", "lmice router watch off -y", "Stops the router watch's timer; the history it kept stays.", {}, "danger")
          : jobButton("Watch on…", "router-watch-on", "lmice router watch on -y", "Reads the router every 5 minutes over the cable and keeps only what changed (about 50 KB a day, at most 10 MB, 30 days), and pings the router and the internet between reads. Read-only on the router.", {})}
          <button type="button" data-router-history>Read the last 7 days</button></div><div id="routerHistory"></div></div>` +
        `<div class="panel"><h3>Steering the router remembers</h3>${recent ? `<div class="scroll"><table><thead><tr><th>When</th><th>Station</th><th>From → to</th><th>Result</th></tr></thead><tbody>${recent}</tbody></table></div>` : `<p class="muted">None.</p>`}
        <p>Read-only: lmice reads the router over the local network and changes nothing on it. Changing it (EasyMesh off, a name per band) is the owner's call. <code>lmice router</code> · <code>lmice router history --since 24h</code> · <code>lmice router watch on</code></p></div>`;
    }
