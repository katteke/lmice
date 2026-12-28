// Hardware page: lmice hardware compare -o json.

    function renderHardware(data) {
      const gb = (b) => `${Math.round(b / 2 ** 30)} GB`;
      const disk = (d) => `${d.bytes >= 1e12 ? (d.bytes / 1e12).toFixed(1) + " TB" : Math.round(d.bytes / 1e9) + " GB"} ${esc(d.kind)} <span class="muted">${esc(d.model)}</span>`;
      const pct = (s) => `${Math.round(s * 100)}%`;
      const when = (t) => t ? new Date(t).toLocaleString() : "";
      // Each disk's wear (SMART), judged by lmice hardware.
      const wear = (w) => `${esc(w.name)} ${pill(w.judgment)} <span class="muted">${esc(w.meaning)}${w.why.length ? ": " + w.why.map(esc).join("; ") : ""}</span>`;
      // Every enrolled device: read now, or its last read with its date, or
      // never read (lmice keeps each read that answers, one file a device).
      $("cards").innerHTML = offLast(data.devices, (d) => stateOff(d.status)).map((d) => d.status !== "ok"
        ? `<div class="card"><strong>${esc(d.device)}</strong><span>${pill(d.status)} ${d.known || d.machine ? esc(d.known?.name || d.machine) + " · " : ""}${esc(personText(d.detail))}</span></div>`
        : `<div class="card"><strong>${esc(d.device)}</strong><span>${esc(d.known?.name || d.machine)}</span></div>`).join("");
      const measured = (p, k) => p.cpu_7d
        ? `CPU ${p.cpu_24h ? `${p.cpu_24h.watts} W over 24 h, ` : ""}${p.cpu_7d.watts} W over 7 days <span class="muted">(its energy counter, ${p.cpu_7d.hours} h recorded)</span>${p.wall_watts_estimated != null ? `<br>about ${p.wall_watts_estimated} W at the wall <span class="muted">(estimated: the model's ${k.idle_watts} W idle with the CPU's quietest quarter-hour, ${p.cpu_7d.low_watts} W, replaced by its average)</span>` : ""}`
        : `<span class="muted">not measured${p.why ? `: ${esc(p.why)}` : ""}</span>`;
      const onLine = (o) => o
        ? `${pct(o.share_7d)} of the ${o.known_hours_7d} h lmice health saw it in 7 days, ${pct(o.share_30d)} of ${o.known_hours_30d} h in 30`
        : `<span class="muted">no record yet: lmice health notes who answers each run; compare costs it 24/7 until then</span>`;
      const devices = offLast(data.devices.filter((d) => d.status === "ok" || d.read_at), (d) => stateOff(d.status)).map((d) => {
        const used = d.slots.filter((s) => s.size).length;
        const k = d.known;
        const last = d.status === "ok" ? "" : ` <span class="muted">· ${pill(d.status)} as last read ${esc(when(d.read_at))}</span>`;
        return `<div class="panel"><h3>${esc(d.device)} · ${esc(k?.name || d.machine)}${last}</h3><table><tbody>
          <tr><th>CPU</th><td>${esc(d.cpu)} · ${d.cores} cores, ${d.threads} threads${d.avx2 ? " · AVX2" : d.arch === "x86_64" ? " · no AVX2" : ""}${d.cpu_watts != null ? ` · drawing ${d.cpu_watts} W now` : ""}</td></tr>
          <tr><th>Memory</th><td>${gb(d.memory_bytes)}${d.slots.length ? ` · ${used} of ${d.slots.length} slots used` : ""}${k ? ` <span class="muted">(${esc(k.memory)})</span>` : ""}</td></tr>
          <tr><th>Disks</th><td>${d.disks.map(disk).join("<br>") || "—"}${k ? `<br><span class="muted">${k.storage.map(esc).join("; ")}</span>` : ""}</td></tr>
          ${d.disk_wear ? `<tr><th>Wear</th><td>${d.disk_wear.map(wear).join("<br>")}</td></tr>` : d.disk_wear_unread ? `<tr><th>Wear</th><td class="muted">not read (${esc(d.disk_wear_unread)}): <code>lmice hardware --device ${esc(d.device)}</code> says why</td></tr>` : ""}
          <tr><th>GPU</th><td>${d.gpus.map(esc).join("<br>") || "—"}</td></tr>
          ${k && (k.idle_watts || k.busy_watts) ? `<tr><th>Power</th><td>about ${k.idle_watts} W idle, ${k.busy_watts} W busy <span class="muted">(the model's figures)</span></td></tr>` : ""}
          <tr><th>Measured</th><td>${measured(d.power || {}, k)}</td></tr>
          <tr><th>On</th><td>${onLine(d.on)}</td></tr>
          ${k ? `<tr><th>Local models</th><td>${esc(k.models)}</td></tr><tr><th>Upgrades</th><td>${k.upgrades.map(esc).join("<br>")}</td></tr>` : `<tr><th>Upgrades</th><td class="muted">No notes for ${esc(d.product)} yet.</td></tr>`}
        </tbody></table></div>`;
      }).join("");
      const power = (r) => r.watts == null ? `<span class="muted">not known</span>` : r.watts_from === "cpu-measured" ? `${r.watts} W <span class="muted">CPU measured, wall estimated</span>` : `${r.watts} W <span class="muted">idle</span>`;
      const on = (r) => r.on_from === "seen" ? `on ${pct(r.on_share)}` : r.group === "enrolled" ? `24/7 <span class="muted">no record yet</span>` : "24/7";
      const row = (r) => `<tr><td><b>${esc(r.device || "could buy")}</b></td><td>${r.listing ? `<a href="${esc(httpURL(r.listing))}" target="_blank" rel="noopener">${esc(r.name)}</a>` : esc(r.name || (r.group === "enrolled" ? "never read: read when it is next on" : ""))}${r.price_eur ? ` <span class="muted">about €${r.price_eur}</span>` : ""}${r.note || r.where ? `<br><span class="muted">${esc([r.note, r.where].filter(Boolean).join("; "))}</span>` : ""}</td><td>${power(r)}</td><td>${on(r)}</td><td>${r.yearly_eur == null ? `<span class="muted">—</span>` : `€${r.yearly_eur}`}</td><td class="detail">${esc(r.models || "")}</td></tr>`;
      const group = (name, title) => {
        const rows = data.rows.filter((r) => r.group === name);
        return rows.length ? `<tr><th colspan="6">${title}</th></tr>${rows.map(row).join("")}` : "";
      };
      $("view").innerHTML = `<div class="panel"><h3>Compared</h3><p class="muted">A year at €${data.price_per_kwh.toFixed(2)} per kWh: each enrolled device for the share of the last 30 days lmice health saw it on, at its measured power where there is one, else its model's idle figure; machines owned but not enrolled, and those you could buy, all year at idle. <code>lmice hardware compare --price 0.30</code></p></div>` +
        `<div class="scroll"><table><thead><tr><th>Device</th><th>Machine</th><th>Power</th><th>On</th><th>Per year</th><th>Local models</th></tr></thead><tbody>${group("enrolled", "Enrolled in lmice")}${group("owned", "Owned, not enrolled (the hardware lists' [[owned]])")}${group("candidate", "Could buy (candidate = true)")}</tbody></table></div>` + devices +
        `<div class="panel"><p class="muted">Measured is the CPU package alone, from its energy counter (Intel RAPL, read by the probe service every 15 minutes and recorded by <code>lmice heat</code>); the whole machine at the wall is estimated from it. Only a meter measures the wall: a smart meter's P1 port gives the whole home, a metering plug one machine; lmice reads neither yet.</p><p><code>lmice hardware --fleet</code> · <code>lmice hardware compare</code> · <code>lmice heat</code></p></div>`;
    }
