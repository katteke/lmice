// Integrations page: lmice integrations --fleet and lmice steps --fleet -o json.

    function renderIntegrations(data) {
      const text = filterText();
      const canChange = state.caps?.actions_enabled;
      $("view").innerHTML = `<p class="muted">Each integration is a program of its own that works without lmice. lmice finds it, checks it, installs and updates it (<code>lmice tools update ID</code>), and while it is on offers what it can do to AI agents (the <em>For agents</em> column; they read it in <code>lmice guide</code>). One that is installed but not working shows up in Attention.</p>` + offLast(data.devices, (d) => !d.report && stateOff(d.status)).map((d) => {
        if (!d.report) return `<div class="card" style="margin-bottom:8px"><strong>${esc(d.device)} ${pill(d.status)}</strong><span>${esc(personText(d.detail))}</span></div>`;
        const rows = d.report.integrations.filter((i) => !text || `${i.id} ${i.display_name}`.toLowerCase().includes(text));
        return `<h3>${esc(d.device)}</h3><div class="scroll" style="margin-bottom:16px"><table><thead><tr><th>Integration</th><th>State</th><th>Used for</th><th>For agents</th><th>Detail</th><th></th></tr></thead><tbody>${rows.map((i) => {
          const toggle = i.state === "not-installed" ? "" : i.state === "disabled"
            ? `<button data-integration="enable" data-id="${esc(i.id)}" data-device="${esc(d.device)}" type="button" ${canChange ? "" : "disabled"}>Turn on…</button>`
            : `<button data-integration="disable" data-id="${esc(i.id)}" data-device="${esc(d.device)}" type="button" ${canChange ? "" : "disabled"}>Turn off…</button>`;
          return `<tr><td>${esc(i.display_name)}</td><td>${pill(i.state)}${i.configured ? "" : ` <span class="muted">not set up</span>`}</td><td class="detail">${ticks(i.purpose)}</td><td class="detail">${i.agent ? ticks(i.agent) : `<span class="muted">for a person</span>`}</td><td class="detail">${esc(i.state === "active" ? i.detail : `${i.detail} → ${i.hint}`)}</td><td>${toggle}</td></tr>`;
        }).join("")}</tbody></table></div>`;
      }).join("") + `<p class="muted">Integrations are optional; turning one off only stops lmice from using it on that device (<code>lmice integrations disable ID --device DEVICE</code>).</p><div id="stepsResult"></div>`;
      loadSteps();
    }
    // lmice steps --fleet: each integration's one-time steps on every device,
    // done or not, with the job that takes a step lmice can take.
    async function loadSteps() {
      const box = $("stepsResult");
      if (!box) return;
      box.innerHTML = `<p class="muted" role="status">reading each device's one-time steps…</p>`;
      try {
        const view = await api("/v1/linuxmice/steps");
        const d = view.data;
        if (!d || d.error) throw viewError(view);
        const steps = new Map((d.steps || []).map((s) => [`${s.component}/${s.id}`, s]));
        const rows = (d.devices || []).flatMap((dev) => Object.entries(dev.steps || {}).map(([key, status]) => {
          const s = steps.get(key) || { title: key };
          const fill = (text) => String(text || "").replaceAll("{device}", dev.device);
          const run = status !== "done" && steps.has(key)
            ? jobButton(fill(s.label) || "Take this step…", "steps-run", `lmice steps run ${key} -d ${dev.device} -y`, fill(s.note || s.detail), { id: key, device: dev.device })
            : "";
          return `<tr><td><b>${esc(dev.device)}</b></td><td>${esc(fill(s.title))}<br><span class="muted mono">${esc(key)}</span></td><td>${status === "done" ? pill("ok") : `${pill("warn")} ${esc(status)}`}</td><td class="detail">${esc(fill(s.detail))}</td><td>${run}</td></tr>`;
        })).join("");
        box.innerHTML = `<h3>One-time steps</h3><div class="panel"><p class="muted">What a person does once on a device for an integration to work there (a permission, a firewall unit). Steps waiting for you also show on Attention. <code>lmice steps --fleet</code></p>${rows
          ? `<div class="scroll"><table><thead><tr><th>Device</th><th>Step</th><th>State</th><th>What it does</th><th></th></tr></thead><tbody>${rows}</tbody></table></div>`
          : `<p class="muted">No integration here has a one-time step.</p>`}</div>`;
      } catch (error) { box.innerHTML = `${failBox("One-time steps", error)}`; }
    }
