// Flows page: lmice flows -o json.


    // ---- Flows ---------------------------------------------------------
    const FLOW_KINDS = [
      ["sync", "Sync", "--k-sync", "Folders kept level between two devices, both ways."],
      ["handoff", "Handoff", "--k-sync", "Today's work moved to another device and back."],
      ["checkouts", "Checkouts", "--k-git", "Git checkouts fast-forwarded from GitHub."],
      ["github-copy", "GitHub copies", "--k-git", "Every repository you own, copied home."],
      ["fleet-capture", "Fleet capture", "--k-git", "Every device's settings, committed to the fleet repository."],
      ["backup", "Backups", "--k-backup", "Encrypted backups pulled to another machine."],
      ["release", "Releases", "--k-release", "Your tools, built once and installed everywhere."],
      ["vault", "Vault copies", "--k-vault", "Secrets the vault writes into files on devices (names only here)."],
      ["server-jobs", "Server jobs", "--k-release", "What a server does on its own (its deploys and backups), lmice's and its projects' timers."],
    ];
    function flowAgo(t) {
      if (!t) return "never";
      const s = Date.now() / 1000 - t;
      if (s < 3600) return `${Math.max(1, Math.round(s / 60))} min ago`;
      if (s < 172800) return `${Math.round(s / 3600)} h ago`;
      return `${Math.round(s / 86400)} days ago`;
    }
    const FLOW_STATE = { ok: "ok", stale: "warn", partial: "warn", failed: "critical", never: "warn", unknown: "", manual: "" };
    function renderFlows(data) {
      const q = filterText(), focus = state.flowFocus || "";
      const nodes = data.endpoints || [];
      const nodeOf = (name) => nodes.find((n) => n.name === name);
      const touches = (f) => !focus || f.from === focus || f.to === focus;
      const matches = (f) => !q || [f.title, f.from, f.to, f.what, f.how, f.why, f.kind, ...(f.items || []).map((i) => i.path)].join(" ").toLowerCase().includes(q);
      const flows = (data.flows || []).filter((f) => touches(f) && matches(f));
      const stale = (data.flows || []).filter((f) => ["stale", "partial", "failed", "never"].includes(f.state));
      $("cards").innerHTML = `<div class="card"><strong>${(data.flows || []).length} flows</strong><span>between ${nodes.length} devices and services</span></div>` +
        `<div class="card"><strong>${(data.flows || []).filter((f) => f.scheduled).length} on their own</strong><span>the rest run when you start them</span></div>` +
        (stale.length ? `<div class="card"><strong>${stale.length} need a look</strong><span>${stale.map((f) => esc(personText(f.title))).join("; ")}</span></div>` : "");
      const strip = nodes.map((n) => {
        const cls = n.kind === "device" ? (n.online === true ? "up" : n.online === false ? "down" : "") : "outside";
        const sub = n.kind === "device" ? (n.online === true ? `online · ${n.os || ""}` : n.online === false ? "offline" : n.os || "") : n.kind === "service" ? `on ${n.host || ""}` : "outside the fleet";
        return `<button type="button" class="node ${cls} ${focus === n.name ? "focus" : ""}" data-flow-focus="${esc(n.name)}" title="${esc(n.label || n.name)}" aria-pressed="${focus === n.name}"><b>${esc(n.name)}</b><small>${esc(sub)}</small></button>`;
      }).join("");
      const lane = (f) => {
        const kind = FLOW_KINDS.find((k) => k[0] === f.kind) || [f.kind, f.kind, "--k-vault", ""];
        const alarm = ["stale", "partial", "failed", "never"].includes(f.state);
        const how = (f.how || "").split(/[.:;(]/)[0];
        const sync = f.kind === "sync";
        const items = (f.items || []).map((i) => {
          const off = /not synced|only on/.test(i.detail), skip = /^skipped/.test(i.detail);
          return `<div class="block ${off || skip ? "off" : ""} ${skip ? "skip" : ""}"><b title="${esc(i.path)}">${esc(sync ? i.path.replace(/^~\/Documents\//, "") : i.path)}</b>${i.detail ? `<span>${esc(personText(i.detail))}</span>` : ""}</div>`;
        }).join("");
        const ordered = sync ? "synced first; dim blocks are not copied" : "";
        return `<details class="lane" style="--k: var(${kind[2]})"${state.flowOpen === f.id ? " open" : ""} data-flow-id="${esc(f.id)}">
          <summary>
            <span class="end from" title="${esc(nodeOf(f.from)?.label || f.from)}">${esc(f.from)}</span>
            <span class="conduit ${f.scheduled ? "" : "manual"} ${f.bidirectional ? "both" : ""} ${alarm ? "alarm" : ""}"><span class="label">${esc(personText(f.title))}</span><span class="wire" aria-hidden="true"></span><span class="when">${esc(f.when)}</span></span>
            <span class="end to" title="${esc(nodeOf(f.to)?.label || f.to)}">${esc(f.to)}</span>
            <span class="state">${pill(FLOW_STATE[f.state] ?? "")}${f.state !== "ok" ? ` <span class="muted">${esc(f.state)}</span>` : ""}<small>${f.last_run_unix_seconds ? esc(flowAgo(f.last_run_unix_seconds)) : f.scheduled ? "not run yet" : "by hand"}</small></span>
          </summary>
          <div class="drawer">
            <dl class="facts">
              <dt>what</dt><dd>${esc(f.what)}</dd>
              <dt>how</dt><dd>${esc(f.how)}</dd>
              <dt>why</dt><dd>${esc(f.why)}</dd>
              <dt>when</dt><dd>${esc(f.when)}${f.last_run_unix_seconds ? ` · last ${esc(new Date(f.last_run_unix_seconds * 1000).toLocaleString())}${f.last_result ? ` (${esc(f.last_result)})` : ""}` : ""}</dd>
              ${f.detail ? `<dt>now</dt><dd>${esc(personText(f.detail))}</dd>` : ""}
              <dt>command</dt><dd><code>${esc(f.command)}</code></dd>
            </dl>
            ${items ? `<div><p class="muted" style="margin:0 0 6px">${esc(f.items.length)} ${sync ? "folders" : "items"}${ordered ? ` · ${ordered}` : ""}</p><div class="blocks">${items}</div></div>` : ""}
          </div>
        </details>`;
      };
      const groups = FLOW_KINDS.map(([id, title, color, about]) => {
        let list = flows.filter((f) => f.kind === id);
        if (!list.length) return "";
        if (id === "sync") list = list.map((f) => Object.assign({}, f, { items: [...f.items].sort((a, b) => (/only on|skipped/.test(a.detail) - /only on|skipped/.test(b.detail)) || a.path.localeCompare(b.path)) }));
        return `<div class="kind-head" style="--k: var(${color})"><h3>${esc(title)}</h3><p>${esc(about)}</p></div><div class="lanes">${list.map(lane).join("")}</div>`;
      }).join("");
      $("view").innerHTML = `<div class="fleet-strip" role="group" aria-label="Show the flows of one device">${strip}</div>` +
        (focus ? `<div class="toolbar"><span class="muted">Only flows that touch ${esc(focus)}.</span><button type="button" data-flow-focus="">Show all</button></div>` : "") +
        (groups || `<div class="empty">No flow matches.</div>`) +
        `<div class="panel">${(data.notes || []).map((n) => `<p>${esc(n)}</p>`).join("")}<p><code>lmice flows</code> lists the same; <b>Sync &amp; move</b> runs a sync, <b>Backups</b>, <b>GitHub copies</b>, <b>Checkouts</b> and <b>Tools</b> run the others.</p></div>`;
    }
