// Backups page: lmice backups -o json, and the USB copy.

    function renderBackups(data) {
      const canChange = state.caps?.actions_enabled;
      const pulls = data.pulls || [];
      const rows = pulls.map((p) => {
        const status = p.state === "pulled" ? "ok" : ["stale", "empty"].includes(p.state) ? "warn" : p.state;
        const age = p.newest_age_seconds == null ? "None yet" : `${attOpenFor(p.newest_age_seconds)} ago`;
        return `<tr><td><details><summary>${esc(p.name)}</summary>
          <div class="mono">${esc(p.from)} → ${esc(p.to)}</div>${esc(p.newest || "")}<br>${esc(p.retention)}</details>
          ${p.detail ? esc(personText(p.detail)) : ""}</td>
          <td>${pill(status)}</td><td>${age}</td><td>${p.copies} · ${bytes(p.bytes)}</td></tr>`;
      }).join("");
      const pull = canChange ? `<button data-backups-pull type="button">Pull now…</button>` : attCommandLine("lmice backups pull");
      const verify = jobButton("Test decryption…", "backups-verify", "lmice backups verify", "Test the latest encrypted backups on the machine that holds the key.");
      $("cards").innerHTML = `<div class="card"><strong>${esc(data.device)} ${pill(data.status)}</strong><span>${esc(personText(data.detail))}</span></div>`;
      $("view").innerHTML = renderUSBCopy(data.usb) +
        `<div class="panel"><h3>Backups from other devices</h3>
        <div class="toolbar">${pull} ${verify}</div>
        ${pulls.some(p => !p.own_job) && !data.scheduled ? attCommandLine("lmice backups schedule on") : ""}
        ${rows ? `<div class="scroll"><table><thead><tr><th>Backup</th><th>State</th><th>Latest</th><th>Copies</th></tr></thead><tbody>${rows}</tbody></table></div>`
          : `<p>No backup sources configured. ${attCommandLine("lmice help backups")}</p>`}</div>` +
        deviceDataPanel(pulls);
    }

    function deviceDataPanel(pulls) {
      const canChange = state.caps?.actions_enabled;
      const saved = pulls.filter((p) => p.name.startsWith("device-data-")).map((p) => p.name.slice("device-data-".length));
      const devices = fleetDevices();
      const opts = (list, first) => (first ? `<option value="">${esc(first)}</option>` : "") + list.map((d) => `<option>${esc(d)}</option>`).join("");
      const disabled = canChange && devices.length ? "" : "disabled";
      return `<details class="panel"><summary>Save or restore device data</summary>
        <p>Save local files, unpushed commits and app data in an encrypted backup. ${attCommandLine("lmice space data -d DEVICE")}</p>
        <div class="toolbar"><label>Device <select id="ddSave">${opts(devices)}</select></label>
        <button data-dd-save type="button" ${disabled}>Save data…</button>
        ${jobButton("Copy backups here…", "space-data-pull", "lmice space data pull -y", "On the key holder, check and keep the latest two copies per device.")}</div>
        <div class="toolbar"><label>Restore from <select id="ddFrom">${opts(saved.length ? saved : devices)}</select></label>
        <label>To <select id="ddTarget">${opts(devices)}</select></label>
        <label>Key on <select id="ddKey">${opts(devices, "this machine")}</select></label>
        <button data-dd-restore type="button" ${disabled}>Restore…</button></div></details>`;
    }

    // lmice backups usb: the newest backup on a USB drive plugged into this
    // machine, one copy in the drive's lmice-backup/ folder.
    // usb-copy:begin
    function renderUSBCopy(usb) {
      if (!usb) return "";
      const ago = (s) => s == null ? "" : `${attOpenFor(s)} ago`;
      const row = (k, v) => `<tr><td>${esc(k)}</td><td class="detail">${v}</td></tr>`;
      const backup = usb.backup ? `${esc(usb.backup.name)}, ${bytes(usb.backup.bytes)}, made ${esc(usb.backup.made)}<br><span class="muted">${esc(usb.from)}</span>` : esc(usb.backup_error || "-");
      const drive = usb.drive ? `plugged in at ${esc(usb.drive)}, ${bytes(usb.drive_free_bytes || 0)} free; holds ${esc((usb.drive_copies || []).join(", ") || "nothing of lmice's yet")}` : usb.unmounted_device ? esc(usb.unmounted_device) : "";
      const last = usb.last ? `${esc(usb.last.file)} on ${esc(usb.last.drive)}, ${ago(usb.last_age_seconds)}${usb.last.copied ? "" : " (it was there already: checked again)"}` : "never";
      const elsewhere = (usb.elsewhere || []).map((c) => `${esc(c.device)}: ${esc(c.file)} in ${esc(c.path)}, copied and checked ${ago(c.age_seconds)}`).join("<br>") || "none: no other machine left a receipt here";
      const auto = usb.auto ? "Daily from 05:30" : usb.marked ? attCommandLine("lmice backups usb auto on") : "Off";
      const copy = jobButton("Copy to USB now…", "backups-usb", "lmice backups usb -y", "Mount the registered drive if needed. Verify the encrypted copy before removing the previous one.");
      const quote = (path) => "'" + path.replaceAll("'", "'\\''") + "'";
      const mark = (usb.unmarked_drives || []).map(p => attCommandLine(`lmice backups usb mark ${quote(p)} -y`)).join("");
      const ready = usb.set_up && usb.backup && (usb.drive || usb.unmounted_device);
      const latest = usb.drive_copies?.includes(usb.backup?.name) && usb.last?.file === usb.backup?.name && usb.last?.drive === usb.drive;
      const summary = usb.drive && usb.state === "ok" && usb.last && usb.backup
        ? `${latest ? "Latest copy on drive" : "Check the latest export"} · Last checked ${ago(usb.last_age_seconds)} · ${bytes(usb.drive_free_bytes || 0)} free`
        : personText(usb.detail);
      return `<div class="panel" data-section="usb"><h3>USB copy ${pill(usb.state)}</h3>
        <p class="mono">${esc(summary)}</p>
        ${ready ? `<div class="toolbar">${copy}</div>` : ""}
        ${!usb.marked && !usb.drive ? mark || attCommandLine("lmice backups usb mark /media/USER/DRIVE -y") : ""}
        <details><summary>Copy details and recovery</summary>
        <div class="scroll"><table><tbody>${row("Latest export", backup)}${drive ? row("Drive", drive) : ""}${row("Last check", last)}${row("Automatic copy", auto)}${row("Other copies", elsewhere)}</tbody></table></div>
        <p>On a trusted Linux machine, test recovery with the backup key. Remove <code>--check</code> only to restore.</p>
        ${attCommandLine(`sh ${quote(usb.restore_script || "/media/USER/DRIVE/lmice-backup/RESTORE.sh")} --check`)}
        ${usb.marked || usb.drive ? mark : ""}</details></div>`;
    }
    // usb-copy:end
