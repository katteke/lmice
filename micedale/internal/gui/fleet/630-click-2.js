// The page-wide click handler, part 2 (continues in 640): ssh, keys, threats, deps, tweaks, servers, describe, disk, debloat, vpn, recover, power.
      const sshAllow = event.target.closest("button[data-ssh-allow]");
      const sshRevoke = event.target.closest("button[data-ssh-revoke]");
      const sshKeysOnly = event.target.closest("button[data-ssh-keys-only]");
      if (sshAllow || sshRevoke || sshKeysOnly) {
        const kind = sshAllow ? "ssh-allow" : sshRevoke ? "ssh-revoke" : "ssh-keys-only";
        const device = sshAllow ? sshAllow.dataset.sshAllow : sshRevoke ? sshRevoke.dataset.sshDevice : sshKeysOnly.dataset.sshKeysOnly;
        const fingerprint = sshAllow ? $(`sshAllow-${device}`).value : sshRevoke ? sshRevoke.dataset.sshRevoke : "";
        const command = kind === "ssh-keys-only" ? `lmice ssh keys-only -d ${device}` : `lmice ssh ${kind.slice(4)} ${fingerprint} -d ${device}`;
        const note = {
          "ssh-allow": `Adds the key's line, copied from a device that has it, to the authorized_keys of the account lmice logs in with on ${device}; the old file is kept as .bak-DATE and the change is recorded as a tweak. Only a key keys.toml knows.`,
          "ssh-revoke": `Moves the key's line out of that account's authorized_keys on ${device}; the whole old file is kept as .bak-DATE and the change is recorded as a tweak. The key lmice reaches ${device} with is refused.`,
          "ssh-keys-only": `Refused while an address logged in by password in the last 90 days and never with a key. Otherwise: the drop-ins that turn passwords on are moved aside (.bak-DATE), a keys-only drop-in is added, sshd -t and sshd -T check it (everything is put back unless both say keys only), sshd is reloaded and the change is recorded as a tweak. Needs passwordless sudo on ${device}.`,
        }[kind];
        askConfirm(command, note, async () => {
          const message = $(`sshMessage-${device}`);
          if (message) message.textContent = "working…";
          try {
            await checkedJob({ kind, device, id: fingerprint });
            state.sshHtml = null;
            await api("/v1/linuxmice/ssh?refresh=1").catch(() => {});
            loadSSH();
          } catch (error) { if ($(`sshMessage-${device}`)) $(`sshMessage-${device}`).textContent = `not done: ${error.message}`; }
        });
        return;
      }
      const keyConfirm = event.target.closest("button[data-key-confirm]");
      if (keyConfirm) {
        const fingerprint = keyConfirm.dataset.keyConfirm, n = keyConfirm.dataset.keyN;
        const holder = $(`keyHolder${n}`).value.trim(), anywhere = $(`keyAnywhere${n}`).checked;
        if (!holder) { $("keyMessage").textContent = "say whose the key is first"; return; }
        askConfirm(`lmice intrusion known ${fingerprint} --holder "${holder}"${anywhere ? " --anywhere" : ""}`, "Records whose the key is in keys.toml in the fleet folder and commits it; nothing on any device changes.", async () => {
          $("keyMessage").textContent = "recording…";
          try {
            await checkedJob({ kind: "intrusion-known", id: fingerprint, a: holder, b: anywhere ? "anywhere" : "" }, "not recorded");
            state.intrusionHtml = null;
            await api("/v1/linuxmice/intrusion?refresh=1").catch(() => {});
            loadIntrusion();
          } catch (error) { $("keyMessage").textContent = `failed: ${error.message}`; }
        });
        return;
      }
      const threatKnown = event.target.closest("button[data-threat-known]");
      if (threatKnown) {
        const name = threatKnown.dataset.threatKnown, detected = threatKnown.dataset.threatDetected, n = threatKnown.dataset.threatN;
        // DEVICE/windows is the Windows a WSL device runs on.
        const [device, side] = threatKnown.dataset.threatDevice.split("/");
        const why = $(`threatWhy${n}`).value.trim();
        if (!why) { $("threatMessage").textContent = "say what it was first"; return; }
        askConfirm(`lmice intrusion known --threat "${name}" -d ${device}${side === "windows" ? " --windows" : ""} --detected "${detected}" --why "${why}"`, "Records why that one detection happened in intrusion/threats.toml in the fleet folder and commits it; it is no longer raised. The same threat detected again is, and so is one Defender did not stop. Nothing on any device changes.", async () => {
          $("threatMessage").textContent = "recording…";
          try {
            await checkedJob({ kind: "intrusion-threat-known", device, id: name, a: why, b: detected, items: side === "windows" ? ["windows"] : [] }, "not recorded");
            state.intrusionHtml = null;
            await api("/v1/linuxmice/intrusion?refresh=1").catch(() => {});
            loadIntrusion();
          } catch (error) { $("threatMessage").textContent = `failed: ${error.message}`; }
        });
        return;
      }
      const adminKnown = event.target.closest("button[data-admin-known]");
      if (adminKnown) {
        const account = adminKnown.dataset.adminKnown, n = adminKnown.dataset.adminN;
        // DEVICE/windows is the Windows a WSL device runs on.
        const [device, side] = adminKnown.dataset.adminDevice.split("/");
        const holder = $(`adminHolder${n}`).value.trim();
        if (!holder) { $("adminMessage").textContent = "say whose the account is first"; return; }
        askConfirm(`lmice intrusion known --admin "${account}" -d ${device}${side === "windows" ? " --windows" : ""} --holder "${holder}"`, "Records whose the administrator is in intrusion/admins.toml in the fleet folder and commits it; nothing on any device changes.", async () => {
          $("adminMessage").textContent = "recording…";
          try {
            await checkedJob({ kind: "intrusion-admin-known", device, id: account, a: holder, b: side === "windows" ? "windows" : "" }, "not recorded");
            state.intrusionHtml = null;
            await api("/v1/linuxmice/intrusion?refresh=1").catch(() => {});
            loadIntrusion();
          } catch (error) { $("adminMessage").textContent = `failed: ${error.message}`; }
        });
        return;
      }
      // lmice deps fix: one advisory on one device, applied with -y; a
      // container's later major version only from its own button.
      const depsFix = event.target.closest("button[data-deps-fix]");
      if (depsFix) {
        const adv = depsFix.dataset.depsFix, device = depsFix.dataset.depsFixDevice, major = depsFix.dataset.depsFixMajor === "1", runtime = depsFix.dataset.depsFixRuntime === "1";
        const command = runtime ? `lmice deps fix -d ${device} --runtime ${adv} -y` : `lmice deps fix -d ${device} --advisory ${adv}${major ? " --major" : ""} -y`;
        const what = runtime ? "mise installs the newest patch of the same branch beside the old one, which stays; a pin in the account's own mise settings that named the old version moves to it, the settings file kept as FILE.bak-DATE first. A project's pin is named, never changed. Each change is a tweak of the device and in the change log, and the device is read again afterwards." : major ? "The container's image moves to a later major version (read inside first, switched back when it does not answer). A major version can change how the service behaves." : "The smallest move that brings the fixed version on that device: a global tool installed again, a Python user package, a container's newer official image read inside before it runs. The old version is kept to go back to, each change is a tweak of the device and in the change log, and the device is read again afterwards. What needs root or belongs to a project is only named.";
        askConfirm(command, what, async () => {
          const msg = $("depsFixMessage");
          if (msg) msg.textContent = `fixing ${adv} on ${device}…`;
          try {
            const job = await startJob({ kind: "deps-fix", id: adv, device, b: runtime ? "runtime" : major ? "major" : "" });
            const data = job.view?.data || {};
            if (data.error) throw new Error(data.error.message || "failed");
            const lines = [], majors = [];
            for (const d of data.devices || []) {
              for (const st of d.steps || []) {
                lines.push(`${esc(d.device)}: [${esc(st.outcome || st.action)}] ${esc(st.what)}${st.detail ? ` — ${esc(st.detail)}` : ""}${st.command ? ` <code>${esc(st.command)}</code>` : ""}${st.follow_up ? ` — <b>still to do:</b> ${esc(st.follow_up)}` : ""}`);
                if (st.major) majors.push(d.device);
              }
              for (const r of d.results || []) lines.push(`${esc(r.finding)}: <b>${esc(r.outcome)}</b>${r.detail ? ` (${esc(personText(r.detail))})` : ""}`);
            }
            const majorButton = majors.length && !major ? `<br><button type="button" data-deps-fix="${esc(adv)}" data-deps-fix-device="${esc(device)}" data-deps-fix-major="1">Take the later major version…</button>` : "";
            if (msg) msg.innerHTML = (lines.join("<br>") || esc(job.view?.error || "nothing to fix")) + majorButton;
            state.depsHtml = null;
            api("/v1/linuxmice/deps?refresh=1").catch(() => {});
          } catch (error) { if (msg) msg.textContent = `failed: ${error.message}`; }
        });
        return;
      }
      const depsUnused = event.target.closest("button[data-deps-unused]");
      const depsUsed = event.target.closest("button[data-deps-used]");
      if (depsUnused || depsUsed) {
        const unused = !!depsUnused;
        const path = unused ? $("depsUnusedPath").value.trim().replace(/\/+$/, "") : depsUsed.dataset.depsUsed;
        const device = unused ? $("depsUnusedDevice").value : depsUsed.dataset.depsDevice;
        const why = unused ? $("depsUnusedWhy").value.trim() : "";
        if (unused && (!path || !why)) { $("depsUnusedMessage").textContent = "give the path and who said it is unused, and when"; return; }
        const command = unused ? `lmice deps unused ${path}${device ? ` -d ${device}` : ""} --why '${why}'` : `lmice deps used ${path}${device ? ` -d ${device}` : ""}`;
        const what = unused ? "Its findings are then listed as information and leave Attention (a malicious package still does not); recorded in deps/unused.toml in the fleet folder and committed. Nothing on any device changes." : "Its findings count again; the mark leaves deps/unused.toml in the fleet folder (committed). Nothing on any device changes.";
        askConfirm(command, what, async () => {
          $("depsUnusedMessage").textContent = "recording…";
          try {
            await checkedJob({ kind: unused ? "deps-unused" : "deps-used", id: path, device, a: why }, "not recorded");
            state.depsHtml = null;
            await api("/v1/linuxmice/deps?refresh=1").catch(() => {});
            loadDeps();
          } catch (error) { $("depsUnusedMessage").textContent = `failed: ${error.message}`; }
        });
        return;
      }
      const tweaksButton = event.target.closest("button[data-tweaks]");
      if (tweaksButton) {
        loadTweaks(tweaksButton.dataset.tweaks);
        return;
      }
      const addedButton = event.target.closest("button[data-added]");
      if (addedButton) {
        loadAdded(addedButton.dataset.added);
        return;
      }
      const tweakNote = event.target.closest("button[data-tweak-note]");
      if (tweakNote) {
        const device = tweakNote.dataset.tweakNote, name = $("tweakName").value.trim(), what = $("tweakWhat").value.trim(), why = $("tweakWhy").value.trim();
        const items = [...document.querySelectorAll("input[data-tweak-item]:checked")].map((box) => box.dataset.tweakItem);
        if (!name || !items.length) { $("tweakMessage").textContent = "give it a name and tick what belongs to it"; return; }
        const flags = items.map((item) => { const [kind, ...rest] = item.split(":"), value = rest.join(":"); return `--${kind} ${/\s/.test(value) ? `"${value}"` : value}`; }).join(" ");
        askConfirm(`lmice tweaks note ${name} --device ${device}${what ? ` --what "${what}"` : ""}${why ? ` --why "${why}"` : ""} ${flags}`, "Records it in the machine's tweaks file and commits it in the fleet repository; nothing on the machine changes.", async () => {
          $("tweakMessage").textContent = "recording…";
          try {
            await checkedJob({ kind: "tweaks-note", id: name, device, a: what, b: why, items }, "not recorded");
            loadTweaks(device, true);
          } catch (error) { $("tweakMessage").textContent = `failed: ${error.message}`; }
        });
        return;
      }
      const serverCheckButton = event.target.closest("button[data-server-check]");
      if (serverCheckButton) {
        const device = serverCheckButton.dataset.serverCheck;
        const tab = state.tab;
        state.serverCheck = { device, message: "reading the server (about 5 to 20 seconds)…" };
        if (state.serverMembers?.device !== device) state.serverMembers = null;
        render();
        api(`/v1/linuxmice/server?device=${encodeURIComponent(device)}`)
          .then((view) => { if (!view.data) throw viewError(view); if (state.serverCheck?.device === device) state.serverCheck.data = view.data; })
          .catch((error) => { if (state.serverCheck?.device === device) state.serverCheck.message = `failed: ${error.message}`; })
          .finally(() => { if (state.tab === tab) render(); });
        return;
      }
      if (event.target.closest("button[data-head-backup]")) {
        loadHeadBackup();
        return;
      }
      const serverMembersButton = event.target.closest("button[data-server-members]");
      if (serverMembersButton) {
        const device = serverMembersButton.dataset.serverMembers;
        loadServerMembers(device);
        return;
      }
      const serverHead = event.target.closest("button[data-server-head]");
      if (serverHead) {
        const device = serverHead.dataset.serverHead, name = $("serverHeadName").value.trim(), key = $("serverHeadKey").value.trim();
        askConfirm(`lmice server setup -d ${device} --head ${name}${key ? " --head-key KEY" : ""} -y`, `Adds the account ${name} without sudo, moves every login's keys into root's files (a fresh login must get in, else it is put back within 3 minutes), installs the probe service for it and, last, gives the owner's account sudo by its password: after that lmice has no root on this server.`, async () => {
          try { const job = await startJob({ kind: "server-setup-head", id: name, a: key, device }); $("meta").textContent = job.state === "done" ? `${device}: head step done` : `failed: ${job.view?.data?.error?.message || job.view?.error || ""}`; } catch (error) { $("meta").textContent = `failed: ${error.message}`; }
        });
        return;
      }
      const serverMemberAdd = event.target.closest("button[data-server-member-add]");
      if (serverMemberAdd) {
        const device = serverMemberAdd.dataset.serverMemberAdd, name = $("serverMemberName").value.trim(), key = $("serverMemberKey").value.trim(), role = $("serverMemberRole").value, lan = role === "site" ? $("serverMemberLan").value.trim() : "", location = role === "admin" ? "" : $("serverMemberLocation").value.trim();
        askConfirm(`lmice server members add ${name} --key ${key}${role ? ` --${role}` : ""}${lan ? ` --lan ${lan}` : ""}${location ? ` --location ${location}` : ""} -d ${device}`, role === "site" ? `The server accepts this key at once as a site${location ? ` at ${location}` : ""}: ${location ? `admins and the people of ${location}` : "people"} reach it (and its network) through the hub; it starts no connection. Then Set up adds its routes, and the line it prints is run on the site itself.` : `The server accepts this key at once: it reaches the server's services and ${role === "admin" ? "every site, and SSH" : location ? `the sites of ${location} (all sites while no site names a location)` : "the sites while no site names a location, else none"} over its WireGuard network.`, async () => {
          let paste = "";
          try { const job = await startJob({ kind: "server-member-add", id: name, a: key, b: role + (lan || location ? `:${lan}` : "") + (location ? `:${location}` : ""), device }); paste = job.view?.data?.paste || ""; $("meta").textContent = job.state === "done" ? `${name} added` : `failed: ${job.view?.data?.error?.message || job.view?.error || ""}`; } catch (error) { $("meta").textContent = `failed: ${error.message}`; }
          loadServerMembers(device, paste);
        });
        return;
      }
      const serverMemberMove = event.target.closest("button[data-server-member-move]");
      if (serverMemberMove) {
        const device = serverMemberMove.dataset.serverMemberMove, name = $("serverMemberMoveName").value, location = $("serverMemberMoveLocation").value.trim() || "none";
        askConfirm(`lmice server members move ${name} --location ${location} -d ${device}`, `${name}'s route rules follow its new location: it no longer reaches (or is reached from) its old location's sites${location === "none" ? "; with no location a person reaches no site, a site only admins" : ""}.`, async () => {
          let paste = "";
          try { const job = await startJob({ kind: "server-member-move", id: name, a: location, device }); paste = (job.view?.data?.next || []).join("\n"); $("meta").textContent = job.state === "done" ? `${name} moved` : `failed: ${job.view?.data?.error?.message || job.view?.error || ""}`; } catch (error) { $("meta").textContent = `failed: ${error.message}`; }
          loadServerMembers(device, paste);
        });
        return;
      }
      const describeButton = event.target.closest("button[data-describe]");
      if (describeButton) {
        const device = describeButton.dataset.describe;
        state.describe = { device, message: "reading the machine (about 5 to 15 seconds)…" };
        openDevicePanel("describe");
        api(`/v1/linuxmice/describe?device=${encodeURIComponent(device)}`)
          .then((view) => { if (!view.data) throw viewError(view); if (state.describe?.device === device) state.describe.text = view.data.text; })
          .catch((error) => { if (state.describe?.device === device) state.describe.message = `failed: ${error.message}`; })
          .finally(() => drawDevicePanel());
        return;
      }
      const diskButton = event.target.closest("button[data-disk]");
      if (diskButton) {
        const device = diskButton.dataset.disk;
        state.disk = { device, message: "measuring every folder in the home folder (up to a few minutes on a full disk)…" };
        openDevicePanel("disk");
        api(`/v1/linuxmice/disk?device=${encodeURIComponent(device)}`)
          .then((view) => { if (!view.data) throw viewError(view); if (state.disk?.device === device) state.disk.text = diskText(view.data); })
          .catch((error) => { if (state.disk?.device === device) state.disk.message = `failed: ${error.message}`; })
          .finally(() => drawDevicePanel());
        loadDiskCheck(device);
        return;
      }
      if (event.target.closest("button[data-panel-close]")) {
        state.devicePanel = "";
        drawDevicePanel();
        return;
      }
      const debloatDo = event.target.closest("button[data-debloat-do]");
      if (debloatDo) {
        const verb = debloatDo.dataset.debloatDo, device = debloatDo.dataset.device, id = debloatDo.dataset.id;
        const fields = { device, id, a: id ? "" : (verb === "apply" ? "essential" : "all") };
        const command = `lmice debloat ${verb} ${id || (verb === "apply" ? "--level essential" : "--all")} --device ${device} -y`;
        $("debloatPlan").innerHTML = `<div class="panel muted" role="status">planning: asking ${esc(device)}…</div>`;
        startJob({ kind: verb === "apply" ? "debloat-apply-plan" : "debloat-undo-plan", ...fields }).then((plan) => {
          $("debloatPlan").innerHTML = `<div class="panel"><h3>The plan</h3>${debloatPlanHtml(plan.view)}</div>`;
          if (plan.state !== "done") return;
          const changes = (plan.view?.data?.plan || []).reduce((n, i) => n + (i.changes || []).length, 0);
          if (!changes) return;
          askConfirm(command, verb === "apply" ? `Sets ${changes} value(s) as the plan above shows, reads each back from Windows and records each item as a tweak with its value before.` : `Puts back ${changes} value(s) as recorded before lmice changed them, only where Windows still holds what lmice set.`, async () => {
            $("meta").textContent = `${command}…`;
            try {
              const job = await startJob({ kind: verb === "apply" ? "debloat-apply" : "debloat-undo", ...fields });
              $("meta").textContent = job.state === "done" ? "done" : `failed: ${job.view?.data?.error?.message || job.view?.error || ""}`;
            } catch (error) { $("meta").textContent = `failed: ${error.message}`; }
            loadDeviceView("debloat", true);
          });
        }).catch((error) => { $("debloatPlan").innerHTML = `<div class="panel">failed: ${esc(error.message)}</div>`; });
        return;
      }
      // The VPN page: one device read again (lmice vpn -d D), in place.
      const vpnRead = event.target.closest("button[data-vpn-read]");
      if (vpnRead) {
        const device = vpnRead.dataset.vpnRead;
        vpnRead.disabled = true;
        vpnRead.textContent = "Reading…";
        api(`/v1/linuxmice/vpn?device=${encodeURIComponent(device)}&refresh=1`)
          .then((view) => {
            const row = view.data?.devices?.[0];
            if (!row) throw viewError(view);
            const list = state.views.vpn?.data?.devices;
            if (list) { const i = list.findIndex((r) => r.device === device); if (i >= 0) list[i] = row; else list.push(row); }
            if (state.tab === "vpn") render();
          })
          .catch((error) => { $("meta").textContent = `failed: ${error.message}`; vpnRead.disabled = false; vpnRead.textContent = "Read again"; });
        return;
      }
      const recoverShow = event.target.closest("button[data-recover-panel]");
      if (recoverShow) { loadRecover(recoverShow.dataset.recoverPanel); return; }
      const recoverDo = event.target.closest("button[data-recover-do]");
      if (recoverDo && state.recover?.row) {
        const device = state.recover.device;
        const plan = (state.recover.row.parts || []).filter((p) => p.state === "off" && p.fix).map((p) => p.fix).join("; ");
        askConfirm(`lmice power recover on --device ${device}`, `${plan}. What lmice writes replaces nothing (an existing file is kept as .bak-DATE); each part is recorded as a tweak.`, async () => {
          $("recoverMessage").textContent = "turning it on…";
          let said = "";
          try { const job = await startJob({ kind: "power-recover", device }); said = job.state === "done" ? "done" : `not all on: ${job.view?.error || ""}`; } catch (error) { said = `failed: ${error.message}`; }
          loadRecover(device, said);
        });
        return;
      }
      const powerShow = event.target.closest("button[data-power-panel]");
      if (powerShow) { loadPower(powerShow.dataset.powerPanel); return; }
      const powerDo = event.target.closest("button[data-power-do]");
      if (powerDo && state.power?.row) {
        const device = state.power.device, kind = powerDo.dataset.powerDo, a = powerDo.dataset.a;
        let id = powerDo.dataset.id;
        if (id === "minutes") {
          id = String($("powerMinutes").value || "").trim();
          if (!/^[1-9][0-9]{0,3}$/.test(id) || Number(id) > 1440) { $("powerMessage").textContent = "minutes: a whole number from 1 to 1440"; return; }
        }
        const words = kind === "power-lowpower" ? `lowpower ${id} --${a}` : `${kind.slice(6)} ${id}`;
        askConfirm(`lmice power ${words} --device ${device}`, powerNote(kind, id, a, state.power.row), async () => {
          $("powerMessage").textContent = "changing it…";
          let said = "";
          try { const job = await startJob({ kind, device, id, a }); said = job.state === "done" ? (job.view?.output || "done") : `not changed: ${job.view?.error || ""}`; } catch (error) { said = `failed: ${error.message}`; }
          loadPower(device, said);
        });
        return;
      }
