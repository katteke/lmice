// The page-wide click handler, part 3 (ends here): jobs, space, devices, networks, sign-in apps, https, join codes, the rest.
      const jobButton = event.target.closest("button[data-job]");
      const spaceButton = event.target.closest("button[data-windows-space]");
      if (spaceButton) {
        $("spaceMessage").textContent = "asking Windows (a minute on a full disk)…";
        api(`/v1/linuxmice/windows-space?device=${encodeURIComponent(spaceButton.dataset.windowsSpace)}&refresh=1`)
          .then((view) => { if (view.error && !view.data) throw viewError(view); $("spaceResult").hidden = false; $("spaceResult").textContent = view.data.text; $("spaceMessage").textContent = ""; })
          .catch((error) => { $("spaceMessage").textContent = `failed: ${error.message}`; });
        return;
      }
      if (event.target.closest("button[data-dd-save]")) {
        const device = $("ddSave").value;
        askConfirm(`lmice space data save -d ${device} -y`, "Packs that device's data no rebuild brings back into Backups on this machine, encrypted to the backup key; nothing on the device changes.", async () => {
          await reportJob({ kind: "space-data-save", device }, `${device}'s data saved`);
          state.views[viewName()] = null; load(true);
        });
        return;
      }
      if (event.target.closest("button[data-dd-restore]")) {
        const from = $("ddFrom").value, device = $("ddTarget").value, key = $("ddKey").value;
        askConfirm(`lmice space data restore -d ${device} --from ${from}${key ? ` --key-on ${key}` : ""} -y`, `Puts ${from}'s newest data backup on ${device}, opened with the backup key ${key ? `on ${key}` : "here"}; each place goes back, what is there is kept beside it as .pre-restore-DATE.`, async () => {
          await reportJob({ kind: "space-data-restore", device, b: from, a: key }, `${from}'s data is on ${device}`);
        });
        return;
      }
      if (event.target.closest("button[data-net-add]")) {
        const name = $("netAddName").value.trim(), key = $("netAddKey").value.trim(), address = $("netAddAddress").value.trim();
        askConfirm(`lmice net add ${name} --key ${key}${address ? ` --address ${address}` : ""}`, "The hub accepts this key as a member at once.", async () => {
          await reportJob({ kind: "net-add", id: name, a: key, b: address }, `${name} added`);
          state.views.net = null; load(true);
        });
        return;
      }
      const signinApp = event.target.closest("button[data-signin-app]");
      if (signinApp) {
        const remove = signinApp.dataset.signinApp === "remove", device = $("appDevice").value;
        askConfirm(`lmice signin app --on ${device}${remove ? " --remove" : ""}`, remove ? "Takes the LinuxMice icon off that device." : "Puts a LinuxMice icon on that device that opens this GUI, signed in.", async () => {
          $("appMessage").textContent = "working…";
          try { const job = await startJob({ kind: remove ? "signin-app-remove" : "signin-app", device }); $("appMessage").textContent = job.state === "done" ? (job.view?.data?.devices?.[0]?.detail || "done") : `failed: ${job.view?.data?.devices?.[0]?.detail || job.view?.error || ""}`; } catch (error) { $("appMessage").textContent = `failed: ${error.message}`; }
        });
        return;
      }
      const httpsSetup = event.target.closest("button[data-https-setup]");
      if (httpsSetup) {
        const what = httpsSetup.dataset.httpsSetup, device = $("httpsDevice").value;
        askConfirm(`lmice https ${what} --device ${device}`, what === "trust" ? "Installs your certificate authority on that Linux device (on a Mac or phone you confirm it there yourself)." : "Adds the sites' names to that device's /etc/hosts (the old file is kept).", async () => {
          await reportJob({ kind: `https-${what}`, device }, "done");
        });
        return;
      }
      if (event.target.closest("button[data-make-code]")) {
        const system = $("joinSystem").value;
        askConfirm(`lmice fleet code --os ${system} -y -o json`, "Makes a line that works once, for 15 minutes: pasted on the new machine it installs lmice and asks to join. Nothing is let in until you click Let it in. The line comes to this browser only.", async () => {
          $("joinLine").innerHTML = `<p class="muted" role="status">making the line…</p>`;
          try {
            // Straight to this browser, never a job record (micedale's handleFleetCode).
            const d = await api("/v1/linuxmice/fleet-code", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ os: system }) });
            state.joinCode = d?.line ? { system, line: d.line, expires: d.expires } : { error: "no line came back" };
          } catch (error) { state.joinCode = { error: error.message }; }
          if ($("joinLine")) $("joinLine").innerHTML = joinLinePanel();
        });
        return;
      }
      const cancelCode = event.target.closest("button[data-cancel-code]");
      if (cancelCode) {
        const code = cancelCode.dataset.cancelCode;
        askConfirm(`lmice fleet code cancel ${code} -y`, "The line stops working at once: a machine that has not asked yet can no longer ask with it. A machine that asked already stays in the waiting list.", async () => {
          let message;
          try {
            const job = await startJob({ kind: "fleet-code-cancel", id: code });
            message = job.state === "done" ? "Cancelled: the line opens nothing now." : `failed: ${job.view?.data?.error?.message || job.view?.error || ""}`;
          } catch (error) { message = `failed: ${error.message}`; }
          if (message.startsWith("Cancelled")) state.joinCode = null;
          if ($("joinLine")) $("joinLine").innerHTML = state.joinCode ? joinLinePanel() : `<p class="muted">${esc(message)}</p>`;
        });
        return;
      }
      const letIn = event.target.closest("button[data-let-in]"), refuse = event.target.closest("button[data-refuse]");
      if (letIn || refuse) {
        const name = (letIn || refuse).dataset.letIn || (letIn || refuse).dataset.refuse;
        const command = letIn ? `lmice fleet asked let-in ${name} -y` : `lmice fleet asked refuse ${name} -y`;
        const keyPlace = (refuse?.dataset.system === "windows") ? `C:\\ProgramData\\ssh\\administrators_authorized_keys (lmice's uninstall there takes it out)` : "~/.ssh/authorized_keys (delete its line there)";
        const note = letIn ? `Runs lmice fleet join ${name} --target ${letIn.dataset.target} -y here. ${name} gets a fleet key of its own, and that key goes, unrestricted (a full login, no address or command limit), into the authorized_keys of every fleet device lmice reaches, so ${name} can log in to each of them. This machine's key goes into ${name}'s, and it gets a matching lmice and the checks. It can take a few minutes.` : `Moves its ask aside (kept, not deleted); nothing is let in here. The fleet's key that its line added stays in ${name}'s ${keyPlace} until it is taken out there.`;
        askConfirm(command, note, async () => {
          if ($("askedMessage")) $("askedMessage").textContent = `${command}…`;
          let message;
          try {
            const job = await startJob({ kind: letIn ? "fleet-let-in" : "fleet-refuse", id: name });
            const d = job.view?.data;
            message = job.state === "done" ? `${name}: ${d?.detail || "done"}` : `failed: ${d?.error?.message || job.view?.error || d?.output || ""}`;
          } catch (error) { message = `failed: ${error.message}`; }
          await loadAsked();
          if ($("askedMessage")) $("askedMessage").textContent = message;
          if (letIn) { state.views.devices = null; }
        });
        return;
      }
      if (event.target.closest("button[data-start-fleet]")) {
        const name = $("startName").value.trim();
        if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(name)) { $("startMessage").textContent = "Name the fleet with one plain word: letters, digits, . _ -"; return; }
        const items = [];
        if ($("startGui").checked) items.push("gui");
        if ($("startReleases").checked) items.push("releases");
        document.querySelectorAll("input[data-start-runs]").forEach((box) => { if (box.checked) items.push(`runs:${box.dataset.startRuns}`); });
        const words = items.map((i) => i.startsWith("runs:") ? `--runs ${i.slice(5)}` : `--${i}`).join(" ");
        askConfirm(`lmice fleet standalone --new --name ${name}${words ? ` ${words}` : ""} -y`, "Makes the fleet folder on this machine with one fleet file naming it, kept in git here, with what you picked written in.", async () => {
          $("startMessage").textContent = "starting the fleet…";
          try {
            const job = await startJob({ kind: "fleet-start", id: name, items });
            if (job.state === "done" && job.view?.data?.fleet_file) {
              state.views.standalone = job.view;
              state.views.devices = null;
              $("startTab").hidden = true;
              setTab("devices/add");
              return;
            }
            $("startMessage").textContent = `failed: ${job.view?.data?.error?.message || job.view?.error || ""}`;
          } catch (error) { $("startMessage").textContent = `failed: ${error.message}`; }
        });
        return;
      }
      if (event.target.closest("button[data-join]")) {
        const name = $("joinName").value.trim(), target = $("joinTarget").value.trim(), via = $("joinVia").value;
        askConfirm(`lmice fleet join ${name} --target ${target}${via ? ` --via ${via}` : ""}`, "Adds the device to the fleet with the fleet key and pins its host key.", async () => {
          await reportJob({ kind: "fleet-join", id: name, a: target, b: via }, `${name} joined`);
          state.views.devices = null; load(true);
        });
        return;
      }
      if (event.target.closest("button[data-heat-at]")) {
        const clear = event.target.closest("button[data-heat-clear]");
        const at = clear ? "" : ($("heatAt")?.value || "").trim();
        if (at && !/^([01][0-9]|2[0-3]):[0-5][0-9]$/.test(at)) { $("meta").textContent = "a moment is HH:MM, e.g. 14:05"; return; }
        state.heatHtml = null;
        loadHeat({ device: $("heatDevice")?.value || "", at });
        return;
      }
      if (event.target.closest("button[data-heat-show], button[data-heat-now], button[data-heat-fleet]")) {
        const b = event.target.closest("button");
        const device = $("heatDevice")?.value || "";
        state.heatHtml = null;
        loadHeat({ device, mode: b.hasAttribute("data-heat-fleet") ? "fleet" : b.hasAttribute("data-heat-now") ? "now" : "record" });
        return;
      }
      if (event.target.closest("button[data-copy-files]")) {
        const way = $("copyWay").value, device = $("copyDevice").value, remote = $("copyRemote").value.trim(), local = $("copyLocal").value.trim();
        askConfirm(way === "send" ? `lmice fleet send ${local} ${remote} -d ${device}` : `lmice fleet fetch ${remote} ${local} -d ${device}`, "Copies over the fleet's SSH; an existing destination is never overwritten.", async () => {
          try { const job = await startJob({ kind: `fleet-${way}`, device, a: local, b: remote }); $("meta").textContent = job.state === "done" ? "copied" : `failed: ${job.view?.error || job.view?.data?.output || ""}`; } catch (error) { $("meta").textContent = `failed: ${error.message}`; }
        });
        return;
      }
      const watchSet = event.target.closest("button[data-watch-set]");
      if (watchSet) {
        const watcher = watchSet.dataset.watchSet, watched = document.querySelector(`select[data-watch-pick="${CSS.escape(watcher)}"]`)?.value;
        if (!watched) return;
        askConfirm(`lmice watch set ${watched} --push own -d ${watcher} -y`, `${watcher} watches ${watched} and pushes through its own ntfy on the tailnet (a topic nobody can guess), never a public server. Then turn its timer on and send a test push.`, async () => {
          try { const job = await startJob({ kind: "watch-set", id: watched, device: watcher }); $("meta").textContent = job.state === "done" ? `${watcher} watches ${watched}` : `failed: ${job.view?.error || job.view?.output || ""}`; } catch (error) { $("meta").textContent = `failed: ${error.message}`; }
          load(true);
        });
        return;
      }
      // A change whose plan says what it would do (data-planfirst: its --dry-run
      // job, which changes nothing): the plan first, then the confirm.
      if (jobButton && jobButton.dataset.planfirst) {
        const d = jobButton.dataset, fields = { id: d.id || "", device: d.device || "", a: d.a || "", b: d.b || "" };
        $("meta").textContent = `planning: ${d.command}…`;
        startJob({ kind: d.planfirst, ...fields }).then((plan) => {
          const said = planText(plan.view);
          if (plan.state !== "done") { $("meta").textContent = `the plan failed: ${said}`; return; }
          $("meta").textContent = "";
          askConfirm(d.command, `${d.note || ""}\n\nThe plan: ${said}`, async () => {
            $("meta").textContent = `${d.command}…`;
            try {
              const job = await startJob({ kind: d.job, ...fields });
              $("meta").textContent = job.state === "done" ? `done: ${planText(job.view)}` : `failed: ${planText(job.view)}`;
            } catch (error) { $("meta").textContent = `failed: ${error.message}`; return; }
            state.views[viewName()] = null;
            load(true);
          });
        }).catch((error) => { $("meta").textContent = `failed: ${error.message}`; });
        return;
      }
      if (jobButton) {
        const d = jobButton.dataset;
        askConfirm(d.command, d.note || "", async () => {
          $("meta").textContent = `${d.command}…`;
          try {
            const job = await checkedJob({ kind: d.job, id: d.id || "", device: d.device || "", a: d.a || "", b: d.b || "" });
            const out = job.view?.data?.output || job.view?.data?.detail || "";
            $("meta").textContent = `done${out ? `: ${String(out).trim().split("\n").slice(-1)[0]}` : ""}`;
          } catch (error) { $("meta").textContent = `failed: ${error.message}`; return; }
          if (d.job === "malware-run") state.malwareHtml = null;
          if (d.job === "server-member-remove") { loadServerMembers(d.device); return; }
          state.views[viewName()] = null;
          load(true);
        });
        return;
      }
      const guardButton = event.target.closest("button[data-guard]");
      if (guardButton) {
        const what = guardButton.dataset.guard, device = state.hostDevice || undefined, on = device ? ` --device ${device}` : "", here = device || state.caps?.device || "this device";
        const request = { kind: `guard-${what}`, device };
        let words = `lmice guard${on} ${what}`, explain = "";
        if (what === "install") explain = `Writes the global pre-push hook on ${here} (an existing hook is kept and chained; an older lmice hook is replaced). From then on every push there is read before it leaves.`;
        const reads = what === "scan" || what === "actions";
        const run = async () => {
          $("meta").textContent = what === "scan" ? "reading what reached a remote…" : what === "actions" ? "reading the workflows…" : "working…";
          try {
            const job = await startJob(request);
            $("meta").textContent = job.state === "done" ? "done" : `failed: ${job.view?.error || ""}`;
            if (reads) { showGuardResult(job); return; }
          } catch (error) { $("meta").textContent = `failed: ${error.message}`; }
          load(true);
        };
        if (reads) { run(); return; }
        askConfirm(words, explain, run);
        return;
      }
      if (event.target.closest("button[data-github-check]")) { loadGithubPush(); return; }
      if (event.target.closest("button[data-github-releases]")) {
        askConfirm("lmice github push --releases -y", "Copies the files of each tool's newest signed release that the GitHub releases repository lacks (and lmice's install.sh when it differs), from Forgejo, nothing else. A file that fails is said and the rest go on; running it again sends what is still missing.", async () => {
          const message = $("githubPushMessage");
          if (message) message.textContent = "copying releases to GitHub…";
          try {
            const job = await startJob({ kind: "github-push", a: "releases" });
            const data = job.view?.data || {};
            if (message) message.textContent = job.state === "done" ? (data.detail || "done") : `failed: ${(data.failed || []).join("; ") || job.view?.error || ""}`;
          } catch (error) { if (message) message.textContent = `failed: ${error.message}`; }
          state.githubPushHtml = "";
        });
        return;
      }
      const pushButton = event.target.closest("button[data-github-push]");
      if (pushButton) {
        const repo = pushButton.dataset.githubPush;
        askConfirm(repo ? `lmice github push ${repo} -y` : "lmice github push --all -y", `Sends ${repo ? `${repo}'s branches` : "every repository's branches"} that Forgejo has ahead of GitHub to GitHub: fast-forward only, never forced, and the push check reads every commit first. A branch only on Forgejo goes when named (lmice github push REPO --branch B).`, async () => {
          const message = $("githubPushMessage");
          if (message) message.textContent = "pushing to GitHub…";
          try {
            const job = await startJob(repo ? { kind: "github-push", id: repo } : { kind: "github-push" });
            const pushes = job.view?.data?.pushes || [];
            if (message) message.textContent = job.state === "done" ? (job.view?.data?.detail || "done") : `failed: ${pushes.filter((p) => p.result === "refused").map((p) => `${p.name}: ${p.detail}`).join("; ") || job.view?.error || ""}`;
          } catch (error) { if (message) message.textContent = `failed: ${error.message}`; }
          state.githubPushHtml = "";
        });
        return;
      }
      const githubButton = event.target.closest("button[data-github]");
      if (githubButton) {
        const what = githubButton.dataset.github;
        askConfirm(what === "mirror" ? "lmice github mirror" : "lmice github schedule on", what === "mirror" ? "Fetches every repository from GitHub into the copies and pushes them to Forgejo. The first run takes a while; nothing is ever deleted." : "Copies your GitHub repositories every night around 02:30 (a systemd user timer).", async () => {
          $("meta").textContent = what === "mirror" ? "copying from GitHub…" : "scheduling…";
          try { const job = await startJob({ kind: `github-${what}` }); if (job.view?.data?.schema_version) state.views.github = job.view; $("meta").textContent = job.state === "done" ? "done" : `failed: ${job.view?.error || ""}`; } catch (error) { $("meta").textContent = `failed: ${error.message}`; }
          state.views.github = null; load(true);
        });
        return;
      }
      const removeButton = event.target.closest("button[data-remove]");
      if (removeButton) {
        const device = removeButton.dataset.remove;
        askConfirm(`lmice remove ${state.rmName} --device ${device}${state.rmData ? " --with-data" : ""}`, `Takes ${state.rmName} off ${device}: packages with their package manager, files moved aside with a restore.sh.${state.rmData ? " Its settings and data are moved aside too." : " Settings and data stay."}`, async () => {
          $("rmMessage").textContent = `removing from ${device}…`;
          try {
            const job = await startJob({ kind: "remove", id: state.rmName, device, a: state.rmData ? "data" : "" });
            const result = job.view?.data?.devices?.[0];
            if (result) { state.rmPlan = { ...state.rmPlan, devices: state.rmPlan.devices.map((m) => m.device === device ? result : m) }; showRemove(state.rmPlan); }
            $("rmMessage").textContent = job.state === "done" ? `removed from ${device}` : `failed: ${job.view?.error || ""}`;
          } catch (error) { $("rmMessage").textContent = `failed: ${error.message}`; }
        });
        return;
      }
      const checkoutUpdate = event.target.closest("button[data-checkout-update]");
      if (checkoutUpdate) {
        const device = checkoutUpdate.dataset.checkoutUpdate;
        askConfirm(`lmice checkouts update${device ? ` --device ${device}` : ""}`, "Fast-forwards checkouts that are behind and have no local changes or local commits.", async () => {
          try { const job = await startJob({ kind: "checkouts-update", device }); if (job.view?.data) state.views.checkouts = job.view; $("meta").textContent = job.state === "done" ? "updated" : `failed: ${job.view?.error || ""}`; } catch (error) { $("meta").textContent = `failed: ${error.message}`; }
          render();
        });
        return;
      }
      if (event.target.closest("button[data-net-join]")) {
        const device = $("netDevice").value;
        askConfirm(`lmice net join --device ${device}`, "The device makes its own key, the hub adds its public key and an address, and the network comes up there now and at every boot.", async () => {
          await reportJob({ kind: "net-join", device }, `${device} joined`);
          state.views.net = null; load(true);
        });
        return;
      }
      const netRemove = event.target.closest("button[data-net-remove]");
      if (netRemove) {
        const name = netRemove.dataset.netRemove;
        askConfirm(`lmice net remove ${name}`, "Its key stops working at once; its lines stay in the hub's file, commented out.", async () => {
          await reportJob({ kind: "net-remove", id: name }, `${name} removed`);
          state.views.net = null; load(true);
        });
        return;
      }
      if (event.target.closest("button[data-backups-pull]")) {
        askConfirm("lmice backups pull --yes --format json", "Fetches missing backup copies the retention keeps, checks their checksums, and removes copies outside the retention.", async () => {
          $("meta").textContent = "pulling backups…";
          try {
            const job = await checkedJob({ kind: "backups-pull" }, "Backup pull failed");
            if (!Array.isArray(job.view?.data?.pulls)) throw new Error("Missing backup list");
            state.views.backups = job.view;
          } catch (error) { $("meta").textContent = `failed: ${error.message}`; return; }
          render();
        });
        return;
      }
      if (event.target.closest("button[data-projects]")) {
        askConfirm("lmice projects tidy --yes --format json", "Turns off the services of retired projects and moves their binaries into ~/.local/share/linuxmice/retired/ on each device. Nothing is deleted.", async () => {
          $("meta").textContent = "tidying retired projects…";
          try {
            const job = await startJob({ kind: "projects-tidy" });
            const failed = (job.view?.data?.actions || []).filter((a) => a.success === false);
            if (failed.length) $("meta").textContent = `failed: ${failed.map((a) => `${a.project} on ${a.device}: ${a.detail}`).join("; ")}`;
          } catch (error) { $("meta").textContent = `failed: ${error.message}`; return; }
          load(true);
        });
        return;
      }
      const agents = event.target.closest("button[data-agents]");
      if (agents) {
        const { agents: kind, device } = agents.dataset;
        const words = { "agents-start": "start", "agents-stop": "stop", "agents-browser-on": "browser on", "agents-browser-off": "browser off", "agents-desktop-on": "desktop on", "agents-desktop-off": "desktop off", "agents-park": "park", "agents-park-back": "park back" }[kind];
        const notes = {
          "agents-start": "Keeps Claude Code Remote Control running as a user service; sessions you open from the Claude app or claude.ai/code run there.",
          "agents-stop": "Stops the Remote Control service; open sessions end.",
          "agents-browser-on": "Registers a private headless browser for every new Claude session (downloads a browser, about 400 MB on disk, once).",
          "agents-browser-off": "New Claude sessions start without the agent browser.",
          "agents-desktop-on": "Gives every Claude session on this device its own sandboxed desktop on first use (the first time builds a 1.4 GB image). A test desktop must prove it can't reach your network first. Each desktop: at most 2 GB of memory and 2 CPUs; at most 3 at once.",
          "agents-desktop-off": "Removes the desktop tools from Claude Code and closes desktops in use.",
          "agents-park": "Moves the browser window that just appeared for the agent (newest, New Tab, in front) to another workspace; any other window is refused and listed, name it in a terminal with --title.",
          "agents-park-back": "Brings the parked browser windows to the workspace in use.",
        };
        askConfirm(`lmice agents ${words} --device ${device} --yes --format json`, notes[kind], async () => {
          $("meta").textContent = `agents ${words} on ${device}…`;
          try {
            const job = await startJob({ kind, device });
            if (job.view?.data && job.view.data.success === false) $("meta").textContent = `failed: ${job.view.data.output || ""}`;
          } catch (error) { $("meta").textContent = `failed: ${error.message}`; return; }
          load(true);
        });
        return;
      }
      const setupButton = event.target.closest("button[data-setup]");
      if (setupButton) { runSetupJob(setupButton.dataset.setup); return; }
      const desktopProfile = event.target.closest("button[data-desktop-profile]");
      if (desktopProfile) {
        const { desktopProfile: action, id, device } = desktopProfile.dataset;
        const note = action === "open"
          ? `Starts your ${id} desktop so you can sign in to sites there; every Claude session that picks ${id} starts from a copy of these sign-ins. It stays open until you close it.`
          : `Closes your ${id} desktop. Its sign-ins and files are kept for next time.`;
        askConfirm(`lmice agents desktop ${action} ${id} --device ${device} --yes --format json`, note, async () => {
          $("meta").textContent = `${action === "open" ? "opening" : "closing"} the ${id} desktop…`;
          try {
            const job = await startJob({ kind: `agents-desktop-${action}`, id, device });
            const out = job.view?.data?.output || "";
            const url = (out.match(/url=(\S+)/) || [])[1];
            if (url) window.open(url, "_blank", "noopener");
            if (job.view?.data && job.view.data.success === false) $("meta").textContent = `failed: ${out}`;
          } catch (error) { $("meta").textContent = `failed: ${error.message}`; return; }
          load(true);
        });
        return;
      }
      const release = event.target.closest("button[data-release]");
      if (release) {
        const { release: action, id, device } = release.dataset;
        const command = action === "publish" ? `lmice tools publish ${id} --yes --format json` : action === "prune" ? "lmice tools prune --yes --format json" : `lmice tools install ${id} --device ${device} --yes --format json`;
        const note = action === "publish" ? "Builds from the release host's clean checkout for every target and uploads to Forgejo. Publishing the same commit again changes nothing." : action === "prune" ? "Removes every tool's releases past its newest 20 from the release registry; Forgejo frees their space in its daily package cleanup. Devices keep their own three newest versions, so nothing installed stops working." : "Downloads the newest published release, checks its checksum and switches the device to it; the previous version stays for rollback and a running tool is restarted.";
        askConfirm(command, note, async () => {
          $("meta").textContent = action === "publish" ? `publishing ${id}…` : action === "prune" ? "removing old releases…" : `installing ${id} on ${device}…`;
          try {
            const job = await startJob({ kind: `tool-${action}`, id, device });
            if (job.view?.data && job.view.data.success === false) $("meta").textContent = `failed: ${job.view.data.detail || ""}`;
          } catch (error) { $("meta").textContent = `failed: ${error.message}`; return; }
          load(true);
        });
        return;
      }
      const tool = event.target.closest("button[data-tool]");
      if (tool) {
        const { tool: id, device } = tool.dataset;
        askConfirm(`lmice tools update ${id} --device ${device} --yes --format json`, "Builds from that device's checkout; the previous install is kept as a backup and the tool is restarted if it was running. This can take a few minutes.", async () => {
          $("meta").textContent = `updating ${id} on ${device}…`;
          try {
            const job = await startJob({ kind: "tool-update", id, device });
            if (job.view?.data && job.view.data.success === false) $("meta").textContent = `update failed: ${job.view.data.output || ""}`;
          } catch (error) { $("meta").textContent = `failed: ${error.message}`; return; }
          load(true);
        });
        return;
      }
      const checklistButton = event.target.closest("button[data-handover-checklist]");
      if (checklistButton) {
        // Nothing on the page changes, so no reload: the file's path stays shown.
        const name = checklistButton.dataset.handoverChecklist, out = $(`checklist-${name}`);
        askConfirm(`lmice handover checklist ${name}`, "Writes one plain-text file to ~/handover on this device: every file's SHA-256, every repository's HEAD and its commits on no remote, with the two commands the receiver runs to print what it lacks. It changes nothing on the devices.", async () => {
          out.textContent = "listing every device (about 10 s)…";
          try { const job = await startJob({ kind: "handover-checklist", id: name }); out.textContent = job.state === "done" ? (job.view?.data?.detail || "written") : `failed: ${job.view?.error || ""}`; } catch (error) { out.textContent = `failed: ${error.message}`; }
        });
        return;
      }
      const receiptButton = event.target.closest("button[data-handover-receipt]");
      if (receiptButton) {
        const name = receiptButton.dataset.handoverReceipt;
        const file = ($(`receipt-${name}`)?.value || "").trim();
        if (!file) { $("meta").textContent = "type the receipt file's path first"; return; }
        askConfirm(`lmice handover receipt ${name} ${file}`, "Keeps the receiver's checksums and commit ids here and on the handover's devices. It changes no data.", async () => {
          $("meta").textContent = "reading the receipt…";
          try { const job = await startJob({ kind: "handover-receipt", id: name, a: file }); $("meta").textContent = job.state === "done" ? "receipt kept" : `failed: ${job.view?.error || ""}`; } catch (error) { $("meta").textContent = `failed: ${error.message}`; return; }
          state.views.handover = null; load(true);
        });
        return;
      }
      const toggle = event.target.closest("button[data-integration]");
      if (toggle) {
        const { integration, id, device } = toggle.dataset;
        askConfirm(`lmice integrations ${integration} ${id} --device ${device} --format json`, "This only changes whether lmice uses the tool on that device.", async () => {
          $("meta").textContent = "updating…";
          try { await startJob({ kind: `integration-${integration}`, id, device }); } catch (error) { $("meta").textContent = `failed: ${error.message}`; return; }
          load(true);
        });
      }
    });
