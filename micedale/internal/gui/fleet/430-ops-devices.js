// The one-device pages' loader (Services, Ports, Windows, Debloat, Display, Schedules, ...): lmice PAGE -d D -o json.

    // The Windows page lists Windows PCs only: plain Windows devices, and
    // laptops still reached through a LinuxMice WSL device.
    function windowsDevices() {
      return (state.views.devices?.data?.devices || []).filter((d) => d.windows || /-wsl$/.test(d.id))
        .sort((a, b) => (b.state === "online") - (a.state === "online")).map((d) => d.id);
    }
    // ops-devices:begin (read by pagescript_test.go through node)
    // The systems each one-device page runs on (no entry: every system).
    // A device's system is the fleet status' windows flag, else its health
    // answer's os where one was read; unknown, a device is offered.
    // lmice names no command's systems in a form to read, so the list is
    // kept here: schedules reads systemd timers, launchd agents and a
    // Windows PC's Task Scheduler tasks (lmice.exe); skills answers "not
    // for Windows" there.
    const PAGE_SYSTEMS = { display: ["linux", "windows"], schedules: ["linux", "mac", "windows"], skills: ["linux", "mac"], ios: ["mac"], windows: ["windows"], debloat: ["windows"] };
    const SYSTEM_NAME = { linux: "Linux", mac: "macOS", windows: "Windows" };
    function deviceSystem(id, status, health) {
      if ((status || []).some((d) => d.id === id && d.windows)) return "windows";
      const os = String((health || []).find((h) => h.device === id)?.os || "");
      return /windows/i.test(os) ? "windows" : /darwin|mac/i.test(os) ? "mac" : /linux/i.test(os) ? "linux" : "";
    }
    function systemFits(kind, system) { const want = PAGE_SYSTEMS[kind]; return !want || !system || want.includes(system); }
    // The device a page opens on: its own last choice, else the one another
    // page chose, while it runs a system the page supports; else the first
    // such device that answers.
    function pickOpsDevice(kind, devices, own, shared, offline, systemOf) {
      const fits = (d) => devices.includes(d) && systemFits(kind, systemOf(d));
      if (own && fits(own)) return own;
      if (shared && fits(shared)) return shared;
      return devices.find((d) => fits(d) && !offline.has(d)) || devices.find(fits) || devices.find((d) => !offline.has(d)) || devices[0] || "";
    }
    // The devices with the ones the fleet status says do not answer last
    // (a default never picks a device that is off while one answers).
    function answeringFirst(devices, status) {
      const off = new Set((status || []).filter((d) => ["unreachable", "offline"].includes(d.state)).map((d) => d.id));
      return [...devices.filter((d) => !off.has(d)), ...devices.filter((d) => off.has(d))];
    }
    // Display on a Windows PC (lmice display -d PC): its screens, its
    // physical monitors and the virtual monitor's state, with the one
    // switch the command has there.
    function displayWindowsPanel(d, canChange) {
      const on = d.virtual === "on";
      const screens = (d.screens || []).map((s) => `<li>${esc(s)}</li>`).join("") || `<li class="muted">none read</li>`;
      return `<div class="panel"><p>${pill(on ? "on" : "off")} Virtual monitor: <b>${esc(d.virtual || "unknown")}</b>${d.monitors ? ` · physical monitors: ${esc(d.monitors)}` : ""}</p><ul>${screens}</ul><p>With no monitor attached, the graphics card draws a small fallback picture, so a remote desktop shows little; the Virtual Display Driver gives Windows a full-size monitor that stays after restarts.</p><button data-display="${on ? "off" : "on"}" type="button" ${canChange ? "" : "disabled"}>${on ? "Turn off…" : "Turn on…"}</button><p><code>lmice display -d ${esc(d.device)}</code> · <code>lmice display virtual on|off -d ${esc(d.device)}</code></p></div>`;
    }
    // Schedules on a Windows PC are read only: each task's own command
    // switches it (its switch), and nothing is set up from this page.
    function schedulesWindows(d) { return (d.schedules || []).some((s) => s.switch) || deviceSystem(d.device, state.views?.devices?.data?.devices) === "windows"; }
    function scheduleSwitch(s, d) {
      if (!s.switchable) return "";
      if (schedulesWindows(d)) return s.switch ? `<code>${esc(s.switch)} ${s.on ? "off" : "on"} -y</code>` : "";
      return s.on
        ? jobButton("Turn off…", "schedule-off", `lmice schedules off ${s.name} --device ${d.device}`, "Stops this job; nothing it made is removed.", { id: s.name, device: d.device }, "danger")
        : jobButton("Turn on…", "schedule-on", `lmice schedules on ${s.name} --device ${d.device}`, "Starts running this job on its own again.", { id: s.name, device: d.device });
    }
    // ops-devices:end
    // Each one-device page keeps its own device; a load that is no longer
    // the latest (another device or page asked since) drops its answer.
    const opsChosen = {};
    let opsTicket = 0;
    async function loadDeviceView(kind, force) {
      const ticket = ++opsTicket;
      const current = () => ticket === opsTicket && state.tab === kind;
      ["verdict", "hostDevice"].forEach((id) => { $(id).style.display = "none"; });
      // Device pages provide one unified device-selector + Refresh bar.
      if ($("toolbar")) $("toolbar").style.display = "none";
      // The Windows list needs the devices' `windows` flag; a cached list
      // from an older lmice lacks it, and is then read fresh.
      const knowsWindows = (state.views.devices?.data?.devices || []).some((d) => d.windows);
      const forWindows = kind === "windows" || kind === "debloat";
      if (forWindows && (force || !knowsWindows)) {
        // Say so at once: asking every device can take a few seconds when
        // one is switched off.
        $("cards").innerHTML = "";
        $("view").innerHTML = `<div class="panel muted">Finding the Windows PCs…</div>`;
        try { state.views.devices = await api(`/v1/linuxmice/devices${force || !state.views.devices ? "?refresh=1" : ""}`); } catch (_) { /* the list below says none */ }
        if (!(state.views.devices?.data?.devices || []).some((d) => d.windows) && !force) {
          try { state.views.devices = await api("/v1/linuxmice/devices?refresh=1"); } catch (_) { /* as above */ }
        }
        if (!current()) return;
      }
      // Opened straight from a link or a reload, no page has fetched the
      // device list yet.
      if (!forWindows && !fleetDevices().length) {
        try { state.views.devices = await api("/v1/linuxmice/devices"); } catch (_) { /* "No devices" below */ }
        if (!current()) return;
      }
      const devices = forWindows ? windowsDevices().filter((d) => kind === "windows" || !/-wsl$/.test(d)) : fleetDevices();
      // Services also has "every device": what runs where (lmice services --fleet).
      const everywhere = kind === "services" && (opsChosen.services ?? state.opsDevice) === "*";
      // The first device that answers and runs a system the page supports,
      // not one that is off. iOS apps: the Mac it last read.
      const status = state.views.devices?.data?.devices || [];
      const systemOf = (d) => deviceSystem(d, status, state.views.health?.data?.devices);
      const readOnly = new Set(status.filter(deviceReadOnly).map((d) => d.id));
      const offline = new Set(status.filter((d) => !deviceReadOnly(d) && ["unreachable", "offline"].includes(d.state)).map((d) => d.id));
      if (everywhere) state.opsDevice = "*";
      else state.opsDevice = pickOpsDevice(kind, devices, kind === "ios" ? state.iosDevice || opsChosen.ios : opsChosen[kind], state.opsDevice === "*" ? "" : state.opsDevice, offline, systemOf);
      opsChosen[kind] = state.opsDevice;
      const unfit = (d) => !systemFits(kind, systemOf(d));
      $("cards").innerHTML = "";
      // The device list itself failed: say so, with the way on, not "No devices".
      const list = state.views.devices;
      if (!devices.length && (!list || list.error || !list.data?.devices)) {
        $("view").innerHTML = failBox("The fleet's devices", viewError(list, "lmice fleet status gave no answer"));
        return;
      }
      if (!devices.length) {
        $("view").innerHTML = `<div class="empty">${forWindows ? "No Windows PCs in the fleet yet. On the PC, run Let LinuxMice in.cmd from <code>lmice setup windows DIR</code>, then <code>lmice fleet join NAME --target USER@ADDRESS -y</code>." : `No devices in the fleet yet. Add one on Devices (Add a device), or in a terminal: ${attCommandLine("lmice fleet code --os linux -y")}`}</div>`;
        return;
      }
      $("view").innerHTML = `<div class="toolbar"><select id="opsDevice" aria-label="Device">${kind === "services" ? `<option value="*" ${everywhere ? "selected" : ""}>every device: what runs where</option>` : ""}${devices.map((d) => `<option value="${esc(d)}" ${d === state.opsDevice ? "selected" : ""}${unfit(d) && d !== state.opsDevice ? " disabled" : ""}>${esc(d)}${unfit(d) ? ` (${esc(SYSTEM_NAME[systemOf(d)])}: not for this page)` : readOnly.has(d) ? " (read-only)" : offline.has(d) ? " (not answering)" : ""}</option>`).join("")}</select><button id="opsReload" type="button">Refresh</button><span class="muted" id="opsMessage" role="status">loading…</span></div><div id="opsResult"></div>`;
      $("opsDevice").addEventListener("change", () => { state.opsDevice = opsChosen[kind] = $("opsDevice").value; if (kind === "ios") state.iosDevice = state.opsDevice; loadDeviceView(kind, false); });
      $("opsReload").addEventListener("click", () => loadDeviceView(kind, true));
      if (!everywhere && readOnly.has(state.opsDevice) && kind === "ports") {
        $("opsMessage").textContent = "read-only node";
        $("opsResult").innerHTML = `<div class="panel notice"><p><span class="pill ro">read-only</span> <b>${esc(state.opsDevice)}</b> uses a read-only <code>lmice-reader</code> account. Port and firewall inspection requires full SSH access and is not available on read-only site nodes.</p></div>`;
        return;
      }
      if (everywhere) {
        try {
          const view = await api(`/v1/linuxmice/servicesfleet${force ? "?refresh=1" : ""}`);
          if (!current()) return;
          $("meta").innerHTML = meta(view);
          if (view.error) throw viewError(view);
          showServicesFleet(view.data);
        } catch (error) {
          if (!current()) return;
          $("opsMessage").textContent = "";
          if ($("opsResult")) $("opsResult").innerHTML = failBox("What runs where", error);
        }
        return;
      }
      try {
        const view = await api(`/v1/linuxmice/${kind}?device=${encodeURIComponent(state.opsDevice)}${force ? "&refresh=1" : ""}`);
        // Another device or page asked since: this answer is not the one shown.
        if (!current()) return;
        $("meta").innerHTML = meta(view);
        if (view.error) throw viewError(view);
        $("opsMessage").textContent = view.data.detail || view.data.devices?.[0]?.detail || "";
        ({ services: showServices, ports: showPorts, display: showDisplay, windows: showWindows, debloat: showDebloat, schedules: showSchedules, inventory: showInventory, skills: showSkills, ios: showIOS })[kind](view.data);
      } catch (error) {
        if (!current()) return;
        $("opsMessage").textContent = "";
        const other = devices.find((d) => d !== state.opsDevice && !offline.has(d));
        if (/offline|unreachable|not answer|timed out/i.test(error.message) && other) error.hint = `Pick a device that answers above (${other} does), or try again once ${state.opsDevice} is on.`;
        if ($("opsResult")) $("opsResult").innerHTML = failBox(`${TAB_TITLE() || kind} on ${state.opsDevice}`, error);
        // A locked Windows PC (ADR 0084): open it from here.
        if (kind === "windows" && /is locked/.test(error.message)) {
          const d = state.opsDevice;
          $("opsMessage").textContent = `${d} is locked: lmice's access is off.`;
          $("opsResult").innerHTML = `<div class="panel"><p>Locked, its SSH answers one request only: unlock. Every request is logged on the PC. It stays locked until you unlock it.</p><div class="toolbar">${jobButton("Unlock lmice's access…", "windows-ssh-open", `lmice windows ssh on --device ${d}`, `Gives lmice its full access to ${d} again, until you lock it.`, { device: d })}</div></div>`;
        }
      }
    }
