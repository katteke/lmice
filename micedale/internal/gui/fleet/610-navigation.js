// Navigation: PAGES (each page's title and sentence), setTab, sections, the Attention badge, toggles.
    // What each page is for, in one sentence; the page's lmice command is
    // under its content.
    const PAGES = {
      attention: ["Attention", "What needs you across every device and server, most urgent first, each with its fix."],
      devices: ["Devices", "Every device: online or not, how busy, memory, disk and temperature."],
      voice: ["Voice", "Speak, edit the text, and copy it where you need it."],
      setup: ["Setup", "What makes a device yours. Compare a device with its setup file, or with another device, and add what's missing."],
      tools: ["Tools", "Your own apps on each device: which version runs, whether it's running, and updates."],
      upkeep: ["Upkeep", "Routine care: outdated tools to update and old build output to clear."],
      rescue: ["Recovery", "How to get back in when something breaks: emergency access, the services that matter and their backups."],
      repos: ["Repositories", "Every repository on every device, and whether the copies match."],
      folders: ["Folders", "The folders you keep on more than one device, and whether they match."],
      move: ["Sync & move", "Bring two devices level, or move today's work to another device and continue there."],
      projects: ["Projects", "Your projects and where each stands. Retired ones can be tidied away."],
      selfhost: ["Self-hosting", "The services you host yourself, and whether they're up."],
      integrations: ["Integrations", "Your other tools lmice works with: installed, working, what each does for AI agents. Turn them on or off. Each is used through its own commands, the same as anywhere else."],
      modules: ["Modules", "lmice is a small core plus building blocks. A fresh install has the core only: switch a block on and its commands, checks, timer and pages come to this machine, switch it off and they disappear; nothing is deleted."],
      fleetfile: ["Fleet file", "Every machine, what it is for and what it runs, in one file. With it and last night's backup, any of them can be rebuilt on a fresh machine."],
      start: ["Start a fleet", "This machine is in no fleet yet. Name the fleet and say what this machine does for the machines that join it; then add them from Devices with one line each."],
      services: ["Services", "Open a service for logs or a restart. Choose every device to compare machines."],
      remove: ["Remove a program", "Take a program off one or more machines the way it was installed. Nothing is deleted: packages go with their package manager (settings kept) and files are moved aside with a script that puts them back."],
      ios: ["iOS apps", "Apps for the iPhone, built and signed by a Mac with Xcode from code pushed to it, then installed on the paired iPhone. Pick the Mac at the top."],
      schedules: ["Schedules", "Everything lmice does on its own on a machine: whether it is on, when it runs next, and whether it worked last time. Switch each on or off."],
      inventory: ["Inventory", "What is installed and running on a machine: packages you chose, apps, services, containers, programs and repositories."],
      servers: ["Servers", "Servers outside the fleet, like the VPS: updates, reboots and what is unhealthy."],
      pages: ["Pages", "Pages a machine writes, such as a server's weekly report, copied here once a day and shown as they are: no scripts run in them and they reach nothing. The fleet file names each one."],
      tests: ["Tests", "The repositories' tests, run every night here; failures also show on Attention."],
      identity: ["Sign-in", "Your sign-in password, the authenticator app, how long a sign-in is remembered and the apps that sign in through it (one button moves an app to it); which browsers are signed in and which wait for you to allow them."],
      apps: ["Apps", "Applications lmice builds from a pinned upstream release and runs for you, and their updates."],
      guard: ["Guard", "Pushes are read for personal data before they leave a device, and folders you mark as sensitive only push where you allow: self-hosted only, named remotes, or pull requests only. Per device; pick one at the top."],
      github: ["GitHub copies", "A copy of every repository you own on GitHub, kept on your own machine and in your own Forgejo, in case you are ever locked out. Nothing is ever deleted from the copies."],
      checkouts: ["Checkouts", "Git checkouts kept up to date across devices, including native Windows PCs and the Windows side of WSL laptops: what is behind, and a safe update."],
      net: ["Network", "Whether each device reaches the internet: online or off, its default route, its VPN, and what Attention found. Below it, lmice's own network for when Tailscale is down (WireGuard through a hub): who is on it, when each last connected, and adding or removing a device."],
      cve: ["Advisories", "Which machine still runs a kernel or a package an advisory names, or has an app with it, and what to do: update, restart, or wait for the fix; below it, runtimes and browser builds past their end of life or behind, and the network hardening that covers the wait."],
      lan: ["LAN", "Who is on the local network, what the router handed out, and where the two disagree."],
      router: ["Router", "The home router, read-only: how its internet line is doing, its Wi-Fi radios and settings, every connected device's band and signal, and the last 24 hours of band changes, steering and drops."],
      tailnet: ["Tailscale", "Who is on the Tailscale network, managed by lmice or not, and how each device has Tailscale set: version, Tailscale SSH, Serve and Funnel, Tailnet Lock, with what is out of line."],
      vpn: ["VPN", "Each device's full-tunnel VPN beside the tailnet: whether it is on, and whether the internet's route, lmice's rules, the VPN server's handshake, the LAN, forwarded ports, the tailnet, the other WireGuard links and DNS keep their way, with the kill switch for each."],
      skills: ["Skills", "Agent skills from your collections, linked into every coding agent on each machine (Claude Code, Codex, OpenCode, Pi, Cursor Agent, or any agent you add): which are in place, how often each agent used them lately, which are switched off, and which came from elsewhere."],
      handover: ["Handover", "Data leaving the fleet for a device outside it, such as a work laptop: what each device still holds, packages for the receiver, its receipt, then clear and delete."],
      windows: ["Windows", "Windows PCs over their own SSH (no WSL): version, updates, security, GPU heat, memory, what starts with Windows."],
      debloat: ["Debloat", "Bloat taken out of a Windows PC from lmice's own catalogue: each item's state, the plan with every value as it is and as it would be, then apply or undo. Each change is recorded as a tweak with its value before, and undo puts that value back."],
      display: ["Display", "A virtual screen so remote desktop works on a machine without a monitor, and which outputs have a screen now."],
      ports: ["Ports", "Open a listener for firewall rules. A listening address alone cannot tell you who can connect."],
      compare: ["Compare", "What is installed and running on two machines, side by side: how alike they are, what only one has, and where versions differ."],
      hardware: ["Hardware", "What each machine is, what it can still take, and what it costs to keep running, next to machines you could buy."],
      https: ["HTTPS", "Addresses like https://DEVICE.yourorg.internal:3443 with your own certificates, reachable over the tailnet and lmice's WireGuard, without Tailscale's."],
      backups: ["Backups", "Backups pulled from other machines, how fresh they are, whether they can be read, and the copy on a USB drive."],
      agents: ["Agents", "Claude sessions on this machine: Remote Control, their browser and their sandboxed desktops."],
      org: ["Organization", "Your organization's devices against its policies, who can sign in, and every change made through lmice."],
      changes: ["Changes", "Every change made through lmice across your devices, chained by hash so edited records show."],
      vault: ["Vault", "Manage logins, API tokens and agent access."],
      files: ["Files", "Bring a file or folder from one device to another. Pick what to bring on the left, the folder it goes into on the right. Nothing is overwritten: a name already there gets (2)."],
      flows: ["Flows", "Everything that moves data between your devices and services: what, from where to where, how, why, and when it last ran. Nothing else copies anything on its own."],
      browsers: ["Browsers", "The browsers on each device, their profiles and extensions, and your own extensions in each profile. Add one to a profile from here."],
    };
    // A route is PAGE or PAGE/SECTION: the page, scrolled to its part with
    // data-section="SECTION" (a reminder's button and title open one).
    // The narrow window of the CSS (max-width: 900px): the menu is a strip.
    function togglePages(open) {
      $("navToggle").setAttribute("aria-expanded", String(open));
      $("navToggle").textContent = open ? "Close" : "Pages";
    }
    $("navToggle").addEventListener("click", () => {
      const open = $("navToggle").getAttribute("aria-expanded") !== "true";
      togglePages(open);
      if (open) $("morePages").open = true;
    });
    // route-aliases:begin (read by pagefixes_test.go through node)
    const ROUTE_ALIASES = { network: "net", signin: "identity", sso: "identity", organization: "org", "github-copies": "github", recovery: "rescue", advisories: "cve", tailscale: "tailnet" };
    function resolveRoute(route, pages = PAGES) {
      const [raw = "", section = ""] = String(route || "").split("/");
      const key = raw.toLowerCase();
      const mapped = Object.hasOwn(ROUTE_ALIASES, key) ? ROUTE_ALIASES[key] : key;
      if (Object.hasOwn(pages, mapped)) return { tab: mapped, section, unknown: "" };
      return { tab: "attention", section: "", unknown: raw };
    }
    // route-aliases:end
    function narrowWindow() { return window.matchMedia?.("(max-width: 820px)").matches || false; }
    function setTab(route, push = true) {
      const resolved = resolveRoute(route);
      const tab = resolved.tab, section = resolved.section;
      state.routeUnknown = resolved.unknown;
      if (state.tab !== tab && $("search").value) { $("search").value = ""; showFinds(); }
      if (state.tab === "voice" && tab !== "voice") voiceDiscard();
      state.tab = tab;
      state.section = section;
      // A page opens at its top (its part, when the route names one, is
      // scrolled to once drawn); the menu stays where it was. A narrow
      // window scrolls as a whole.
      const narrow = narrowWindow();
      if (!section) { document.querySelector("main").scrollTop = 0; if (narrow) window.scrollTo(0, 0); }
      document.querySelectorAll("#tabs button[data-tab]").forEach((b) => {
        const on = b.dataset.tab === tab;
        b.classList.toggle("active", on);
        if (on) b.setAttribute("aria-current", "page"); else b.removeAttribute("aria-current");
      });
      // A page under More pages (from a link, a button or search) opens it, so the menu shows where you are;
      // a narrow window closes it after a pick, so the page has the room.
      togglePages(false);
      for (const group of $("morePages").querySelectorAll(".page-group")) {
        group.open = !!group.querySelector("button.active");
      }
      if (narrow) $("morePages").open = false;
      else if ($("morePages").querySelector(`button[data-tab="${tab}"]`)) $("morePages").open = true;
      $("pageTitle").textContent = PAGES[tab][0];
      $("pageLead").textContent = resolved.unknown ? `No page named "#${resolved.unknown}" — showing ${PAGES[tab][0]}. ${PAGES[tab][1]}` : PAGES[tab][1];
      document.title = `${PAGES[tab][0]} · lmice`;
      const hash = `#${tab}${section ? `/${section}` : ""}`;
      if (push && location.hash !== hash) history.pushState(null, "", hash);
      if (perDeviceTabs.includes(tab)) fillHostDevices();
      load(false);
    }
    // The page's parts arrive one by one (the Sign-in page's browsers after
    // the rest), so each drawing scrolls to the section again, until the
    // person scrolls, clicks or types.
    function jumpToSection() {
      if (!state.section) return;
      const part = document.querySelector(`[data-section="${CSS.escape(state.section)}"]`);
      if (!part) return;
      // A part inside a closed section (or a closed section itself) opens.
      for (let up = part.closest("details"); up; up = up.parentElement?.closest("details")) up.open = true;
      part.scrollIntoView({ block: "start" });
      part.classList.add("here");
      setTimeout(() => part.classList.remove("here"), 2500);
    }
    ["wheel", "touchmove", "keydown", "pointerdown"].forEach((name) => window.addEventListener(name, () => { state.section = ""; }, { passive: true }));
    function showAttentionCount(data) {
      const badge = $("attentionCount");
      // Entries as lmice attention groups them (an older lmice: items).
      const entries = data?.groups || (data?.items || []).map((i) => ({ severity: i.severity, reminder: i.kind === "reminder" }));
      const critical = entries.filter((e) => e.severity === "critical").length;
      const warn = entries.filter((e) => e.severity === "warn" && !e.reminder).length;
      const todo = entries.filter((e) => e.reminder).length;
      badge.hidden = !(critical || warn || todo);
      badge.textContent = critical || warn || todo;
      badge.className = `count ${critical ? "bad" : warn ? "warn" : "todo"}`;
      badge.title = `${critical} critical, ${warn} warnings, ${todo} for you to do`;
    }
    $("tabs").addEventListener("click", (event) => {
      const button = event.target.closest("button[data-tab]");
      if (button) setTab(button.dataset.tab);
    });
    window.addEventListener("popstate", () => setTab(location.hash.slice(1), false));
    $("view").addEventListener("toggle", (event) => { if (event.target.id === "addDevice") state.addOpen = event.target.open; }, true);
    // An audit section opened stays open when the page is drawn again.
    $("view").addEventListener("toggle", (event) => {
      const id = event.target.dataset?.audit;
      if (!id) return;
      state.auditOpen = state.auditOpen || new Set();
      if (event.target.open) state.auditOpen.add(id); else state.auditOpen.delete(id);
    }, true);
    $("view").addEventListener("toggle", (event) => { const id = event.target.dataset?.flowId; if (id) state.flowOpen = event.target.open ? id : (state.flowOpen === id ? "" : state.flowOpen); }, true);
