// Agents page: lmice agents -o json (and lmice conversations).

    function renderAgents(d) {
      const canChange = state.caps?.actions_enabled;
      if (d.status !== "ok") {
        $("view").innerHTML = `<div class="empty">${esc(d.device)}: ${esc(d.status)} (${esc(personText(d.detail))})</div>`;
        return;
      }
      const dis = canChange ? "" : "disabled";
      const button = (kind, label, cls = "") => `<button class="${cls}" data-agents="${kind}" data-device="${esc(d.device)}" type="button" ${dis}>${label}</button>`;
      const running = d.server === "active";
      const claude = d.claude ? `${esc(d.claude_version || "installed")} ${pill(d.logged_in ? "logged in" : "not logged in")}` : pill("missing");
      const server = running
        ? `${pill("active")} in ${esc(d.server_dir || "?")}${d.sessions ? `, ${esc(d.sessions)} sessions in use` : ""}`
        : d.server === "absent" ? `${pill("off")} not set up` : pill(d.server);
      const browser = d.browser ? `${pill("on")} each session gets its own private headless browser${d.browser_installed ? "" : " (browser not downloaded yet)"}` : pill("off");
      const parked = d.parked || [];
      const parkedText = parked.length
        ? parked.map((w) => `${pill("on")} workspace ${esc(String(w.workspace))}: ${esc(personText(w.title))} <span class="muted">(${esc(w.window)})</span>`).join("<br>")
        : `${pill("off")} none`;
      const sessions = d.desktop_sessions || [];
      const desktopOn = d.desktop === "on";
      const desktop = (desktopOn ? `${pill("on")} each Claude session gets its own desktop on first use (at most 3 at once); removed when the session ends` : `${pill("off")} ${d.desktop === "absent" ? "not set up" : "turned off"}`) +
        sessions.filter((x) => !x.profile).map((x) => `<br>${pill(x.isolated ? "ok" : "failed")} ${esc(x.name)} · throwaway · ${x.isolated ? "isolated" : "isolation check failed"} · <a href="${esc(httpURL(x.url))}" target="_blank" rel="noopener">watch or take over</a>`).join("");
      const profileRows = (d.desktop_profiles || []).map((p) => {
        const mine = sessions.find((x) => x.profile === p && x.opened_by_user);
        const agents = sessions.filter((x) => x.profile === p && !x.opened_by_user);
        const parts = [];
        parts.push(mine ? `${pill(mine.isolated ? "on" : "failed")} open for you · <a href="${esc(httpURL(mine.url))}" target="_blank" rel="noopener">watch or sign in</a>` : `${pill("off")} closed; sign-ins kept`);
        agents.forEach((x, i) => parts.push(`${pill(x.isolated ? "ok" : "failed")} Claude session ${i + 1} on its own copy · <a href="${esc(httpURL(x.url))}" target="_blank" rel="noopener">watch</a>`));
        const action = mine ? `<button class="danger" data-desktop-profile="close" data-id="${esc(p)}" data-device="${esc(d.device)}" type="button" ${dis}>Close…</button>` : `<button data-desktop-profile="open" data-id="${esc(p)}" data-device="${esc(d.device)}" type="button" ${dis}>Open…</button>`;
        return `<tr><th>&nbsp;&nbsp;${esc(p)} desktop</th><td>${parts.join("<br>")}</td><td>${action}</td></tr>`;
      }).join("");

      $("view").innerHTML = `<div class="panel"><p>Claude sessions that live on ${esc(d.device)} and that you open from the Code tab in the Claude app or claude.ai/code, several at once. The files and tools stay on ${esc(d.device)}.</p></div>` +
        `<div class="scroll"><table><tbody>` +
        `<tr><th>Claude Code</th><td>${claude}</td><td></td></tr>` +
        `<tr><th>Remote Control</th><td>${server}</td><td>${running ? button("agents-stop", "Stop…", "danger") : button("agents-start", "Start…")}</td></tr>` +
        `<tr><th>Agent browser</th><td>${browser}</td><td>${d.browser ? button("agents-browser-off", "Turn off…", "danger") : button("agents-browser-on", "Turn on…")}</td></tr>` +
        `<tr><th>Parked windows</th><td>${parkedText}<br><span class="muted">The Brave window that holds the Claude in Chrome tab group, moved to another workspace so the extension's tab-switching leaves your desktop alone. Park parks only a window that just appeared (newest, New Tab, in front); otherwise <code>lmice agents park --title "the tab's title"</code>. Once per tab group: move the Claude group to a window of its own (right-click its name, Move group to new window).</span></td><td>${button("agents-park", "Park…")} ${parked.length ? button("agents-park-back", "Bring back…", "danger") : ""}</td></tr>` +
        `<tr><th>Agent desktop</th><td>${desktop}<br><span class="muted">Sandboxed Debian + XFCE + Firefox desktops for computer use; they reach the internet, not your network, and not each other. Viewer password: in the desktops integration's settings folder on ${esc(d.device)} (its own status names it; before its carry-over, ~/.config/linuxmice/agent-desktop/vnc-password).</span></td><td>${desktopOn ? button("agents-desktop-off", "Turn off…", "danger") : button("agents-desktop-on", "Turn on…")}</td></tr>` +
        profileRows +
        `</tbody></table></div>` +
        (d.next?.length ? `<div class="panel"><p><b>Next</b></p><ul>${d.next.map((step) => `<li>${esc(step)}</li>`).join("")}</ul></div>` : "") +
        `<div id="conversationsResult"></div>`;
      loadConversations();
    }
    // lmice conversations (an integration answers it): the conversation history kept slim
    // on two devices, each copy's age, and the last copy runs.
    async function loadConversations() {
      const box = $("conversationsResult");
      if (!box) return;
      try {
        const view = await api("/v1/linuxmice/conversations");
        const d = view.data;
        if (!d || d.error) throw viewError(view);
        const ago = (s) => s ? new Date(s * 1000).toLocaleString() : "never";
        const copies = (d.copies || []).map((c) => `<tr><td><b>${esc(c.device)}</b></td><td>${c.files} file(s), ${bytes(c.bytes)}</td><td>${esc(ago(c.newest_unix_seconds))}</td></tr>`).join("");
        const runs = (d.last_runs || []).map((r) => `<tr><td>${esc(r.from)} → ${esc(r.to)}</td><td>${pill(r.result === "ok" || r.result === "success" ? "ok" : "warn")} ${esc(r.result)}${r.failing_since_unix_seconds ? ` <span class="muted">failing since ${esc(ago(r.failing_since_unix_seconds))}</span>` : ""}</td><td>${esc(ago(r.at_unix_seconds))}</td><td class="detail">${esc(r.detail || "")}</td></tr>`).join("");
        const behind = (d.behind || []).map((b) => typeof b === "string" ? b : JSON.stringify(b));
        box.innerHTML = `<h3>Conversation history</h3><div class="panel"><p class="muted">Claude and Codex conversation history kept slim on two devices (${d.sessions} session(s), ${bytes(d.original_bytes)} before slimming), copied ${d.scheduled ? "every night" : "only by hand: the nightly copy is off"}; nothing is ever deleted. Pairs: ${(d.pairs || []).map((p) => esc(p.join(" ↔ "))).join(", ") || "none"}.</p>
          ${behind.length ? `<p>${pill("warn")} behind: ${behind.map(esc).join(", ")}</p>` : ""}
          ${copies ? `<div class="scroll"><table><thead><tr><th>Copy on</th><th>Size</th><th>Newest</th></tr></thead><tbody>${copies}</tbody></table></div>` : ""}
          ${runs ? `<div class="scroll"><table><thead><tr><th>Copy</th><th>Result</th><th>When</th><th>Detail</th></tr></thead><tbody>${runs}</tbody></table></div>` : ""}
          <div class="toolbar">${jobButton("Copy now…", "conversations-copy", "lmice conversations copy -y", "Packs the history on both devices of each pair and copies each to the other over the fleet's SSH; nothing is deleted.", {})}</div>
          <p class="muted"><code>lmice conversations</code> · the nightly copy is on the Schedules page (conversations)</p></div>`;
      } catch (error) { box.innerHTML = /is off|not installed/.test(error.message) ? "" : `${failBox("Conversation history", error)}`; }
    }
