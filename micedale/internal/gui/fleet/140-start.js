// Start a fleet page: lmice fleet standalone -o json.

    // Start a fleet: the form while this machine has no fleet file (lmice
    // fleet standalone reads it), its button lmice fleet standalone --new --name
    // NAME with the roles picked.
    function renderStart(data) {
      $("startTab").hidden = !!data.fleet_file;
      if (data.fleet_file) {
        const does = [data.gui_device === data.device ? "shows the GUI to the others" : "", data.release_host === data.device ? "publishes releases for them" : "", (data.runs || []).length ? `runs ${data.runs.join(", ")}` : ""].filter(Boolean);
        $("view").innerHTML = `<div class="panel"><p>${pill("ok")} ${esc(data.device)} is in the fleet <b>${esc(data.name || "")}</b> (${esc(data.fleet_file)})${does.length ? `: it ${esc(does.join("; "))}` : ""}.</p><p>Add a machine from <a href="#devices/add">Devices, Add a device</a>.</p></div>`;
        return;
      }
      const can = state.caps?.actions_enabled ? "" : "disabled";
      const runnable = (data.runnable || []).map((i) => `<label class="choice"><input type="checkbox" data-start-runs="${esc(i.id)}"> <b>It runs ${esc(i.name)}</b><br><span class="muted">Its services run on this machine, and the fleet checks that they run (runs = ["${esc(i.id)}"]).</span></label>`).join("");
      $("view").innerHTML = `<div class="panel" data-section="start">
        <p>${esc(data.device)} is a fleet of one with no fleet file yet. Starting a fleet here makes one: a folder with one file naming this machine, kept in git on this machine (${esc(data.folder)}).</p>
        <p><label>The fleet's name <input id="startName" placeholder="one word, like home" maxlength="64" autocomplete="off"></label></p>
        <p class="muted">A plain word (letters, digits, . _ -). On a machine that belongs to several fleets, every command of this one starts with it.</p>
        <h4>What this machine does for the machines that join</h4>
        <label class="choice"><input type="checkbox" id="startGui" checked> <b>It shows the GUI to the others</b><br><span class="muted">This page is where the fleet is seen and managed, and where new machines ask to join (gui_device).</span></label>
        <label class="choice"><input type="checkbox" id="startReleases"> <b>It publishes releases for them</b><br><span class="muted">lmice and its tools are built and signed here, and the other machines install and update from it (release_host).</span></label>
        ${runnable || `<p class="muted">No integration that runs services is installed here; one installed later can be added with <code>lmice fleet standalone --runs ID -y</code>.</p>`}
        <div class="toolbar"><button type="button" data-start-fleet ${can}>Start the fleet…</button></div>
        <p class="muted" id="startMessage" role="status"></p>
        <p class="muted"><code>lmice fleet standalone --new --name NAME [--gui] [--releases] [--runs ID]... -y</code></p>
      </div>`;
    }
