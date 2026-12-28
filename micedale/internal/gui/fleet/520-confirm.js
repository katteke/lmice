// Shared: the confirm dialog every change asks through, and QR codes.

    let pendingConfirm = null;
    // A QR code from lmice's module rows (1 dark): black on white with a
    // four-module quiet zone, so any phone camera reads it.
    function qrSvg(rows, label = "QR code") {
      const n = rows.length, size = n + 8;
      let path = "";
      rows.forEach((row, y) => { for (let x = 0; x < n; x++) if (row[x] === "1") path += `M${x + 4} ${y + 4}h1v1h-1z`; });
      return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${size} ${size}" width="300" height="300" shape-rendering="crispEdges" role="img" aria-label="${esc(label)}"><rect width="${size}" height="${size}" fill="#fff"/><path d="${path}" fill="#000"/></svg>`;
    }

    function askConfirm(command, note, onYes) {
      $("confirmNode").textContent = state.caps?.device || "this node";
      $("confirmCommand").textContent = `$ ${command}`;
      $("confirmNote").textContent = note;
      pendingConfirm = onYes;
      $("confirmDialog").showModal();
    }
    $("confirmYes").addEventListener("click", () => { $("confirmDialog").close(); const run = pendingConfirm; pendingConfirm = null; if (run) run(); });
    $("confirmNo").addEventListener("click", () => { pendingConfirm = null; $("confirmDialog").close(); });
