package gui

import (
	"strings"
	"testing"
)

func TestBackupsUSBCopyShowsDriveMountState(t *testing.T) {
	prelude := pageStandIns + `
const bytes = (n) => n + " B";
const attOpenFor = (n) => n + " seconds";
`
	usb := `{
	  set_up: true, state: "ok", detail: "USB backup is current", backup: { name: "backup.tar.age", bytes: 42, made: "today" },
	  from: "/backups", drive: "/media/drive", drive_free_bytes: 100, drive_copies: ["backup.tar.age"],
	  last: null, elsewhere: [], marked: "/media/drive", auto: true, restore_script: "/media/drive/lmice-backup/RESTORE.sh"
	}`
	render := func(extra string) string {
		t.Helper()
		return runPageScript(t, "usb-copy", prelude, `console.log(renderUSBCopy(Object.assign(`+usb+`, `+extra+`)));`)
	}
	healthy := render(`{}`)
	if !strings.Contains(healthy, `data-job="backups-usb"`) || !strings.Contains(healthy, `--check`) {
		t.Error("missing copy action or recovery check")
	}
	if !strings.Contains(healthy, `plugged in at /media/drive`) || !strings.Contains(healthy, `100 B free`) || !strings.Contains(healthy, `RESTORE.sh`) {
		t.Errorf("mounted USB panel lost drive status or recovery help: %s", healthy)
	}
	current := render(`{last: {file:"backup.tar.age", drive:"/media/drive"}, last_age_seconds: 45}`)
	if !strings.Contains(current, "Latest copy on drive") || !strings.Contains(current, "45 seconds ago") {
		t.Error("missing current copy or check age")
	}
	old := render(`{last: {file:"old.tar.age", drive:"/media/drive"}, last_age_seconds: 45}`)
	if strings.Contains(old, "Latest copy on drive") {
		t.Error("an older receipt cannot verify this export")
	}
	unmounted := render(`{drive: "", drive_free_bytes: 0, drive_copies: [], unmounted_device: "/dev/sdb1", detail: "USB drive is attached but not mounted"}`)
	if !strings.Contains(unmounted, `USB drive is attached but not mounted`) || !strings.Contains(unmounted, `<td class="detail">/dev/sdb1</td>`) || strings.Contains(unmounted, `not plugged in`) || !strings.Contains(unmounted, `RESTORE.sh`) {
		t.Errorf("unmounted USB panel: %s", unmounted)
	}
	absent := render(`{drive: "", drive_free_bytes: 0, drive_copies: [], unmounted_device: "", detail: "No USB drive is plugged in"}`)
	if strings.Contains(absent, `data-job="backups-usb"`) || strings.Contains(absent, `<td>Drive</td>`) || !strings.Contains(absent, `No USB drive is plugged in`) {
		t.Errorf("absent USB panel: %s", absent)
	}
}

func TestCheckedJobRefusesCommandAndTransportErrors(t *testing.T) {
	got := runPageScript(t, "checked-job", "const startJob = async response => response, meta = {}, $ = () => meta;", `
(async () => {
  for (const result of [
    {state:"done", view:{data:{name:"saved"}}},
    {state:"done", view:{data:{error:{message:"refused"}}}},
    {state:"failed", view:{error:"unavailable"}},
    {state:"failed"}
  ]) {
    try { console.log((await checkedJob(result, "not recorded")).view.data.name); }
    catch (e) { console.log(e.message); }
  }
  await reportJob({state:"done", view:{data:{error:{message:"refused"}}}}, "saved");
  console.log(meta.textContent);
  await reportJob({state:"done"}, "saved");
  console.log(meta.textContent);
})();`)
	if got != "saved\nrefused\nunavailable\nnot recorded\nfailed: refused\nsaved\n" {
		t.Fatal(got)
	}
}
