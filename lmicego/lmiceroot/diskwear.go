package lmiceroot

// The disks' wear, as lmice-disk-wear.service reads it: smartctl's JSON for
// every physical disk (SATA and SAS through SCSI, NVMe), cut down to what
// says how worn a disk is. SMART is root's (the commands go to the disk
// itself), so the service reads it and keeps it in SnapshotDir for the
// group; lmice health and lmice hardware read it there and judge it
// (lmicego's diskwear.go). The types are on every system, as Energy's are:
// lmice.exe reads a Linux device's report too.

import (
	"encoding/json"
	"strings"
)

// DiskWearFile is the service's last read in SnapshotDir: one DiskWearRead
// as JSON on one line.
const DiskWearFile = "disk-wear"

// DiskWearRead is one read of every disk.
type DiskWearRead struct {
	// T is when it was read (Unix seconds).
	T int64 `json:"t"`
	// Missing is the program that reads the disks when it is not installed
	// (smartctl); then Disks is empty.
	Missing string     `json:"missing,omitempty"`
	Disks   []DiskWear `json:"disks"`
}

// DiskWear is one disk's wear as smartctl reports it. A count smartctl
// did not report is nil, never 0.
type DiskWear struct {
	// Name is the disk's device name (sda, nvme0); Protocol smartctl's
	// (ATA, SCSI, NVMe).
	Name     string `json:"name"`
	Protocol string `json:"protocol"`
	Model    string `json:"model,omitempty"`
	Bytes    uint64 `json:"bytes,omitempty"`
	// RPM is a spinning disk's speed; 0 for an SSD or where it is not said.
	RPM uint64 `json:"rpm,omitempty"`
	// Read is when these numbers were read (Unix seconds), 0 when never.
	// Asleep: the disk was in standby at the last try, which is not
	// woken for this; its numbers are then the last ones read.
	Read   int64  `json:"read"`
	Asleep bool   `json:"asleep,omitempty"`
	Error  string `json:"error,omitempty"`
	// Passed is SMART's own overall result.
	Passed       *bool   `json:"smart_passed,omitempty"`
	PowerOnHours *uint64 `json:"power_on_hours,omitempty"`
	// ATA's counts, from its attributes' raw values.
	Reallocated           *uint64 `json:"reallocated_sectors,omitempty"`
	ReallocatedEvents     *uint64 `json:"reallocated_events,omitempty"`
	Pending               *uint64 `json:"pending_sectors,omitempty"`
	OfflineUncorrectable  *uint64 `json:"offline_uncorrectable,omitempty"`
	ReportedUncorrectable *uint64 `json:"reported_uncorrectable,omitempty"`
	CRCErrors             *uint64 `json:"crc_errors,omitempty"`
	// Attributes is ATA's whole attribute table, with each normalized value
	// and its threshold (the load and start-stop cycles among them).
	Attributes []WearAttribute `json:"attributes,omitempty"`
	// NVMe is an NVMe disk's health log.
	NVMe *NVMeHealth `json:"nvme,omitempty"`
	// SelfTest is the newest entry of the self-test log.
	SelfTest *SelfTest `json:"self_test,omitempty"`
}

// WearAttribute is one ATA SMART attribute. Value counts down from the
// maker's best (100, 200 or 253) towards Thresh; at or below Thresh the
// attribute has failed (Thresh 0: the maker set no failure point).
type WearAttribute struct {
	ID      int    `json:"id"`
	Name    string `json:"name"`
	Value   int    `json:"value"`
	Worst   int    `json:"worst"`
	Thresh  int    `json:"thresh"`
	Raw     uint64 `json:"raw"`
	Prefail bool   `json:"prefail,omitempty"`
	// WhenFailed is smartctl's: "now", "past" or "".
	WhenFailed string `json:"when_failed,omitempty"`
}

// NVMeHealth is an NVMe disk's SMART / health log.
type NVMeHealth struct {
	CriticalWarning         uint64 `json:"critical_warning"`
	PercentageUsed          uint64 `json:"percentage_used"`
	MediaErrors             uint64 `json:"media_errors"`
	AvailableSpare          uint64 `json:"available_spare"`
	AvailableSpareThreshold uint64 `json:"available_spare_threshold"`
}

// SelfTest is one self-test: its kind (Short offline, Extended), result
// and the power-on hour it ran at.
type SelfTest struct {
	Type   string `json:"type"`
	Status string `json:"status"`
	Passed bool   `json:"passed"`
	Hours  uint64 `json:"hours"`
}

// smartctlJSON is the part of `smartctl -j -a` that DiskWear keeps.
type smartctlJSON struct {
	Smartctl struct {
		Messages []struct {
			String   string `json:"string"`
			Severity string `json:"severity"`
		} `json:"messages"`
	} `json:"smartctl"`
	Device struct {
		Name     string `json:"name"`
		Protocol string `json:"protocol"`
	} `json:"device"`
	ModelName    string `json:"model_name"`
	ScsiModel    string `json:"scsi_model_name"`
	UserCapacity struct {
		Bytes uint64 `json:"bytes"`
	} `json:"user_capacity"`
	NVMeCapacity *uint64 `json:"nvme_total_capacity"`
	RotationRate *uint64 `json:"rotation_rate"`
	SmartStatus  *struct {
		Passed *bool `json:"passed"`
	} `json:"smart_status"`
	PowerOnTime *struct {
		Hours *uint64 `json:"hours"`
	} `json:"power_on_time"`
	ATAAttributes struct {
		Table []struct {
			ID         int    `json:"id"`
			Name       string `json:"name"`
			Value      int    `json:"value"`
			Worst      int    `json:"worst"`
			Thresh     int    `json:"thresh"`
			WhenFailed string `json:"when_failed"`
			Flags      struct {
				Prefailure bool `json:"prefailure"`
			} `json:"flags"`
			Raw struct {
				Value uint64 `json:"value"`
			} `json:"raw"`
		} `json:"table"`
	} `json:"ata_smart_attributes"`
	ATASelfTests struct {
		Standard struct {
			Table []struct {
				Type struct {
					String string `json:"string"`
				} `json:"type"`
				Status struct {
					Value  int    `json:"value"`
					String string `json:"string"`
					Passed *bool  `json:"passed"`
				} `json:"status"`
				Hours uint64 `json:"lifetime_hours"`
			} `json:"table"`
		} `json:"standard"`
	} `json:"ata_smart_self_test_log"`
	NVMeLog *struct {
		CriticalWarning         uint64  `json:"critical_warning"`
		AvailableSpare          uint64  `json:"available_spare"`
		AvailableSpareThreshold uint64  `json:"available_spare_threshold"`
		PercentageUsed          uint64  `json:"percentage_used"`
		MediaErrors             uint64  `json:"media_errors"`
		PowerOnHours            *uint64 `json:"power_on_hours"`
	} `json:"nvme_smart_health_information_log"`
	NVMeSelfTests struct {
		Table []struct {
			Code struct {
				String string `json:"string"`
			} `json:"self_test_code"`
			Result struct {
				Value  int    `json:"value"`
				String string `json:"string"`
			} `json:"self_test_result"`
			Hours uint64 `json:"power_on_hours"`
		} `json:"table"`
	} `json:"nvme_self_test_log"`
}

// ParseSmartctl is one disk's DiskWear from `smartctl -j -a` (Read is the
// caller's to set). A disk in standby (-n standby) comes back Asleep with
// nothing else read; one smartctl could not read has Error.
func ParseSmartctl(raw []byte) DiskWear {
	var s smartctlJSON
	if err := json.Unmarshal(raw, &s); err != nil {
		return DiskWear{Error: "smartctl's answer is not JSON: " + err.Error()}
	}
	w := DiskWear{Name: strings.TrimPrefix(s.Device.Name, "/dev/"), Protocol: s.Device.Protocol, Model: s.ModelName, Bytes: s.UserCapacity.Bytes}
	if w.Model == "" {
		w.Model = s.ScsiModel
	}
	if w.Bytes == 0 && s.NVMeCapacity != nil {
		w.Bytes = *s.NVMeCapacity
	}
	if s.RotationRate != nil {
		w.RPM = *s.RotationRate
	}
	var errs []string
	for _, m := range s.Smartctl.Messages {
		upper := strings.ToUpper(m.String)
		if strings.Contains(upper, "STANDBY") || strings.Contains(upper, "SLEEP") {
			w.Asleep = true
		} else if m.Severity == "error" {
			errs = append(errs, m.String)
		}
	}
	if w.Asleep {
		return w
	}
	if s.SmartStatus != nil {
		w.Passed = s.SmartStatus.Passed
	}
	if s.PowerOnTime != nil {
		w.PowerOnHours = s.PowerOnTime.Hours
	}
	for _, a := range s.ATAAttributes.Table {
		w.Attributes = append(w.Attributes, WearAttribute{ID: a.ID, Name: a.Name, Value: a.Value, Worst: a.Worst, Thresh: a.Thresh, Raw: a.Raw.Value, Prefail: a.Flags.Prefailure, WhenFailed: a.WhenFailed})
		raw := a.Raw.Value
		switch a.ID {
		case 5:
			w.Reallocated = &raw
		case 196:
			w.ReallocatedEvents = &raw
		case 197:
			w.Pending = &raw
		case 198:
			w.OfflineUncorrectable = &raw
		case 187:
			w.ReportedUncorrectable = &raw
		case 199:
			w.CRCErrors = &raw
		}
	}
	if t := s.ATASelfTests.Standard.Table; len(t) > 0 {
		e := t[0]
		passed := e.Status.Value == 0
		if e.Status.Passed != nil {
			passed = *e.Status.Passed
		}
		w.SelfTest = &SelfTest{Type: e.Type.String, Status: e.Status.String, Passed: passed, Hours: e.Hours}
	}
	if n := s.NVMeLog; n != nil {
		w.NVMe = &NVMeHealth{CriticalWarning: n.CriticalWarning, PercentageUsed: n.PercentageUsed, MediaErrors: n.MediaErrors, AvailableSpare: n.AvailableSpare, AvailableSpareThreshold: n.AvailableSpareThreshold}
		if w.PowerOnHours == nil {
			w.PowerOnHours = n.PowerOnHours
		}
	}
	if t := s.NVMeSelfTests.Table; len(t) > 0 {
		e := t[0]
		// NVMe's results 5 to 7: a fatal error or failed segments; the
		// others completed or were stopped.
		passed := e.Result.Value < 5 || e.Result.Value > 7
		w.SelfTest = &SelfTest{Type: e.Code.String, Status: e.Result.String, Passed: passed, Hours: e.Hours}
	}
	if w.Passed == nil && w.Attributes == nil && w.NVMe == nil && len(errs) > 0 {
		w.Error = strings.Join(errs, "; ")
	}
	return w
}
