//go:build windows

package main

import (
	"fmt"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// showToast shows one notification through Windows' own notification API
// (Windows.UI.Notifications), called from Go: no PowerShell, no script, no
// other program. It is shown under lmice's name (toastApp). It stays on screen until
// it is closed (the reminder scenario) and then in the notification list.
func showToast(title, body string) error {
	hr, _, _ := roInitialize.Call(1) // RO_INIT_MULTITHREADED
	switch uint32(hr) {
	case 0, 1: // S_OK, S_FALSE
		defer roUninitialize.Call()
	case 0x80010106: // RPC_E_CHANGED_MODE: initialized already
	default:
		return fmt.Errorf("RoInitialize: %s", hex32(uint32(hr)))
	}

	insp, err := activate("Windows.Data.Xml.Dom.XmlDocument")
	if err != nil {
		return err
	}
	defer insp.release()
	io, err := insp.query(&iidXmlDocumentIO)
	if err != nil {
		return fmt.Errorf("XmlDocument: %w", err)
	}
	defer io.release()
	xml, err := newHString(toastXML(title, body))
	if err != nil {
		return err
	}
	defer xml.free()
	if err := io.call(6, uintptr(xml)); err != nil { // IXmlDocumentIO.LoadXml
		return fmt.Errorf("LoadXml: %w", err)
	}
	doc, err := insp.query(&iidXmlDocument)
	if err != nil {
		return fmt.Errorf("XmlDocument: %w", err)
	}
	defer doc.release()

	factory, err := activationFactory("Windows.UI.Notifications.ToastNotification", &iidToastNotificationFactory)
	if err != nil {
		return err
	}
	defer factory.release()
	toast, err := factory.create(6, uintptr(unsafe.Pointer(doc))) // CreateToastNotification
	if err != nil {
		return fmt.Errorf("CreateToastNotification: %w", err)
	}
	defer toast.release()

	manager, err := activationFactory("Windows.UI.Notifications.ToastNotificationManager", &iidToastNotificationManagerStatics)
	if err != nil {
		return err
	}
	defer manager.release()
	app, err := newHString(toastApp())
	if err != nil {
		return err
	}
	defer app.free()
	notifier, err := manager.create(7, uintptr(app)) // CreateToastNotifierWithId
	if err != nil {
		return fmt.Errorf("CreateToastNotifier: %w", err)
	}
	defer notifier.release()
	if err := notifier.call(6, uintptr(unsafe.Pointer(toast))); err != nil { // IToastNotifier.Show
		return fmt.Errorf("Show: %w", err)
	}
	return nil
}

// toastApp is the app the notification is shown as: lmice's own name
// (lmicego/attentionnotify.go, toastAppID), registered for the user here
// as lmice attention notify does when it is not yet: the user's own key
// HKCU\Software\Classes\AppUserModelId\LinuxMice.lmice with DisplayName
// lmice, no administrator. Only when that cannot be written is it shown as
// Windows PowerShell's, which needs no registration.
func toastApp() string {
	const lmice = "LinuxMice.lmice"
	k, _, err := registry.CreateKey(registry.CURRENT_USER, `Software\Classes\AppUserModelId\`+lmice, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return `{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe`
	}
	defer k.Close()
	if _, _, err := k.GetStringValue("DisplayName"); err != nil {
		if k.SetStringValue("DisplayName", "lmice") != nil {
			return `{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe`
		}
	}
	return lmice
}

// toastXML is the notification: its title, its text and a Close button,
// which the reminder scenario needs to stay on screen.
func toastXML(title, body string) string {
	esc := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;")
	return `<toast scenario="reminder"><visual><binding template="ToastGeneric"><text>` + esc.Replace(title) +
		`</text><text>` + esc.Replace(body) + `</text></binding></visual>` +
		`<actions><action activationType="system" arguments="dismiss" content=""/></actions></toast>`
}

var (
	combase                = windows.NewLazySystemDLL("combase.dll")
	roInitialize           = combase.NewProc("RoInitialize")
	roUninitialize         = combase.NewProc("RoUninitialize")
	roActivateInstance     = combase.NewProc("RoActivateInstance")
	roGetActivationFactory = combase.NewProc("RoGetActivationFactory")
	windowsCreateString    = combase.NewProc("WindowsCreateString")
	windowsDeleteString    = combase.NewProc("WindowsDeleteString")

	iidXmlDocument                     = guid("{F7F3A506-1E87-42D6-BCFB-B8C809FA5494}")
	iidXmlDocumentIO                   = guid("{6CD0E74E-EE65-4489-9EBF-CA43E87BA637}")
	iidToastNotificationFactory        = guid("{04124B20-82C6-4229-B109-FD9ED4662B53}")
	iidToastNotificationManagerStatics = guid("{50AC103F-D235-4598-BBEF-98FE4D1A3AD4}")
)

func guid(s string) windows.GUID {
	g, err := windows.GUIDFromString(s)
	if err != nil {
		panic(err)
	}
	return g
}

// comObject is a Windows Runtime object as its interface pointer: the
// first word is its method table.
type comObject struct {
	vtbl *[16]uintptr
}

// call is method i of the object's interface, with the object first.
func (o *comObject) call(i int, args ...uintptr) error {
	hr, _, _ := syscall.SyscallN(o.vtbl[i], append([]uintptr{uintptr(unsafe.Pointer(o))}, args...)...)
	if int32(hr) < 0 {
		return fmt.Errorf("%s", hex32(uint32(hr)))
	}
	return nil
}

// create is method i of the object's interface whose last parameter is the
// object it makes. That out-parameter is on the heap: a pointer into the
// goroutine's stack could move before Windows writes it, as call is a Go
// function and no syscall.
func (o *comObject) create(i int, args ...uintptr) (*comObject, error) {
	out := new(*comObject)
	if err := o.call(i, append(args, uintptr(unsafe.Pointer(out)))...); err != nil {
		return nil, err
	}
	return *out, nil
}

// query is the object's interface iid (IUnknown.QueryInterface).
func (o *comObject) query(iid *windows.GUID) (*comObject, error) {
	return o.create(0, uintptr(unsafe.Pointer(iid)))
}

// release is IUnknown.Release.
func (o *comObject) release() {
	syscall.SyscallN(o.vtbl[2], uintptr(unsafe.Pointer(o)))
}

// activate makes an object of the runtime class named.
func activate(class string) (*comObject, error) {
	name, err := newHString(class)
	if err != nil {
		return nil, err
	}
	defer name.free()
	out := new(*comObject)
	if hr, _, _ := roActivateInstance.Call(uintptr(name), uintptr(unsafe.Pointer(out))); int32(hr) < 0 {
		return nil, fmt.Errorf("%s: %s", class, hex32(uint32(hr)))
	}
	return *out, nil
}

// activationFactory is the runtime class's factory as interface iid.
func activationFactory(class string, iid *windows.GUID) (*comObject, error) {
	name, err := newHString(class)
	if err != nil {
		return nil, err
	}
	defer name.free()
	out := new(*comObject)
	if hr, _, _ := roGetActivationFactory.Call(uintptr(name), uintptr(unsafe.Pointer(iid)), uintptr(unsafe.Pointer(out))); int32(hr) < 0 {
		return nil, fmt.Errorf("%s: %s", class, hex32(uint32(hr)))
	}
	return *out, nil
}

// hstring is a Windows Runtime string.
type hstring uintptr

func newHString(s string) (hstring, error) {
	u, err := windows.UTF16FromString(s)
	if err != nil {
		return 0, err
	}
	var h hstring
	if hr, _, _ := windowsCreateString.Call(uintptr(unsafe.Pointer(&u[0])), uintptr(len(u)-1), uintptr(unsafe.Pointer(&h))); int32(hr) < 0 {
		return 0, fmt.Errorf("WindowsCreateString: %s", hex32(uint32(hr)))
	}
	return h, nil
}

func (h hstring) free() { windowsDeleteString.Call(uintptr(h)) }
