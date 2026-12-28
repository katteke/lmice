//go:build windows

package main

// lmice processes' readers on Windows. None opens a process but the
// account's (readProcessAccount, which may fail and says so): a standard
// account may not open one of SYSTEM, even for "limited query". The process
// list (NtQuerySystemInformation) gives CPU time, memory, parent and
// session; SystemProcessIdInformation gives any process's image path; the
// file itself gives its version resource and its Authenticode signature,
// embedded or in a catalog of Windows'.

import (
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

var (
	versionDLL                               = syscall.NewLazyDLL("version.dll")
	wintrustDLL                              = syscall.NewLazyDLL("wintrust.dll")
	crypt32DLL                               = syscall.NewLazyDLL("crypt32.dll")
	procGetFileVersionInfoSizeW              = versionDLL.NewProc("GetFileVersionInfoSizeW")
	procGetFileVersionInfoW                  = versionDLL.NewProc("GetFileVersionInfoW")
	procVerQueryValueW                       = versionDLL.NewProc("VerQueryValueW")
	procWinVerifyTrust                       = wintrustDLL.NewProc("WinVerifyTrust")
	procWTHelperProvDataFromStateData        = wintrustDLL.NewProc("WTHelperProvDataFromStateData")
	procWTHelperGetProvSignerFromChain       = wintrustDLL.NewProc("WTHelperGetProvSignerFromChain")
	procCryptCATAdminAcquireContext2         = wintrustDLL.NewProc("CryptCATAdminAcquireContext2")
	procCryptCATAdminReleaseContext          = wintrustDLL.NewProc("CryptCATAdminReleaseContext")
	procCryptCATAdminCalcHashFromFileHandle2 = wintrustDLL.NewProc("CryptCATAdminCalcHashFromFileHandle2")
	procCryptCATAdminEnumCatalogFromHash     = wintrustDLL.NewProc("CryptCATAdminEnumCatalogFromHash")
	procCryptCATCatalogInfoFromContext       = wintrustDLL.NewProc("CryptCATCatalogInfoFromContext")
	procCryptCATAdminReleaseCatalogContext   = wintrustDLL.NewProc("CryptCATAdminReleaseCatalogContext")
	procCertGetNameStringW                   = crypt32DLL.NewProc("CertGetNameStringW")
	procQueryDosDeviceW                      = kernel32.NewProc("QueryDosDeviceW")
)

// readProcessSample is every process's share of the PC over wait.
func readProcessSample(wait time.Duration) ([]procRow, int, error) {
	start := time.Now()
	before := processTimes()
	time.Sleep(wait)
	wall := time.Since(start)
	cores := 1
	if n, ok := call(procGetActiveProcCount, 0xFFFF); ok && n > 0 { // ALL_PROCESSOR_GROUPS
		cores = int(uint32(n))
	}
	var rows []procRow
	for pid, p := range processTimes() {
		used := p.cpu
		if b, ok := before[pid]; ok && b.created == p.created {
			used -= b.cpu
		}
		rows = append(rows, procRow{PID: pid, Parent: p.parent, Session: p.session, Name: p.name, Busy: 100 * float64(used) / float64(wall/100) / float64(cores), PrivateBytes: p.private})
	}
	return rows, cores, nil
}

// readProcessImage is a process's program file, as a drive path; "" for
// one without a file (the kernel's own) or one that ended.
func readProcessImage(pid uint32) string {
	buf := make([]uint16, 32768)
	info := struct {
		pid  uintptr
		name struct {
			length, max uint16
			_           uint32
			buf         *uint16
		}
	}{pid: uintptr(pid)}
	info.name.max = uint16(len(buf)*2 - 2)
	info.name.buf = &buf[0]
	r, ok := call(procNtQuerySystemInfo, 88, uintptr(unsafe.Pointer(&info)), unsafe.Sizeof(info), 0) // SystemProcessIdInformation
	if !ok || r != 0 {
		return ""
	}
	path := driveLetterPath(syscall.UTF16ToString(buf[:info.name.length/2]))
	if len(path) < 3 || path[1:3] != `:\` {
		return "" // the kernel's own: Registry, MemCompression
	}
	return path
}

var dosDevices = sync.OnceValue(func() map[string]string {
	out := map[string]string{}
	buf := make([]uint16, 1024)
	for c := 'A'; c <= 'Z'; c++ {
		drive := string(c) + ":"
		name, _ := syscall.UTF16PtrFromString(drive)
		if n, _ := call(procQueryDosDeviceW, uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf))); n > 0 {
			out[strings.ToLower(syscall.UTF16ToString(buf))] = drive
		}
	}
	return out
})

// driveLetterPath turns \Device\HarddiskVolume3\Windows\x.exe into
// C:\Windows\x.exe.
func driveLetterPath(nt string) string {
	parts := strings.SplitN(nt, `\`, 4)
	if len(parts) == 4 && parts[0] == "" && strings.EqualFold(parts[1], "Device") {
		if drive, ok := dosDevices()[strings.ToLower(`\Device\`+parts[2])]; ok {
			return drive + `\` + parts[3]
		}
	}
	return nt
}

// readProcessFile is what the file says of itself: its version resource
// and its signature.
func readProcessFile(path string) ProcessFile {
	f := fileVersionFacts(path)
	f.Signer, f.Signature = fileSignature(path)
	return f
}

func fileVersionFacts(path string) ProcessFile {
	var f ProcessFile
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return f
	}
	size, ok := call(procGetFileVersionInfoSizeW, uintptr(unsafe.Pointer(p)), 0)
	if !ok || size == 0 {
		return f
	}
	data := make([]byte, size)
	if r, _ := call(procGetFileVersionInfoW, uintptr(unsafe.Pointer(p)), 0, size, uintptr(unsafe.Pointer(&data[0]))); r == 0 {
		return f
	}
	query := func(sub string) (uintptr, uint32) {
		q, _ := syscall.UTF16PtrFromString(sub)
		var v uintptr
		var n uint32
		if r, _ := call(procVerQueryValueW, uintptr(unsafe.Pointer(&data[0])), uintptr(unsafe.Pointer(q)), uintptr(unsafe.Pointer(&v)), uintptr(unsafe.Pointer(&n))); r == 0 || n == 0 {
			return 0, 0
		}
		return v, n
	}
	langs := []string{"040904b0", "040904e4", "000004b0"}
	if v, n := query(`\VarFileInfo\Translation`); n >= 4 {
		t := *(*uint32)(*(*unsafe.Pointer)(unsafe.Pointer(&v)))
		langs = append([]string{strings.ToLower(hex4(t&0xffff) + hex4(t>>16))}, langs...)
	}
	text := func(key string) string {
		for _, lang := range langs {
			if v, n := query(`\StringFileInfo\` + lang + `\` + key); n > 0 {
				s := unsafe.Slice((*uint16)(*(*unsafe.Pointer)(unsafe.Pointer(&v))), n)
				return strings.TrimSpace(syscall.UTF16ToString(s))
			}
		}
		return ""
	}
	f.Description, f.Company, f.Version = text("FileDescription"), text("CompanyName"), text("FileVersion")
	return f
}

func hex4(v uint32) string {
	const digits = "0123456789abcdef"
	return string([]byte{digits[v>>12&15], digits[v>>8&15], digits[v>>4&15], digits[v&15]})
}

type wintrustData struct {
	size               uint32
	policyCallbackData uintptr
	sipClientData      uintptr
	uiChoice           uint32
	revocationChecks   uint32
	unionChoice        uint32
	union              uintptr
	stateAction        uint32
	stateData          uintptr
	urlReference       *uint16
	provFlags          uint32
	uiContext          uint32
	signatureSettings  uintptr
}

type wintrustFileInfo struct {
	size         uint32
	path         *uint16
	file         uintptr
	knownSubject uintptr
}

type wintrustCatalogInfo struct {
	size           uint32
	catalogVersion uint32
	catalogPath    *uint16
	memberTag      *uint16
	memberPath     *uint16
	memberFile     uintptr
	hash           *byte
	hashSize       uint32
	catalogContext uintptr
	catAdmin       uintptr
}

// WINTRUST_ACTION_GENERIC_VERIFY_V2
var verifyV2 = syscall.GUID{Data1: 0xaac56b, Data2: 0xcd44, Data3: 0x11d0, Data4: [8]byte{0x8c, 0xc2, 0x00, 0xc0, 0x4f, 0xc2, 0x95, 0xee}}

const (
	trustNoSignature   = 0x800B0100 // TRUST_E_NOSIGNATURE
	trustSubjectForm   = 0x800B0003 // TRUST_E_SUBJECT_FORM_UNKNOWN
	trustProviderUnk   = 0x800B0001 // TRUST_E_PROVIDER_UNKNOWN
	wtdCacheOnlyURL    = 0x1000     // WTD_CACHE_ONLY_URL_RETRIEVAL: never the network
	wtdStateVerify     = 1
	wtdStateClose      = 2
	wtdChoiceFile      = 1
	wtdChoiceCatalog   = 2
	wtdUINone          = 2
	certNameSimpleDisp = 4
)

// verifyTrust runs WinVerifyTrust and, when it holds, names the signer.
func verifyTrust(choice uint32, union unsafe.Pointer) (signer string, status uint32) {
	d := wintrustData{size: uint32(unsafe.Sizeof(wintrustData{})), uiChoice: wtdUINone, unionChoice: choice, union: uintptr(union), stateAction: wtdStateVerify, provFlags: wtdCacheOnlyURL}
	r, ok := call(procWinVerifyTrust, ^uintptr(0), uintptr(unsafe.Pointer(&verifyV2)), uintptr(unsafe.Pointer(&d)))
	if !ok {
		return "", trustProviderUnk
	}
	status = uint32(r)
	if status == 0 {
		signer = trustSigner(d.stateData)
	}
	d.stateAction = wtdStateClose
	call(procWinVerifyTrust, ^uintptr(0), uintptr(unsafe.Pointer(&verifyV2)), uintptr(unsafe.Pointer(&d)))
	return signer, status
}

// trustSigner is the name on the signer's certificate: CRYPT_PROVIDER_SGNR's
// pasCertChain (offset 16: cbStruct, a FILETIME, csCertChain) and that
// chain's first pCert (offset 8).
func trustSigner(state uintptr) string {
	prov, _ := call(procWTHelperProvDataFromStateData, state)
	if prov == 0 {
		return ""
	}
	sgnr, _ := call(procWTHelperGetProvSignerFromChain, prov, 0, 0, 0)
	if sgnr == 0 {
		return ""
	}
	chain := *(*uintptr)(unsafe.Add(*(*unsafe.Pointer)(unsafe.Pointer(&sgnr)), 16))
	if chain == 0 {
		return ""
	}
	cert := *(*uintptr)(unsafe.Add(*(*unsafe.Pointer)(unsafe.Pointer(&chain)), 8))
	if cert == 0 {
		return ""
	}
	buf := make([]uint16, 256)
	if n, _ := call(procCertGetNameStringW, cert, certNameSimpleDisp, 0, 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf))); n <= 1 {
		return ""
	}
	return syscall.UTF16ToString(buf)
}

// fileSignature: who signed the file and how ("embedded", "catalog"), or
// "not signed", or "not valid (0x...)". Revocation is not looked up: it
// never reaches the network.
func fileSignature(path string) (string, string) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return "", "not read"
	}
	// A file Windows closes to this account (Defender's own, say) is
	// not one whose signature failed: say so rather than "not valid".
	h, err := syscall.CreateFile(p, syscall.GENERIC_READ, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE, nil, syscall.OPEN_EXISTING, 0, 0)
	if err == syscall.ERROR_ACCESS_DENIED {
		return "", "not read: Windows closes the file to this account"
	}
	if err != nil {
		return "", "not read: " + strings.TrimSuffix(err.Error(), ".")
	}
	syscall.CloseHandle(h)
	info := wintrustFileInfo{size: uint32(unsafe.Sizeof(wintrustFileInfo{})), path: p}
	signer, status := verifyTrust(wtdChoiceFile, unsafe.Pointer(&info))
	switch status {
	case 0:
		// WinVerifyTrust looks in Windows' catalogs by itself when the
		// file carries no signature of its own.
		if peSigned(path) {
			return signer, "embedded"
		}
		return signer, "catalog"
	case trustNoSignature, trustSubjectForm, trustProviderUnk:
	default:
		return "", trustFailure(status)
	}
	return catalogSignature(path, p)
}

func catalogSignature(path string, p *uint16) (string, string) {
	h, err := syscall.CreateFile(p, syscall.GENERIC_READ, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE, nil, syscall.OPEN_EXISTING, 0, 0)
	if err != nil {
		return "", "not read"
	}
	defer syscall.CloseHandle(h)
	sha256, _ := syscall.UTF16PtrFromString("SHA256")
	var admin uintptr
	if r, _ := call(procCryptCATAdminAcquireContext2, uintptr(unsafe.Pointer(&admin)), 0, uintptr(unsafe.Pointer(sha256)), 0, 0); r == 0 {
		return "", "not signed"
	}
	defer call(procCryptCATAdminReleaseContext, admin, 0)
	hash := make([]byte, 64)
	size := uint32(len(hash))
	if r, _ := call(procCryptCATAdminCalcHashFromFileHandle2, admin, uintptr(h), uintptr(unsafe.Pointer(&size)), uintptr(unsafe.Pointer(&hash[0])), 0); r == 0 {
		return "", "not signed"
	}
	catInfo, _ := call(procCryptCATAdminEnumCatalogFromHash, admin, uintptr(unsafe.Pointer(&hash[0])), uintptr(size), 0, 0)
	if catInfo == 0 {
		return "", "not signed"
	}
	defer call(procCryptCATAdminReleaseCatalogContext, admin, catInfo, 0)
	var ci struct {
		size uint32
		file [260]uint16
	}
	ci.size = uint32(unsafe.Sizeof(ci))
	if r, _ := call(procCryptCATCatalogInfoFromContext, catInfo, uintptr(unsafe.Pointer(&ci)), 0); r == 0 {
		return "", "not signed"
	}
	tag := ""
	for _, b := range hash[:size] {
		tag += strings.ToUpper(hex4(uint32(b))[2:])
	}
	memberTag, _ := syscall.UTF16PtrFromString(tag)
	member, _ := syscall.UTF16PtrFromString(path)
	info := wintrustCatalogInfo{size: uint32(unsafe.Sizeof(wintrustCatalogInfo{})), catalogPath: &ci.file[0], memberTag: memberTag, memberPath: member, memberFile: uintptr(h), hash: &hash[0], hashSize: size, catAdmin: admin}
	signer, status := verifyTrust(wtdChoiceCatalog, unsafe.Pointer(&info))
	if status != 0 {
		return "", trustFailure(status)
	}
	return signer, "catalog"
}

// trustFailure says why WinVerifyTrust refused: a signature that does not
// hold is "not valid", anything else "not checked".
func trustFailure(status uint32) string {
	why := map[uint32]string{
		0x80096010: "the file was changed after it was signed",
		0x80096004: "the signing certificate's own signature fails",
		0x800B0109: "signed by a root this PC does not trust",
		0x800B010C: "its certificate was revoked",
		0x800B0111: "its signer is distrusted on this PC",
		0x800B0101: "its certificate expired and the signature has no timestamp",
		0x80096019: "its certificate is not one for signing code",
	}
	if w, ok := why[status]; ok {
		return "not valid: " + w + " (0x" + hex8(status) + ")"
	}
	return "not checked (0x" + hex8(status) + ")"
}

func hex8(v uint32) string { return strings.ToUpper(hex4(v>>16) + hex4(v&0xffff)) }

// readProcessAccount is the account a process runs as (DOMAIN\NAME), the
// one reader that opens the process (for a limited query of its token):
// "" when this account may not, as for another account's process.
func readProcessAccount(pid uint32) string {
	const processQueryLimited = 0x1000 // PROCESS_QUERY_LIMITED_INFORMATION
	h, err := syscall.OpenProcess(processQueryLimited, false, pid)
	if err != nil {
		return ""
	}
	defer syscall.CloseHandle(h)
	var token syscall.Token
	if syscall.OpenProcessToken(h, syscall.TOKEN_QUERY, &token) != nil {
		return ""
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil {
		return ""
	}
	account, domain, _, err := user.User.Sid.LookupAccount("")
	if err != nil {
		return ""
	}
	if domain == "" {
		return account
	}
	return domain + `\` + account
}

// readProcessServices is the services running in each process.
func readProcessServices() map[uint32][]string {
	out := map[uint32][]string{}
	list, err := winServicesReader()
	if err != nil {
		return out
	}
	for _, s := range list {
		if s.Running && s.PID != 0 {
			out[s.PID] = append(out[s.PID], s.Name)
		}
	}
	return out
}
