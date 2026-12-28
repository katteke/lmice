package vault

// `lmice vault http` on Linux, as vault_use.rs's http: the request goes
// out through curl with the secret in curl's config on stdin (never an
// argument), only to one of the secret's own sites over https, and the
// answer comes back scrubbed of it.

import (
	"errors"
	"fmt"
	"io"
	"net/url"
	"os/exec"
	"strings"
	"sync"
	"unicode"

	"linuxmice/lmicego/internal/cli"
)

// curlQuoted is a double-quoted curl config string (vault_use.rs's quoted).
func curlQuoted(text string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`, "\r", `\r`).Replace(text) + `"`
}

// http is `lmice vault http VAULT/NAME URL [--method M] [--data D] [--auth
// A]`; auth is bearer (the default), basic (the user and the password),
// header:NAME or query:NAME. curl's own exit code is passed on.
func (u *use) http(spec, rawURL, method string, data *string, auth string, stdout, stderr io.Writer) error {
	v, name, which, err := linuxSpec(spec)
	if err != nil {
		return err
	}
	if which != "password" {
		return errors.New("web requests use the secret itself (VAULT/NAME, no :field)")
	}
	method = strings.ToUpper(method)
	switch method {
	case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD":
	default:
		return errors.New("the method is GET, POST, PUT, PATCH, DELETE or HEAD")
	}
	if !strings.HasPrefix(rawURL, "https://") || strings.ContainsFunc(rawURL, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) || r == '"' || r == '\\' }) {
		return errors.New("web requests go to https:// addresses only")
	}
	meta := ReadMeta(v, name)
	host := urlHost(rawURL)
	if host == "" {
		return fmt.Errorf("%s has no host", rawURL)
	}
	// Check whether this caller may use the secret before decrypting its sites,
	// so disallowed vaults or entries never leak their encrypted site list.
	mustAsk, err := linuxCheck(v, name, "http")
	if err != nil {
		return err
	}
	// The sites inside the encryption, not the plain part's.
	sites, err := sitesOf(v, name)
	if err != nil {
		return err
	}
	if len(sites) == 0 {
		return fmt.Errorf("%s/%s has no sites, so it is never sent anywhere; the owner adds its sites on the GUI's Vault page", v, name)
	}
	if !siteMatches(host, sites) {
		return fmt.Errorf("%s/%s belongs to %s, not %s; nothing was sent", v, name, strings.Join(sites, ", "), host)
	}
	if parsed, perr := url.Parse(rawURL); perr != nil || parsed.User != nil {
		return errors.New("web requests do not allow a user part in the address")
	}
	secret := v + "/" + name
	_, path, _ := strings.Cut(rawURL, host)
	if err := u.approve(secret, fmt.Sprintf("%s %s%s", method, host, firstChars(path, 80)), u.opts.Yes, true, mustAsk); err != nil {
		return err
	}
	value, err := linuxValue(v, name, "password")
	if err != nil {
		return err
	}
	var config strings.Builder
	target := rawURL
	switch header, isHeader := strings.CutPrefix(auth, "header:"); {
	case auth == "bearer":
		config.WriteString("header = " + curlQuoted("Authorization: Bearer "+value) + "\n")
	case auth == "basic":
		if meta.User == "" {
			return fmt.Errorf("%s has no user name for basic sign-in", secret)
		}
		config.WriteString("user = " + curlQuoted(meta.User+":"+value) + "\n")
	case isHeader && header != "" && !strings.ContainsFunc(header, func(r rune) bool { return !isASCIIAlnum(r) && r != '-' }):
		config.WriteString("header = " + curlQuoted(header+": "+value) + "\n")
	default:
		parameter, isQuery := strings.CutPrefix(auth, "query:")
		if !isQuery || parameter == "" || strings.ContainsFunc(parameter, func(r rune) bool { return !isASCIIAlnum(r) && r != '_' && r != '-' }) {
			return errors.New("auth is bearer, basic, header:NAME or query:NAME")
		}
		joiner := "?"
		if strings.Contains(target, "?") {
			joiner = "&"
		}
		target += joiner + parameter + "=" + vaultURLEncode(value)
	}
	config.WriteString("url = " + curlQuoted(target) + "\n")
	args := []string{"-sS", "--globoff", "--proto", "=https", "--noproxy", "*", "--max-redirs", "0", "--max-time", "60", "-X", method, "-w", "\n[http %{http_code}]\n", "-K", "-"}
	if data != nil {
		if trimmed := strings.TrimLeftFunc(*data, unicode.IsSpace); strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
			args = append(args, "-H", "Content-Type: application/json")
		}
		config.WriteString("data-raw = " + curlQuoted(*data) + "\n")
	}
	cmd := exec.Command("curl", args...)
	cfg := []byte(config.String())
	defer Wipe(cfg)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	outPipe, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	errPipe, err := cmd.StderrPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("the `curl` command is missing: %s", rustIOError(err))
	}
	_, written := stdin.Write(cfg)
	stdin.Close()
	var forms [][2]string
	for _, f := range vaultVariants(value, meta.User) {
		forms = append(forms, [2]string{f, "[vault:" + secret + "]"})
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); rustScrub(outPipe, stdout, forms) }()
	go func() { defer wg.Done(); rustScrub(errPipe, stderr, forms) }()
	wg.Wait()
	waited := cmd.Wait()
	if written != nil {
		return written
	}
	code := 0
	if waited != nil {
		var exit *exec.ExitError
		if !errors.As(waited, &exit) {
			return waited
		}
		if code = exit.ExitCode(); code < 0 {
			code = 1
		}
	}
	if code != 0 {
		return cli.CommandExit{Code: min(max(code, 1), 255), Msg: "the web request failed"}
	}
	return nil
}

func isASCIIAlnum(r rune) bool {
	return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9'
}
