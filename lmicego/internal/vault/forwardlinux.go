package vault

// Remote vault forwarding on Linux: on a device without vault.toml (and not
// keeping its data local), list, http, requests, code, sudo (without --stdin)
// and read-only agents ask the fleet's vault device (vault_device in the fleet
// file, else release_host). Ported from crates/lmice/src/features/vault.rs.

import (
	"fmt"
	"io"
	"strings"
	"time"

	"linuxmice/lmicego/internal/cli"
)

// RemoteDevice returns the fleet device that holds the vault when this device
// has no vault.toml and does not keep its data local; "" otherwise. Wired by
// main.
var RemoteDevice = func() string { return "" }

// ForwardOn runs `lmice ARGS` on the vault's device (checking that device does
// not keep its data local) and returns (ok, output, err). Wired by main.
var ForwardOn = func(device string, args []string, timeout time.Duration) (bool, string, error) {
	return false, "", fmt.Errorf("the vault is on %s, which is not reachable", device)
}

// shouldForward checks whether verb should be forwarded to the fleet's vault
// device on a machine without a local vault.
func shouldForward(verb string, plain []string, flags map[string]bool) bool {
	switch verb {
	case "", "list", "http", "requests", "code":
		return true
	case "sudo":
		return !flags["--stdin"]
	case "agents":
		return len(plain) == 0
	}
	return false
}

// forwardLinux forwards a vault command to the fleet's vault device.
func forwardLinux(device string, opts cli.Options, verb string, plain, command []string, values map[string]string, out io.Writer) error {
	args := []string{"vault"}
	if opts.JSON {
		args = append(args, "--format", "json")
	}
	if only := values["--vault"]; only != "" {
		args = append(args, "--vault", only)
	}
	switch verb {
	case "http":
		if len(plain) != 2 {
			return cli.UsageError("lmice vault http VAULT/NAME URL")
		}
		method, auth := values["--method"], values["--auth"]
		if method == "" {
			method = "GET"
		}
		if auth == "" {
			auth = "bearer"
		}
		args = append(args, "http", plain[0], plain[1], "--method", method, "--auth", auth)
		if d, ok := values["--data"]; ok {
			args = append(args, "--data", d)
		}
	case "code":
		if len(plain) != 1 {
			return cli.UsageError("lmice vault code VAULT/NAME")
		}
		args = append(args, "code", plain[0])
	case "sudo":
		if len(plain) != 1 || len(opts.Devices) != 1 {
			return cli.UsageError("lmice vault sudo VAULT/NAME -d DEVICE [--stdin] -- lmice ARGS")
		}
		if opts.Yes {
			args = append(args, "--yes")
		}
		args = append(args, "sudo", plain[0], "-d", opts.Devices[0], "--")
		args = append(args, command...)
	case "agents":
		args = append(args, "agents")
	case "requests":
		args = append(args, "requests")
	}
	ok, output, err := ForwardOn(device, args, 150*time.Second)
	if err != nil {
		return Bare{Err: err}
	}
	if _, err := io.WriteString(out, output); err != nil {
		return err
	}
	if !ok {
		return cli.RemoteExit{Code: 1}
	}
	return nil
}

// LmiceForwardCommand builds the shell snippet that runs `lmice ARGS` on a
// remote device, failing with 127 if lmice is not installed there.
func LmiceForwardCommand(args []string) string {
	quoted := make([]string, len(args))
	for i, arg := range args {
		quoted[i] = "'" + strings.ReplaceAll(arg, "'", `'\''`) + "'"
	}
	return findLmiceShell + "\n[ -n \"$lmice\" ] || { echo 'lmice is not installed there' >&2; exit 127; }\n\"$lmice\" " + strings.Join(quoted, " ")
}
