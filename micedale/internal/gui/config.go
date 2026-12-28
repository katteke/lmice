package gui

import (
	"crypto/rand"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// The GUI page is cut into parts, one per page or shared piece, in
// fleet/; fleetHTML is their join (joinFleetParts), the page as sent.
//
//go:embed fleet
var fleetParts embed.FS

var fleetHTML = joinFleetParts(fleetParts)

//go:embed signin.html
var signinHTML string

// Version is set at build time (-ldflags "-X .../gui.Version=...").
var Version = "dev"

// Config comes from the environment, so a systemd unit, its env file or a
// shell sets it:
//
//	MICEDALE_LISTEN    where to listen (default 127.0.0.1:7347)
//	MICEDALE_ENV_FILE  the env file holding MICEDALE_TOKEN (default
//	                   ~/.config/linuxmice/micedale.env); re-read when it
//	                   changes, so `lmice vault` can rotate the token
//	MICEDALE_DATA_DIR  sessions (hashes only) (default
//	                   ~/.local/share/linuxmice/micedale)
//	MICEDALE_SCOPE     private (default), tailnet or loopback
//	MICEDALE_ACTIONS   1 lets the GUI run changes, not only show them
//	MICEDALE_LMICE     the lmice binary (default: PATH, ~/.local/bin)
//	MICEDALE_INSTALL_DIR the install site served at /install/ (default
//	                   ~/.local/share/linuxmice/install; lmice tools installer)
//	MICEDALE_PUBLIC_URL, MICEDALE_OIDC_*  addresses and the optional password
//	                   sign-in through LinuxMice identity; a name the GUI is
//	                   reached at directly (not an address, localhost, this
//	                   machine's name, *.ts.net or through the proxy) goes in
//	                   MICEDALE_PUBLIC_URL, or it is refused (DNS rebinding)
//	MICEDALE_OIDC_PASSWORD_PERSON 1 makes a password sign-in without the
//	                   authenticator app open the vault too (ADR 0107's
//	                   addendum of 2026-12-01); off by default
type Config struct {
	Listen   string
	EnvFile  string
	DataDir  string
	DeviceID string
	Scope    string
	Token    string
	OIDC     *OIDCConfig
}

const tokenKey = "MICEDALE_TOKEN"

func homeDir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return "."
	}
	return home
}

// DefaultEnvFile is where the token lives unless MICEDALE_ENV_FILE says
// otherwise.
func DefaultEnvFile() string {
	if path := strings.TrimSpace(os.Getenv("MICEDALE_ENV_FILE")); path != "" {
		return path
	}
	return filepath.Join(homeDir(), ".config", "linuxmice", "micedale.env")
}

// LoadConfig reads the environment and makes sure a token exists.
func LoadConfig() (Config, error) {
	// The env file's settings count unless the environment already has
	// them; the file is read first so MICEDALE_LISTEN and friends in it
	// apply.
	if err := loadEnvFile(DefaultEnvFile()); err != nil {
		return Config{}, err
	}
	cfg := Config{
		Listen:  firstNonEmpty(os.Getenv("MICEDALE_LISTEN"), "127.0.0.1:7347"),
		EnvFile: DefaultEnvFile(),
		DataDir: firstNonEmpty(os.Getenv("MICEDALE_DATA_DIR"), filepath.Join(homeDir(), ".local", "share", "linuxmice", "micedale")),
		Scope:   scope(os.Getenv("MICEDALE_SCOPE")),
	}
	cfg.DeviceID, _ = os.Hostname()
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return Config{}, err
	}
	token, err := EnsureToken(cfg.EnvFile)
	if err != nil {
		return Config{}, err
	}
	cfg.Token = token
	oidc, err := loadOIDCConfig()
	if err != nil {
		return Config{}, err
	}
	cfg.OIDC = oidc
	// Secrets stay in this process: the lmice commands it starts do not
	// inherit them.
	for _, key := range []string{tokenKey, "MICEDALE_OIDC_CLIENT_SECRET"} {
		_ = os.Unsetenv(key)
	}
	return cfg, nil
}

// loadEnvFile sets each KEY=value of the file that the environment does
// not set yet, except the token (tokenSource reads that from the file).
func loadEnvFile(path string) error {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimPrefix(strings.TrimSpace(line), "export ")
		key, value, ok := strings.Cut(line, "=")
		key = strings.TrimSpace(key)
		if !ok || key == "" || strings.HasPrefix(key, "#") || key == tokenKey {
			continue
		}
		if _, set := os.LookupEnv(key); !set {
			_ = os.Setenv(key, strings.Trim(strings.TrimSpace(value), `"'`))
		}
	}
	return nil
}

func scope(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "loopback", "local":
		return "loopback"
	case "tailnet", "tailscale":
		return "tailnet"
	default:
		return "private"
	}
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			return value
		}
	}
	return ""
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return ""
	}
	return hex.EncodeToString(b)
}

// EnsureToken returns the token in the env file, writing a new random one
// (32 bytes, hex) when there is none yet. MICEDALE_TOKEN in the environment
// wins, for a unit that sets it some other way (the file then is not
// re-read: tokenSource only follows the file when it holds a token).
func EnsureToken(envFile string) (string, error) {
	if token := strings.TrimSpace(os.Getenv(tokenKey)); token != "" {
		return token, nil
	}
	if token := readEnvValue(envFile, tokenKey); token != "" {
		return token, nil
	}
	token := randomHex(32)
	if token == "" {
		return "", errors.New("no randomness for a token")
	}
	return token, SetToken(envFile, token)
}

// SetToken writes the token into the env file (0600), keeping its other
// lines. The old token is not kept: a copy of a replaced secret would undo
// the replacement.
func SetToken(envFile, token string) error {
	token = strings.TrimSpace(token)
	if len(token) < 32 || strings.ContainsAny(token, " \t\r\n\"'=") {
		return errors.New("a token is at least 32 characters, without spaces, quotes or =")
	}
	var kept []string
	if data, err := os.ReadFile(envFile); err == nil {
		for _, line := range strings.Split(strings.TrimRight(string(data), "\n"), "\n") {
			trimmed := strings.TrimPrefix(strings.TrimSpace(line), "export ")
			if strings.HasPrefix(trimmed, tokenKey+"=") {
				continue
			}
			kept = append(kept, line)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if len(kept) == 0 {
		kept = append(kept, fmt.Sprintf("# micedale (the LinuxMice GUI), written %s. Secret: never commit or share this file.", time.Now().Format("2006-01-02")))
	}
	kept = append(kept, tokenKey+"="+token)
	if err := os.MkdirAll(filepath.Dir(envFile), 0o700); err != nil {
		return err
	}
	tmp := envFile + ".tmp"
	if err := os.WriteFile(tmp, []byte(strings.Join(kept, "\n")+"\n"), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, envFile)
}

// NewToken is a fresh random token.
func NewToken() (string, error) {
	token := randomHex(32)
	if token == "" {
		return "", errors.New("no randomness for a token")
	}
	return token, nil
}
