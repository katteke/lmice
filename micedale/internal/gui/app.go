package gui

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"time"
)

// The desktop app (micedale/app) shows this GUI in a native window. It
// opens the micedale that already runs on this machine when one answers on
// loopback, so the device has one GUI and one GUI proof (vault.go);
// otherwise it runs this server itself on a loopback port of its own.
// Either way the window is a direct loopback client, so the sign-in rules
// in server.go apply to it unchanged.

// LoopbackAddress is the loopback address that reaches a micedale set to
// listen on listen: the address itself when it is loopback, 127.0.0.1 on
// the same port when it listens on every address, and false for a
// listener on another address (a request to it would not come from
// loopback, so the window would not be the trusted local client).
func LoopbackAddress(listen string) (string, bool) {
	host, port, err := net.SplitHostPort(listen)
	if err != nil || port == "" || port == "0" {
		return "", false
	}
	switch host {
	case "", "0.0.0.0", "::":
		return net.JoinHostPort("127.0.0.1", port), true
	}
	if !isLoopbackHost(host) {
		return "", false
	}
	return listen, true
}

// RunningGUI is the base URL (http://127.0.0.1:7347) of a micedale that
// answers on this machine's loopback at listen, or "" when none does. It
// asks /healthz, which needs no sign-in, and takes only micedale's own
// answer ({"ok": true, "version": ...}).
func RunningGUI(ctx context.Context, listen string, client *http.Client) string {
	addr, ok := LoopbackAddress(listen)
	if !ok {
		return ""
	}
	if client == nil {
		client = &http.Client{Timeout: 2 * time.Second}
	}
	base := "http://" + addr
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/healthz", nil)
	if err != nil {
		return ""
	}
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	var health struct {
		OK      bool   `json:"ok"`
		Version string `json:"version"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(http.MaxBytesReader(nil, resp.Body, 4096)).Decode(&health) != nil || !health.OK || health.Version == "" {
		return ""
	}
	return base
}

// StartLocal runs this GUI on a free loopback port until ctx ends and
// returns its base URL; done receives Serve's result.
func StartLocal(ctx context.Context, cfg Config) (base string, done <-chan error, err error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	cfg.Listen = listener.Addr().String()
	result := make(chan error, 1)
	go func() { result <- NewServer(cfg).Serve(ctx, listener) }()
	return "http://" + cfg.Listen, result, nil
}
