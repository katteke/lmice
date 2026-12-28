package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/vault"
)

const agentsChatHelp = `lmice agents chat

Open the configured local browser chat for 30 minutes. Sending a message shares the conversation with the configured provider. Ctrl+C stops the session. It is yours to start, at a terminal: it asks first (-y answers), and an agent or a script is refused.
One-time setup with a trusted Node client that supports --session:
  lmice agents chat setup /absolute/path/to/server.js --model MODEL --key VAULT/NAME -y

lmice agents chat --model MODEL --key VAULT/NAME -y

Send one text-only OpenAI-compatible chat request from stdin to the named model through the vault and privacy-enforcing relay. The request has model, messages (role and content strings), optional temperature, and stream: false. The answer is JSON on stdout. -n shows the plan without reading stdin or sending a request.
`

func agentsChatAsked(name string, rest []string) bool {
	return name == "agents" && len(rest) > 0 && rest[0] == "chat"
}

const chatLimit = 1 << 20

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}
type chatRequest struct {
	Model       string        `json:"model"`
	Messages    []chatMessage `json:"messages"`
	Temperature *float64      `json:"temperature,omitempty"`
	Stream      *bool         `json:"stream"`
}
type chatAnswer struct {
	Choices []struct {
		Message struct {
			Content *string `json:"content"`
		} `json:"message"`
	} `json:"choices"`
	Usage struct {
		Prompt     *int `json:"prompt_tokens"`
		Completion *int `json:"completion_tokens"`
		Total      *int `json:"total_tokens"`
	} `json:"usage"`
}

func parseChatArgs(rest []string) (boxArgs, error) {
	a := boxArgs{Provider: "openrouter"}
	keySeen := false
	for i := 0; i < len(rest); i++ {
		flag := rest[i]
		if (flag != "--model" && flag != "--key") || i+1 >= len(rest) {
			return a, cli.UsageError("use --model MODEL --key VAULT/NAME -n|-y")
		}
		i++
		value := rest[i]
		if flag == "--model" {
			if len(a.Models) != 0 {
				return a, cli.UsageError("choose exactly one model")
			}
			a.Models = []string{value}
		} else {
			if keySeen {
				return a, cli.UsageError("choose exactly one key")
			}
			keySeen = true
			a.Key = value
		}
	}
	if len(a.Models) != 1 || !boxModel.MatchString(a.Models[0]) || !boxSpecificModel(a.Models[0]) {
		return a, cli.UsageError("choose one specific model without server-side search")
	}
	v, n, ok := strings.Cut(a.Key, "/")
	if !ok || !vault.Plain(v) || !vault.Plain(n) {
		return a, cli.UsageError("--key needs VAULT/NAME")
	}
	return a, nil
}

// chatJSON rejects duplicate keys, including inside nested objects, and extra values.
func chatJSON(raw []byte, dst any, strict bool) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var walk func() error
	walk = func() error {
		tok, err := d.Token()
		if err != nil {
			return err
		}
		delim, ok := tok.(json.Delim)
		if !ok {
			return nil
		}
		switch delim {
		case '{':
			seen := map[string]bool{}
			for d.More() {
				k, err := d.Token()
				if err != nil {
					return err
				}
				s, ok := k.(string)
				if !ok || seen[s] {
					return errors.New("duplicate key")
				}
				// Struct decoding matches field names case-insensitively.
				// Only the exact request keys belong on the wire.
				if strict {
					switch s {
					case "model", "messages", "temperature", "stream", "role", "content":
					default:
						return errors.New("unknown chat field")
					}
				}
				seen[s] = true
				if err := walk(); err != nil {
					return err
				}
			}
			_, err = d.Token()
			return err
		case '[':
			for d.More() {
				if err := walk(); err != nil {
					return err
				}
			}
			_, err = d.Token()
			return err
		default:
			return errors.New("invalid JSON")
		}
	}
	if err := walk(); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("extra JSON")
	}
	d = json.NewDecoder(bytes.NewReader(raw))
	if strict {
		d.DisallowUnknownFields()
	}
	return d.Decode(dst)
}

// chatCapture bounds the relay's answer without retaining provider errors.
type chatCapture struct {
	header   http.Header
	status   int
	body     bytes.Buffer
	overflow bool
}

func (w *chatCapture) Header() http.Header { return w.header }
func (w *chatCapture) WriteHeader(n int)   { w.status = n }
func (w *chatCapture) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = 200
	}
	if w.body.Len()+len(p) > chatLimit {
		w.overflow = true
		return 0, errors.New("answer too large")
	}
	return w.body.Write(p)
}

func runAgentsChat(opts cli.Options, in io.Reader, out io.Writer) error {
	if cli.WantsHelp(opts.Rest[1:], true) {
		_, err := io.WriteString(out, agentsChatHelp)
		return err
	}
	if len(opts.Devices) > 0 || opts.Fleet {
		return cli.UsageError("agents chat runs on this machine")
	}
	if moveGuard(Command{Name: "agents chat", Data: dataMoves}) != nil {
		return errors.New("this device keeps its data local; agents chat sends data to a provider")
	}
	if len(opts.Rest) == 1 || opts.Rest[1] == "setup" {
		return chatWeb(opts, out)
	}
	a, err := parseChatArgs(opts.Rest[1:])
	if err != nil {
		return err
	}
	if !opts.Yes && !opts.DryRun {
		return cli.UsageError("agents chat requires -y to send, or -n to plan")
	}
	if err := cli.Approve(opts, fmt.Sprintf("Send one chat request to %s using %s?", a.Models[0], a.Key)); err != nil {
		return err
	}
	raw, err := io.ReadAll(io.LimitReader(in, chatLimit+1))
	if err != nil || len(raw) > chatLimit {
		return errors.New("chat request could not be read or is too large")
	}
	var request chatRequest
	if chatJSON(raw, &request, true) != nil || request.Model != a.Models[0] || request.Stream == nil || *request.Stream || len(request.Messages) == 0 {
		return errors.New("invalid chat request")
	}
	for _, m := range request.Messages {
		if (m.Role != "system" && m.Role != "user" && m.Role != "assistant") || strings.TrimSpace(m.Content) == "" {
			return errors.New("invalid chat message")
		}
	}
	if request.Temperature != nil && (*request.Temperature < 0 || *request.Temperature > 2) {
		return errors.New("invalid chat temperature")
	}
	raw, err = json.Marshal(request)
	if err != nil {
		return errors.New("chat request could not be prepared")
	}
	relay, err := newBoxRelay(opts, a)
	if err != nil {
		return errors.New("chat relay could not be prepared")
	}
	relay.command = "agents chat"
	// The relay's rules for the request first, so the owner is never asked
	// for a request the relay then refuses.
	if _, _, _, why := relay.checkBody(raw); why != "" {
		return errors.New("invalid chat request: " + why)
	}
	// The key's gates once, the owner's yes for a secret that asks first
	// among them, before the request goes out (agents box does the same).
	if err := relay.check(); err != nil {
		return err
	}
	w := &chatCapture{header: make(http.Header)}
	req, err := http.NewRequest(http.MethodPost, "http://relay/v1/chat/completions", bytes.NewReader(raw))
	if err != nil {
		return errors.New("chat request could not be prepared")
	}
	relay.ServeHTTP(w, req)
	if w.overflow || w.status != http.StatusOK {
		return errors.New("chat provider request failed")
	}
	var answer chatAnswer
	if chatJSON(w.body.Bytes(), &answer, false) != nil || len(answer.Choices) != 1 ||
		answer.Choices[0].Message.Content == nil || strings.TrimSpace(*answer.Choices[0].Message.Content) == "" {
		return errors.New("invalid chat provider answer")
	}
	u := answer.Usage
	if u.Prompt == nil || u.Completion == nil || u.Total == nil || *u.Prompt < 0 ||
		*u.Completion < 0 || *u.Prompt > *u.Total || *u.Completion != *u.Total-*u.Prompt {
		return errors.New("invalid chat provider usage")
	}
	return json.NewEncoder(out).Encode(answer)
}
