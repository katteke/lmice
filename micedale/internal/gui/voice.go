package gui

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"
)

// A recording is never a job. Keep both audio and the answer out of the
// job history, the shared view cache and error messages.
var voiceSlot = make(chan struct{}, 1)

func (s *Server) handleVoice(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if _, ok := s.person(r); !ok {
		writeError(w, http.StatusForbidden, s.notPerson("dictation"))
		return
	}
	args := []string{"agents", "voice", "--format", "json"}
	if r.Method == http.MethodGet {
		data, _, err := runLmice(r.Context(), args, nil, false, 5*time.Second)
		var status struct {
			Ready bool `json:"ready"`
		}
		if err != nil || json.Unmarshal(data, &status) != nil {
			status.Ready = false
		}
		writeJSON(w, 200, status)
		return
	}
	if r.Method != http.MethodPost {
		writeError(w, 405, errors.New("use POST to transcribe"))
		return
	}
	if !strings.EqualFold(r.Header.Get("Origin"), "https://"+r.Host) || r.Header.Get("Content-Type") != "audio/wav" {
		writeError(w, 403, errors.New("record from the secure Voice page"))
		return
	}
	lang := r.URL.Query().Get("lang")
	if lang != "auto" && lang != "en" && lang != "nl" {
		writeError(w, 400, errors.New("choose a supported language"))
		return
	}
	select {
	case voiceSlot <- struct{}{}:
		defer func() { <-voiceSlot }()
	default:
		writeError(w, 429, errors.New("another recording is being transcribed"))
		return
	}
	audio, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 44+60*32000))
	if err != nil || len(audio) <= 44 {
		writeError(w, 400, errors.New("use a recording of up to one minute"))
		return
	}
	data, _, err := runLmice(r.Context(), append(args, "transcribe", lang), audio, false, 155*time.Second)
	var reply struct {
		Text string `json:"text"`
	}
	if err != nil || json.Unmarshal(data, &reply) != nil {
		writeError(w, 502, errors.New("local transcription failed"))
		return
	}
	writeJSON(w, 200, reply)
}
