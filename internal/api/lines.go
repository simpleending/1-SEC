package api

import (
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"

	"github.com/1sec-project/1sec/internal/ingest"
)

const linesPath = "/api/v1/events/lines"

// handleLines takes many log lines in one request.
func (s *Server) handleLines(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}
	if s.engine.Config.Sensors.RequireSensorIngest {
		writeError(w, http.StatusForbidden, "sensor_required", "this engine requires individual sensor credentials for HTTP events, and a sensor sends events, not log lines")
		return
	}
	if kind, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); kind == "application/msgpack" || r.Header.Get("Content-Encoding") != "" {
		writeError(w, http.StatusUnsupportedMediaType, "unsupported_body", "send plain text or JSON without compression")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		var large *http.MaxBytesError
		if errors.As(err, &large) {
			writeError(w, http.StatusRequestEntityTooLarge, "too_large", "a request may hold at most 1 MiB")
			return
		}
		writeError(w, http.StatusBadRequest, "invalid_body", "the request could not be read")
		return
	}
	format := r.URL.Query().Get("format")
	if format == "" {
		format = "lines"
	}
	sender, _, _ := net.SplitHostPort(r.RemoteAddr)
	taken, skipped, err := s.lines.Read(r.Context(), body, format, sender, s.engine.Bus.PublishEvent)
	switch {
	case errors.Is(err, ingest.ErrLineFormat):
		writeError(w, http.StatusBadRequest, "invalid_format", err.Error())
	case errors.Is(err, ingest.ErrTooManyLines):
		writeError(w, http.StatusRequestEntityTooLarge, "too_many_lines", err.Error())
	case err != nil:
		s.logger.Error().Err(err).Int("taken", taken).Msg("log lines could not be stored")
		writeError(w, http.StatusServiceUnavailable, "not_stored", fmt.Sprintf("the first %d lines were taken, the rest was not", taken))
	default:
		writeJSON(w, http.StatusAccepted, map[string]any{"status": "accepted", "accepted": taken, "skipped": skipped})
	}
}
