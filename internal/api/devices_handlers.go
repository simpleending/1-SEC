package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/modules/iot"
)

const maxDeviceRows = 20_000

func (s *Server) deviceModule(w http.ResponseWriter) *iot.Shield {
	w.Header().Set("Cache-Control", "no-store")
	mod, _ := s.engine.Registry.Get(iot.ModuleName)
	shield, ok := mod.(*iot.Shield)
	if !ok || !s.engine.Config.IsModuleEnabled(iot.ModuleName) {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "the module iot_shield is not running")
		return nil
	}
	return shield
}

func deviceError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, core.ErrOperatorPermission):
		writeOperatorError(w, err)
	case errors.Is(err, iot.ErrNoDeviceList):
		writeError(w, http.StatusConflict, "device_list_off", err.Error())
	case errors.Is(err, iot.ErrDeviceUnknown):
		writeError(w, http.StatusNotFound, "not_found", err.Error())
	default:
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
	}
}

// handleDevices lists the devices that the events showed, or one of them with
// its contacts.
func (s *Server) handleDevices(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}
	limit := 1000
	if text := r.URL.Query().Get("limit"); text != "" {
		n, err := strconv.Atoi(text)
		if err != nil || n < 1 || n > maxDeviceRows {
			writeError(w, http.StatusBadRequest, "invalid_request", "limit must be a number from 1 to "+strconv.Itoa(maxDeviceRows))
			return
		}
		limit = n
	}
	if shield := s.deviceModule(w); shield != nil {
		view, err := shield.Devices(r.URL.Query().Get("device"), limit)
		if err != nil {
			deviceError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, view)
	}
}

// handleDeviceContacts accepts or forgets who talks to a controller.
func (s *Server) handleDeviceContacts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}
	var request struct {
		Device  string `json:"device"`
		Partner string `json:"partner"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&request) != nil || decoder.Decode(new(any)) != io.EOF || request.Device == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "provide device, and if you like partner")
		return
	}
	shield := s.deviceModule(w)
	if shield == nil {
		return
	}
	change, done := shield.AcceptContact, "accepted"
	if r.URL.Path == "/api/v1/devices/forget" {
		change, done = shield.ForgetContact, "forgotten"
	}
	n := 0
	err := s.withGatewayPermission(r, core.PermissionPolicies, func() (err error) {
		n, err = change(request.Device, request.Partner)
		return err
	})
	if err != nil {
		deviceError(w, err)
		return
	}
	s.logger.Info().Str("device", core.PlainText(request.Device, 200)).Int(done, n).Msg("device contacts changed")
	writeJSON(w, http.StatusOK, map[string]any{done: n})
}
