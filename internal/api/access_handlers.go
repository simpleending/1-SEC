package api

import (
	"encoding/json"
	"io"
	"net/http"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/modules/iot"
)

// Check a named operator again at the in-memory transition, after body decoding.
func (s *Server) withGatewayPermission(r *http.Request, p core.Permission, change func() error) error {
	if info, ok := r.Context().Value(operatorContextKey{}).(core.OperatorInfo); ok {
		if s.engine.Operators == nil {
			return core.ErrOperatorPermission
		}
		return s.engine.Operators.WithPermission(info, p, func(core.OperatorInfo) error { return change() })
	}
	// Shared keys have already passed the write-scope middleware.
	return change()
}

func (s *Server) holdSummary() []core.GatewayHoldState {
	mod, ok := s.engine.Registry.Get(iot.ModuleName)
	shield, isShield := mod.(*iot.Shield)
	if !ok || !isShield || !s.engine.Config.IsModuleEnabled(iot.ModuleName) {
		return nil
	}
	return shield.GatewayHolds()
}

// Only trusted gateways holding a write key may submit verified identity context.
func (s *Server) handleManagementAccessCheck(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var req core.ManagementAccessRequest
	if err := decoder.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid access request")
		return
	}
	if err := decoder.Decode(new(interface{})); err != io.EOF {
		writeError(w, http.StatusBadRequest, "invalid_request", "expected exactly one access request")
		return
	}
	mod, ok := s.engine.Registry.Get(iot.ModuleName)
	shield, isShield := mod.(*iot.Shield)
	if !ok || !isShield || !s.engine.Config.IsModuleEnabled(iot.ModuleName) {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "management access policy unavailable")
		return
	}
	var decision core.ManagementAccessDecision
	if err := s.withGatewayPermission(r, core.PermissionAccess, func() error { decision = shield.AdmitManagementAccess(req); return nil }); err != nil {
		writeOperatorError(w, err)
		return
	}
	status := http.StatusForbidden
	if decision.Allowed {
		status = http.StatusOK
	}
	s.logger.Info().Str("target", req.Target).Str("operator", req.Operator).
		Str("source_ip", req.SourceIP).Bool("allowed", decision.Allowed).
		Str("reason", decision.Reason).Msg("management access decision")
	writeJSON(w, status, decision)
}
func (s *Server) handleGatewayHolds(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		writeError(w, 405, "method_not_allowed", "method not allowed")
		return
	}
	mod, ok := s.engine.Registry.Get(iot.ModuleName)
	shield, isShield := mod.(*iot.Shield)
	if !ok || !isShield || !s.engine.Config.IsModuleEnabled(iot.ModuleName) {
		writeError(w, 503, "unavailable", "gateway policy unavailable")
		return
	}
	if r.Method == http.MethodGet {
		writeJSON(w, 200, map[string]any{"workloads": shield.GatewayHolds()})
		return
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	dec.DisallowUnknownFields()
	var cmd core.GatewayHoldCommand
	if dec.Decode(&cmd) != nil || dec.Decode(new(any)) != io.EOF || cmd.Name == "" || cmd.Revision == "" || (cmd.Operation != "release" && cmd.Operation != "pause") {
		writeError(w, 400, "invalid_request", "provide workload, revision and operation")
		return
	}
	if r.Context().Err() != nil {
		return
	}
	var state core.GatewayHoldState
	err := s.withGatewayPermission(r, core.PermissionPolicies, func() error { var err error; state, err = shield.ChangeGatewayHold(cmd); return err })
	if err == core.ErrOperatorPermission {
		writeOperatorError(w, err)
		return
	}
	if err != nil {
		writeError(w, 409, "conflict", "workload state changed or unavailable, refresh before acting")
		return
	}
	s.logger.Info().Str("workload", state.Name).Str("state", state.State).Str("revision", state.Revision).Msg("gateway admission state changed")
	writeJSON(w, 200, map[string]any{"workload": state, "message": "Gateway policy updated. Check admission evidence separately."})
}
