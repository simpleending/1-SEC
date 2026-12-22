package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/exposure"
)

const exposurePath = "/api/v1/exposure"

// HTTP imports, including the wrapper, are capped at one MiB. Configured local files may be larger.
const exposureBody = 1 << 20

// Reads need the ordinary read grant. Triage reuses alert triage. Supplying
// inventory or advisories changes results for everyone, so both reuse the
// administrator's policy grant. No role gains a new permission.
func exposurePermission(path, method string) (core.Permission, bool) {
	switch strings.TrimPrefix(path, exposurePath) {
	case "", "/findings", "/components":
		return core.PermissionRead, method == http.MethodGet
	case "/explain":
		return core.PermissionAlerts, method == http.MethodGet || method == http.MethodPost
	case "/decisions":
		return core.PermissionAlerts, method == http.MethodPost
	case "/inventory", "/advisories":
		return core.PermissionPolicies, method == http.MethodPost
	}
	return "", false
}

// Inventory never inherits the optional anonymous read mode. Use a credential
// from the existing engine and the existing role checks, even on loopback.
func (s *Server) protectExposure(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if info, ok := r.Context().Value(operatorContextKey{}).(core.OperatorInfo); ok {
			perm, known := exposurePermission(r.URL.Path, r.Method)
			if !known || s.engine.Operators == nil || !s.engine.Operators.Authorize(info, perm) {
				writeError(w, 403, "permission_denied", "not permitted")
				return
			}
		} else if key := requestAPIKey(r); key == "" || s.engine.Config.Operators.RequireNamed || s.engine.Config.ValidateAPIKey(key) == "" {
			writeError(w, 401, "credential_required", "A configured engine credential is required for inventory.")
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		next(w, r)
	}
}
func (s *Server) exposureManager(w http.ResponseWriter) *exposure.Manager {
	if s.engine.Exposure == nil {
		code, message := "exposure_disabled", "the exposure inventory is not enabled"
		if s.engine.Config.Exposure.Enabled {
			code, message = "exposure_unavailable", "the exposure inventory could not be opened"
		}
		writeError(w, http.StatusServiceUnavailable, code, message)
	}
	return s.engine.Exposure
}

func writeExposureError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, exposure.ErrConflict):
		writeError(w, http.StatusConflict, "exposure_conflict", err.Error())
	case errors.Is(err, exposure.ErrInput):
		writeError(w, http.StatusBadRequest, "exposure_invalid", err.Error())
	default:
		writeError(w, http.StatusServiceUnavailable, "exposure_unavailable", "Private inventory storage is unavailable; check the local engine log.")
	}
}

func (s *Server) handleExposure(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}
	switch {
	case s.engine.Exposure != nil:
		writeJSON(w, http.StatusOK, s.engine.Exposure.Summary())
	case s.engine.Config.Exposure.Enabled:
		writeJSON(w, http.StatusOK, exposure.DisabledSummary("unavailable", s.engine.ExposureError))
	default:
		writeJSON(w, http.StatusOK, exposure.DisabledSummary("disabled", ""))
	}
}

func exposureQuery(values url.Values) (exposure.Query, error) {
	q := exposure.Query{}
	for key, v := range values {
		if len(v) != 1 {
			return q, errors.New("repeated query parameter")
		}
		var err error
		switch value := v[0]; key {
		case "status":
			q.Status = value
		case "severity":
			q.Severity = value
		case "asset":
			q.Asset = value
		case "group":
			q.Group = value
		case "q":
			q.Text = value
		case "review":
			q.Review = value
		case "sort":
			q.Sort = value
		case "exploited":
			q.Exploited, err = strconv.ParseBool(value)
		case "desc":
			q.Desc, err = strconv.ParseBool(value)
		case "limit":
			if q.Limit, err = strconv.Atoi(value); err == nil && q.Limit == 0 {
				err = errors.New("limit must be positive")
			}
		case "offset":
			q.Offset, err = strconv.Atoi(value)
		default:
			err = errors.New("unknown query parameter")
		}
		if err != nil {
			return q, errors.New("invalid query parameter")
		}
	}
	return q, nil
}

func (s *Server) handleExposurePage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}
	m := s.exposureManager(w)
	if m == nil {
		return
	}
	q, err := exposureQuery(r.URL.Query())
	if err != nil {
		writeError(w, http.StatusBadRequest, "exposure_invalid", err.Error())
		return
	}
	var page any
	if r.URL.Path == exposurePath+"/components" {
		page, err = m.Components(q)
	} else {
		page, err = m.Findings(q)
	}
	if err != nil {
		writeExposureError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, page)
}

// exposureWrite checks the caller again because these routes also serve
// shared keys, which do not pass through the named-role check.
func (s *Server) exposureWrite(w http.ResponseWriter, r *http.Request, limit int64, out any) *exposure.Manager {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return nil
	}
	permission, ok := exposurePermission(r.URL.Path, r.Method)
	if !ok || !s.callerMay(r, permission) {
		writeError(w, http.StatusForbidden, "permission_denied", "credential does not permit this operation")
		return nil
	}
	m := s.exposureManager(w)
	if m == nil {
		return nil
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	d.DisallowUnknownFields()
	if d.Decode(out) != nil || d.Decode(new(json.RawMessage)) != io.EOF {
		writeError(w, http.StatusBadRequest, "exposure_invalid", "expected one bounded JSON request with known fields")
		return nil
	}
	return m
}

func (s *Server) handleExposureImport(w http.ResponseWriter, r *http.Request) {
	// One document at a time bounds memory. The caller can retry.
	if !s.exposureImport.TryLock() {
		w.Header().Set("Retry-After", "2")
		writeError(w, http.StatusTooManyRequests, "exposure_busy", "another import is running")
		return
	}
	defer s.exposureImport.Unlock()
	var receipt exposure.Receipt
	var err error
	if r.URL.Path == exposurePath+"/advisories" {
		var in struct {
			Feed     string          `json:"feed"`
			Snapshot json.RawMessage `json:"snapshot"`
		}
		m := s.exposureWrite(w, r, exposureBody, &in)
		if m == nil {
			return
		}
		receipt, err = m.ImportAdvisories(in.Feed, in.Snapshot)
	} else {
		var in exposure.Import
		m := s.exposureWrite(w, r, exposureBody, &in)
		if m == nil {
			return
		}
		receipt, err = m.ImportInventory(in)
	}
	if err != nil {
		writeExposureError(w, err)
		return
	}
	s.logger.Info().Str("actor", operatorDecisionActor(r)).Int("records", receipt.Records).Str("status", receipt.Status).Msg("exposure import")
	writeJSON(w, http.StatusOK, receipt)
}

func (s *Server) handleExposureDecision(w http.ResponseWriter, r *http.Request) {
	var in exposure.DecisionRequest
	m := s.exposureWrite(w, r, 8<<10, &in)
	if m == nil {
		return
	}
	if err := m.Decide(in, operatorDecisionActor(r)); err != nil {
		writeExposureError(w, err)
		return
	}
	s.logger.Info().Str("actor", operatorDecisionActor(r)).Str("state", in.State).Msg("exposure decision")
	writeJSON(w, http.StatusOK, map[string]string{"status": in.State, "id": in.ID})
}
