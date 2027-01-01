package api

import (
	"errors"
	"io"
	"net/http"
	"net/netip"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

const blockListPath = "/api/v1/blocks.txt"

// handleBlockList serves the blocked addresses, one per line, for a firewall
// that can load a list from a web address. It is off unless block_list is on.
func (s *Server) handleBlockList(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}
	if e := s.engine.Config.Enforcement; e == nil || !e.BlockList.Enabled {
		writeError(w, http.StatusNotFound, "block_list_off", "set enforcement.block_list.enabled to true to offer this list")
		return
	}
	blocked, err := s.engine.ResponseEngine.BlockedAddresses()
	if err != nil {
		// A firewall keeps its last list after an error, but would empty it after an empty answer.
		writeError(w, http.StatusServiceUnavailable, "block_list_unknown", err.Error())
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if len(blocked) > 0 {
		_, _ = io.WriteString(w, strings.Join(blocked, "\n")+"\n")
	}
}

const blockPath = "/api/v1/enforce/block"

// handleEnforceBlock blocks an address or an IPv4 range that a person names.
func (s *Server) handleEnforceBlock(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}
	var ask struct {
		Target   string `json:"target"`
		Duration string `json:"duration"`
	}
	if err := decodeJSONBody(w, r, &ask); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_body", "send target and duration as JSON")
		return
	}
	from, _ := netip.ParseAddrPort(r.RemoteAddr)
	done, err := s.engine.ResponseEngine.BlockByHand(ask.Target, ask.Duration, operatorDecisionActor(r), from.Addr())
	switch {
	case errors.Is(err, core.ErrBlockRefused):
		writeError(w, http.StatusBadRequest, "block_refused", err.Error())
	case err != nil:
		writeError(w, http.StatusInternalServerError, "block_failed", err.Error())
	default:
		s.writeEnforcementJSON(w, http.StatusOK, done)
	}
}

// unblockAddress ends a block by its address. The history of an engine starts
// with the engine, so an older block has no record to take back.
func (s *Server) unblockAddress(w http.ResponseWriter, addr netip.Addr) {
	target, err := s.engine.ResponseEngine.Unblock(addr)
	s.answerUnblock(w, target, err)
}

func (s *Server) answerUnblock(w http.ResponseWriter, target string, err error) {
	switch {
	case errors.Is(err, core.ErrNotBlocked):
		writeError(w, http.StatusNotFound, "not_blocked", err.Error())
	case err != nil:
		writeError(w, http.StatusInternalServerError, "unblock_failed", core.ErrRollbackFailed.Error())
	default:
		s.writeEnforcementJSON(w, http.StatusAccepted, map[string]any{"action": core.ActionBlockIP, "target": target})
	}
}

// blockListPassword lets a firewall send its key as the password of an ordinary
// web sign-in, because many can send no other header. It is only for this list.
func blockListPassword(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, key, ok := r.BasicAuth(); ok && r.URL.Path == blockListPath && len(r.Header.Values("Authorization")) == 1 {
			r = r.Clone(r.Context())
			r.Header.Set("Authorization", "Bearer "+key)
		}
		next.ServeHTTP(w, r)
	})
}
