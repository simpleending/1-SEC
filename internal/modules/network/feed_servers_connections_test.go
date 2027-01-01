package network

import (
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestManyPagesUseOneConnection(t *testing.T) {
	var opened atomic.Int64
	pages := 0
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pages++
		w.Header().Set("Content-Type", taxiiType)
		fmt.Fprintf(w, `{"more":%t,"next":"%d","objects":[%s]}`, pages < 50, pages, indicator(pages, fmt.Sprintf("[domain-name:value = 'bad%d.example']", pages), ""))
	}))
	server.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			opened.Add(1)
		}
	}
	server.StartTLS()
	defer server.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	list, err := newFeedDownloads([]interface{}{map[string]interface{}{"url": server.URL + "/c", "kind": "taxii", "ca_file": ca}}, t.TempDir())
	if err == nil {
		err = list[0].fetch(t.Context(), newFeedClient())
	}
	if err != nil || pages != 50 || opened.Load() != 1 {
		t.Errorf("%d pages over %d connections: %v", pages, opened.Load(), err)
	}
}

func TestHarmlessIndicatorsAreLeftOut(t *testing.T) {
	bad := indicator(1, "[ipv4-addr:value = '45.9.148.7']", "")
	good := strings.Replace(indicator(2, "[ipv4-addr:value = '45.9.148.8']", ""), `"type":"indicator"`, `"type":"indicator","indicator_types":["benign"]`, 1)
	path := filepath.Join(t.TempDir(), "list.json")
	if err := os.WriteFile(path, []byte(`{"type":"bundle","objects":[`+bad+`,`+good+`]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := loadThreatFeed(path, true)
	if err != nil || f.indicators != 1 || f.unsupported != 1 {
		t.Errorf("%+v %v", f, err)
	}
}
