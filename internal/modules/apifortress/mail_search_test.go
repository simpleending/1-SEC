package apifortress

import (
	"testing"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

// Web servers log the query as it was sent, with "$" written as "%24".
func TestMailSearchInAnEncodedQuery(t *testing.T) {
	for words, want := range map[[3]string]int{{"password", "vpn", "secret"}: 1, {"holiday", "invoice", "password"}: 0} {
		reported := 0
		pipeline := core.NewAlertPipeline(zerolog.Nop(), 100)
		pipeline.AddHandler(func(a *core.Alert) {
			if a.Type == "mailbox_secret_search" {
				reported++
			}
		})
		f := startedFortress(t, pipeline)
		for _, word := range words {
			e := core.NewSecurityEvent("test", "api_request", core.SeverityInfo, "x")
			e.Details = map[string]any{"method": "GET", "path": "/v1.0/me/messages", "status_code": 200,
				"query": "%24search=%22" + word + "%22&%24top=100", "user_id": "a@example.com"}
			if err := f.HandleEvent(e); err != nil {
				t.Fatal(err)
			}
		}
		if reported != want {
			t.Errorf("%v: %d alerts, want %d", words, reported, want)
		}
	}
}
