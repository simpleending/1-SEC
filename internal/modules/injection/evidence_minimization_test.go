package injection

import (
	"bytes"
	"context"
	"encoding/json"
	"image"
	"image/png"
	"regexp"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/nats-io/nats.go"
	"github.com/rs/zerolog"
)

func TestOrdinaryShieldEvidenceOmitsRequestAndUploadContent(t *testing.T) {
	const marker = "FictionalPrivateEvidenceMarker"
	logger := zerolog.Nop()
	bus, err := core.NewEventBus(&core.BusConfig{Embedded: true, Port: -1, DataDir: t.TempDir()}, logger)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = bus.Close() })
	pipeline := core.NewAlertPipeline(logger, 10)
	received := make(chan []byte, 2)
	err = bus.Subscribe("sec.events."+ModuleName+".>", "", func(msg *nats.Msg) {
		received <- bytes.Clone(msg.Data)
		_ = msg.Ack()
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	shield := New()
	if err := shield.Start(ctx, bus, pipeline, core.DefaultConfig()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = shield.Stop() })

	// An inert, local fixture rule allows checking evidence without using any
	// exploit input or production detector signatures.
	shield.patterns = []Pattern{{
		Name: "fixture_review", Category: "xss",
		Regex: regexp.MustCompile("Review note .+"), Severity: core.SeverityHigh,
	}}
	request := core.NewSecurityEvent("fictional_gateway", "http_request", core.SeverityInfo, "ordinary request")
	request.ObservationOnly = true
	request.Details["body"] = "Review note " + marker
	request.UserAgent = "Fixture reader " + marker
	request.RequestID = "request-fixture-1"
	request.SourceIP = "192.0.2.10"
	if err := shield.HandleEvent(request); err != nil {
		t.Fatal(err)
	}
	requestNotice := shieldPublishedEvidence(t, received)
	if !bytes.Contains(requestNotice, []byte("fixture_review")) ||
		!bytes.Contains(requestNotice, []byte(request.ID)) ||
		!bytes.Contains(requestNotice, []byte(request.RequestID)) {
		t.Error("ordinary local evidence lost stable rule and request linkage")
	}
	var requestEvent core.SecurityEvent
	if err := json.Unmarshal(requestNotice, &requestEvent); err != nil || requestEvent.Severity != core.SeverityHigh ||
		!requestEvent.ObservationOnly || requestEvent.Details["field"] != "body" || requestEvent.SourceIP != request.SourceIP {
		t.Fatal("ordinary event lost severity, field, lineage or observation-only policy")
	}
	if bytes.Contains(requestNotice, []byte(marker)) {
		t.Error("derived request evidence retained fictional private content")
	}
	if request.Details["body"] != "Review note "+marker || request.UserAgent != "Fixture reader "+marker {
		t.Error("source request was modified instead of minimizing derived evidence")
	}

	// A valid ordinary image mislabeled by a client exercises the upload
	// evidence path without malicious documents, archive paths or payloads.
	var ordinaryImage bytes.Buffer
	if err := png.Encode(&ordinaryImage, image.NewRGBA(image.Rect(0, 0, 2, 2))); err != nil {
		t.Fatal(err)
	}
	upload := core.NewSecurityEvent("fictional_gateway", "file_upload", core.SeverityInfo, "ordinary mislabeled file")
	upload.ObservationOnly = true
	upload.RawData = ordinaryImage.Bytes()
	upload.Details["filename"] = marker + ".pdf"
	upload.Details["content_type"] = "application/pdf; name=" + marker
	upload.UserAgent = marker
	upload.RequestID = "request-fixture-2"
	if err := shield.HandleEvent(upload); err != nil {
		t.Fatal(err)
	}
	uploadNotice := shieldPublishedEvidence(t, received)
	if !bytes.Contains(uploadNotice, []byte(upload.ID)) || !bytes.Contains(uploadNotice, []byte(upload.RequestID)) {
		t.Error("upload report lost stable original linkage")
	}
	var uploadEvent core.SecurityEvent
	if err := json.Unmarshal(uploadNotice, &uploadEvent); err != nil || uploadEvent.Severity != core.SeverityCritical ||
		!uploadEvent.ObservationOnly || uploadEvent.Details["declared_format"] != "pdf" ||
		!bytes.Contains(uploadNotice, []byte("polyglot_mismatch")) {
		t.Error("upload report lost severity, known declared format, or stable finding")
	}
	if bytes.Contains(uploadNotice, []byte(marker)) {
		t.Error("derived upload evidence retained a private filename or header")
	}
	alerts := pipeline.GetAlerts(core.SeverityInfo, 10)
	if len(alerts) != 2 {
		t.Fatalf("expected one notice for each of the two ordinary fixture observations, got %d", len(alerts))
	}
	for _, alert := range alerts {
		wire, err := alert.Marshal()
		if err != nil || bytes.Contains(wire, []byte(marker)) || !alert.ObservationOnly {
			t.Error("local alert did not preserve observation-only policy and omit fictional private data")
		}
	}
}

func shieldPublishedEvidence(t *testing.T, received <-chan []byte) []byte {
	t.Helper()
	select {
	case message := <-received:
		return message
	case <-time.After(3 * time.Second):
		t.Fatal("local broker did not receive the expected derived observation")
		return nil
	}
}
