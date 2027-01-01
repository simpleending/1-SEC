package deepfake

import (
	"context"
	"maps"
	"slices"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

// Judge runs the mail checks of this module on single messages, without an
// engine. It sends nothing anywhere, asks no registry and remembers nothing.
type Judge struct {
	shield *Shield
	found  []*core.Alert
}

// NewJudge takes the settings of the module as the engine would.
func NewJudge(settings map[string]any) (*Judge, error) {
	settings = maps.Clone(settings)
	if block, ok := settings["mail"].(map[string]any); ok {
		block = maps.Clone(block)
		delete(block, "sender_memory") // a look at old mail must not teach the engine
		delete(block, "domain_age")
		if settings["mail"] = block; len(block) == 0 {
			delete(settings, "mail")
		}
	}
	j := &Judge{shield: New()}
	j.shield.quiet = true
	pipeline := core.NewAlertPipeline(zerolog.Nop(), 100)
	pipeline.AddHandler(func(a *core.Alert) { j.found = append(j.found, a) })
	cfg := core.DefaultConfig()
	cfg.Modules[ModuleName] = core.ModuleConfig{Enabled: true, Settings: settings}
	return j, j.shield.Start(context.Background(), nil, pipeline, cfg)
}

// Mail returns the findings of one message, the worst first.
func (j *Judge) Mail(event *core.SecurityEvent) []*core.Alert {
	j.found = nil
	j.shield.told.Purge() // each message is judged by itself
	j.shield.handleCommunicationEvent(event)
	slices.SortStableFunc(j.found, func(a, b *core.Alert) int { return int(b.Severity) - int(a.Severity) })
	return j.found
}

func (j *Judge) Close() { _ = j.shield.Stop() }

// Sender says what the named mail servers found out about the sender.
func (j *Judge) Sender(event *core.SecurityEvent) string {
	from := messageOrigin(j.shield.withTrustedResults(event))
	switch {
	case from.forged:
		return "failed"
	case from.proven:
		return "passed"
	}
	return "unknown"
}
