package collect

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

const awsTogether = 4 // accounts of one source that are read at the same time

// awsAccounts is one source that reads several AWS accounts, each through its role.
// Each account has its own collector with its own keys and its own memory, so one
// that refuses changes nothing for the others.
type awsAccounts struct {
	name     string
	accounts []string
	all      []awsReader
}

type awsReader interface {
	Collector
	pollState(now time.Time) string
}

// awsPostures gives the collector of an aws_posture source.
func awsPostures(source core.CollectorConfig, cfg core.CollectorsConfig) Collector {
	regions, _, _ := strings.Cut(source.LogPath, ",")
	return eachAWSAccount(source, regions, func(one core.CollectorConfig, role core.AWSRole, signIn *awsSignIn, turn chan struct{}) awsReader {
		c := NewAWSPostureCollector(one.LogPath, one.Tag)
		c.accepted, c.unusedRights = cfg.AcceptedFindings, one.UnusedRights
		c.role, c.signIn, c.turn = role, signIn, turn
		c.useStateDir(cfg.StateDir)
		return c
	})
}

// awsLogs gives the collector of an aws_s3 source.
func awsLogs(source core.CollectorConfig, stateDir string) Collector {
	return eachAWSAccount(source, source.Region, func(one core.CollectorConfig, role core.AWSRole, signIn *awsSignIn, turn chan struct{}) awsReader {
		c := NewAWSLogsCollector(one.LogPath, one.Region, one.Tag)
		c.role, c.signIn, c.turn = role, signIn, turn
		c.useCheckpointDir(stateDir)
		return c
	})
}

func eachAWSAccount(source core.CollectorConfig, region string, build func(core.CollectorConfig, core.AWSRole, *awsSignIn, chan struct{}) awsReader) Collector {
	if len(source.Roles) == 0 {
		return build(source, core.AWSRole{}, nil, nil) // it makes its own sign-in
	}
	base, turn := newAWSSignIn(strings.TrimSpace(region)), make(chan struct{}, awsTogether)
	group := &awsAccounts{name: fmt.Sprintf("%s:%s (%d accounts)", source.Type, source.LogPath, len(source.Roles))}
	for _, one := range source.EachAccount() {
		role := one.Roles[0]
		group.accounts = append(group.accounts, role.Account())
		group.all = append(group.all, build(one, role, base.as(role), turn))
	}
	return group
}

func (g *awsAccounts) Name() string { return g.name }

func (g *awsAccounts) Start(ctx context.Context, bus *core.EventBus, logger zerolog.Logger) error {
	for i, c := range g.all {
		if err := c.Start(ctx, bus, logger); err != nil {
			for _, started := range g.all[:i] {
				_ = started.Stop()
			}
			return err
		}
	}
	return nil
}

func (g *awsAccounts) Stop() (err error) {
	for _, c := range g.all {
		if stopErr := c.Stop(); stopErr != nil {
			err = stopErr
		}
	}
	return err
}

// pollState is "current" only when that is true for every account. Otherwise it
// is the state of the first account with a problem.
func (g *awsAccounts) pollState(now time.Time) string {
	all := "current"
	for _, c := range g.all {
		switch state := c.pollState(now); state {
		case "current":
		case "unknown", "catching_up":
			all = state
		default:
			return state
		}
	}
	return all
}

// problem names the accounts that could not be read.
func (g *awsAccounts) problem(now time.Time) string {
	var bad []string
	for i, c := range g.all {
		if remoteProblem(c, now) != "" {
			bad = append(bad, g.accounts[i]+" with "+c.pollState(now))
		}
	}
	if len(bad) == 0 {
		return ""
	}
	return "the last calls ended for the AWS account " + strings.Join(bad, ", ")
}

// takeTurn waits for a free place. ok is false when the engine stops.
func takeTurn(ctx context.Context, turn chan struct{}) (leave func(), ok bool) {
	if turn == nil {
		return func() {}, true
	}
	select {
	case turn <- struct{}{}:
		return func() { <-turn }, true
	case <-ctx.Done():
		return func() {}, false
	}
}
