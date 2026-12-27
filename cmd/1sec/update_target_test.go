package main

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
)

type testArchiveUpgrade struct{ actions []string }

func (u *testArchiveUpgrade) VerifyCurrent(file io.Reader) error {
	u.actions = append(u.actions, "compare")
	v, err := io.ReadAll(file)
	if err != nil || string(v) != "signed-v1.2.3" {
		return errors.New("different installed copy")
	}
	return nil
}

func (u *testArchiveUpgrade) Apply(file io.Reader, check func(string) error) error {
	v, err := io.ReadAll(file)
	if err != nil || string(v) != "signed-v1.2.4" {
		return errors.New("wrong replacement")
	}
	u.actions = append(u.actions, "install")
	return check("1sec")
}

func TestV071ConfirmedDownloads(t *testing.T) {
	for _, scenario := range []string{"accept", "decline", "cancel", "unverified-current", "changed-current", "bad-new", "failed-restart", "downgrade"} {
		t.Run(scenario, func(t *testing.T) {
			u := &testArchiveUpgrade{}
			p := updatePrompt{tag: "v1.2.4", automatic: true, archive: true}
			p.frame(70, 18)
			if scenario != "decline" {
				p.key(context.Background(), "down")
			}
			key := "enter"
			if scenario == "cancel" {
				key = "escape"
			}
			p.key(context.Background(), key)
			get := func(tag string, use func(io.Reader) error) error {
				u.actions = append(u.actions, "verify-"+tag)
				if scenario == "unverified-current" || tag == p.tag && scenario == "bad-new" {
					return errors.New("unsigned test asset")
				}
				if scenario == "changed-current" {
					return use(strings.NewReader("local build"))
				}
				return use(strings.NewReader("signed-" + tag))
			}
			confirm := func(path string) error {
				u.actions = append(u.actions, "restart-"+path)
				if scenario == "failed-restart" {
					return errors.New("version mismatch")
				}
				return nil
			}
			err := p.finish(nil, io.Discard, func(tag string) error {
				current := "v1.2.3"
				if scenario == "downgrade" {
					current = "v1.2.5"
				}
				return updateStandalone(u, current, tag, get, confirm)
			})
			want := "verify-v1.2.3,compare,verify-v1.2.4,install,restart-1sec"
			switch scenario {
			case "decline", "cancel", "downgrade":
				want = ""
			case "unverified-current":
				want = "verify-v1.2.3"
			case "changed-current":
				want = "verify-v1.2.3,compare"
			case "bad-new":
				want = "verify-v1.2.3,compare,verify-v1.2.4"
			}
			if strings.Join(u.actions, ",") != want || (err == nil) != (scenario == "accept" || scenario == "decline" || scenario == "cancel") {
				t.Fatalf("actions %v, err %v", u.actions, err)
			}
		})
	}
}

func TestV071PortableOfferFits(t *testing.T) {
	for _, size := range [][2]int{{32, 10}, {40, 12}, {64, 12}, {80, 24}, {140, 36}} {
		p := updatePrompt{tag: "v1.2.4", automatic: true, archive: true}
		out := p.frame(size[0], size[1])
		if !p.visible || !strings.Contains(out, "--version") || !strings.Contains(out, "exits") || !strings.Contains(out, "> No") || !strings.Contains(out, "Cosign") || !strings.Contains(out, "Enter") {
			t.Errorf("offer at %v: %q", size, out)
		}
		text := strings.NewReplacer("\x1b[H", "", "\x1b[K", "", "\x1b[J", "").Replace(out)
		for _, line := range strings.Split(text, "\r\n") {
			if len(line) >= size[0] {
				t.Errorf("overflow at %v: %q", size, line)
			}
		}
	}
}

func TestInstallerUpgradeChecksRequestedRelease(t *testing.T) {
	for _, tag := range []string{"", version, "v" + version + "0", "v" + version + "-different"} {
		if err := upgradeFromInstaller("invalid-test-scope", tag); err == nil || !strings.Contains(err.Error(), "does not match") {
			t.Fatalf("unexpected tag %q: %v", tag, err)
		}
	}
	if err := upgradeFromInstaller("invalid-test-scope", "v"+version); err == nil || strings.Contains(err.Error(), "does not match") {
		t.Fatalf("expected invalid scope: %v", err)
	}
}
