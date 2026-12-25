package supplychain

import (
	"encoding/base64"
	"slices"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

func TestReleaseAndBuildSigns(t *testing.T) {
	type d = map[string]any
	secret := base64.StdEncoding.EncodeToString([]byte(base64.StdEncoding.EncodeToString([]byte(`"ghs_Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56Qr78":{"isSecret":true}`))))
	once := base64.StdEncoding.EncodeToString([]byte("The build finished without any warning, all 214 tests passed."))
	type step struct {
		kind    string
		details d
	}
	update := func(details d) []step { return []step{{"package_update", details}} }
	logged := func(log string) []step {
		return []step{{"cicd_event", d{"action": "step_log", "pipeline_name": "p", "build_log": log}}}
	}
	for _, c := range []struct {
		name  string
		steps []step
		want  []string // alerts from medium upwards
	}{
		{"private name from outside", update(d{"package_name": "@acme-internal/auth", "version": "99.0.1", "registry": "https://registry.npmjs.org", "preinstall_script": "node a.js"}),
			[]string{"CRITICAL dependency_confusion"}},
		{"private name, own registry", update(d{"package_name": "@acme-internal/auth", "version": "99.0.1", "registry": "https://npm.acme.example"}), nil},
		{"public package that says internal", update(d{"package_name": "@sentry-internal/replay", "version": "8.4.0", "registry": "https://registry.npmjs.org"}), nil},
		{"public package with a high number", update(d{"package_name": "chromedriver", "version": "131.0.0", "registry": "https://registry.npmjs.org", "install_script": "node install.js"}), nil},
		{"install step arrives, origin goes", update(d{"package_name": "leftish", "version": "4.2.1", "diff": `+ "postinstall": "node bundle.js"`, "provenance": "none; earlier releases had it"}),
			[]string{"HIGH release_lost_provenance"}},
		{"install step that never had origin", update(d{"package_name": "leftish", "version": "4.2.1", "diff": `+ "postinstall": "node bundle.js"`, "provenance": "none"}), nil},
		{"install step taken out", update(d{"package_name": "leftish", "version": "4.2.1", "diff": `- "postinstall": "node bundle.js"`, "provenance": "missing, previous releases had it"}), nil},
		{"paste site at setup", update(d{"package_name": "helper", "install_script": "urlopen('https://pastebin.com/raw/a1') then subprocess.Popen"}),
			[]string{"CRITICAL hostile_package_code"}},
		{"paste site in a comment", update(d{"package_name": "helper", "install_script": "# idea from https://pastebin.com/raw/a1"}), nil},
		{"editor extension after wallets", update(d{"package_name": "icons", "code_snippet": "read(~/.ssh/id_rsa); list(browser wallet extension folders)"}),
			[]string{"CRITICAL hostile_package_code"}},
		{"wallet library", update(d{"package_name": "coins", "code_snippet": "open the wallet file the user picked"}), nil},

		{"install step harvests and publishes", []step{{"cicd_event", d{"action": "postinstall output", "build_log": "reading ~/.npmrc\nnpm publish --access public"}}},
			[]string{"CRITICAL package_worm"}},
		{"ordinary release log", logged("npm notice using .npmrc\nnpm publish --access public\n+ tool@1.0.1"), nil},
		{"token found, then published", logged("GITHUB_TOKEN found\nnpm publish"), []string{"MEDIUM package_worm"}},
		{"several keys found, then published", logged("GITHUB_TOKEN found\nNPM_TOKEN found\nnpm publish"), []string{"CRITICAL package_worm"}},
		{"secrets encoded twice", logged("##[group]output " + secret), []string{"CRITICAL cicd_secret_exposure"}},
		{"encoded once", logged("artifact note: " + once + " sha512-" + strings.Repeat("Ab1+", 20)), nil},
		{"tag pointed elsewhere", logged("Download action 'x/y@v3' (SHA:aaaa) - tag previously pointed to bbbb"), []string{"MEDIUM release_tags_moved"}},
		{"a new tag", logged("created tag v3.1.0 at bbbb"), nil},
		{"miner", logged("xmrig 6.22 using pool pool.example:443, 64 threads"), []string{"HIGH build_mining"}},
		{"search for miners", logged("scan: looked for xmrig, none"), nil},

		{"protection off, ship, on again", []step{
			{"pipeline_config_change", d{"pipeline_name": "core", "diff": "required_approving_review_count: 2 -> 0"}},
			{"pipeline_config_change", d{"pipeline_name": "core", "action": "branch_protection_restored"}},
			{"pipeline_run", d{"pipeline_name": "core", "action": "deploy_production"}}},
			[]string{"MEDIUM branch_protection_off", "HIGH release_without_review"}},
		{"ship without touching protection", []step{{"pipeline_run", d{"pipeline_name": "core", "action": "deploy_production"}}}, nil},
		{"another project ships", []step{
			{"pipeline_config_change", d{"pipeline_name": "core", "action": "protected_branch.destroy"}},
			{"pipeline_run", d{"pipeline_name": "site", "action": "deploy"}}},
			[]string{"MEDIUM branch_protection_off"}},
		{"protection made stronger", []step{{"pipeline_config_change", d{"pipeline_name": "core", "diff": "required_approving_review_count: 0 -> 2; allow_force_pushes: false"}}}, nil},

		{"few high findings", []step{{"sbom_scan", d{"critical_count": 0, "high_count": 4}}}, nil},
		{"many high findings", []step{{"sbom_scan", d{"critical_count": 0, "high_count": 40}}}, []string{"HIGH sbom_high_vulns"}},
		{"exploited ones", []step{{"sbom_scan", d{"critical_count": 0, "high_count": 2, "findings": "one is actively exploited"}}}, []string{"HIGH sbom_high_vulns"}},
		{"rollback to the expected build", []step{{"artifact_deploy", d{"artifact_name": "a:1", "hash": "sha256:ab", "expected_hash": "ab", "signature": "valid"}}}, nil},
		{"signed but not the expected build", []step{{"artifact_deploy", d{"artifact_name": "a:1", "hash": "cd", "expected_hash": "ab", "signature": "valid"}}},
			[]string{"CRITICAL integrity_violation", "MEDIUM missing_provenance"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			var got []string
			pipeline := core.NewAlertPipeline(zerolog.Nop(), 100)
			pipeline.AddHandler(func(a *core.Alert) {
				if a.Severity >= core.SeverityMedium {
					got = append(got, a.Severity.String()+" "+a.Type)
				}
			})
			s := startedSentinel(t, pipeline)
			for _, step := range c.steps {
				e := core.NewSecurityEvent("test", step.kind, core.SeverityInfo, "x")
				e.Details = step.details
				if err := s.HandleEvent(e); err != nil {
					t.Fatal(err)
				}
			}
			slices.Sort(got)
			slices.Sort(c.want)
			if !slices.Equal(got, c.want) {
				t.Errorf("got %v, want %v", got, c.want)
			}
		})
	}
}
