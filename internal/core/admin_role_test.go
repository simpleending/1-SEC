package core

import (
	"strings"
	"testing"
)

func TestAdminRole(t *testing.T) {
	for role, want := range map[string]AdminPower{
		"Organization administrator":                                        FullAdmin,
		"Organization administrator, Help desk administrator (all)":         FullAdmin,
		"Help desk administrator (all), Group administrator (sales, legal)": PartialAdmin,
		"Application administrator (all)":                                   PartialAdmin,
		"User Administrator":                                                PartialAdmin,
		"Super administrator":                                               FullAdmin,
		"roles/owner":                                                       FullAdmin,
		"DOMAIN-ADMINS":                                                     FullAdmin,
		`CORP\Domain Admins`:                                                FullAdmin,
		"realm-admin":                                                       FullAdmin,
		"manage-users":                                                      PartialAdmin,
		"viewer\nowner":                                                     FullAdmin,

		"Read-only administrator":         NoAdmin,
		"Report administrator":            NoAdmin,
		"admin-assistant":                 NoAdmin,
		"administration":                  NoAdmin,
		"non-admin":                       NoAdmin,
		"Administrator of the coffee bar": NoAdmin,
		"product owner":                   NoAdmin,
		"view-users":                      NoAdmin,
		"staff":                           NoAdmin,
		"docker":                          NoAdmin, // only as a Linux group
		"":                                NoAdmin,
		"(admin)":                         NoAdmin,
		strings.Repeat("x,", 1<<20):       NoAdmin,
	} {
		if got := AdminRole(role); got != want {
			t.Errorf("AdminRole(%.60q) = %d, want %d", role, got, want)
		}
	}
}

func TestEventAdminRoleReadsGroups(t *testing.T) {
	for _, tc := range []struct {
		details map[string]any
		want    AdminPower
	}{
		{map[string]any{"new_role": "Administratoren", "group_sid": "S-1-5-32-544"}, FullAdmin},
		{map[string]any{"new_role": "Dom\u00e4nen-Admins", "group_sid": "S-1-5-21-1-2-3-512"}, FullAdmin},
		{map[string]any{"new_role": "Sicherungs-Operatoren", "group_sid": "S-1-5-32-551"}, PartialAdmin},
		{map[string]any{"new_role": "Administrators", "group_sid": "S-1-5-32-545"}, NoAdmin}, // the number counts, not a name somebody chose
		{map[string]any{"new_role": "docker", "role_kind": "linux_group"}, PartialAdmin},
		{map[string]any{"new_role": "sudo", "role_kind": "linux_group"}, FullAdmin},
		{map[string]any{"new_role": "users", "role_kind": "linux_group"}, NoAdmin},
		{map[string]any{"new_role": []any{"viewer", "Global Administrator"}}, FullAdmin},
	} {
		if got := EventAdminRole(&SecurityEvent{Details: tc.details}); got != tc.want {
			t.Errorf("%v = %d, want %d", tc.details, got, tc.want)
		}
	}
}

func TestAdminAccountsRefusesWrongSettings(t *testing.T) {
	cfg := DefaultConfig()
	set := func(v any) {
		cfg.Modules["identity_monitor"] = ModuleConfig{Settings: map[string]any{"admin_accounts": v}}
	}
	set([]any{"Root@corp.example", " breakglass "})
	got, err := AdminAccounts(cfg)
	if err != nil || !got["root@corp.example"] || !got["breakglass"] {
		t.Fatalf("got %v, %v", got, err)
	}
	for _, wrong := range []any{"root", []any{1}, []any{""}, map[string]any{}, make([]any, 1001)} {
		if set(wrong); func() error { _, err := AdminAccounts(cfg); return err }() == nil {
			t.Errorf("accepted %.40v", wrong)
		}
	}
}
