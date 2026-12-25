package main

import "testing"

func TestModuleCatalogPresentation(t *testing.T) {
	for _, tc := range []struct {
		name   string
		listed int
		want   string
	}{
		{"all catalog entries", 16, "Built-in module catalog (16 listed)"},
		{"filtered entries", 3, "Built-in module catalog (3 listed)"},
		{"empty filter", 0, "Built-in module catalog (0 listed)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := moduleCatalogTitle(tc.listed); got != tc.want {
				t.Fatalf("catalog title = %q; want %q", got, tc.want)
			}
		})
	}
	if moduleCatalogScopeNote != "Built-in catalog only; live registration and runtime status not checked." {
		t.Fatal("catalog scope must explicitly distinguish runtime status")
	}
}

func TestModuleInfoConfigurationLabel(t *testing.T) {
	for _, tc := range []struct {
		name    string
		enabled bool
		want    string
	}{
		{"effective enabled", true, "enabled (defaults may apply; runtime not checked)"},
		{"effective disabled", false, "disabled (defaults may apply; runtime not checked)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := moduleInfoConfigurationLabel(tc.enabled); got != tc.want {
				t.Fatalf("configuration label = %q; want %q", got, tc.want)
			}
		})
	}
}
