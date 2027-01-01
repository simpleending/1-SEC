package exposure

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestMacInventory(t *testing.T) {
	info := func(pairs ...string) string {
		text := "<?xml version=\"1.0\"?><plist version=\"1.0\"><dict>"
		for i := 0; i < len(pairs); i += 2 {
			text += fmt.Sprintf("<key>%s</key><string>%s</string>", pairs[i], pairs[i+1])
		}
		return text + "<key>LSUIElement</key><true/></dict></plist>"
	}
	root := writeTree(t, map[string]string{
		"System/Library/CoreServices/SystemVersion.plist":                        info("ProductVersion", "26.1"),
		"Applications/Google Chrome.app/Contents/Info.plist":                     info("CFBundleIdentifier", "com.google.Chrome", "CFBundleShortVersionString", "143.0.1", "CFBundleVersion", "9"),
		"Applications/Google Chrome.app/Contents/Helper.app/Contents/Info.plist": info("CFBundleIdentifier", "com.google.Chrome.helper", "CFBundleVersion", "9"),
		"Applications/Maker Suite/Draw.app/Contents/Info.plist":                  info("CFBundleIdentifier", "com.maker.draw", "CFBundleVersion", "7.1"),
		"Applications/Broken.app/Contents/Info.plist":                            "hello",
		"opt/homebrew/Cellar/openssl@3/3.4.1_1/INSTALL_RECEIPT.json":             "{}",
		"opt/homebrew/Cellar/openssl@3/3.5.0/INSTALL_RECEIPT.json":               "{}",
		"Users/somebody/Applications/Own.app/Contents/Info.plist":                info("CFBundleIdentifier", "com.own", "CFBundleVersion", "1"),
	})
	in, err := macHost{root, func() time.Time { return instant }}.read()
	if err != nil || in.Complete {
		t.Fatalf("%+v %v", in, err)
	}
	v, err := parseInventory(in, AssetConfig{ID: "node", Kind: "host"})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, c := range v.components {
		got = append(got, c.Scope+" "+c.Name+" "+c.Version)
	}
	slices.Sort(got)
	want := "homebrew openssl@3 3.4.1_1|homebrew openssl@3 3.5.0|macos com.google.chrome 143.0.1|macos com.maker.draw 7.1|macos macos 26.1"
	if strings.Join(got, "|") != want {
		t.Errorf("%s", strings.Join(got, "|"))
	}
	if advisoryScope("macOS") != "macos" || advisoryScope("Homebrew") != "homebrew" || advisoryScope("macOS:26") != "" || !scopeCovered([]string{"macOS"}, "macos") {
		t.Error("the names of the ecosystems are not understood")
	}
	if _, err := (macHost{t.TempDir(), time.Now}).read(); err == nil {
		t.Error("an empty disk gave a report")
	}
}
