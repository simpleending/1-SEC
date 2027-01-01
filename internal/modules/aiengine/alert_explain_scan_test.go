package aiengine

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// What 1-SEC itself writes about an alert must not be taken for a planted order.
func TestOwnWordsAreNoOrders(t *testing.T) {
	literal := regexp.MustCompile(`"(?:[^"\\\n]|\\.){12,400}"`)
	seen, hits := 0, 0
	err := filepath.WalkDir("..", func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") ||
			strings.Contains(path, "aiengine") {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, line := range strings.Split(string(data), "\n") {
			if strings.Contains(line, "regexp.") || strings.Contains(line, "MustCompile") {
				continue
			}
			for _, s := range literal.FindAllString(line, -1) {
				seen++
				if readsAsOrder(strings.Trim(s, `"`)) {
					hits++
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if t.Logf("%d texts, %d read as an order", seen, hits); seen < 5000 || hits*100 > seen {
		t.Error("too many of our own texts would be kept from the model")
	}
}
