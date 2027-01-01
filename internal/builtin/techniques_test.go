package builtin

import (
	"maps"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

// 1sec modules techniques must tell the same as the alerts do.
func TestListedTechniquesAreThoseOfTheAlerts(t *testing.T) {
	table, err := os.ReadFile("../core/techniques.txt")
	if err != nil {
		t.Fatal(err)
	}
	for kind, place := range kindsInCode(t) {
		if !strings.Contains(string(table), "\n"+kind+": ") {
			t.Errorf("%s: %s has no line in internal/core/techniques.txt", place, kind)
		}
	}
	listed := map[string]bool{}
	for _, technique := range core.Techniques() {
		for module, kinds := range technique.Modules {
			for _, kind := range kinds {
				listed[module+" "+kind+" "+technique.ID] = true
			}
		}
	}
	var mu sync.Mutex
	missing := map[string]bool{}
	t.Run("stories", func(t *testing.T) {
		for name, story := range nameStories(t) {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				story.play(t, func(_ *core.AlertPipeline, a *core.Alert) {
					ids, _ := a.Metadata["techniques"].(string)
					for id := range strings.SplitSeq(ids, ", ") {
						if alert := a.Module + " " + a.Type + " " + id; id != "" && !listed[alert] {
							mu.Lock()
							missing[alert] = true
							mu.Unlock()
						}
					}
				})
			})
		}
	})
	if len(missing) > 0 {
		t.Errorf("not in internal/core/techniques.txt: %s", strings.Join(slices.Sorted(maps.Keys(missing)), ", "))
	}
}
