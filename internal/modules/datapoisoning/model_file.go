package datapoisoning

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"sync/atomic"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/modelfile"
)

// ModelFileStats counts the model files that came with events.
type ModelFileStats struct {
	Clean        int64 `json:"clean"`
	NotFullyRead int64 `json:"not_fully_read"` // no alert; a part was missing or is not read here
	Review       int64 `json:"review"`
	Dangerous    int64 `json:"dangerous"`
}

type modelFileCounts struct{ clean, partly, review, dangerous atomic.Int64 }

func (c *modelFileCounts) stats() ModelFileStats {
	return ModelFileStats{c.clean.Load(), c.partly.Load(), c.review.Load(), c.dangerous.Load()}
}

// checkModelFile reads the bytes of a model that came with an event. An event
// holds at most 1 MB, so mostly this is only the start of the file.
func (g *Guard) checkModelFile(event *core.SecurityEvent, model string) (report modelfile.Report, whole bool) {
	data := event.RawData
	if len(data) == 0 {
		return report, false
	}
	size := int64(0)
	for _, key := range []string{"file_size", "payload_size"} {
		size = cmp.Or(size, int64(getFloatDetail(event, key)))
	}
	size = max(size, 0)
	name := cmp.Or(getStringDetail(event, "filename"), getStringDetail(event, "artifact_name"))
	report = modelfile.ReadStart(data, size, name, modelfile.EventLimits)

	var worst modelfile.Finding
	texts := make([]string, 0, 3)
	for _, f := range report.Findings {
		if f.Level < modelfile.Review {
			break // the worst ones come first
		}
		if len(texts) == 0 {
			worst = f
		}
		if len(texts) < 3 {
			where := ""
			if f.Where != "" {
				where = f.Where + ": "
			}
			texts = append(texts, where+f.What)
		}
	}
	found := strings.Join(texts, "; ")
	switch {
	case worst.Level == modelfile.Danger:
		g.modelFiles.dangerous.Add(1)
		if worst.Kind == modelfile.KindPath {
			g.raiseAlert(event, core.SeverityHigh, "Suspicious Model Artifact Structure",
				fmt.Sprintf("Model %s (%s) reaches for files outside its own folder: %s.", model, report.Format, found),
				"model_artifact_structure")
			break
		}
		g.raiseAlert(event, core.SeverityCritical, "Model File Runs Code When Opened",
			fmt.Sprintf("Model %s (%s) brings a program along: %s. Nothing of it was run here.", model, report.Format, found),
			"model_pickle_rce")
	case worst.Level == modelfile.Review && worst.Kind == modelfile.KindBroken:
		g.modelFiles.review.Add(1)
		g.raiseAlert(event, core.SeverityMedium, "Suspicious Model Artifact Structure",
			fmt.Sprintf("Model %s (%s) is damaged or not what its name says: %s.", model, report.Format, found),
			"model_artifact_structure")
	case worst.Level == modelfile.Review:
		g.modelFiles.review.Add(1)
		g.raiseAlert(event, core.SeverityMedium, "Model File Needs a Look",
			fmt.Sprintf("Model %s (%s) is not proven harmful, and it is not proven clean: %s.", model, report.Format, found),
			"model_file_review")
	case report.Verdict == modelfile.Clean:
		g.modelFiles.clean.Add(1)
	default:
		g.modelFiles.partly.Add(1)
	}
	return report, size == int64(len(data))
}

// checkModelHash compares the hash that was reported with the bytes that came.
// Without the whole file there is nothing to compare.
func (g *Guard) checkModelHash(event *core.SecurityEvent, model string, whole bool) (checked bool) {
	if !whole {
		return false
	}
	sum := sha256.Sum256(event.RawData)
	real := hex.EncodeToString(sum[:])
	for _, key := range []string{"expected_hash", "hash"} {
		reported, ok := core.SHA256Text(getStringDetail(event, key))
		if !ok {
			continue
		}
		if !sameReportedHash(reported, real) {
			g.raiseAlert(event, core.SeverityHigh, "Model File Is Not What Was Reported",
				fmt.Sprintf("The file of model %s has the SHA-256 %s, and the report says %s. Compare it with the maker's own page before you use it.",
					model, truncate(real, 16), truncate(reported, 24)),
				"model_tampering")
			return true
		}
		checked = true
	}
	return checked
}

// modelRules are the formats and makers that an owner allows. Both are empty
// until they are set.
type modelRules struct {
	formats    []string
	publishers map[string]bool
}

func readModelRules(settings map[string]any) (rules modelRules, err error) {
	names, err := core.TextListSetting(settings, "allowed_model_formats")
	if err != nil {
		return rules, err
	}
	if len(names) > 0 {
		if rules.formats, err = modelfile.KnownFormats(names); err != nil {
			return rules, fmt.Errorf("allowed_model_formats: %w", err)
		}
	}
	names, err = core.TextListSetting(settings, "allowed_model_publishers")
	if err != nil {
		return rules, err
	}
	if len(names) > 0 {
		rules.publishers = map[string]bool{}
		for _, name := range names {
			if strings.Contains(name, "/") {
				return rules, fmt.Errorf("allowed_model_publishers: %q must be the maker alone, as in \"meta-llama\"", name)
			}
			rules.publishers[strings.ToLower(name)] = true
		}
	}
	return rules, nil
}

func (g *Guard) checkModelRules(event *core.SecurityEvent, model string, report modelfile.Report) {
	refuse := func(why string) {
		g.raiseAlert(event, core.SeverityMedium, "Model Is Not on Your List",
			fmt.Sprintf("Model %s %s.", model, why), "model_not_allowed")
	}
	if g.modelRules.formats != nil {
		format := report.Format
		if format == "" || format == "unknown" {
			// Without the file only its name is left.
			format = modelfile.FormatByName(cmp.Or(getStringDetail(event, "filename"), getStringDetail(event, "artifact_name")))
		}
		allowed := strings.Join(g.modelRules.formats, ", ")
		if format == "" {
			refuse("was reported without a file or a name that shows its format, so it could not be compared with the formats you allow (" + allowed + ")")
			return
		}
		if !modelfile.Allowed(format, g.modelRules.formats) {
			refuse("has the format " + format + ", and you allow " + allowed)
			return
		}
	}
	if g.modelRules.publishers != nil {
		// The registry checks who writes under a name. The author field is only text.
		maker, _, named := strings.Cut(getStringDetail(event, "model_name"), "/")
		if !named {
			maker = getStringDetail(event, "author")
		}
		if maker == "" {
			refuse("was reported without its maker, so it could not be compared with the makers you allow")
		} else if !g.modelRules.publishers[strings.ToLower(strings.TrimSpace(maker))] {
			refuse("comes from " + core.PlainText(maker, 100) + ", who is not among the makers you allow")
		}
	}
}
