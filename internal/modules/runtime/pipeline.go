package runtime

import (
	"regexp"
	"time"
)

// In a script, "base64 -d x | bash" starts two programs that each look harmless.
// pipelines puts the two halves together again.
type pipelines struct {
	recent []pipeHalf
}

type pipeHalf struct {
	parent  uint32
	started time.Time
	line    string
	runs    bool // the shell at the end, not the program that feeds it
}

const maxPipeHalves = 32

var (
	feedsPipe = regexp.MustCompile(`^(\S*/)?(curl|wget)\s+(\S+\s+)*[^\s-]\S*[.:/]|^(\S*/)?base(64|32)\s+([^\n]*\s)?(-\w*[dD]\w*|--decode)\b`)
	// A shell without a script of its own reads its commands from the pipe.
	runsPipe = regexp.MustCompile(`^(sudo\s+(-[a-zA-Z]+\s+)*)?((\S*/)?env\s+)?(\S*/)?((ba|z|da|k)?sh|python[\d.]*|perl)((\s+-[a-zA-Z]+)*(\s+-)?|(\s+-[a-zA-Z]+)*\s+-[a-zA-Z]*s(\s.*)?)\s*$`)
)

// add returns the whole command when the program is one half of it and the other
// half started from the same parent at the same moment.
func (p *pipelines) add(entry processEntry, detail processDetail) string {
	feeds, runs := feedsPipe.MatchString(detail.commandLine), runsPipe.MatchString(detail.commandLine)
	if !feeds && !runs || entry.ppid == 0 || entry.started.IsZero() {
		return ""
	}
	near := 100 * time.Millisecond
	if runs && detail.place.piped {
		near = 2 * time.Second // a busy computer starts the halves further apart
	}
	half := pipeHalf{entry.ppid, entry.started, detail.commandLine, runs}
	for i := len(p.recent) - 1; i >= 0; i-- {
		other := p.recent[i]
		if other.parent != half.parent || other.runs == runs || other.started.Sub(half.started).Abs() > near {
			continue
		}
		p.recent = append(p.recent[:i], p.recent[i+1:]...)
		if runs {
			return other.line + " | " + half.line
		}
		return half.line + " | " + other.line
	}
	if len(p.recent) == maxPipeHalves {
		p.recent = p.recent[1:]
	}
	p.recent = append(p.recent, half)
	return ""
}
