package injection

import (
	"fmt"

	"github.com/1sec-project/1sec/internal/core"
)

// raisePartlyChecked says that only the start and the end of a very long field
// were read. An attack can hide in the middle, and nobody must believe that it
// was checked.
func (s *Shield) raisePartlyChecked(event *core.SecurityEvent, field string, size int) {
	derived := core.NewDerivedEvent(event, ModuleName, "input_partly_checked", core.SeverityLow,
		fmt.Sprintf("Field %q was too long to check completely", field))
	derived.SourceIP = event.SourceIP
	derived.RequestID = event.RequestID
	derived.Details["original_event_id"] = event.ID
	derived.Details["field"] = field
	if s.bus != nil {
		_ = s.bus.PublishEvent(derived)
	}
	alert := core.NewAlert(derived, "Long Input Checked Only In Part",
		fmt.Sprintf("Field %q from %s holds %d KB. Only the first %d KB and the last %d KB were read, and an attack can hide between them. This is reported once an hour for each sender.",
			field, event.SourceIP, size>>10, core.LongText*3/4>>10, core.LongText/4>>10))
	alert.Mitigations = []string{
		"Limit the size of this field in the application or at the edge",
		"If the field must be this long, check it in the application as well",
	}
	if s.pipeline != nil {
		s.pipeline.Process(alert)
	}
}
