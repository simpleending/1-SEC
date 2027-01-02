package injection

import (
	"bytes"
	"io"
	"maps"
	"mime"
	"mime/multipart"
	"path"
	"regexp"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

const maxFormFiles = 50

var emptyLine = regexp.MustCompile(`\n\r?\n`)

// partContent gives the place of the next part's content in a form, searched from
// after the part before it. Another field can hold the same text.
func partContent(body string, after int, boundary string, data []byte) (from, to int) {
	from = after
	from += max(0, strings.Index(body[from:], "--"+boundary))
	if end := emptyLine.FindStringIndex(body[from:]); end != nil {
		from += end[1]
	}
	from += max(0, strings.Index(body[from:], string(data)))
	return from, min(from+len(data), len(body))
}

// checkFormFiles looks at the files inside an ordinary form, as if the source
// had reported each one as an upload. When it reports one, it gives the rest of
// the form without such files.
func (s *Shield) checkFormFiles(event *core.SecurityEvent) (outside *string) {
	body := core.DetailText(event, "body")
	if len(body) < 20 || !strings.HasPrefix(strings.TrimLeft(body, "\r\n"), "--") {
		return nil
	}
	media := core.DetailText(event, "content_type")
	core.VisitHTTPHeaders(event.Details["headers"], func(name, value string) {
		if name == "content-type" && media == "" {
			media = value
		}
	})
	kind, attributes, err := mime.ParseMediaType(media)
	if err != nil || kind != "multipart/form-data" || attributes["boundary"] == "" || len(attributes["boundary"]) > 70 {
		return nil
	}
	body = body[:min(len(body), core.LongText)]
	reader, reported := multipart.NewReader(strings.NewReader(body), attributes["boundary"]), false
	var rest strings.Builder
	copied, from, to := 0, 0, 0
	defer func() {
		if reported {
			rest.WriteString(body[copied:])
			text := rest.String()
			outside = &text
		}
	}()
	for range maxFormFiles {
		part, err := reader.NextRawPart()
		if err != nil {
			return
		}
		data, cut := io.ReadAll(part)
		from, to = partContent(body, to, attributes["boundary"], data)
		_, named, err := mime.ParseMediaType(part.Header.Get("Content-Disposition"))
		name, isFile := named["filename"]
		if err != nil || !isFile || name == "" {
			continue
		}
		file := *event
		file.Details = maps.Clone(event.Details)
		delete(file.Details, "body")
		file.Details["filename"] = name
		file.Details["content_type"] = part.Header.Get("Content-Type")
		file.RawData = data
		told := s.checkScriptUpload(&file)
		// Text fields cannot carry every byte. Where some were replaced, or the
		// end is missing, only the search for a script still says something.
		if cut != nil || bytes.Contains(data, []byte("\ufffd")) {
			if found := checkEmbeddedScript(data, strings.ToLower(strings.TrimPrefix(path.Ext(name), "."))); found != nil {
				s.reportFile(&file, path.Ext(name), []FileFinding{*found})
				told = true
			}
		} else if s.analyzeFileUpload(&file) {
			told = true
		}
		if told && len(data) > 0 {
			reported = true
			rest.WriteString(body[copied:from])
			copied = to
		}
	}
	return
}
