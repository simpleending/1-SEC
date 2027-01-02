package injection

import (
	"bytes"
	"io"
	"maps"
	"mime"
	"mime/multipart"
	"path"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

const maxFormFiles = 50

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
	rest := body
	defer func() {
		if reported {
			outside = &rest
		}
	}()
	for range maxFormFiles {
		part, err := reader.NextRawPart()
		if err != nil {
			return
		}
		_, named, err := mime.ParseMediaType(part.Header.Get("Content-Disposition"))
		name, isFile := named["filename"]
		if err != nil || !isFile || name == "" {
			continue
		}
		data, err := io.ReadAll(part)
		file := *event
		file.Details = maps.Clone(event.Details)
		delete(file.Details, "body")
		file.Details["filename"] = name
		file.Details["content_type"] = part.Header.Get("Content-Type")
		file.RawData = data
		told := s.checkScriptUpload(&file)
		// Text fields cannot carry every byte. Where some were replaced, or the
		// end is missing, only the search for a script still says something.
		if err != nil || bytes.Contains(data, []byte("\ufffd")) {
			if found := checkEmbeddedScript(data, strings.ToLower(strings.TrimPrefix(path.Ext(name), "."))); found != nil {
				s.reportFile(&file, path.Ext(name), []FileFinding{*found})
				told = true
			}
		} else if s.analyzeFileUpload(&file) {
			told = true
		}
		if told && len(data) > 0 {
			reported, rest = true, strings.Replace(rest, string(data), "", 1)
		}
	}
	return
}
