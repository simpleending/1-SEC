package deepfake

import (
	"regexp"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

const maxPictureCodes = 10

// bareAddress is an address without https://, which phones open too.
var bareAddress = regexp.MustCompile(`(?i)^[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z]{2,24}(:\d+)?([/?#]\S*)?$`)

// codeLinks returns the web addresses that the mail reader found in QR codes,
// one on each line.
func codeLinks(event *core.SecurityEvent) string {
	codes, _ := event.Details["picture_codes"].([]any)
	var links []string
	for _, entry := range codes[:min(len(codes), maxPictureCodes)] {
		text, _ := entry.(string)
		text = strings.TrimSpace(text[:min(len(text), 2000)])
		if link := webAddress.FindString(text); link != "" {
			links = append(links, link)
		} else if bareAddress.MatchString(text) {
			links = append(links, "http://"+text)
		}
	}
	return strings.Join(links, "\n")
}

// pictureLinks also counts what was read and what was not.
func (s *Shield) pictureLinks(event *core.SecurityEvent) string {
	codes, _ := event.Details["picture_codes"].([]any)
	s.codesRead.Add(int64(min(len(codes), maxPictureCodes)))
	switch n := event.Details["pictures_not_read"].(type) {
	case int:
		s.unread.Add(int64(max(n, 0)))
	case float64: // the event came through JSON
		s.unread.Add(int64(max(0, min(n, 100))))
	}
	return codeLinks(event)
}
