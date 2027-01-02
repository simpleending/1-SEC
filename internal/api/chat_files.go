package api

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"slices"
	"strings"

	"github.com/1sec-project/1sec/internal/modules/llmfirewall"
)

const chatFilesMost = 20 // in one request

// chatPart is a picture or document in a message, in the forms that the chat
// interfaces use.
type chatPart struct {
	ImageURL json.RawMessage `json:"image_url"` // an address, or an object with one
	File     struct {
		Data   string `json:"file_data"`
		Name   string `json:"filename"`
		ID     string `json:"file_id"`
		Format string `json:"format"`
	} `json:"file"`
	Source struct {
		MediaType string `json:"media_type"`
		Data      string `json:"data"`
		URL       string `json:"url"`
	} `json:"source"`
	Title string `json:"title"`
}

// files takes the pictures and documents out of a request. Only what is inside
// the request is read. An address is never asked for its file.
func (b liteLLMRequest) files() (files []llmfirewall.CheckFile, left int) {
	known := map[string]bool{}
	add := func(content, kind, name string, earlier bool) {
		if content == "" || known[content] {
			return
		}
		known[content] = true
		if len(files) == chatFilesMost {
			left++
			return
		}
		mime, data := fileData(content)
		if len(data) == 0 {
			left++
			return
		}
		if mime == "" {
			mime = kind
		}
		files = append(files, llmfirewall.CheckFile{Name: firstOf(name, "a file in the chat"), Type: mime, Data: data, Earlier: earlier})
	}
	last := 0
	for i, message := range b.Structured {
		if message.Role == "user" {
			last = i
		}
	}
	for i, message := range slices.Backward(b.Structured) { // the newest first
		var parts []chatPart
		_ = json.Unmarshal(message.Content, &parts) // one odd field hides no other file
		for _, part := range parts {
			var picture struct {
				URL string `json:"url"`
			}
			if json.Unmarshal(part.ImageURL, &picture.URL) != nil {
				_ = json.Unmarshal(part.ImageURL, &picture)
			}
			add(picture.URL, "", "", i < last)
			add(part.File.Data, part.File.Format, part.File.Name, i < last)
			add(part.Source.Data, part.Source.MediaType, part.Title, i < last)
			for _, elsewhere := range []string{part.File.ID, part.Source.URL} {
				if elsewhere != "" && !known[elsewhere] {
					known[elsewhere] = true
					left++
				}
			}
		}
	}
	for _, picture := range b.Images {
		add(picture, "", "", false)
	}
	return files, left
}

// fileData reads a data: address or plain base64. For any other address there is
// no data.
func fileData(content string) (kind string, data []byte) {
	body := content
	if rest, ok := strings.CutPrefix(content, "data:"); ok {
		head, after, _ := strings.Cut(rest, ",")
		kind, _, _ = strings.Cut(head, ";")
		if !strings.HasSuffix(head, ";base64") {
			text, err := url.PathUnescape(after)
			if err != nil {
				return kind, nil
			}
			return kind, []byte(text)
		}
		body = after
	}
	body = strings.TrimRight(strings.TrimSpace(body), "=")
	for _, form := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
		if data, err := form.DecodeString(body); err == nil {
			return kind, data
		}
	}
	return kind, nil
}
