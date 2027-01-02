package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// The output jira opens one issue for each alert, in Jira Cloud and in Jira Data
// Center. Both take the version 2 of the interface, where a description is text.
// 1-SEC does not close issues.

var (
	jiraProject = regexp.MustCompile(`^[A-Z][A-Z0-9_]{1,79}$`)
	jiraMarkup  = regexp.MustCompile(`(?i)\{(noformat)[^}]*\}`)
)

const (
	defaultJiraIssue = "Task"
	jiraTitle        = 240 // Jira takes 255 characters
)

func (o OutputConfig) checkJira() error {
	if !jiraProject.MatchString(o.Project) {
		return fmt.Errorf("project must be the key of a Jira project, such as SEC; got %q", plainText(o.Project, 40))
	}
	if o.IssueType != "" && (len(o.IssueType) > 60 || plainText(o.IssueType, 60) != o.IssueType) {
		return fmt.Errorf("issue_type %q is not the name of an issue type, such as Task", plainText(o.IssueType, 60))
	}
	if u, err := url.Parse(o.URL); err == nil && strings.Contains(u.Path, "/rest/") {
		return errors.New("url takes only the start of the address, such as https://company.atlassian.net")
	}
	return nil
}

// jiraProblem is what Jira says about a request that it does not take. Somebody
// can repair it, so the alert waits.
func jiraProblem(status int, data []byte) error {
	var said struct {
		Messages []string          `json:"errorMessages"`
		Fields   map[string]string `json:"errors"`
	}
	_ = json.Unmarshal(data, &said)
	for _, field := range slices.Sorted(maps.Keys(said.Fields)) {
		said.Messages = append(said.Messages, field+": "+said.Fields[field])
	}
	text := plainText(strings.Join(said.Messages, "; "), 300)
	if text == "" {
		text = "no reason given"
	}
	return fmt.Errorf("Jira answered HTTP %d: %s", status, text)
}

// jiraHas asks for an issue with the label of this alert, because after a lost
// answer there can be one already. Jira needs some seconds to find a new one.
func (s *httpOutput) jiraHas(ctx context.Context, key string) (bool, error) {
	query := url.Values{"jql": {fmt.Sprintf(`project = "%s" AND labels = "%s"`, s.project, key)}, "fields": {"labels"}, "maxResults": {"1"}}.Encode()
	// The first address is the one of Jira Cloud, which took the second one away.
	// Jira Data Center knows only the second.
	status, data, err := s.exchange(ctx, http.MethodGet, s.url+"/rest/api/2/search/jql?"+query, nil)
	if err == nil && status == http.StatusNotFound {
		status, data, err = s.exchange(ctx, http.MethodGet, s.url+"/rest/api/2/search?"+query, nil)
	}
	if err != nil {
		return false, err
	}
	var found struct {
		Issues *[]struct {
			Fields struct {
				Labels []string `json:"labels"`
			} `json:"fields"`
		} `json:"issues"`
	}
	switch {
	case status >= 500 || status == http.StatusTooManyRequests:
		return false, fmt.Errorf("Jira answered HTTP %d", status)
	case status != http.StatusOK:
		return false, jiraProblem(status, data)
	case json.Unmarshal(data, &found) != nil || found.Issues == nil:
		return false, errNoJira
	}
	return len(*found.Issues) > 0 && slices.Contains((*found.Issues)[0].Fields.Labels, key), nil
}

func (s *httpOutput) jira(ctx context.Context, n ticketNote) (int, error) {
	key := strings.Join(strings.Fields(n.Key), "-") // a label holds no space
	if has, err := s.jiraHas(ctx, key); err != nil {
		return 0, err
	} else if has {
		return http.StatusOK, nil
	}
	title := []rune("1-SEC: " + n.Alert.Title)
	// The text can hold what an attacker wrote. Without this, Jira would read it as
	// markup, with links, pictures and mentions of people.
	text := "{noformat}\n" + jiraMarkup.ReplaceAllString(n.text(), "($1)") + "\n{noformat}"
	body, err := json.Marshal(map[string]any{"fields": map[string]any{
		"project": map[string]string{"key": s.project}, "issuetype": map[string]string{"name": s.issueType},
		"summary": string(title[:min(len(title), jiraTitle)]), "description": text,
		"labels": []string{"1-SEC", "1sec-" + strings.ToLower(n.Alert.Severity), key}}})
	if err != nil {
		return 0, fmt.Errorf("%w: %v", errWebhookTarget, err)
	}
	status, data, err := s.exchange(ctx, http.MethodPost, s.url+"/rest/api/2/issue", body)
	var made struct {
		Key string `json:"key"`
	}
	switch {
	case err != nil:
		return 0, err
	case status >= 500 || status == http.StatusTooManyRequests:
		return status, nil
	case status != http.StatusCreated && status >= 300:
		return 0, jiraProblem(status, data)
	case status != http.StatusCreated || json.Unmarshal(data, &made) != nil || made.Key == "":
		return 0, errNoJira
	}
	return status, nil
}

var errNoJira = errors.New("the answer does not come from Jira; check the address")
