package deepfake

import (
	"errors"
	"fmt"
	"maps"
	netmail "net/mail"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/maildomain"
)

// mailSettings is the optional block modules.deepfake_shield.settings.mail.
type mailSettings struct {
	servers []string            // whose Authentication-Results lines count
	own     []string            // the reader's own domains
	watch   []string            // domains to look at once a day; asks DNS
	people  map[string][]string // a name as nameKey writes it -> that person's addresses
	shown   map[string]string   // the same name as the settings write it
	memory  string              // file that remembers senders, as hashes
	newDays int                 // ask registries, and call a domain below this age new; 0 asks nobody
}

var domainName = regexp.MustCompile(`^([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$`)

func readMailSettings(settings map[string]any) (mailSettings, error) {
	m := mailSettings{people: map[string][]string{}, shown: map[string]string{}}
	raw, set := settings["mail"]
	if !set {
		return m, nil
	}
	block, ok := raw.(map[string]any)
	if !ok || len(block) == 0 {
		return m, errors.New("mail must be a settings block with servers, own_domains, watch_domains, people, sender_memory or domain_age")
	}
	for _, name := range slices.Sorted(maps.Keys(block)) {
		if !slices.Contains([]string{"servers", "own_domains", "watch_domains", "people", "sender_memory", "domain_age"}, name) {
			return m, fmt.Errorf("mail.%s is unknown; the block takes servers, own_domains, watch_domains, people, sender_memory and domain_age", core.PlainText(name, 60))
		}
	}
	domains := func(key string) ([]string, error) {
		list, err := core.TextListSetting(block, key)
		if err != nil {
			return nil, fmt.Errorf("mail.%w", err)
		}
		for i, domain := range list {
			list[i] = strings.ToLower(strings.TrimSuffix(domain, "."))
			if len(list[i]) > maildomain.LongestName || !domainName.MatchString(list[i]) {
				return nil, fmt.Errorf("mail.%s: %q is not a host or domain name such as company.example", key, core.PlainText(domain, 80))
			}
		}
		return list, nil
	}
	var err error
	if m.servers, err = domains("servers"); err != nil {
		return m, err
	}
	if m.own, err = domains("own_domains"); err != nil {
		return m, err
	}
	if m.watch, err = domains("watch_domains"); err != nil {
		return m, err
	}
	if len(m.watch) > maxWatchedDomains {
		return m, fmt.Errorf("mail.watch_domains takes at most %d domains", maxWatchedDomains)
	}
	people, err := core.TextListSetting(block, "people")
	if err != nil {
		return m, fmt.Errorf("mail.%w", err)
	}
	for _, text := range people {
		wrong := fmt.Errorf("mail.people: write %q as \"Anna Boss <anna@company.example>\"; more addresses follow after commas", core.PlainText(text, 80))
		list, err := netmail.ParseAddressList(text)
		if err != nil || list[0].Name == "" {
			return m, wrong
		}
		key := nameKey(list[0].Name)
		if !fullName(key) {
			return m, fmt.Errorf("mail.people: %q needs a first and a last name, because one word alone fits too many people", core.PlainText(text, 80))
		}
		for _, a := range list {
			m.people[key] = append(m.people[key], strings.ToLower(a.Address))
		}
		m.shown[key] = list[0].Name
	}
	if value, set := block["sender_memory"]; set {
		if m.memory, _ = value.(string); strings.TrimSpace(m.memory) == "" {
			return m, errors.New("mail.sender_memory must be the path of a file")
		}
	}
	m.newDays, err = readDomainAge(block)
	return m, err
}

var nameLetters = NewDomainSpoofChecker(nil)

// nameKey writes a person's name so that order, accents, capitals and letters
// that look alike make no difference.
func nameKey(name string) string {
	words := strings.FieldsFunc(nameLetters.normalizeHomoglyphs(strings.ToLower(name)), func(r rune) bool {
		return !unicode.IsLetter(r) && r != '\''
	})
	slices.Sort(words)
	return strings.Join(words, " ")
}

// fullName wants two words of two letters, or one in a script without spaces.
func fullName(key string) bool {
	words := strings.Fields(key)
	if len(words) == 1 {
		n := utf8.RuneCountInString(words[0])
		return n >= 2 && n < len(words[0])/2
	}
	return len(words) >= 2 && len(words) <= 6 && len(key) >= 5
}
