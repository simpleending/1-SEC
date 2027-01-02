package llmfirewall

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
)

// Groups of findings. Each has its own action in chat_check.actions.
const (
	groupAttacks      = "attacks"           // firm signs of an attack on the assistant
	groupSuspected    = "suspected_attacks" // weaker signs, and the chat classifier alone
	groupPlanted      = "planted_orders"    // orders to the assistant inside something it reads
	groupPromptLeak   = "prompt_leak"
	groupSecrets      = "secrets"
	groupPersonal     = "personal_data"
	groupLinks        = "links"
	groupUnsafeOutput = "unsafe_output"
)

// Actions. Every group starts with observe.
const (
	actionOff     = "off"
	actionObserve = "observe"
	actionMask    = "mask" // only for keys, personal data and own words
	actionBlock   = "block"
)

var checkGroups = []string{groupAttacks, groupSuspected, groupPlanted, groupPromptLeak, groupSecrets,
	groupPersonal, groupLinks, groupUnsafeOutput}

const (
	defaultCheckTime = 2 * time.Second
	checkTimeMin     = 50
	checkTimeMax     = 10000 // the API closes an answer after 15 seconds
)

type checkSettings struct {
	enabled     bool
	actions     map[string]string
	ifUnchecked string // allow or block
	timeLimit   time.Duration
}

// CheckSettings reads every optional chat setting of this module, contacts
// nobody and names the first mistake.
func CheckSettings(settings map[string]any) error {
	_, err := readChatSettings(settings)
	return err
}

// chatSettings holds the optional parts of the module after they were checked.
type chatSettings struct {
	check     checkSettings
	sensitive sensitiveSettings
	own       []ownRule
	phrases   []string // of own, for answers that grow
	links     linkSettings
	usage     usageSettings
	questions questionSettings
}

func readChatSettings(settings map[string]any) (c chatSettings, err error) {
	if c.check, err = readCheckSettings(settings["chat_check"]); err != nil {
		return c, err
	}
	if c.sensitive, err = readSensitiveSettings(settings["sensitive_text"]); err != nil {
		return c, err
	}
	if c.own, err = readOwnRules(settings["own_rules"]); err != nil {
		return c, err
	}
	c.phrases = growingPhrases(c.own)
	if c.links, err = readLinkSettings(settings["answer_links"]); err != nil {
		return c, err
	}
	if c.usage, err = readUsageSettings(settings); err != nil {
		return c, err
	}
	topics := slices.ContainsFunc(c.own, func(r ownRule) bool { return r.topic != "" })
	if c.questions, err = readQuestionSettings(settings, topics); err != nil {
		return c, err
	}
	stops := func(action string) bool { return action == actionBlock || action == actionMask }
	outside := slices.ContainsFunc(slices.Collect(maps.Values(c.sensitive.kinds)), stops) ||
		slices.ContainsFunc(c.own, func(r ownRule) bool { return stops(r.action) }) || c.questions.harmBlocks() || c.questions.personalWaits() ||
		slices.ContainsFunc(c.usage.limits, func(l usageLimit) bool { return stops(l.action) })
	changes := outside || slices.ContainsFunc(slices.Collect(maps.Values(c.check.actions)), stops)
	switch {
	case outside && !c.check.enabled:
		return c, errors.New("the actions mask and block need chat_check.enabled: true; without it 1-SEC only raises alerts")
	case changes && c.check.enabled && c.check.ifUnchecked == "":
		return c, errors.New("chat_check blocks or masks something, so chat_check.if_unchecked must say what happens to a text that could not be checked: allow or block")
	case c.check.ifUnchecked == "":
		c.check.ifUnchecked = "allow"
	}
	return c, c.checkRefusal()
}

func readCheckSettings(raw any) (checkSettings, error) {
	c := checkSettings{actions: map[string]string{}, timeLimit: defaultCheckTime}
	for _, group := range checkGroups {
		c.actions[group] = actionObserve
	}
	if raw == nil {
		return c, nil
	}
	b, err := settingsBlock("chat_check", raw, "enabled", "actions", "if_unchecked", "time_limit_ms")
	if err != nil {
		return c, err
	}
	if c.enabled, err = b.flag("enabled"); err != nil {
		return c, err
	}
	if value, set := b.values["actions"]; set {
		actions, err := settingsBlock("chat_check.actions", value, checkGroups...)
		if err != nil {
			return c, err
		}
		for group := range actions.values {
			allowed := []string{actionOff, actionObserve, actionBlock}
			if group == groupSecrets || group == groupPersonal {
				allowed = append(allowed, actionMask)
			}
			if c.actions[group], err = actions.oneOf(group, "", allowed...); err != nil {
				return c, err
			}
		}
	}
	if c.ifUnchecked, err = b.oneOf("if_unchecked", "", "allow", "block"); err != nil {
		return c, err
	}
	ms, err := b.number("time_limit_ms", int(defaultCheckTime/time.Millisecond), checkTimeMin, checkTimeMax)
	c.timeLimit = time.Duration(ms) * time.Millisecond
	return c, err
}

// block is one part of the settings whose names have been checked.
type block struct {
	path   string
	values map[string]any
}

func settingsBlock(path string, raw any, known ...string) (block, error) {
	values, ok := raw.(map[string]any)
	if !ok {
		return block{}, fmt.Errorf("%s must be a block of settings", path)
	}
	for _, name := range slices.Sorted(maps.Keys(values)) {
		if !slices.Contains(known, name) {
			return block{}, fmt.Errorf("%s has the unknown setting %q; known are %s", path, truncate(name, 60), strings.Join(known, ", "))
		}
	}
	return block{path, values}, nil
}

func (b block) flag(name string) (bool, error) {
	value, set := b.values[name]
	on, ok := value.(bool)
	if set && !ok {
		return false, fmt.Errorf("%s.%s must be true or false", b.path, name)
	}
	return on, nil
}

func (b block) number(name string, standard, least, most int) (int, error) {
	value, set := b.values[name]
	if !set {
		return standard, nil
	}
	n, ok := value.(int)
	if f, isFloat := value.(float64); isFloat && f == float64(int(f)) {
		n, ok = int(f), true
	}
	if !ok || n < least || n > most {
		return 0, fmt.Errorf("%s.%s must be a whole number from %d to %d", b.path, name, least, most)
	}
	return n, nil
}

func (b block) oneOf(name, standard string, allowed ...string) (string, error) {
	value, set := b.values[name]
	if !set {
		return standard, nil
	}
	// YAML reads a bare off as false.
	if value == false && slices.Contains(allowed, actionOff) {
		value = actionOff
	}
	text, _ := value.(string)
	if !slices.Contains(allowed, text) {
		return "", fmt.Errorf("%s.%s must be one of %s", b.path, name, strings.Join(allowed, ", "))
	}
	return text, nil
}

func (b block) text(name string, most int) (string, error) {
	value, set := b.values[name]
	if !set {
		return "", nil
	}
	text, ok := value.(string)
	if !ok || strings.TrimSpace(text) == "" || len(text) > most {
		return "", fmt.Errorf("%s.%s must be a text of 1 to %d bytes", b.path, name, most)
	}
	return text, nil
}

func (b block) list(name string, count, most int) ([]string, error) {
	value, set := b.values[name]
	if !set {
		return nil, nil
	}
	var texts []string
	ok := true
	switch items := value.(type) {
	case []string:
		texts = items
	case []any:
		for _, item := range items {
			text, isText := item.(string)
			ok = ok && isText
			texts = append(texts, text)
		}
	default:
		ok = false
	}
	for _, text := range texts {
		ok = ok && strings.TrimSpace(text) != "" && len(text) <= most
	}
	if !ok || len(texts) == 0 || len(texts) > count {
		return nil, fmt.Errorf("%s.%s must be a list of 1 to %d texts of at most %d bytes each; put numbers in quotes", b.path, name, count, most)
	}
	return texts, nil
}
