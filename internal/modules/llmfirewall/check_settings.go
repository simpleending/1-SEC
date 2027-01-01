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
	check checkSettings
}

func readChatSettings(settings map[string]any) (c chatSettings, err error) {
	if c.check, err = readCheckSettings(settings["chat_check"]); err != nil {
		return c, err
	}
	return c, nil
}

func readCheckSettings(raw any) (checkSettings, error) {
	c := checkSettings{actions: map[string]string{}, ifUnchecked: "allow", timeLimit: defaultCheckTime}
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
	blocks := false
	if value, set := b.values["actions"]; set {
		actions, err := settingsBlock("chat_check.actions", value, checkGroups...)
		if err != nil {
			return c, err
		}
		for group := range actions.values {
			if c.actions[group], err = actions.oneOf(group, "", actionOff, actionObserve, actionBlock); err != nil {
				return c, err
			}
			blocks = blocks || c.actions[group] == actionBlock
		}
	}
	choice, err := b.oneOf("if_unchecked", "", "allow", "block")
	if err != nil {
		return c, err
	}
	if choice != "" {
		c.ifUnchecked = choice
	} else if blocks {
		return c, errors.New("chat_check blocks something, so if_unchecked must say what happens to a text that could not be checked: allow or block")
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
