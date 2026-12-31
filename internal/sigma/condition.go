package sigma

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var conditionWord = regexp.MustCompile(`\s*([()|]|[^\s()|]+)`)

type conditionParser struct {
	words      []string
	selections map[string]node
	depth      int
}

func parseCondition(text string, selections map[string]node) (node, error) {
	p := &conditionParser{selections: selections}
	for _, m := range conditionWord.FindAllStringSubmatch(text, -1) {
		p.words = append(p.words, m[1])
	}
	n, err := p.or()
	if err == nil && len(p.words) > 0 {
		if p.words[0] == "|" {
			return nil, errors.New("counting with \"|\" is not supported; use a correlation rule")
		}
		err = fmt.Errorf("unexpected %q", p.words[0])
	}
	return n, err
}

func (p *conditionParser) take(word string) bool {
	if len(p.words) > 0 && strings.EqualFold(p.words[0], word) {
		p.words = p.words[1:]
		return true
	}
	return false
}

func (p *conditionParser) or() (node, error) {
	n, err := p.and()
	any := anyOf{n}
	for err == nil && p.take("or") {
		n, err = p.and()
		any = append(any, n)
	}
	if len(any) == 1 {
		return any[0], err
	}
	return any, err
}

func (p *conditionParser) and() (node, error) {
	n, err := p.unary()
	all := allOf{n}
	for err == nil && p.take("and") {
		n, err = p.unary()
		all = append(all, n)
	}
	if len(all) == 1 {
		return all[0], err
	}
	return all, err
}

func (p *conditionParser) unary() (node, error) {
	if p.depth++; p.depth > maxDepth*8 {
		return nil, errors.New("too long")
	}
	switch {
	case len(p.words) == 0:
		return nil, errors.New("ends too early")
	case p.take("not"):
		n, err := p.unary()
		return not{n}, err
	case p.take("("):
		n, err := p.or()
		if err == nil && !p.take(")") {
			err = errors.New("has an open bracket")
		}
		return n, err
	}
	word := p.words[0]
	if len(p.words) > 2 && strings.EqualFold(p.words[1], "of") {
		p.words = p.words[2:]
		return p.some(word)
	}
	p.words = p.words[1:]
	if n := p.selections[word]; n != nil {
		return n, nil
	}
	return nil, fmt.Errorf("%q is not defined", word)
}

// some reads "1 of them", "2 of selection_*" and "all of filter*".
func (p *conditionParser) some(count string) (node, error) {
	pattern := p.words[0]
	p.words = p.words[1:]
	var names []string
	for name := range p.selections {
		if strings.EqualFold(pattern, "them") {
			if !strings.HasPrefix(name, "_") {
				names = append(names, name)
			}
		} else if ok, _ := path.Match(pattern, name); ok {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("%q fits no selection", pattern)
	}
	sort.Strings(names)
	var nodes []node
	for _, name := range names {
		nodes = append(nodes, p.selections[name])
	}
	if strings.EqualFold(count, "all") {
		return allOf(nodes), nil
	}
	if strings.EqualFold(count, "any") {
		return anyOf(nodes), nil
	}
	n, err := strconv.Atoi(count)
	if err != nil || n < 1 {
		return nil, fmt.Errorf("%q is not a count", count)
	}
	return atLeast{n, nodes}, nil
}

type atLeast struct {
	count int
	nodes []node
}

func (a atLeast) eval(e *Event) bool {
	found := 0
	for _, n := range a.nodes {
		if n.eval(e) {
			if found++; found >= a.count {
				return true
			}
		}
	}
	return false
}
