package supplychain

import "strings"

// A small reader for shell commands as they stand in build files and logs. It
// splits words the way a shell does and runs nothing.

// openContext says inside what the end of a text stands: a quote, a "$(" that
// still needs its ")", a backtick, or 0 for plain text.
func openContext(before string) byte {
	var open []byte
	top := func() byte {
		if len(open) == 0 {
			return 0
		}
		return open[len(open)-1]
	}
	for i := 0; i < len(before); i++ {
		c := before[i]
		switch in := top(); {
		case in == '\'':
			if c == '\'' {
				open = open[:len(open)-1]
			}
		case c == '\\':
			i++
		case c == in:
			open = open[:len(open)-1]
		case c == '"' || c == '`' || c == '\'' && in != '"':
			open = append(open, c)
		case c == '(' && i > 0 && strings.IndexByte("$<>", before[i-1]) >= 0:
			open = append(open, ')')
		}
	}
	return top()
}

// pipeline splits a text into the words of each command up to the end of its
// pipeline. inside is what openContext says about the text in front. first is
// where the first command ends. Redirections are words of their own.
func pipeline(s string, inside byte) (stages [][]string, first int) {
	var words []string
	var word strings.Builder
	begun := false
	flush := func() {
		if begun {
			words = append(words, word.String())
		}
		word.Reset()
		begun = false
	}
	endStage := func(at int) {
		flush()
		if len(stages) == 0 {
			first = at
		}
		stages, words = append(stages, words), nil
	}
	i := 0
loop:
	for i < len(s) {
		c := s[i]
		if c == inside {
			break
		}
		switch {
		case c == ' ' || c == '\t' || c == '\r':
			flush()
			i++
		case c == '|':
			if strings.HasPrefix(s[i:], "||") {
				break loop
			}
			endStage(i)
			i++
			if i < len(s) && s[i] == '&' {
				i++
			}
		case c == '&' && !strings.HasPrefix(s[i:], "&>"):
			break loop
		case c == ';' || c == '\n' || c == ')' || c == '#' && !begun:
			break loop
		case c == '<' || c == '>' || c == '&':
			if strings.HasPrefix(s[i:], "<(") || strings.HasPrefix(s[i:], ">(") {
				end := closing(s, i+2)
				word.WriteString(s[i:end])
				begun, i = true, end
				continue
			}
			if strings.Trim(word.String(), "0123456789") == "" { // 2>file
				word.Reset()
				begun = false
			}
			flush()
			n := i
			for n < len(s) && (s[n] == '<' || s[n] == '>' || s[n] == '&') {
				n++
			}
			words, i = append(words, s[i:n]), n
		case c == '\'':
			end := strings.IndexByte(s[i+1:], '\'')
			if end < 0 {
				end = len(s) - i - 1
			}
			word.WriteString(s[i+1 : i+1+end])
			begun, i = true, min(i+end+2, len(s))
		case c == '"':
			begun = true
			for i++; i < len(s) && s[i] != '"'; {
				n := piece(s, i)
				word.WriteString(s[i:n])
				i = n
			}
			i++
		default:
			n := piece(s, i)
			word.WriteString(strings.TrimPrefix(s[i:n], `\`))
			begun, i = true, n
		}
	}
	endStage(min(i, len(s)))
	return stages, first
}

// piece returns the end of one character, or of a whole "$(...)", "${...}" or
// backtick command.
func piece(s string, i int) int {
	switch rest := s[i:]; {
	case strings.HasPrefix(rest, "$("):
		return closing(s, i+2)
	case strings.HasPrefix(rest, "${{"):
		if end := strings.Index(rest, "}}"); end >= 0 {
			return i + end + 2
		}
	case strings.HasPrefix(rest, "${"):
		if end := strings.IndexByte(rest, '}'); end >= 0 {
			return i + end + 1
		}
	case rest[0] == '`':
		if end := strings.IndexByte(rest[1:], '`'); end >= 0 {
			return i + end + 2
		}
	case rest[0] == '\\':
		return min(i+2, len(s))
	}
	return i + 1
}

// closing returns the place behind the ")" that ends the text from i on.
func closing(s string, i int) int {
	depth := 1
	var quote byte
	for ; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\\' && quote != '\'':
			i++
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '(':
			depth++
		case c == ')':
			if depth--; depth == 0 {
				return i + 1
			}
		}
	}
	return len(s)
}
