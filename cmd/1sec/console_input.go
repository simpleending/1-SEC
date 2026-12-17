package main

// Accept navigation keys and safe ASCII searches. Discard bracketed paste
// across reads instead of treating the pasted text or a newline as input.
type consoleDecoder struct {
	escape string
	paste  bool
	end    int
}

func (d *consoleDecoder) decode(b byte) string {
	if b == 3 || b == 4 {
		return "quit"
	}
	if d.paste {
		const marker = "\x1b[201~"
		switch {
		case b == marker[d.end]:
			d.end++
		case b == 27:
			d.end = 1
		default:
			d.end = 0
		}
		if d.end == len(marker) {
			d.paste = false
			d.end = 0
		}
		return ""
	}
	if b == 27 {
		d.escape = "\x1b"
		return ""
	}
	if d.escape != "" {
		if d.escape == "\x1b" && (b == '[' || b == 'O') {
			d.escape += string(b)
			return ""
		}
		if len(d.escape) < 20 && b >= 0x20 && b <= 0x3f {
			d.escape += string(b)
			return ""
		}
		key := d.escape + string(b)
		d.escape = ""
		switch key {
		case "\x1b[200~":
			d.paste = true
		case "\x1b[A", "\x1bOA":
			return "up"
		case "\x1b[B", "\x1bOB":
			return "down"
		case "\x1b[C", "\x1bOC":
			return "next"
		case "\x1b[D", "\x1bOD", "\x1b[Z":
			return "previous"
		}
		return ""
	}
	switch b {
	case '\t':
		return "next"
	case 8, 127:
		return "backspace"
	case 21:
		return "clear"
	case '\r', '\n':
		return "enter"
	default:
		if b >= 32 && b < 127 {
			return string(b)
		}
	}
	return ""
}
