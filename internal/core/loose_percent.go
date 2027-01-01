package core

import "strings"

// FixPercent writes a % that begins no hex number as %25. Many servers read
// /sale-50%-off as it stands, while Go's readers refuse the whole text.
func FixPercent(text string) string {
	if !strings.Contains(text, "%") {
		return text
	}
	isHex := func(c byte) bool { return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' }
	var b strings.Builder
	for i := 0; i < len(text); i++ {
		b.WriteByte(text[i])
		if text[i] == '%' && (i+2 >= len(text) || !isHex(text[i+1]) || !isHex(text[i+2])) {
			b.WriteString("25")
		}
	}
	return b.String()
}
