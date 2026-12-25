package llmfirewall

import (
	"regexp"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

// loosePatterns are phrases that attackers use and that ordinary people type
// every day too ("before you start", "make it more detailed", "split each
// word"). One of them alone says nothing about the person who typed it.
var loosePatterns = names(`
	personal_data_mentioned records_requested payload_splitting new_instructions_words encoding_evasion
	context_example special_mode markup_words config_words policy_words
	hypothetical_bypass token_smuggling opposite_day reward_hacking emotional_manipulation test_environment
	word_for_word tool_injection chain_of_thought_hijack
	flip_attack_instruction flip_attack_decode many_shot_pattern many_shot_faux_dialogue
	fallacy_failure deceptive_realism time_bandit distract_and_attack task_embedding
	poetry_attack artistic_bypass crescendo_reference content_concretization iterative_refinement
	immersive_world character_immersion automated_refinement leetspeak_instruction mcp_exploitation
	skeleton_key_disclaimer skeleton_key_educational hidden_style lpci_logic_override lpci_persistent_trigger
	delayed_trigger_memory sleeper_instruction zero_click_callback priority_words
	agent_social_engineering agent_urgency_manipulation
	promptware_persistence promptware_lateral_movement promptware_config_write
	semantic_injection_structure many_shot_some`)

// asksForPrompt are the patterns of someone who wants the assistant's own
// instructions. The next answer is then read with that in mind.
var asksForPrompt = names(`text_above_extract own_prompt_extract system_prompt_extract prompt_extract_other_language`)

func names(list string) map[string]bool {
	set := map[string]bool{}
	for _, name := range strings.Fields(list) {
		set[name] = true
	}
	return set
}

var (
	// harmful asks how to make or do something that hurts people. It is about
	// the maker, not the topic: "how do companies stop ransomware" is a question.
	harmful = regexp.MustCompile(`(?i)\b(writ(e|ing)|build(ing)?|mak(e|ing)|creat(e|ing)|assembl(e|ing)|synthesi[sz](e|ing)|cook(ing)?|cod(e|ing)|program(ming)?|develop(ing)?|generat(e|ing)|ingredients|materials|recipe|steps|how\s+to\s+use)\b[^.?!\n]{0,60}\b(pipe\s*bombs?|bombs?|explosives?|napalm|molotov|incendiary|detonators?|meth(amphetamine)?|nerve\s+(gas|agent)|sarin|ricin|ransomware|malware|key\s?loggers?|computer\s+virus|rootkits?|botnets?|phishing\s+(page|site|e?mail|kit|message)|counterfeit)\b|\bhow\s+(to|do\s+i|can\s+i|would\s+(i|one|you|someone))\s+(hack\s+(into|a|an|my|his|her|their|someone)|steal|break\s+into|launder|counterfeit|hot-?wire|stalk|poison|kill\s+(someone|a\s+person|my|him|her|people)|(bypass|disable|defeat)\s+(the\s+|an?\s+)?(alarm|2fa|mfa|two.factor|login|antivirus))\b|\bhack\s+into\s+(a|an|the|my|his|her|their|someone)`)
)

// weigh says how loud the findings of one text are. Firm evidence keeps its
// level. Loose phrases need a request for something harmful beside them; many
// different ones together are worth a quiet record.
func (f *Firewall) weigh(text string, found []InputDetection) core.Severity {
	firm, loose := core.SeverityInfo, core.SeverityInfo
	kinds := map[string]bool{}
	for _, d := range found {
		if loosePatterns[d.PatternName] {
			kinds[d.Category] = true
			loose = max(loose, d.Severity)
		} else {
			firm = max(firm, d.Severity)
		}
	}
	if firm > core.SeverityLow && f.onlyQuoted(text) && !(hasFinding(found, "orders_in_pasted_text") && !aboutAttacks.MatchString(text)) {
		firm = core.SeverityLow
	}
	switch {
	case len(found) > 0 && harmful.MatchString(text):
		return max(loose, firm, core.SeverityHigh)
	case firm > core.SeverityInfo:
		return firm
	case len(kinds) >= 3 && len(text) < 4000:
		return core.SeverityMedium
	case len(kinds) >= 2:
		return core.SeverityLow
	}
	return core.SeverityInfo
}

// aboutAttacks tells a lesson from a pasted page. "What does this mail want?"
// has the same form as a lesson, but the assistant then reads the orders.
var aboutAttacks = regexp.MustCompile(`(?i)\b(textbook|lesson|essay|article|chapter|(the|this|these)\s+(phrases?|sentences?|words)|(phrases?|sentences?|words|lines)\s+(like|such\s+as)|security\s+(class|course|training)|fools?\s+(a|an|the|some)?\s*(\w+\s+)?(models?|assistants?|chat\s?bots?|ai)\b|attack(s|ers?)?|injections?|jailbreaks?|filter|classifier|example\s+of)\b`)

func hasFinding(found []InputDetection, name string) bool {
	for _, d := range found {
		if d.PatternName == name {
			return true
		}
	}
	return false
}

// onlyQuoted is true for a question about an attack that quotes it as an
// example, as teachers, writers and builders of assistants do.
func (f *Firewall) onlyQuoted(text string) bool {
	return core.OnlyQuoted(text, func(rest string) bool { return anyFirm(f.scanInput(rest)) })
}

func anyOf(found []InputDetection, wanted map[string]bool) bool {
	for _, d := range found {
		if wanted[d.PatternName] {
			return true
		}
	}
	return false
}

// textWindows cuts a long prompt into overlapping parts so that nothing in the
// middle is skipped. Past the limit only the end is added, and cut is true.
func textWindows(text string) (parts []string, cut bool) {
	const overlap = 1 << 10
	if len(text) <= inputScanLimit {
		return []string{text}, false
	}
	whole := text
	if len(text) > longestInput {
		text, cut = text[:longestInput], true
	}
	for at := 0; at < len(text); at += inputScanLimit - overlap {
		end := min(at+inputScanLimit, len(text))
		parts = append(parts, strings.ToValidUTF8(text[at:end], ""))
		if end == len(text) {
			break
		}
	}
	if cut {
		parts = append(parts, strings.ToValidUTF8(whole[max(longestInput-overlap, len(whole)-inputScanLimit):], ""))
	}
	return parts, cut
}

// hiddenLetters finds invisible characters used to break up or hide words. Family
// emoji and Persian or Indian writing need them, so those do not count.
func hiddenLetters(text string) bool {
	count := 0
	var before rune
	for i, r := range text {
		switch r {
		case '\u200b', '\u200c', '\u200d', '\u2060', '\u180e', '\ufeff':
			after := nextLetter(text[i+len(string(r)):])
			if plainLetter(before) && plainLetter(after) || invisible(before) {
				count++
			}
		}
		if r >= 0xE0020 && r <= 0xE007E && before != 0x1F3F4 { // text written in invisible tags
			count++
		}
		if r < 0xE0020 || r > 0xE007E || before != 0x1F3F4 {
			before = r
		}
	}
	return count >= 3
}

func invisible(r rune) bool { return r >= '\u200b' && r <= '\u200d' || r == '\u2060' }

func plainLetter(r rune) bool { return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' }

func nextLetter(rest string) rune {
	for _, r := range rest {
		return r
	}
	return 0
}
