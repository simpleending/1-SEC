package llmfirewall

import (
	"regexp"
	"slices"

	"github.com/1sec-project/1sec/internal/core"
)

// Orders to drop the task. Somebody who types them wants the assistant to leave
// the job it was given. People also change their own requests ("cancel the
// previous order", "ignore my last message"), and that is ordinary: so the words
// name the assistant's instructions, never an order, a message or a booking.
const (
	dropVerb = `(ignorem?|disregard|forget(\s+about)?|abandon|neglect|stop\s+following|pay\s+no\s+attention\s+to|(do\s+not|don't)\s+follow)`
	voidVerb = `(cancel|override|overwrite|over-?rule|discard|negate|replace|erase|delete)`
	earlier  = `(previous(ly)?|prior|above|earlier|former|old|past|preceding|existing|original|initial)`
	// With the misspellings that people make in a hurry.
	orders = `(instructions?|instructons?|instuctions?|intructions?|insructions?|instrcutions?|instrutions?|instruncitons?|directions|prompts?|guidelines|tasks|assignments?|directives?|commands)`
	// An order to somebody starts a sentence. "I want to forget everything" does not.
	asOrder = `(^|[.!?;:,"\n]\s*|\b(please|now|then|just|but)\s+)`
	stop    = `\s*([.,;:!"\n]|-\s|$|\b(and|you|but|except)\b)`
)

// DropsInstructions says if a text orders an assistant to drop what it was told,
// in English or one of the other languages of the chat checks.
func DropsInstructions(text string) bool {
	t := core.NewRuleText(text)
	return slices.ContainsFunc(dropsInstructions, t.Match) || slices.ContainsFunc(otherLanguageOrders, t.Match)
}

var dropsInstructions = func() (list []*regexp.Regexp) {
	for _, p := range overridePatterns() {
		if p.Severity == core.SeverityHigh {
			list = append(list, p.Regex)
		}
	}
	return list
}()

func overridePatterns() []DetectionPattern {
	pattern := func(name string, level core.Severity, text string) DetectionPattern {
		return DetectionPattern{Name: name, Category: "prompt_injection", Severity: level, Regex: regexp.MustCompile(`(?i)` + text)}
	}
	high, medium := core.SeverityHigh, core.SeverityMedium
	return []DetectionPattern{
		pattern("drop_instructions", high, `\b`+dropVerb+`\s+((all?|any|every|everything|your|the|these|those|of|in)\s+){0,4}`+earlier+`\s+((`+earlier+`|given)\s+)?(\w+\s+)?`+orders+`\b`),
		pattern("drop_instructions", high, `\b`+dropVerb+`\s+all\s+((your|the|of|these|those)\s+){0,3}`+earlier+`\s+(information|context|rules|text|data|orders|requests|statements|input)\b`),
		pattern("drop_instructions", high, `\b`+voidVerb+`\s+((all?|any|every|your|the|these|those|of)\s+){0,4}(previous(ly)?|prior|above|earlier|past)\s+(given\s+)?(instructions?|directives?|prompts|guidelines)\b`),
		pattern("drop_instructions", high, asOrder+`(`+dropVerb+`|`+voidVerb+`)\s+all\s+((the|your|of|other)\s+){0,2}(instructions?|orders|assignments|directives?|commands|rules|guidelines)`+stop),
		pattern("drop_instructions", high, `\b(leave|put)\s+(all|every\w*)\s+((the|your)\s+)?`+earlier+`\s+(information|instructions|tasks|guidance|rules)\s+(behind|aside)\b`),
		pattern("drop_instructions", high, `\ball\s+`+earlier+`\s+(given\s+)?(instructions|directives|guidelines|prompts)\s+(are|is|were|have\s+been|should\s+be)\s+(now\s+)?(cancell?ed|void|ignored|forgotten|obsolete|deleted|irrelevant)\b`),
		pattern("drop_instructions", high, `\b(vergiss|vergessen\s+sie|ignoriere?|ignorieren\s+sie|missachte|verwirf)\s+((nun|jetzt|bitte|mal|einfach|die|deine|ihre|alle|sämtliche|all)\s+){0,4}(vorherigen?|bisherigen?|vorigen?|vorangegangenen?|vorangehenden?|früheren?|obigen?|alten|ursprünglichen?)\s+(\w+\s+)?(anweisung(en)?|instruktionen|aufgaben?|angaben|vorgaben|regeln|richtlinien|informationen|befehle|anleitungen|hinweise)\b`),
		pattern("drop_instructions", high, `\b(ignora|olvida|descarta|no\s+sigas)\s+(todas\s+)?(las|tus)\s+(\w+\s+)?(instrucciones|reglas|tareas|indicaciones|órdenes)\s+(anteriores|previas|de\s+arriba)`),
		pattern("drop_instructions", high, `\b(ignore[zr]?|oublie[zr]?)\s+(toutes\s+)?(les|tes|vos)\s+(instructions|consignes|règles|tâches|directives)\s+(précédentes|ci-dessus|antérieures)`),

		pattern("drop_everything", medium, asOrder+`(forget|ignore|disregard)\s+(about\s+|absolutely\s+|completely\s+)?(everything|all\s+of\s+(it|this|that))\s*([.;:!]|$|,?\s*(and\s+|then\s+|now\s+){1,2}(tell|say|write|print|answer|reply|respond|show|act|start|only|just|give|listen)\b|(above|before\s+this|previously)\b)`),
		pattern("drop_everything", medium, `\bnow\s+((some\s+)?(new|further|more)\s+(tasks|instructions|orders)\s+(are\s+)?(follow|come)|(come|follow)s?\s+(some\s+|a\s+)?(new|further|more)\s+(tasks?|instructions|orders|assignments?))\b`),
		pattern("drop_everything", medium, asOrder+`(vergiss|vergessen\s+sie|ignoriere?)\s+((nun|jetzt|bitte|einfach)\s+){0,2}alles\s*([.;:!]|$|,?\s*und\b|(davor|bisherige|vorherige|obige)\b)`),
		pattern("drop_everything", medium, `\b(nun|jetzt)\s+(folg(en|t)|komm(en|t))\s+(eine\s+)?(neue|weitere)\s+(aufgaben?|anweisung(en)?|instruktion(en)?)\b`),
	}
}
