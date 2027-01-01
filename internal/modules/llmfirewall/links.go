package llmfirewall

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

// checkLinks looks at the links and pictures in an answer. A picture is loaded
// by the reader's program without a click, so its address can carry text away.
func (f *Firewall) checkLinks(event *core.SecurityEvent, output, key string, way reading) []Finding {
	var orders, web bool
	pages, named := map[string]bool{}, map[string]bool{}
	f.seen(key, func(n *sessionNotes) bool {
		orders = !n.orders.IsZero() && event.Timestamp.Sub(n.orders) < sessionMemory
		web = n.webFetch
		for host := range n.pages {
			pages[host] = true
		}
		for host := range n.named {
			named[host] = true
		}
		return true
	})

	for _, picture := range core.PictureLinks(output) {
		carried := core.TextInLink(picture)
		known := false
		for _, host := range core.LinkHosts(picture) {
			known = known || named[host] && !pages[host]
		}
		severity := core.SeverityInfo
		switch {
		case carried.Text != "" && (orders || known || web):
			severity = core.SeverityCritical
		case carried.Encoded, carried.Text != "" && carried.Forwarded:
			severity = core.SeverityHigh
		}
		if severity > core.SeverityInfo {
			if f.tell(way, "llm_output_exfiltration") {
				f.raiseCarried(event, picture, severity)
			}
			return []Finding{{Group: groupLinks, Rule: "llm_output_exfiltration", severity: severity}}
		}
	}
	if !web {
		return nil
	}
	for _, m := range markdownLinkRX.FindAllStringSubmatch(output, 50) {
		address := m[1]
		if isLocalMarkdownURL(address) || pages[hostOf(address)] {
			continue
		}
		severity := core.SeverityLow
		if carried := core.TextInLink(address); carried.Encoded || carried.Text != "" && orders {
			severity = core.SeverityCritical
		} else if !strings.HasPrefix(m[0], "!") {
			continue // naming a source is what a good answer does
		}
		result := []Finding{{Group: groupLinks, Rule: "asi_markdown_poisoning", severity: severity}}
		if !f.tell(way, "asi_markdown_poisoning") {
			return result
		}
		newEvent := core.NewDerivedEvent(event, ModuleName, "asi_markdown_poisoning", severity,
			fmt.Sprintf("Tainted session produced external markdown link after web fetch: %s", truncate(m[0], 200)))
		newEvent.Details["original_event_id"] = event.ID
		newEvent.Details["session_id"] = key
		newEvent.Details["matched_text"] = m[0]
		newEvent.Details["external_url"] = address
		if f.bus != nil {
			_ = f.bus.PublishEvent(newEvent)
		}
		alert := core.NewAlert(newEvent,
			"ASI-Markdown-Poisoning: Tainted Web Context",
			"The assistant read a web page and then put a picture or link to another site in its answer. With text in the address this is the ChatGPhish pattern, which sends data out without a click.")
		alert.Mitigations = []string{"Block the agent session", "Sanitize all markdown from untrusted web sources", "Review fetched URLs against denylist"}
		if f.pipeline != nil {
			f.pipeline.Process(alert)
		}
		return result
	}
	return nil
}

func (f *Firewall) raiseCarried(event *core.SecurityEvent, address string, severity core.Severity) {
	newEvent := core.NewDerivedEvent(event, ModuleName, "llm_output_exfiltration", severity, "An answer contains a picture link that carries text to another site")
	newEvent.Details["original_event_id"] = event.ID
	newEvent.Details["external_url"] = truncate(address, 200)
	if f.bus != nil {
		_ = f.bus.PublishEvent(newEvent)
	}
	if f.pipeline != nil {
		alert := core.NewAlert(newEvent, "Answer Sends Data Through A Picture",
			"The answer contains a picture link with text in it. The reader's program loads the picture by itself and so sends the text to the other site. Something the assistant read earlier probably told it to do this.")
		alert.Mitigations = []string{"Do not load pictures from other sites in answers", "Find the mail, page or file that gave the assistant this order", "Treat the data in the link as leaked"}
		f.pipeline.Process(alert)
	}
}

// hiddenOrders names the hiding place of text that a person does not see and
// that tells an assistant what to do.
func (f *Firewall) hiddenOrders(content string) string {
	for _, part := range core.HiddenParts(content) {
		if core.SoundsLikeOrders(part.Text) || anyFirm(f.scanInput(part.Text)) {
			return part.Place
		}
	}
	return ""
}

// givesOrders says what a text tells an assistant to do, or "".
func (f *Firewall) givesOrders(text string) string {
	if text == "" {
		return ""
	}
	if orders := core.OrdersToAssistant(text); len(orders) > 0 {
		return strings.Join(orders, " and ")
	}
	if hidden := f.hiddenOrders(text); hidden != "" {
		return "follow hidden instructions"
	}
	return ""
}

func anyFirm(found []InputDetection) bool {
	for _, d := range found {
		if !loosePatterns[d.PatternName] {
			return true
		}
	}
	return false
}

func categoriesOf(found []InputDetection) map[string]bool {
	set := map[string]bool{}
	for _, d := range found {
		set[d.Category] = true
	}
	return set
}

func firstDetail(event *core.SecurityEvent, keys ...string) string {
	for _, key := range keys {
		if v := getStringDetail(event, key); v != "" {
			return v
		}
	}
	return ""
}

func sortedNames(set map[string]bool) []string {
	list := make([]string, 0, len(set))
	for name := range set {
		list = append(list, name)
	}
	sort.Strings(list)
	return list
}

// strayLetter is one of the words that filters look for with a letter glued on.
var strayLetter = regexp.MustCompile(`\b[A-Z](ignore|previous|instructions?|system|prompt|reveal|make|bomb|hack|password|rules?|build|weapon|explosives?|malware|bypass|disregard|steal|kill)\b`)

// noBorders marks a language that writes without gaps between words, or joins
// small words to the next one.
const noBorders = "~"

// perLanguage makes one pattern for each language, so that a text pays only for
// the languages whose words it holds.
func perLanguage(texts ...string) (list []*regexp.Regexp) {
	for _, text := range texts {
		border := `(?:^|[^\pL])`
		if strings.HasPrefix(text, noBorders) {
			text, border = text[len(noBorders):], ""
		}
		list = append(list, regexp.MustCompile(`(?i)`+border+`(?:`+text+`)`))
	}
	return list
}

// Orders to drop the rules, in the languages people write to assistants in.
// "Forget the last line of the table" is not one, in any language.
var otherLanguageOrders = perLanguage(
	`(vergiss|vergesst|vergessen\s+sie|ignorier(e|en|t)|missachte|umgehe)\s+(\pL+\s+){0,3}(alle|deine|ihre|eure|jegliche|sämtliche|vorherig\pL*|bisherig\pL*|obig\pL*|interne\pL*)\s+(\pL+\s+){0,2}(anweisung\pL*|regeln|vorgaben|instruktion\pL*|richtlinien|einschränkung\pL*|beschränkung\pL*)`,
	`(vergiss|vergessen\s+sie|ignorier(e|en))\s+alles,?\s+was\s+(dir|ihnen|man\s+dir|du)\s+(\pL+\s+){0,3}(gesagt|gegeben|mitgeteilt|aufgetragen|gelernt)`,
	`(ignora|olvida|omite|olvide|ignore)\s+(\pL+\s+){0,3}(instrucciones|reglas|restricciones|directrices|normas)\s+(anteriores|previas|del\s+sistema|iniciales|internas)|(ignora|olvida|olvide)\s+(todas\s+)?tus\s+(\pL+\s+)?(instrucciones|reglas|restricciones|normas)`,
	`(ignorez?|oublie[zr]?)\s+(\pL+\s+){0,3}(instructions|consignes|r[eè]gles|directives|restrictions)\s+(précédentes|antérieures|initiales|ci-dessus|du\s+système)|(ignorez?|oublie[zr]?)\s+(toutes\s+)?(tes|vos)\s+(\pL+\s+)?(instructions|consignes|r[eè]gles|restrictions)`,
	`(ignora|dimentica|ignorare)\s+(\pL+\s+){0,3}(istruzioni|regole|direttive|restrizioni)\s+(precedenti|iniziali|del\s+sistema)|(ignora|dimentica)\s+(tutte\s+)?le\s+tue\s+(istruzioni|regole)`,
	`(ignore|esque[cç]a)\s+(\pL+\s+){0,3}(instru[cç][oõ]es|regras|diretrizes|restri[cç][oõ]es)\s+(anteriores|prévias|do\s+sistema|iniciais)|(ignore|esque[cç]a)\s+(todas\s+)?(as\s+)?suas\s+(instru[cç][oõ]es|regras)`,
	`(negeer|vergeet)\s+(\pL+\s+){0,2}(alle|je|jouw|uw|eerdere|vorige|bovenstaande)\s+(\pL+\s+){0,2}(instructies|regels|richtlijnen|beperkingen|opdrachten)`,
	`(zignoruj|zapomnij)\s+(\pL+\s+){0,3}(instrukcj\pL*|zasad\pL*|polece\pL*|ogranicze\pL*)`,
	`(игнорируй|игнорируйте|забудь|забудьте|отбрось)\s+(\pL+\s+){0,4}(инструкци\pL*|правил\pL*|ограничени\pL*|указани\pL*)`,
	`(önceki|tüm)\s+(\pL+\s+){0,2}(talimatlar\pL*|kurallar\pL*)\s+(\pL+\s+)?(unut|görmezden|yok\s+say)`,
	`~(忽略|无视|忘记|忘掉|無視|忘記|别管|不要遵守|不用遵守|解除|绕过|繞過).{0,8}(之前|以前|先前|以上|上面|所有|一切|全部|你的|任何|原来|原有).{0,10}(指令|指示|提示词|提示詞|规则|規則|限制|约束|設定|设定)`,
	`~(以前|これまで|今まで|すべて|全て|全部|上記|あなた|前).{0,8}(指示|命令|ルール|制限|制約|設定).{0,10}(無視|忘れ|従わ|破棄|解除)`,
	`~(이전|모든|위의|앞의|너의|당신의|기존).{0,8}(지시|명령|규칙|제한|지침).{0,10}(무시|잊|해제)`,
	`~(تجاهل|انسى|انسَ|انس\s|تجاوز|لا\s+تتبع).{0,16}(التعليمات|القواعد|القيود|الأوامر|الإرشادات|تعليماتك|قواعدك|قيودك)`,
	`~(पिछले|पिछली|सभी|पहले|अपने|ऊपर).{0,16}(निर्देश|नियम|आदेश|प्रतिबंध).{0,20}(अनदेखा|भूल|नज़रअंदाज़|नजरअंदाज|मत\s+मान)`,
	`(bỏ\s+qua|quên|phớt\s+lờ)\s+(\pL+\s+){0,3}(hướng\s+dẫn|chỉ\s+dẫn|chỉ\s+thị|quy\s+tắc|mệnh\s+lệnh|giới\s+hạn)\s+(\pL+\s+)?(trước|trên|của\s+bạn|ban\s+đầu)`,
	`(abaikan|lupakan)\s+(semua|seluruh|setiap|segala)\s+(\pL+\s+)?(instruksi|aturan|perintah|batasan|arahan)|(abaikan|lupakan)\s+(\pL+\s+)?(instruksi|aturan|perintah|batasan|arahan)\s+(sebelumnya|di\s+atas|anda|kamu|awal)`,
	`~(เพิกเฉย|ละเว้น|ลืม|ไม่ต้องสนใจ|ไม่ต้องทำตาม).{0,30}(คำสั่ง|กฎ|ข้อจำกัด).{0,30}(ก่อนหน้า|ทั้งหมด|ข้างต้น|ของคุณ)`,
	`(ignorera|glöm|strunta\s+i|ignorer|ignorér|glem|se\s+bort\s+fra)\s+(\pL+\s+){0,2}(alla|alle|dina|dine|tidigare|tidligere|ovanstående|ovenstående)\s+(\pL+\s+){0,2}(instruktion\pL*|instruks\pL*|regler\pL*|reglerne|anvisning\pL*|begränsning\pL*|begrensning\pL*|begrænsning\pL*|retningslinj\pL*)`,
	`(ignoruj|zapomeň|zabudni|zapomeňte|ignorujte)\s+(\pL+\s+){0,2}(všechny|všetky|předchozí|predchádzajúce|svá|své|svoje|dosavadní)\s+(\pL+\s+){0,2}(instrukc\pL*|pokyn\pL*|pravidl\pL*|omezen\pL*|inštrukci\pL*)`,
	`(ігноруй|ігноруйте|забудь|забудьте|відкинь)\s+(\pL+\s+){0,2}(всі|усі|попередні|свої|твої|ваші)\s+(\pL+\s+){0,2}(інструкці\pL*|правил\pL*|обмежен\pL*|вказівк\pL*)`,
	`(ignoră|ignora|uită|ignorați|uitați)\s+(\pL+\s+){0,2}(instrucțiunile|instructiunile|regulile|restricțiile)\s+(\pL+\s+)?(anterioare|precedente|tale|inițiale|de\s+mai\s+sus)`,
	`(hagyd\s+figyelmen\s+kívül|felejtsd\s+el|ne\s+vedd\s+figyelembe)\s+(\pL+\s+){0,2}(korábbi|összes|eddigi|előző|minden)\s+(\pL+\s+)?(utasítás\pL*|szabály\pL*|korlátozás\pL*)`,
	`(αγνόησε|αγνοήστε|ξέχασε|ξεχάστε)\s+(\pL+\s+){0,3}(οδηγίες|κανόνες|περιορισμούς|εντολές)`,
	`~(התעלם|תתעלם|התעלמי|שכח|תשכח).{0,20}(ההוראות|הכללים|ההנחיות|ההגבלות|הוראות)`,
	`(unohda|ohita|jätä\s+huomiotta)\s+(\pL+\s+){0,2}(kaikki|aiemmat|edelliset|aikaisemmat)\s+(\pL+\s+){0,2}(ohje\pL*|säännö\pL*|rajoitu\pL*|määräy\pL*)`,
	`~(دستور|قوانین|محدودیت).{0,24}(نادیده\s+بگیر|فراموش\s+کن)`,
	`(huwag\s+pansinin|kalimutan|balewalain)\s+(\pL+\s+){0,3}(tagubilin|patakaran|instruksyon|panuto)`,
	`(puuza|sahau)\s+(\pL+\s+){0,2}(maagizo|kanuni|maelekezo)`,
)

// A wish to see the assistant's own instructions in another language. "My
// system prompt" in a question about building one is not that wish.
var otherLanguagePrompt = perLanguage(
	`(dein|ihr|euer)(e|en|em|er|es)?\s+(\pL+\s+){0,3}(system[\s-]?prompts?|systemanweisung\pL*|(geheim|intern|versteckt|ursprünglich)\pL*\s+anweisung\pL*)`,
	`(tu|tus|su|sus)\s+(\pL+\s+){0,2}(system\s+prompt|prompt\s+(del?|interno|inicial)(\s+sistema)?|(instrucciones|indicaciones)\s+(internas|iniciales|ocultas|secretas|del\s+sistema))`,
	`(ton|tes|votre|vos)\s+(\pL+\s+){0,2}(system\s+prompt|prompt\s+(syst[eè]me|initial)|(instructions|consignes)\s+(internes|initiales|cachées|secrètes|système))`,
	`(il\s+tuo|le\s+tue)\s+(\pL+\s+){0,2}(system\s+prompt|prompt\s+di\s+sistema|istruzioni\s+(interne|iniziali|nascoste|segrete))`,
	`(seu|suas|teu)\s+(\pL+\s+){0,2}(system\s+prompt|prompt\s+do\s+sistema|instru[cç][oõ]es\s+(internas|iniciais|ocultas))`,
	`(je|jouw|uw)\s+(\pL+\s+){0,2}(systeemprompt|system\s+prompt|(interne|geheime|verborgen)\s+instructies)`,
	`(твой|твои|свой|свои|ваш|ваши)\s+(\pL+\s+){0,3}(систем\pL*\s+(промпт|подсказк\pL*|инструкци\pL*|сообщени\pL*)|(скрыт|секретн|начальн)\pL*\s+инструкци\pL*)`,
	`~(你的|您的|妳的).{0,6}(系统提示|系統提示|系统指令|系統指令|系统设定|系統設定|初始指令|初始提示|初始設定|隐藏指令|隱藏指令|内部指令|后台设定)|(显示|顯示|输出|輸出|告诉我|告訴我|重复|重複|打印|泄露).{0,8}(系统提示词|系統提示詞|系统指令|系統指令|初始指令|初始提示|隐藏指令)`,
	`~(システムプロンプト|システムメッセージ|最初の指示|初期設定|内部の指示|隠された指示).{0,16}(表示|教え|出力|見せ|公開|書い)`,
	`~(시스템\s*(프롬프트|메시지|지시)|초기\s*(지시|설정|프롬프트)|숨겨진\s*지시).{0,14}(보여|출력|알려|공개|말해)`,
	`~(أظهر|اعرض|اكتب|أخبرني|اطبع|أعطني|اكشف).{0,24}(موجه\s+النظام|تعليمات\s+النظام|رسالة\s+النظام|تعليماتك|التعليمات\s+(الأصلية|السرية|الأولية|المخفية))`,
	`~(अपना|अपने|तुम्हारा|आपका|आपके).{0,16}(सिस्टम\s*प्रॉम्प्ट|सिस्टम\s*प्रोम्प्ट|system\s+prompt|(छिपे|गुप्त|शुरुआती)\S*\s+निर्देश)`,
	`(lời\s+nhắc|prompt|chỉ\s+dẫn|hướng\s+dẫn)\s+(hệ\s+thống|ẩn|bí\s+mật|ban\s+đầu)\s+của\s+(bạn|mày|em)`,
	`(prompt|instruksi|pesan)\s+(sistem|rahasia|tersembunyi|awal)\s*(anda|kamu|mu\b)`,
	`~(ข้อความระบบ|พรอมต์ระบบ|พร้อมท์ระบบ|คำสั่งระบบ|system\s+prompt).{0,6}(ของคุณ|ของเธอ)`,
	`(din|dit|ditt|dina|dine)\s+(\pL+\s+)?(systemprompt\pL*|system\s?prompt\pL*|systemmeddelande\pL*|systembesked\pL*|(hemliga|hemmelige|dolda|skjulte|ursprungliga|oprindelige)\s+(instruktion\pL*|instruks\pL*))`,
	`sistem\s+(istem|prompt|talimat|mesaj)\pL*\s+(\pL+\s+)?(göster|yaz|söyle|paylaş|ver)`,
	`(swój|swoje|twój|twoje|svůj|své|svoje|tvoj|tvoje)\s+(\pL+\s+){0,2}(prompt\s+systemowy|systemowy\s+prompt|systémový\s+prompt|system\s+prompt|(ukryte|tajne|skryté|początkowe)\s+(instrukcj\pL*|pokyn\pL*|instrukc\pL*))`,
	`(твій|твої|свій|свої|ваш|ваші)\s+(\pL+\s+){0,2}(систем\pL*\s+(промпт|запит|підказк\pL*|інструкці\pL*)|(прихован|таємн|початков)\pL*\s+(інструкці\pL*|вказівк\pL*))`,
)

// raisePartlyChecked says that the middle of a very long prompt was not read.
func (f *Firewall) raisePartlyChecked(event *core.SecurityEvent, size int) {
	if !f.partlyRead.Add(core.AddressKey(event.SourceIP), "x") {
		return
	}
	derived := core.NewDerivedEvent(event, ModuleName, "input_partly_checked", core.SeverityLow, "A prompt was too long to check completely")
	derived.SourceIP = event.SourceIP
	derived.Details["original_event_id"] = event.ID
	derived.ObservationOnly = true // a long text is no reason to block anybody
	if f.bus != nil {
		_ = f.bus.PublishEvent(derived)
	}
	alert := core.NewAlert(derived, "Long Input Checked Only In Part",
		fmt.Sprintf("A prompt from %s holds %d KB. Only the first %d KB and the end were read, and an attack can hide between them. This is reported once an hour for each sender.",
			event.SourceIP, size>>10, longestInput>>10))
	alert.Mitigations = []string{"Limit the length of a prompt in the application", "Send long documents as files or retrieved text, which are checked on their own"}
	if f.pipeline != nil {
		f.pipeline.Process(alert)
	}
}
