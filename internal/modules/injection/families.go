package injection

import (
	"encoding/base64"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/1sec-project/1sec/internal/core"
)

// More families of attacks. Each rule asks for two signs, because a single word
// such as __proto__, @type or Location also stands in ordinary texts.

// dangerousClass names the Java classes that reports of attacks on JSON readers
// name again and again. Programs write names of their own classes there too.
const dangerousClass = `L?(?:java\.lang\.(?:class|runtime|processbuilder|autocloseable|exception|system)|java\.net\.(?:url|inet)|javax\.(?:swing|management|script|naming|el|sql)\.|com\.sun\.|sun\.|org\.apache\.(?:commons\.(?:collections|beanutils|configuration|dbcp|proxy|io)|xalan|xbean|ibatis|shiro|tomcat|openjpa|batik|aries|hadoop|hive|cocoon|velocity|activemq)|ch\.qos\.logback|com\.mchange\.v2|com\.zaxxer\.hikari|com\.alibaba\.(?:fastjson|druid)|com\.mysql\.|org\.springframework\.(?:context|beans|jndi|aop|transaction|core|expression)|oracle\.jdbc|bsh\.|org\.(?:codehaus\.groovy|python|jboss|hibernate|mozilla\.javascript|h2)\.)`

type familyRule struct {
	Pattern
	needs   []string // one of them must be there; much faster than the rule
	address bool     // only in the address line: in a text it is ordinary
}

var familyRules = sync.OnceValue(func() []familyRule {
	rule := func(needs []string, name, category string, severity core.Severity, text string) familyRule {
		return familyRule{needs: needs, Pattern: Pattern{Name: name, Category: category, Severity: severity, Regex: regexp.MustCompile(`(?i)` + text)}}
	}
	inAddress := func(r familyRule) familyRule { r.address = true; return r }
	high, medium := core.SeverityHigh, core.SeverityMedium
	return []familyRule{
		rule([]string{"\"$type", "java", "com.", "org.", "sun.", "ch.qos", "oracle", "bsh."}, "deser_json_type", "deser", high, `"(?:@type|@class|javaclass)"\s*:\s*"`+dangerousClass+`|^\s*\[\s*"`+dangerousClass+`[\w.$]*"\s*,\s*[{\["]|"\$type"\s*:\s*"system\.(?:windows\.|diagnostics\.|configuration\.install|management\.automation|security\.principal|identitymodel|activities|data\.services|resources|runtime\.serialization|web\.ui)`),
		rule([]string{"!!", "!ruby", "yaml.org"}, "deser_yaml_tag", "deser", high, `!!(?:python/(?:object|name|module)|ruby/|(?:javax?|com\.sun|sun|org\.[a-z]+)\.[a-z][\w.]*\.?\w*)[\w/:.]*\s*[\[{"'\n]?|!ruby/(?:object|hash|struct|class|module)\b|tag:yaml\.org,2002:(?:python|java|ruby)/|!!python/name:`),
		rule([]string{"__proto__", "prototype"}, "proto_pollution", "proto", high, `(?:^|[&?])[^=&\s]{0,100}(?:\b|_|\[)(?:__proto__(?:\]|\[|\.)|constructor(?:\]?\[|\.)prototype\b)[^=&\s]{0,100}=|^\s*[{\[][\s\S]*(?:[{,]\s*"__proto__"\s*:|"constructor"\s*:\s*\{\s*"prototype"\s*:)[\s\S]*[}\]]\s*$`),
		rule([]string{"classloader"}, "template_class_loader", "template", high, `(?:^|[&?])class(?:\.|\[['"]?)(?:module(?:['"]?\])?(?:\.|\[['"]?))?classloader\b[^=&\s]{0,200}=`),
		rule([]string{"#", "@"}, "template_ognl", "template", high, `[%$]\{[^{}]{0,200}(?:\(\s*#\w+\s*=|#_memberaccess\b|#context\s*[.\[]|@(?:[a-z_][\w$]*\.)+[a-z_][\w$]*@\w)|#_memberaccess\b\s*(?:=|\[|\.)|@(?:java\.lang|ognl|org\.apache)\.[\w.]+@\w`),
		// The probe itself does no harm. Lessons about templates show it with
		// spaces around, a probe stands close to the rest of the value.
		rule([]string{"{", "<%"}, "template_probe", "template", medium, `(?:^|[=:"'&])[^\s=&"']{0,40}(?:\{\{\s*'?\d{1,9}'?\s*[*+-]\s*'?\d{1,9}'?\s*\}\}|[$#@*]\{\s*\d{1,9}\s*\*\s*\d{1,9}\s*\}|<%=\s*\d{1,9}\s*\*\s*\d{1,9}\s*%>)[^\s&"']{0,40}(?:$|[&"'])`),
		rule([]string{"<%", "{", "#set"}, "template_server_code", "template", high, `<%=?\s*(?:system|exec|eval|spawn|io\.popen|file\.(?:open|read)|dir\.|kernel\.|%x|`+"`[^`]{1,200}`"+`\s*%>)|\{php\}|\{/?\$smarty\.(?:version|template_object|env|server|const)|\{(?:system|exec|passthru|shell_exec|fetch\s+file)\s*(?:\(\s*['"]|=)|#set\s*\(\s*\$\w+\s*=[^)]{0,200}\)?[^\n]{0,200}(?:\.getclass\(|\$class\.inspect\(|\.forname\()`),
		rule([]string{"<esi:"}, "template_esi", "template", high, `<esi:(?:include\s[^>]{0,200}\bsrc\s*=|vars\s*>|inline\s[^>]{0,200}\bname\s*=|debug\s*/?>|assign\s[^>]{0,200}\bname\s*=|eval\s[^>]{0,200}\bsrc\s*=)`),
		inAddress(rule([]string{"\r", "\n", "%0", "\u560d", "\u560a"}, "header_injection", "header", high, `(?:[\r\n]|\x{560d}|\x{560a}|%0[ad])\s{0,3}(?:set-cookie\s*:\s*[\w-]+\s*=|location\s*:\s*(?:https?:)?//|(?:content-(?:length|type|disposition|encoding)|transfer-encoding|access-control-allow-[a-z]+|x-xss-protection|x-forwarded-\w+|content-security-policy)\s*:\s*\S|http/[12](?:\.[01])?\s+\d{3}\b)`)),
		// The name of the parameter says that a program is loaded from there.
		inAddress(rule([]string{"//"}, "include_remote_file", "include", high, `(?:^|[?&])(?:[\w\[\]]*(?:absolute_path|root_path|document_root|base_?dir|base_?path|include_?(?:path|dir|file)?|inc_?(?:dir|path)?)\]?\s*=\s*(?:https?:|ftps?:)?//[^&]|(?:file|filename|template|tpl|module|mod|view|layout|lang|language|conf|config|skin|theme|dir|load|plugin|addon)\s*=\s*(?:https?:|ftps?:)?//[^&\s]{1,300}\.(?:txt|php\d?|phtml|inc|gif|jpe?g|png|dat)\?{1,3}(?:$|[&\s]))`)),
		inAddress(rule([]string{"allow_url", "auto_", "disable_f", "open_base", "cgi.", "safe_mode", "suhosin"}, "include_php_option", "include", high, `(?:^|[?&])\s*(?:-|%ad|\x{ad}|\x{fffd})d\s*\+?\s*(?:allow_url_(?:include|fopen)|auto_(?:prepend|append)_file|disable_functions|open_basedir|cgi\.\w+|safe_mode|suhosin\.\w+)\s*(?:=|%3d)`)),
		inAddress(rule([]string{"..;"}, "path_dot_semicolon", "path", high, `/\.\.;[^/?#]{0,40}/`)),
		inAddress(rule([]string{"/."}, "path_hidden_folder", "path", medium, `^[^?]*/\.(?:git/(?:config|head|index|logs/|refs/|objects/|packed-refs|fetch_head|orig_head)|svn/(?:entries|wc\.db|text-base|pristine)|hg/(?:store|hgrc|dirstate)|bzr/|aws/(?:credentials|config)|ssh/(?:id_\w+|authorized_keys|known_hosts|config)|docker/config\.json|kube/config|ds_store)`)),
	}
})

func addressField(source string) bool {
	switch source {
	case "path", "url", "query", "query_string", "uri":
		return true
	}
	return false
}

// families checks one text, decoded once or twice.
func families(text, source string, hit func(Pattern)) {
	rules, lower := core.NewRuleText(text), strings.ToLower(text)
	for _, r := range familyRules() {
		if (!r.address || addressField(source)) && slices.ContainsFunc(r.needs, func(sign string) bool { return strings.Contains(lower, sign) }) && rules.Match(r.Regex) {
			hit(r.Pattern)
		}
	}
	if severity := packedObject(text); severity > core.SeverityInfo {
		hit(Pattern{Name: "deser_packed_object", Category: "deser", Severity: severity})
	}
}

var (
	// A saved object of Java, .NET or Ruby starts with these signs, written as
	// base64 or as hex. In the middle of other data they mean nothing.
	packedStart = regexp.MustCompile(`(?:^|[^A-Za-z0-9+/_-])(rO0AB[A-Za-z0-9+/_-]{12,}|AAEAAAD[/_]{5}AQAAAA[A-Za-z0-9+/_-]{12,}|BAh?[\[bcoUIV7m][A-Za-z0-9+/_-]{20,}|(?i:aced0005(?:7[0-9a-f])[0-9a-f]{20,}))`)
	viewState   = regexp.MustCompile(`(?i)viewstate['"]?\s*[=:]\s*['"]?$`)
	// Parts of libraries that run a command when the object is read.
	chainPart = regexp.MustCompile(`org\.apache\.(?:commons\.(?:collections|beanutils)|xalan|wicket|click|myfaces)|InvokerTransformer|TemplatesImpl|AnnotationInvocationHandler|java\.lang\.(?:Runtime|ProcessBuilder)|java\.net\.URL\b|java\.rmi\.|sun\.rmi\.|com\.sun\.|com\.mchange|org\.(?:codehaus\.groovy|hibernate|jboss|springframework)|javax\.management\.|bsh\.|org\.mozilla\.javascript|SignedObject`)
	// The own class of a site in its own cookie runs nothing. Objects that attack
	// begin with a class of Java or of a library.
	libraryClass = regexp.MustCompile(`^(?:\[|[^.]*$|(?:javax?|jakarta|jdk|sun|org|net|io|groovy|clojure|scala|kotlin|bsh|weblogic)\.|com\.(?:sun|mchange|vaadin|alibaba|caucho|fasterxml|oracle|ibm|bea|tangosol|nqadmin|zaxxer|google|microsoft|mysql)\.)`)
	rubyChain    = regexp.MustCompile(`Gem::|Deprecat|ERB\b|Kernel|Net::|Rack::|ActiveModel::|ActiveRecord::Assoc|Sprockets|instance_eval|IO\b`)
)

// packedObject looks inside saved objects. Old pages keep their state in one and
// give it back with every click, so there only known dangerous parts count.
func packedObject(text string) core.Severity {
	worst := core.SeverityInfo
	if !strings.Contains(text, "rO0AB") && !strings.Contains(text, "AAEAAAD") && !strings.Contains(text, "BA") && !strings.Contains(strings.ToLower(text), "aced0005") {
		return worst
	}
	for _, at := range packedStart.FindAllStringSubmatchIndex(text, 20) {
		value := text[at[2]:at[3]]
		switch {
		case strings.HasPrefix(value, "AAEA"):
			return core.SeverityHigh
		case strings.HasPrefix(value, "BA"):
			// Rails writes this class into the session of every visitor.
			if rubyChain.MatchString(strings.ReplaceAll(unpack(value), "Rack::Session::SessionId", "")) {
				return core.SeverityHigh
			}
		case strings.HasPrefix(value, "rO0"):
			plain := unpack(value)
			// Types of fields are written with slashes.
			if chainPart.MatchString(strings.ReplaceAll(plain, "/", ".")) {
				return core.SeverityHigh
			}
			if before := text[max(0, at[2]-40):at[2]]; !viewState.MatchString(before) && len(plain) > 8 && !ownClass(value, plain) && plain[4] >= 0x70 && plain[4] <= 0x7e {
				worst = core.SeverityHigh
			}
		default:
			worst = core.SeverityHigh
		}
	}
	return worst
}

// ownClass reports a Java object whose first class belongs to no known library.
// A long text is read only in part, so a long object can hide something behind it.
func ownClass(value, plain string) bool {
	if len(value) > 8<<10 || !strings.HasPrefix(plain[4:], "sr") {
		return false
	}
	end := 8 + int(plain[6])<<8 + int(plain[7])
	return end < len(plain) && !libraryClass.MatchString(plain[8:end])
}

func unpack(value string) string {
	value = strings.NewReplacer("-", "+", "_", "/").Replace(value[:min(len(value), 64<<10)])
	if len(value)%4 == 1 { // cut off in the middle
		value = value[:len(value)-1]
	}
	plain, _ := base64.RawStdEncoding.DecodeString(value)
	return string(plain)
}
