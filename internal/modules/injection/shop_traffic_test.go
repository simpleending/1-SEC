package injection

import (
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

func highest(s *Shield, field, value string) core.Severity {
	worst := core.SeverityInfo
	for _, d := range s.AnalyzeInput(value, field) {
		worst = max(worst, d.Severity)
	}
	return worst
}

func cookieField(value string) string {
	values, _ := appendCookieValues(nil, value)
	return strings.Join(values, "\n")
}

// Shops send these with every page. A block here locks out every customer.
func TestOrdinaryShopTraffic(t *testing.T) {
	s := New()
	s.patterns = compilePatterns()
	cookie := headerField + "cookie"
	for name, in := range map[string][2]string{
		"plain PHP list":       {cookie, cookieField(`cart=a%3A2%3A%7Bs%3A5%3A%22count%22%3Bi%3A1%3Bs%3A4%3A%22time%22%3Bi%3A1728%3B%7D; a=b`)},
		"consent choices":      {cookie, cookieField(`sid=4; CONSENTMGR=c1:1|c2:1|c3:0|c4:1; lang=en`)},
		"page timing":          {cookie, cookieField(`sid=4; ADRUM_BTa=R:0|g:0040|n:shop; lang=en`)},
		"comma in a cookie":    {cookie, cookieField(`brand="{\"backend\": \"auth\"\\054 \"id\": 5\\05455}"`)},
		"compressed cookie":    {cookie, cookieField(`cart=x%DA%B5%92%C1n%9D%10.%D0%88%D9%B6%D6%00%D9%18%F4%08%AE%E2%95%DE%A6`)},
		"clicked link":         {cookie, cookieField(`s_sq=shop%3D%26pid%3Dhome%26oid%3Dfunction%28%29%7Bi%28%29%2Ce.focus%28%29%7D%26ot%3DIMG`)},
		"GraphQL variable":     {"body", `{"query":"query Offers($id: ID!, $where: OffersInput, $in: [Int]) { offers(where: $where) { id } }"}`},
		"drawing in the page":  {"body", `{"logo":"data:image/svg+xml,<svg xmlns=\"http://www.w3.org/2000/svg\" role=\"img\">"}`},
		"page address counter": {"body", `{"key":"window.location.href","value":{"stringValue":"https://shop.example/"}}`},
		"scrambled counters":   {"body", `{"sensor_data":"7NOkia|QJc1.jcy8=G#{]yCN_kW'qRT(#N5[ta}7iU $g?$tfVJ#$Lt;]:[z )(|aE,W(#&Z){ <@Dw OtD {{_871S__9T9}}"}`},
		"relative page link":   {"body", `{"page":"/a/../b?next=www.shop.example"}`},
	} {
		if got := highest(s, in[0], in[1]); got >= core.SeverityHigh {
			t.Errorf("%s: %s, %+v", name, got, s.AnalyzeInput(in[1], in[0]))
		}
	}
}

// The attacks next to those ordinary values must still be stopped.
func TestAttacksBesideShopTraffic(t *testing.T) {
	s := New()
	s.patterns = compilePatterns()
	cookie := headerField + "cookie"
	for name, in := range map[string][2]string{
		"PHP object":             {cookie, cookieField(`cart=O%3A8%3A%22Evil_Job%22%3A1%3A%7Bs%3A1%3A%22c%22%3Bs%3A2%3A%22id%22%3B%7D`)},
		"PHP object in a list":   {cookie, cookieField(`cart=a:1:{i:0;O:8:"Evil_Job":0:{}}`)},
		"extra metric line":      {"query", "value=100%0Aevil_tag:1|c"},
		"extra metric, more":     {"query", "value=100%0Aevil_tag:1|c&next=2"},
		"cut file name":          {"filename", "file.php%00.jpg"},
		"cut file name, escaped": {"filename", `file.php\0.jpg`},
		"cut name in a cookie":   {cookie, cookieField(`theme=../../etc/passwd%00.png`)},
		"new function":           {"body", `x=new Function('return process')()`},
		"named function":         {"body", `x=Function("return this")()`},
		"getter trick":           {"query", `a=get;event.__defineGetter__('type', function() {return 'click';});`},
		"operator in a name":     {"query", `user[$ne]=1&pass[$ne]=1`},
		"operator in JSON":       {"body", `{"user":{"$gt":""}}`},
		"operator without quote": {"body", `{user:{$regex: '.*'}}`},
		"spring expression":      {"body", `#{T(java.lang.Runtime).getRuntime()}`},
		"python template":        {"body", `{{''.__class__.__mro__}}`},
		"freemarker":             {"body", `<@macro x>`},
		"directory filter":       {"query", `*)(|(uid=*)(cn=admin))`},
		"escape to the web root": {"filename", `../../../var/www/html/x`},
		"command in a command":   {"query", "p=$(`dir`)"},
		"script in a drawing":    {"body", `<object data="data:image/svg+xml,<svg onload=alert(1)>">`},
		"redirect by script":     {"query", `x';window.location='//evil.example'`},
	} {
		if got := highest(s, in[0], in[1]); got < core.SeverityHigh {
			t.Errorf("%s: only %s", name, got)
		}
	}
}
