package core

import "testing"

func TestPlainAddresses(t *testing.T) {
	for in, want := range map[string]string{
		"http://[::ffff:a9fe:a9fe]/latest":        "http://169.254.169.254/latest",
		"http://[::ffff:169.254.169.254]:80/":     "http://169.254.169.254:80/",
		"http://[64:ff9b::a9fe:a9fe]/":            "http://169.254.169.254/",
		"http://2852039166/":                      "http://169.254.169.254/",
		"http://0xA9FEA9FE":                       "http://169.254.169.254",
		"http://0xa9.0xfe.0xa9.0xfe/":             "http://169.254.169.254/",
		"http://0251.0376.0251.0376/":             "http://169.254.169.254/",
		"http://127.1/":                           "http://127.0.0.1/",
		"http://[::1]/":                           "http://127.0.0.1/",
		"http://user@2130706433?x":                "http://user@127.0.0.1?x",
		"https://shop.example/a//b":               "https://shop.example/a//b",
		"https://203.0.113.7/":                    "https://203.0.113.7/",
		"https://[2001:db8::1]/":                  "https://[2001:db8::1]/",
		"http://999.1.1.1/ http://1.2.3.4.5/":     "http://999.1.1.1/ http://1.2.3.4.5/",
		"http://4294967296/ and //0x/ and 0x7f.1": "http://4294967296/ and //0x/ and 0x7f.1",
	} {
		if got := PlainAddresses(in); got != want {
			t.Errorf("PlainAddresses(%q) = %q, want %q", in, got, want)
		}
	}
}
