package apifortress

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

// Texts that a server should never show to a visitor. Articles and forums quote
// such texts, so an ordinary answer needs a second sign that it comes from this
// server: a line of its own program or a file of it.
var (
	databaseError = regexp.MustCompile(`(?i)you have an error in your sql syntax|\bORA-\d{5}:|\bSQLSTATE\[\w{5}\]|unclosed quotation mark after the character string|unterminated quoted string at or near|PG::\w+Error|PSQLException|SqlException|SQLiteException|\bsqlite3?\.(OperationalError|DatabaseError)|MySQLSyntaxErrorException|supplied argument is not a valid (MySQL|PostgreSQL)|mysqli?_\w+\(\) expects|MongoServerError|quoted string not properly terminated`)
	programLine   = regexp.MustCompile(`(?im)\bin\s+(<b>)?(/|[a-z]:\\)[^\s<>"']{2,300}(</b>)?\s+on line\s+(<b>)?\d+|^\s*at\s+[\w.$<>/]+\s?\([\w$.]+\.(java|kt|scala|cs|js|ts):\d+|^\s*File\s+"[^"\n]{2,300}", line \d+, in\s|^\s*at\s+[\w.$<>]+(\s\[as \w+\])?\s\(?(file://)?(/|[a-z]:\\)[^\n)]{2,300}:\d+:\d+\)?|^\s*at\s+[\w.<>]+\([^)\n]*\)\s+in\s+[a-z]?:?[\\/][^\n]{2,300}:line \d+`)
	phpError      = regexp.MustCompile(`(?i)<b>(warning|notice|fatal error|parse error|deprecated|recoverable fatal error)</b>:\s[^\n]+\sin <b>[^<\n]{2,300}</b> on line <b>\d+</b>`)
	folderTitle   = regexp.MustCompile(`(?i)<title>\s*(index of /|directory listing for /|directory: /)|<h1>\s*(index of /|directory listing for /)`)
	folderUp      = regexp.MustCompile(`(?i)>\s*(\[to )?parent directory\]?\s*<|href="(\.\./|\?C=N;O=D)"`)
	passwordList  = regexp.MustCompile(`^\s*root:[^:\n]*:0:0:[^\n]*\n(?:[^:\n]+:[^:\n]*:\d+:\d+:[^\n]*(?:\n|$)){2,}`)
	phpSettings   = regexp.MustCompile(`(?i)<title>phpinfo\(\)</title>|<title>PHP \d[\d.]* - phpinfo\(\)</title>`)
)

// checkAnswerText reports such a text once a day for each route.
func (f *Fortress) checkAnswerText(event *core.SecurityEvent, method, path string) {
	body, _ := core.ScanText(getStringDetail(event, "response_body"), core.LongText)
	if len(body) < 20 {
		return
	}
	status := completedHTTPStatus(event.Details["status_code"])
	severity, alertType, title, what := core.SeverityMedium, "security_misconfiguration", "", ""
	database, line := databaseError.MatchString(body), programLine.MatchString(body)
	switch {
	case passwordList.MatchString(body):
		severity, alertType, title = core.SeverityHigh, "data_exposure", "Server Gave Out Its List Of Accounts"
		what = "The answer is the file /etc/passwd of a server. Look at the address that was asked: it probably reads any file. Close it, and replace the secrets that this program can read."
	case database && (line || status >= 500):
		title, what = "Database Error Shown To A Visitor", "The answer holds the error text of the database. Attackers use it to read the database step by step. Show a plain message, and look whether the question goes into the query unchecked."
	case line && status >= 400 || phpError.MatchString(body):
		title, what = "Program Error Shown To A Visitor", "The answer holds lines of the program with its files and line numbers. Show a plain message, and switch the debug mode off."
	case folderTitle.MatchString(body) && folderUp.MatchString(body):
		title, what = "List Of Files Shown To A Visitor", "The web server lists the files of a folder. Switch this off, unless the folder is meant to be public. Then add an exception for it."
	case phpSettings.MatchString(body):
		title, what = "PHP Settings Shown To A Visitor", "The page phpinfo() shows versions, paths and environment values. Remove it."
	default:
		return
	}
	page, _, _ := strings.Cut(path, "?")
	if name, _, _, ok := f.place(method, path); ok {
		page = name
	}
	if f.excepted(event, alertType, severity) || !f.toldAnswers.Add(title+" "+method+" "+page, "x") {
		return
	}
	f.raiseAlert(event, severity, title, fmt.Sprintf("%s %s: %s It is reported once a day for each route.", method, truncateStr(page, 150), what), alertType)
}
