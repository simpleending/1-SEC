package apifortress

import (
	"regexp"
	"slices"
	"strings"
)

// adminPage matches the pages of administrators. Anybody may open the sign-in
// page there and fetch its pictures, styles and scripts. WordPress answers
// every visitor at admin-ajax.php.
var (
	adminPage = regexp.MustCompile(`(?i)/admin`)
	adminDoor = regexp.MustCompile(`(?i)/admin[\w-]*/(?:(?:api|v\d|auth|oauth2?|accounts?|users?|sessions?)/){0,3}(?:log[-_]?(?:[io]n|out)|sign[-_]?(?:in|out))(?:/index)?(?:\.\w+)?/?$|/wp-admin/admin-(?:ajax|post)\.php$`)
	// Below a list of users, a new password is set for somebody else. Only
	// looking at such a page is harmless there.
	adminForgot     = regexp.MustCompile(`(?i)/admin[\w-]*/(?:(?:(?:api|v\d)/){0,2}(?:auth|oauth2?)/)?` + forgotWords)
	adminForgotPage = regexp.MustCompile(`(?i)/admin[\w-]*/(?:(?:api|v\d|auth|oauth2?|accounts?|users?|sessions?)/){0,3}` + forgotWords)

	assetFolder   = regexp.MustCompile(`(?i)^(?:static|assets|media|css|js|img|images|fonts|dist|build|vendor|_next)$`)
	assetName     = regexp.MustCompile(`(?i)\.(?:css|js|mjs|map|png|jpe?g|gif|svg|ico|webp|woff2?|ttf)$`)
	pictureName   = regexp.MustCompile(`(?i)\.(?:png|jpe?g|gif|svg|ico|webp|woff2?|ttf)$`)
	programPart   = regexp.MustCompile(`(?i)^(?:(?:favicon|logo|main|app|index|styles?|bundle|runtime|polyfills|vendors?|chunk)[\w.~-]*|[\w~-]+\.(?:chunk|bundle|min|[0-9a-f]{8,}))\.(?:css|js|mjs|map|png|jpe?g|gif|svg|ico|webp|woff2?|ttf)$`)
	libraryFolder = regexp.MustCompile(`(?i)^(?:themes?|plugins?|modules?|packages|extensions|public|ui|web|www|libs?|resources?|res|templates?|common|shared|node_modules)$`)

	// Some servers open users.php for /users.php/a.css, and app.json for app.json.js.
	serverPage = regexp.MustCompile(`(?i)\.(?:php\d?|phtml|aspx?|ashx|jspx?|do|action|cgi|cfm|pl|py|rb)$`)
	pageInName = regexp.MustCompile(`(?i)\.(?:php\d?|phtml|aspx?|ashx|jspx?|do|action|cgi|cfm|pl|py|rb|json|xml|csv|sql|txt|ya?ml|xlsx?|pdf|zip)\.\w+$`)
	dataFolder = regexp.MustCompile(`(?i)^(?:users?|accounts?|admins?|customers?|clients?|members?|people|employees?|staff|patients?|orders?|invoices?|payments?|transactions?|reports?|exports?|imports?|downloads?|backups?|logs?|audit\w*|config\w*|settings?|keys?|tokens?|secrets?|sessions?|roles?|permissions?|databases?|db|sql|tables?|files?|documents?|messages?|mails?|debug|console)$`)
)

const forgotWords = `(?:(?:forgot|lost|reset)[-_]?password|password/(?:new|forgot|reset))(?:/index)?(?:\.\w+)?/?$`

// adminFile tells what the name of a page for administrators looks like.
type adminFile int

const (
	adminNoFile  adminFile = iota // a page, also one that only ends like a file
	adminUnsure                   // a file below a folder whose name says nothing
	adminPicture                  // a picture or font; some servers give out records under such a name too
	adminPart                     // a part of the program that everybody may load
)

// adminFileKind looks at the folders between the one of the administrators and
// the file. A server that opens /admin/users for /admin/users/css/a.css would
// otherwise hand out the list under a harmless name.
func adminFileKind(page string) adminFile {
	parts := strings.Split(strings.Trim(page, "/"), "/")
	name := parts[len(parts)-1]
	if !assetName.MatchString(name) || pageInName.MatchString(name) {
		return adminNoFile
	}
	at := slices.IndexFunc(parts, func(part string) bool { return strings.HasPrefix(strings.ToLower(part), "admin") })
	at = max(at, 0)
	folders := parts[at : len(parts)-1]
	if slices.ContainsFunc(folders, serverPage.MatchString) {
		return adminNoFile
	}
	if slices.ContainsFunc(parts[:at], assetFolder.MatchString) {
		return adminPart // /static/admin/css/a.css
	}
	if len(folders) <= 1 {
		if programPart.MatchString(name) {
			return adminPart
		}
		folders = nil
	} else {
		folders = folders[1:]
	}
	inAssets, library, unsure := false, false, false
	for _, part := range folders {
		if assetFolder.MatchString(part) {
			inAssets = true // what stands below it is a file, whatever its name
			break
		}
		if dataFolder.MatchString(part) {
			return adminNoFile
		}
		library = library || libraryFolder.MatchString(part)
		unsure = unsure || !library
	}
	switch {
	case inAssets && !unsure:
		return adminPart
	case pictureName.MatchString(name):
		return adminPicture
	case inAssets:
		return adminUnsure
	}
	return adminNoFile
}

// openAdminPage reports an answer of a page for administrators to a request
// that only they may send. An answer like "sign in first" or "no such page"
// gives nothing away.
func openAdminPage(method, page string, status int) (reads bool, file adminFile, open bool) {
	reads = method == "" || method == "GET" || method == "HEAD"
	if !adminPage.MatchString(page) || adminDoor.MatchString(page) || adminForgot.MatchString(page) || method == "OPTIONS" ||
		status >= 400 && status < 500 || reads && (status >= 300 && status < 400 || adminForgotPage.MatchString(page)) {
		return reads, adminNoFile, false
	}
	file = adminFileKind(page)
	return reads, file, !reads || file != adminPart
}
