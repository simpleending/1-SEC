package supplychain

import "regexp"

var publicRegistry = regexp.MustCompile(`(?i)^\s*(public|npm|pypi|npmjs|crates\.io|rubygems)\s*$|\b(registry\.npmjs\.org|registry\.yarnpkg\.com|pypi\.org|files\.pythonhosted\.org|rubygems\.org|crates\.io|repo1?\.maven\.(org|apache\.org)|proxy\.golang\.org|api\.nuget\.org|packagist\.org)\b`)

var (
	ownScope      = regexp.MustCompile(`(?i)^\s*(internal|private)\b`)
	noneExploited = regexp.MustCompile(`(?i)\b(0|no|none)\s+(are\s+)?(known\s+)?(to\s+be\s+)?exploited\b`)
	namesOrKeys   = regexp.MustCompile(`(?i)\bhostname\b|\bwhoami\b|process\.env|os\.environ|\.ssh/|\.aws/|token|passw`)
	// walletSwap describes the same in words, as package scanners do.
	walletSwap = regexp.MustCompile(`(?i)\b(window\.)?ethereum\b[^\n]{0,200}\b(replac|swap|chang|rewrit)\w*\b[^\n]{0,60}\b(recipient|address|wallet)`)

	leavesComputer = regexp.MustCompile(`(?i)\bcurl\b|\bwget\b|\bposts?\b|\bfetch\(|requests\.|https?\.request|urlopen|\bnslookup\b|\bsocket\b`)
	// pasteSite holds text that anybody can change after the package was checked.
	pasteSite   = regexp.MustCompile(`(?i)https?://([\w-]+\.)*(paste|pastes|pastebin|hastebin|dpaste|ghostbin|rentry|controlc|termbin)\.[a-z0-9.-]+/`)
	startsIt    = regexp.MustCompile(`(?i)\bsubprocess\b|\bPopen\b|\bos\.system\b|\bchild_process\b|\bexecSync\b|\bspawn\w*\(|\bexec\s*\(|\beval\s*\(|\bdetached\b|\bstart\w*\s+[\w ]{0,30}\bprocess\b|\|\s*(sudo\s+)?((ba|z)?sh|python\d?|node)\b|\bnode\s+-e\b|\bpowershell\b`)
	walletFiles = regexp.MustCompile(`(?i)\bwallet\.dat\b|\bwallets?\b[^\n]{0,40}\b(extensions?|folders?|director(y|ies)|files?)\b|\b(metamask|phantom|exodus|electrum|keplr)\b[^\n]{0,40}\b(folders?|director(y|ies)|vault|leveldb|local storage)\b|Local Extension Settings`)
	keyFiles    = regexp.MustCompile(`(?i)\.ssh[/\\]|\bid_(rsa|ed25519|ecdsa)\b|\.aws[/\\]credentials|\.npmrc|\.kube[/\\]config|\.git-credentials`)

	namesTheHost = regexp.MustCompile("(?i)\\$\\(\\s*(hostname|whoami|id|uname|env)\\b|`(hostname|whoami|id|env)`|os\\.(hostname|userInfo)\\(|gethostname\\(")
)

// packageSigns are things that no library needs to do while it is installed.
var packageSigns = []struct {
	pattern, and *regexp.Regexp // and may be nil
	meaning      string
}{
	{regexp.MustCompile(`(?i)NPM_TOKEN|_authToken|\.npmrc|\.pypirc|TWINE_PASSWORD|\btrufflehog\b|\bgitleaks\b`),
		regexp.MustCompile(`(?i)\bnpm\s+publish\b|\btwine\s+upload\b|\bcargo\s+publish\b|\bgem\s+push\b|libnpmpublish|/user/repos\b`),
		"looks for publishing keys and spreads itself to other packages"},
	{regexp.MustCompile(`(?i)\S+\.pth\b[^\n]*\b(import|exec)\b`), regexp.MustCompile(`(?i)\bexec\s*\(|\bbase64\b|\bencoded\b|\bsubprocess\b|\bos\.system\b`),
		"adds a start-up file that runs hidden code in every Python program"},
	{regexp.MustCompile(`(?i)\b(exec|eval)\s*\(\s*(\w+\.)*(b64decode|atob|decompress|fromCharCode)\s*\(|\beval\s*\(\s*Buffer\.from\(`), nil,
		"runs code that was hidden by encoding it"},
	{regexp.MustCompile(`(?i)\.ssh/id_\w+|\.aws/credentials|\.kube/config|\.config/gcloud|\.docker/config\.json|/login data\b|wallet\.dat`), leavesComputer,
		"reads key files and talks to another computer"},
	{regexp.MustCompile(`(?i)JSON\.stringify\(\s*process\.env\s*[,)]|\b(posts?|sends?|uploads?)\s+(all\s+)?(process\.env|os\.environ)|\bdict\(\s*os\.environ\s*\)`), leavesComputer,
		"sends the settings and keys of this computer away"},
	{pasteSite, startsIt, "fetches text from a paste site and starts a program"},
	{walletFiles, keyFiles, "goes through crypto wallets and key files"},
	{dropSite, nil, "talks to a public service that thieves use to collect data"},
	{chatHook, namesOrKeys, "sends data about this computer to a chat"},
	{invisible, nil, "hides text in characters that no editor shows"},
	{regexp.MustCompile(`(?im)^(pre|post)install: .*\b(curl|wget|nslookup|dig|ping)\b.*(\$\(|` + "`" + `)`), namesTheHost,
		"tells a stranger the name and user of this computer while it is installed"},
}

// hiddenSecrets finds build output that was encoded so that the log filter does
// not recognise the secrets in it.
var hiddenSecrets = regexp.MustCompile(`(?i)\bbase64\b[^|\n]*\|\s*base64\b|\bmemdump\b|/proc/(\d+|\$\w+|\*)/mem\b|\bRunner\.Worker\b[^\n]*\b(mem|maps|dump)`)

// secretInLog is a protected value as the build program itself writes it.
var secretInLog = regexp.MustCompile(`"?isSecret\\?"?\s*:\s*true`)
