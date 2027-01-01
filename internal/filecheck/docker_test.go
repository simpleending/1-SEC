package filecheck

import (
	"strings"
	"testing"
)

// The verdicts follow BuildKit: what a real build does decides what is right here.
func TestDockerfileReading(t *testing.T) {
	const user = "docker-root-user"
	root := "FROM a:1\nUSER app\n"
	for name, s := range map[string]sample{
		"placeholder in sed":         {user, Fail, root + "RUN sed -i 's/<<VERSION>>/1/' f\nUSER root"},
		"here-string":                {user, Fail, root + "RUN cat <<<WORD\nUSER root"},
		"shift":                      {user, Fail, root + "RUN echo $((1<<N))\nUSER root"},
		"quoted sign":                {user, Fail, root + "RUN echo \"<<EOF\"\nUSER root"},
		"sign inside a word":         {user, Fail, root + "RUN echo a<<EOF\nUSER root"},
		"open quote":                 {user, Fail, root + "RUN cat <<EOF # don't\nUSER root"},
		"form that BuildKit refuses": {user, Fail, root + "RUN echo ${A:0:3} <<EOF\nUSER root"},
		"in another instruction":     {user, Fail, root + "LABEL a=<<EOF\nUSER root"},
		"two backslashes":            {user, Fail, root + "RUN echo \\\\\nUSER root"},
		"folder of Windows":          {user, Fail, root + "COPY app C:\\\\app\\\\\nUSER ContainerAdministrator"},
		"blank after the sign":       {user, Pass, "FROM a:1\nUSER root\nRUN echo \\  \nUSER app\nUSER app"},
		"sign on its own line":       {user, Fail, root + "\\\nUSER root"},
		"word cut in two":            {user, Fail, root + "US\\\nER ro\\\not"},
		"comment in between":         {user, Fail, root + "USER \\\n  # USER app\n\n  root"},
		"here-document":              {user, Pass, "FROM a:1\nUSER app\nRUN <<EOF\nUSER root\nEOF"},
		"here-document with a blank": {user, Pass, "FROM a:1\nUSER app\nRUN cat << EOF\nUSER root\nEOF"},
		"quoted here-document":       {user, Pass, "FROM a:1\nUSER app\nRUN <<'E F' cat\nUSER root\nE F"},
		"two here-documents":         {user, Pass, "FROM a:1\nUSER app\nCOPY <<A <<B /x/\nUSER root\nA\nUSER root\nB"},
		"tabs before the end":        {user, Fail, root + "RUN <<-EOF\n\tx\n\tEOF\nUSER root"},
		"blank after the end":        {user, Pass, "FROM a:1\nUSER app\nRUN <<EOF\nEOF \nUSER root\nEOF"},
		"here-document in ONBUILD":   {user, Pass, "FROM a:1\nUSER app\nONBUILD RUN <<EOF\nUSER root\nEOF"},
		"escape directive":           {user, Fail, "# escape=`\nFROM a:1\nUSER app\nRUN dir C:\\\nUSER root"},
		"escape directive joins":     {user, Pass, "# syntax=docker/dockerfile:1\n# escape=`\nFROM a:1\nUSER app\nRUN echo `\nUSER root"},
		"directive comes too late":   {user, Fail, "# a comment\n# escape=`\nFROM a:1\nUSER app\nRUN echo `\nUSER root"},
		"ONBUILD USER hides root":    {user, Fail, "FROM a:1\nUSER root\nONBUILD USER app"},
		"ONBUILD USER root":          {user, Pass, "FROM a:1\nUSER app\nONBUILD USER root"},
		"ONBUILD of a stage":         {user, Fail, "FROM a:1 AS b\nONBUILD USER root\nFROM b\nRUN true"},
		"nested default":             {user, Fail, "FROM a:1\nUSER ${B:-${A:-root}}"},
		"ENV wins over ARG":          {user, Fail, "FROM a:1\nENV U=root\nARG U=app\nUSER $U"},
		"ENV of an earlier stage":    {user, Fail, "FROM a:1 AS b\nENV U=root\nFROM b\nUSER $U"},
		"old value in one line":      {user, Fail, "FROM a:1\nENV U=root\nENV U=app V=$U\nUSER $V"},
		"empty user":                 {user, Fail, "FROM a:1\nUSER app\nARG U=\nUSER $U"},
		"no default":                 {user, Unknown, "FROM a:1\nARG U V=app\nUSER $U"},
		"escaped sign":               {user, Pass, "FROM a:1\nENV U=root\nUSER '$U'"},
		"cut value":                  {user, Unknown, "FROM a:1\nENV U=root\nUSER ${U#r}"},
		"account with number 0":      {user, Fail, "FROM a:1\nRUN useradd -o -u 0 app\nUSER app"},
		"account line with 0":        {user, Fail, "FROM a:1\nRUN echo 'app:x:0:0::/:/bin/sh' >> /etc/passwd\nUSER app"},
		"account with number 1000":   {user, Pass, "FROM a:1\nRUN useradd -u 1000 app\nUSER app"},

		"unzip next to passwd":    {"docker-set-password", Pass, "FROM a:1\nRUN echo 'app:x:1:1' >> /etc/passwd && unzip a.zip -d /app"},
		"search in passwd":        {"docker-set-password", Pass, "FROM a:1\nRUN grep -q app /etc/passwd || useradd -d /home/app app"},
		"locked account":          {"docker-set-password", Pass, "FROM a:1\nRUN useradd -p '!' app"},
		"passwd with path":        {"docker-set-password", Fail, "FROM a:1\nRUN true && /usr/bin/passwd -d root"},
		"printf":                  {"docker-set-password", Fail, "FROM a:1\nRUN printf 'root:toor' | chpasswd"},
		"here-string as password": {"docker-set-password", Fail, "FROM a:1\nRUN chpasswd <<<root:toor"},

		"address with a default":  {"docker-add-url", Fail, "FROM a:1\nARG URL=https://a.example/x.tgz\nADD $URL /x"},
		"address without default": {"docker-add-url", Unknown, "FROM a:1\nARG URL\nADD $URL /x"},
		"address in a list":       {"docker-add-url", Fail, "FROM a:1\nADD [\"https://a.example/x\", \"/x\"]"},
		"address with .git in it": {"docker-add-url", Fail, "FROM a:1\nADD https://a.example/x?a=.git# /x"},
		"folder":                  {"docker-add-url", Pass, "FROM a:1\nARG D=src\nADD $D /x"},

		"login in RUN":            {"docker-secret-value", Fail, "FROM a:1\nRUN git clone https://bob:ghp_" + "abcdefghijklmnopqrstuvwxyz0123456789@github.com/o/r"},
		"key in a file":           {"docker-secret-value", Fail, "FROM a:1\nCOPY <<EOF /k\n-----BEGIN PRIVATE KEY-----\nEOF"},
		"secret through ARG":      {"docker-secret-value", Fail, "FROM a:1\nARG P=hunter2\nENV DB_PASSWORD=$P"},
		"name of a secret object": {"docker-secret-value", Unknown, "FROM a:1\nENV DB_SECRET=prod-db-credentials"},

		"pipe at the end of a line":   {"docker-run-download", Fail, "FROM a:1\nRUN <<EOF\ncurl https://a.example/x |\n  sh\nEOF"},
		"here-document with one join": {"docker-run-download", Fail, "FROM a:1\nRUN <<EOF\ncurl https://a.example/x \\\n  | sh\nEOF"},
		"ports":                       {"docker-ssh-server", Fail, "FROM a:1\nEXPOSE 20-25"},
		"port of a variable":          {"docker-ssh-server", Fail, "FROM a:1\nARG P=22\nEXPOSE $P"},
		"ONBUILD download":            {"docker-run-download", Fail, "FROM a:1\nUSER app\nONBUILD RUN curl https://a.example/x | sh"},
	} {
		if got := status(t, "Dockerfile", s.text, s.check); got != s.want {
			t.Errorf("%s: %s is %s, want %s", name, s.check, got, s.want)
		}
	}
	// One secret that two lines hand on is one finding.
	r, _ := Stream(strings.NewReader("FROM a:1\nARG DB_PASSWORD=hunter2\nENV DB_PASSWORD=$DB_PASSWORD\n"), "Dockerfile")
	if got := r.Checks["docker-secret-value"].Fail; got != 1 {
		t.Errorf("a secret that is handed on gives %d findings", got)
	}
}

func TestDockerfileFaults(t *testing.T) {
	for text, want := range map[string]string{
		"FROM a:1\nRUN <<EOF\ntrue\nUSER root\n":                  `"EOF" is never closed`,
		"FROM a:1\nRUN echo $(( 1 << 3 ))\nUSER root\n":           `"3" is never closed`, // BuildKit reads it so, too
		"FROM a:1\nUSER app\nRUN echo <<VERSION>> f\nUSER root\n": "is never closed",
		"# escape=x\nFROM a:1\n":                                  "escape is wrong",
		"# escape=`\n# escape=\\\nFROM a:1\n":                     "given twice",
		"FROM a:1\nUSER app\nINCLUDE other.Dockerfile\n":                    `"INCLUDE"`,
	} {
		r, err := Stream(strings.NewReader(text), "Dockerfile")
		if err != nil || !r.Incomplete() || len(r.Notes) != 1 || !strings.Contains(r.Notes[0].Text, want) {
			t.Errorf("%q: %+v, want an incomplete note with %s", text, r.Notes, want)
		}
		if r.Checks["docker-root-user"].Pass != 0 {
			t.Errorf("%q passes, although a part was not read", text)
		}
	}
	r, _ := Stream(strings.NewReader("FROM a:1\nRUN <<A <<'B'\nA\nB\nUSER app\n"), "Dockerfile")
	if len(r.Notes) != 0 {
		t.Errorf("a good file has notes: %+v", r.Notes)
	}
}
