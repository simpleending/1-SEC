package servicecheck

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/hostcheck"
)

// system writes the files of a made-up computer.
func system(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, text := range files {
		file := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func look(t *testing.T, root string) map[string]Result {
	t.Helper()
	results, _, err := Run(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]Result{}
	for _, r := range results {
		if _, twice := out[r.ID]; twice {
			t.Errorf("%s came twice", r.ID)
		}
		if r.Title == "" || r.Detail == "" || r.File == "" || r.Service == "" || (r.Fix == "") != (r.Status != hostcheck.Fail) {
			t.Errorf("a part is missing: %+v", r)
		}
		out[r.ID] = r
	}
	return out
}

// expect compares the state of every check that is named, and finds the words.
func expect(t *testing.T, name string, got map[string]Result, want map[string]string) {
	t.Helper()
	for id, text := range want {
		status, words, _ := strings.Cut(text, ": ")
		r, ok := got[id]
		if !ok || r.Status != status || !strings.Contains(r.Detail, words) {
			t.Errorf("%s: %s is %q (%s), want %s with %q", name, id, r.Status, r.Detail, status, words)
		}
	}
}

func TestNothingIsInstalled(t *testing.T) {
	root := system(t, map[string]string{"etc/hosts": "127.0.0.1 localhost\n", "etc/mysql/my.cnf": "[client]\nport=3306\n"})
	if got := look(t, root); len(got) != 0 {
		t.Error(got)
	}
	if _, _, err := Run(context.Background(), filepath.Join(root, "missing")); err == nil {
		t.Error("a missing folder is no error")
	}
}

func TestPostgres(t *testing.T) {
	const at = "etc/postgresql/17/main/"
	got := look(t, system(t, map[string]string{
		at + "postgresql.conf":      "listen_addresses = 'localhost' # here\ninclude_dir = 'conf.d'\nssl = on\n",
		at + "conf.d/10-net.conf":   "listen_addresses = '*'\nlog_connections = off\n",
		at + "conf.d/notes.txt":     "ssl = off\n",
		at + "postgresql.auto.conf": "password_encryption = 'md5'\n",
		at + "pg_hba.conf":          "# TYPE\nlocal all all trust\nhost app app 10.0.0.0/8 password\nhost \"my db\", other app \\\n 0.0.0.0/0 scram-sha-256\nhost all all 127.0.0.1/32 scram-sha-256\nhost old old 192.0.2.0 255.255.255.0 ident\n",
	}))
	expect(t, "open", got, map[string]string{
		"postgres_sign_in": "fail: pg_hba.conf line 2 lets every user in", "postgres_passwords": "fail: line 3 takes the password unencrypted",
		"postgres_addresses": "fail: line 4 lets every address try", "postgres_tls": "fail: line 3 also takes", "postgres_log": "fail: log_connections",
	})
	if d := got["postgres_sign_in"].Detail; !strings.Contains(d, "line 7 believes the name") {
		t.Error(d)
	}
	if d := got["postgres_passwords"].Detail; !strings.Contains(d, "MD5") {
		t.Error(d)
	}

	got = look(t, system(t, map[string]string{
		at + "postgresql.conf": "log_connections = on\nlisten_addresses = '0.0.0.0'\nssl = on\ndata_directory = '/srv/data'\n",
		"srv/data/PG_VERSION":  "17\n",
		at + "pg_hba.conf":     "local all all peer\nhostssl app app 10.1.0.0/16 scram-sha-256\nhost all all ::1/128 scram-sha-256\nhost all all all reject\nhost all all all trust\n",
	}))
	expect(t, "closed", got, map[string]string{
		"postgres_sign_in": "pass", "postgres_passwords": "pass", "postgres_addresses": "pass", "postgres_tls": "pass", "postgres_log": "pass",
	})

	// This computer only: a rule for everywhere still lets its programs in.
	got = look(t, system(t, map[string]string{at + "postgresql.conf": "log_connections = on\n", at + "pg_hba.conf": "host all all 0.0.0.0/0 trust\n"}))
	expect(t, "local", got, map[string]string{"postgres_sign_in": "fail: line 1", "postgres_addresses": "pass: this computer only", "postgres_tls": "pass: this computer only"})

	// The form of new passwords depends on the version when it is not set.
	for version, want := range map[string]string{"13": "fail: PostgreSQL 13", "9.6": "fail: PostgreSQL 9", "14": "pass", "": "unknown: PG_VERSION"} {
		files := map[string]string{"var/lib/pgsql/data/postgresql.conf": "", "var/lib/pgsql/data/pg_hba.conf": "local all all peer\n"}
		if version != "" {
			files["var/lib/pgsql/data/PG_VERSION"] = version + "\n"
		}
		expect(t, "version "+version, look(t, system(t, files)), map[string]string{"postgres_passwords": want})
	}

	// What is missing is unknown, and never a pass.
	got = look(t, system(t, map[string]string{at + "postgresql.conf": "include 'gone.conf'\nlisten_addresses='*'\n"}))
	for id, r := range got {
		if r.Status != hostcheck.Unknown {
			t.Errorf("%s is %s: %s", id, r.Status, r.Detail)
		}
	}
	if len(got) == 0 {
		t.Error("nothing was said")
	}
}

func TestPostgresWords(t *testing.T) {
	for text, want := range map[string]string{" 'a''b' # c": "a'b", "on # yes": "on", "'x\\'y'": "x'y", "": "", "'open": "open", "5min": "5min"} {
		if got := postgresValue(text); got != want {
			t.Errorf("%q gives %q, want %q", text, got, want)
		}
	}
	for line, want := range map[string]string{
		"a , b, c ,d e": "a,b,c,d|e", `a "b" ,c #`: "a|b,c",
		`host all "a b" 1.2.3.4/32 trust # x`: "host|all|a b|1.2.3.4/32|trust", "local a,b c ,d peer": "local|a,b|c,d|peer", "  # no": "", `local "a#b" c peer`: "local|a#b|c|peer",
	} {
		if got := strings.Join(hbaFields(line), "|"); got != want {
			t.Errorf("%q gives %q", line, got)
		}
	}
}

func TestMySQL(t *testing.T) {
	got := look(t, system(t, map[string]string{
		"etc/mysql/my.cnf":                       "!includedir /etc/mysql/conf.d/\n!includedir /etc/mysql/mysql.conf.d/\n",
		"etc/mysql/conf.d/client.cnf":            "[mysql]\nlocal-infile=1\n",
		"etc/mysql/mysql.conf.d/mysqld.cnf":      "[mysqld]\nbind-address = 0.0.0.0\nskip-grant-tables\nlocal_infile = ON # old tool\nsecure-file-priv = \"\"\n",
		"etc/mysql/mysql.conf.d/mysqld_safe.cnf": "[mysqld_safe]\nrequire_secure_transport=ON\n",
	}))
	expect(t, "open", got, map[string]string{"mysql_sign_in": "fail: skip_grant_tables", "mysql_tls": "fail: without TLS", "mysql_files": "fail: local_infile"})
	if d := got["mysql_files"].Detail; !strings.Contains(d, "secure_file_priv is empty") {
		t.Error(d)
	}
	for name, text := range map[string]string{
		"only here": "[mysqld]\nbind-address=127.0.0.1,::1\n", "no network": "[server]\nskip-networking\n", "TLS": "[mariadb]\nloose-require-secure-transport=on\nlocal-infile=0\n",
	} {
		expect(t, name, look(t, system(t, map[string]string{"etc/my.cnf": text, "usr/sbin/mysqld": "", "var/lib/mysql/ibdata1": ""})), map[string]string{"mysql_sign_in": "pass", "mysql_tls": "pass", "mysql_files": "pass"})
	}
	const here = "[mysqld]\nbind-address=127.0.0.1\n"
	for name, c := range map[string]struct {
		files map[string]string
		want  map[string]string
	}{
		"which program": {map[string]string{"etc/my.cnf": here}, map[string]string{"mysql_tls": "pass", "mysql_files": "unknown: neither program"}},
		"MariaDB":       {map[string]string{"etc/my.cnf": here, "usr/sbin/mariadbd": ""}, map[string]string{"mysql_tls": "pass", "mysql_files": "fail: local_infile is not set"}},
		"MariaDB closed": {map[string]string{"etc/my.cnf": here + "local_infile=0\nsecure_file_priv=/srv/load\n", "usr/sbin/mariadbd": ""},
			map[string]string{"mysql_files": "pass"}},
		"second door": {map[string]string{"etc/my.cnf": here, "usr/sbin/mysqld": ""}, map[string]string{"mysql_tls": "fail: port 33060", "mysql_files": "pass"}},
		"both doors":  {map[string]string{"etc/my.cnf": here + "mysqlx_bind_address=::1\n", "usr/sbin/mysqld": ""}, map[string]string{"mysql_tls": "pass"}},
		"set while it ran": {map[string]string{"etc/my.cnf": here + "mysqlx=OFF\n", "usr/sbin/mysqld": "",
			"var/lib/mysql/mysqld-auto.cnf": `{"Version":2,"mysql_dynamic_variables":{"local_infile":{"Value":"ON","Metadata":{"User":"root"}}}}`}, map[string]string{"mysql_tls": "pass", "mysql_files": "fail: local_infile"}},
		"no sign-in, 8": {map[string]string{"etc/my.cnf": "[mysqld]\nskip-grant-tables\n", "usr/sbin/mysqld": "", "var/lib/mysql/ibdata1": "", "var/lib/mysql/mysql.ibd": ""},
			map[string]string{"mysql_sign_in": "fail", "mysql_tls": "pass"}},
		"no sign-in, 5.7": {map[string]string{"etc/my.cnf": "[mysqld]\nskip-grant-tables\n", "usr/sbin/mysqld": "", "var/lib/mysql/ibdata1": ""},
			map[string]string{"mysql_sign_in": "fail", "mysql_tls": "fail: without TLS"}},
		"one of two files": {map[string]string{"etc/my.cnf": here, "etc/mysql/my.cnf": "[mysqld]\nbind-address=*\n", "usr/libexec/mariadbd": ""}, map[string]string{"mysql_tls": "pass"}},
		"two files": {map[string]string{"etc/my.cnf": here + "local_infile=1\n", "etc/mysql/my.cnf": "[mysqld]\nlocal_infile=0\nbind-address=*\n", "usr/sbin/mysqld": ""},
			map[string]string{"mysql_tls": "fail: without TLS", "mysql_files": "pass"}},
	} {
		expect(t, name, look(t, system(t, c.files)), c.want)
	}
	if got := look(t, system(t, map[string]string{"etc/my.cnf": "[mariadb-dump]\nquick\n[client-mariadb]\nport=1\n[client-server]\nport=1\n[galera]\nwsrep_on=0\n"})); len(got) != 0 {
		t.Error("client programs:", got)
	}

	// MySQL takes comments away before it looks for the =.
	got = look(t, system(t, map[string]string{"etc/my.cnf": "[mysqld] # server\nskip-grant-tables # reset password\nlocal_infile=1#x\nskip-networking\t# y\n", "usr/sbin/mysqld": "", "var/lib/mysql/ibdata1": ""}))
	expect(t, "comments", got, map[string]string{"mysql_sign_in": "fail: skip_grant_tables", "mysql_files": "fail: local_infile", "mysql_tls": "pass: this computer only"})
	for line, want := range map[string]string{`a="b#c" # d`: `a="b#c" `, `a='b"#c'#d`: `a='b"#c'`, `a="b\"#c"#d`: `a="b\"#c"`, "a": "a", "#": ""} {
		if got := withoutComment(line); got != want {
			t.Errorf("%q gives %q, want %q", line, got, want)
		}
	}

	got = look(t, system(t, map[string]string{"etc/my.cnf": "[mysqld]\n!include /etc/gone.cnf\n"}))
	expect(t, "missing file", got, map[string]string{"mysql_sign_in": "unknown: gone.cnf", "mysql_tls": "unknown"})
}

func TestRedis(t *testing.T) {
	for name, c := range map[string]struct {
		files map[string]string
		want  map[string]string
	}{
		"as installed": {map[string]string{"redis.conf": "bind 127.0.0.1 -::1\nport 6379\nprotected-mode yes\n"},
			map[string]string{"redis_sign_in": "fail: every program on this computer", "redis_tls": "pass", "redis_commands": "pass"}},
		"open": {map[string]string{"redis.conf": "bind * -::*\nprotected-mode no\nenable-debug-command yes\n"},
			map[string]string{"redis_sign_in": "fail: every computer that reaches it", "redis_tls": "fail: port 6379", "redis_commands": "fail: enable-debug-command"}},
		"old version": {map[string]string{"redis.conf": "bind 10.0.0.5\n"}, map[string]string{"redis_sign_in": "fail: before version 7"}},
		"password":    {map[string]string{"redis.conf": "port 0\ntls-port 6380\nrequirepass \"a b\"\n"}, map[string]string{"redis_sign_in": "pass", "redis_tls": "pass"}},
		"users": {map[string]string{"redis.conf": "aclfile /etc/redis/users.acl\nbind 127.0.0.1\n", "users.acl": "user default off\nuser app on >x ~* +@all\n"},
			map[string]string{"redis_sign_in": "pass"}},
		"user without password": {map[string]string{"redis.conf": "requirepass x\nuser default on nopass ~* +@all\nuser \"\"\nbind 127.0.0.1\n"}, map[string]string{"redis_sign_in": "fail"}},
		"users are missing":     {map[string]string{"redis.conf": "aclfile users.acl\nbind 127.0.0.1\n"}, map[string]string{"redis_sign_in": "unknown: users.acl"}},
		"default has no rule":   {map[string]string{"redis.conf": "aclfile users.acl\nrequirepass x\nbind 127.0.0.1\n", "users.acl": "user app on >x ~* +@all\n"}, map[string]string{"redis_sign_in": "fail"}},
		"rule without password": {map[string]string{"redis.conf": "user default on ~* +@all\nbind 127.0.0.1\n"}, map[string]string{"redis_sign_in": "pass"}},
		"official image":        {map[string]string{"redis.conf": "port 6379\n", "../../usr/local/bin/docker-entrypoint.sh": ""}, map[string]string{"redis_sign_in": "fail: protected-mode is off", "redis_tls": "fail: port 6379"}},
		"another file":          {map[string]string{"redis.conf": "include /etc/redis/more/*.conf\n", "more/a.conf": "requirepass x\nport 0\n"}, map[string]string{"redis_sign_in": "pass", "redis_tls": "pass"}},
	} {
		files := map[string]string{"etc/redis/sentinel.conf": "port 26379\n"}
		for file, text := range c.files {
			files["etc/redis/"+file] = text
		}
		expect(t, name, look(t, system(t, files)), c.want)
	}
	if got := look(t, system(t, map[string]string{"etc/redis/redis-sentinel.conf": "sentinel monitor a 127.0.0.1 6379 2\n"})); len(got) != 0 {
		t.Error(got)
	}
}

func TestRedisWords(t *testing.T) {
	if got := strings.Join(redisWords(" a\tb \t c\t\"d\te\" 'f' g\r\n"), "|"); got != "a|b|c|d\te|f|g" {
		t.Errorf("%q", got)
	}
}

func TestMongo(t *testing.T) {
	for name, c := range map[string]struct {
		text string
		want map[string]string
	}{
		"as installed": {"net:\n  port: 27017\n  bindIp: 127.0.0.1\n", map[string]string{"mongodb_sign_in": "fail: every program on this computer", "mongodb_tls": "pass"}},
		"open":         {"net:\n  bindIp: localhost,0.0.0.0\n", map[string]string{"mongodb_sign_in": "fail: every computer", "mongodb_tls": "fail: requireTLS"}},
		"closed":       {"net:\n  bindIpAll: true\n  tls:\n    mode: requireTLS\nsecurity:\n  authorization: enabled\n", map[string]string{"mongodb_sign_in": "pass", "mongodb_tls": "pass"}},
		"short names":  {"net.bindIp: 0.0.0.0\nnet.tls.mode: requireTLS\nsecurity.authorization: enabled\n", map[string]string{"mongodb_sign_in": "pass", "mongodb_tls": "pass"}},
		"filled in":    {"net:\n  bindIp:\n    __exec: /bin/address\nsecurity:\n  authorization: enabled\n", map[string]string{"mongodb_sign_in": "unknown", "mongodb_tls": "unknown"}},
		"old form":     {"bind_ip = 127.0.0.1\nauth = true\n", map[string]string{"mongodb_sign_in": "unknown", "mongodb_tls": "unknown"}},
	} {
		expect(t, name, look(t, system(t, map[string]string{"etc/mongod.conf": c.text})), c.want)
	}
}

func TestNginx(t *testing.T) {
	got := look(t, system(t, map[string]string{
		"etc/nginx/nginx.conf": `user www-data;
events { worker_connections 768; }
http {
    log_format main '$remote_addr "$uri" {x} # no comment';
    include mime.types;
    include /etc/nginx/sites-enabled/*;
}
`,
		"etc/nginx/mime.types": "types { text/html html htm; }\n",
		"etc/nginx/sites-enabled/shop": `server {
    listen 443 ssl;
    ssl_protocols TLSv1 TLSv1.2;
    location /img { alias /srv/shop/img/; autoindex on; }
    location /old { return 301 https://shop.example$uri; }
    location ~ "^/a{0,2}/x\.php$" { root /; }
    location / { proxy_pass http://app${uri}; }
}
`,
	}))
	expect(t, "open", got, map[string]string{
		"nginx_tls": "fail: sites-enabled/shop line 3 allows TLSv1", "nginx_listing": "fail: line 4", "nginx_alias": "fail: /img../", "nginx_line_breaks": "fail: line 5", "nginx_folders": "fail: line 6",
	})
	if d := got["nginx_line_breaks"].Detail; !strings.Contains(d, "proxy_pass") || strings.Contains(d, "log_format") {
		t.Error(d)
	}

	got = look(t, system(t, map[string]string{"etc/nginx/nginx.conf": `http {
    ssl_protocols TLSv1.2 TLSv1.3;
    init_by_lua_block { local a = { "}" == "{" } }
    server {
        listen 443 ssl;
        root "/srv/shop";
        location /img/ { alias /srv/shop/img/; }
        location /doc { alias /srv/doc; }
        location = /one { alias /srv/one/; }
        location / { try_files $uri $uri/ =404; add_header X-Path $uri_kind; }
        location /say { return 200 "$uri"; }
        location /go { return 301 https://shop.example$request_uri; }
    }
}
`}))
	expect(t, "closed", got, map[string]string{"nginx_tls": "pass", "nginx_listing": "pass", "nginx_alias": "pass", "nginx_line_breaks": "pass", "nginx_folders": "pass"})

	got = look(t, system(t, map[string]string{"etc/nginx/nginx.conf": "http { server { listen 443 ssl; root /etc; } }\n"}))
	expect(t, "no versions", got, map[string]string{"nginx_tls": "unknown: line 1", "nginx_folders": "fail: /etc"})

	for name, text := range map[string]string{"open brace": "http {", "open quote": `a "b`, "closing brace": "a; }", "no name": "{ }", "missing file": "include gone.conf;", "itself": "include nginx.conf;"} {
		got := look(t, system(t, map[string]string{"etc/nginx/nginx.conf": text}))
		for id, r := range got {
			if r.Status != hostcheck.Unknown {
				t.Errorf("%s: %s is %s", name, id, r.Status)
			}
		}
		if len(got) == 0 {
			t.Error(name, "says nothing")
		}
	}
}

func TestApache(t *testing.T) {
	got := look(t, system(t, map[string]string{
		"etc/apache2/apache2.conf": `Define SITE /var/www
IncludeOptional mods-enabled/*.conf
IncludeOptional gone/*.conf
<Directory ${SITE}/>
    Options Indexes \
      FollowSymLinks
    Require all granted
</Directory>
<Location "/server-status">
    SetHandler server-status
</Location>
`,
		"etc/apache2/mods-enabled/ssl.conf": "<IfModule mod_ssl.c>\n  SSLProtocol all -SSLv3\n</IfModule>\n",
	}))
	expect(t, "open", got, map[string]string{
		"apache_tls": "fail: TLSv1 and TLSv1.1", "apache_listing": "fail: <directory /var/www>", "apache_root": "fail: no <Directory />",
		"apache_status": "fail: /server-status", "apache_trace": "fail",
	})

	got = look(t, system(t, map[string]string{
		"etc/httpd/conf/httpd.conf": `ServerRoot "/etc/httpd"
Include conf.d/*.conf
<Directory />
    Require all denied
</Directory>
<Directory "/var/www/html">
    Options -Indexes +FollowSymLinks
    Require all granted
</Directory>
<Location /server-status>
    SetHandler server-status
    Require local
</Location>
TraceEnable Off
`,
		"etc/httpd/conf.d/ssl.conf": "<VirtualHost *:443>\nSSLEngine on\nSSLProtocol -all +TLSv1.2 +TLSv1.3\n</VirtualHost>\n",
	}))
	expect(t, "closed", got, map[string]string{"apache_tls": "pass", "apache_listing": "pass", "apache_root": "pass", "apache_status": "pass", "apache_trace": "pass"})

	// The last part about a place wins, as in Apache.
	page := "<Location /server-status>\nSetHandler server-status\nRequire local\n</Location>\n"
	shut := "<Directory />\nRequire all denied\n</Directory>\n<Directory /srv/>\nOptions Indexes\n</Directory>\n"
	for name, c := range map[string]struct {
		text string
		want map[string]string
	}{
		"opened later":  {page + shut + "<Directory />\nRequire all granted\n</Directory>\n<Location /server-status>\nRequire all granted\n</Location>\n", map[string]string{"apache_root": "fail: line 12", "apache_status": "fail", "apache_listing": "fail: line 9"}},
		"closed later":  {"<Directory />\nRequire all granted\n</Directory>\n" + shut + "<Directory /srv>\nOptions -Indexes\n</Directory>\n" + page, map[string]string{"apache_root": "pass", "apache_status": "pass", "apache_listing": "pass"}},
		"other options": {shut + "<Directory /srv>\nOptions FollowSymLinks\n</Directory>\n", map[string]string{"apache_listing": "pass"}},
		"one more":      {shut + "<Directory /srv>\nOptions +FollowSymLinks\n</Directory>\n", map[string]string{"apache_listing": "fail"}},
		"one site only": {shut + "<VirtualHost *:80>\n<Directory /srv>\nOptions None\n</Directory>\n</VirtualHost>\n", map[string]string{"apache_listing": "fail"}},
		"old and new":   {"<Directory />\n<IfModule mod_authz_core.c>\nRequire all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\nAllow from all\n</IfModule>\n</Directory>\n", map[string]string{"apache_root": "pass"}},
	} {
		expect(t, name, look(t, system(t, map[string]string{"etc/httpd/conf/httpd.conf": c.text})), c.want)
	}

	got = look(t, system(t, map[string]string{"etc/httpd/conf/httpd.conf": "ServerRoot /etc/httpd\nInclude conf.d/gone.conf\nSSLEngine on\n<Directory />\nAllow from all\n</Directory>\n"}))
	expect(t, "missing file", got, map[string]string{"apache_tls": "unknown: SSLProtocol is not set", "apache_listing": "unknown: gone.conf", "apache_root": "fail: opens the whole disk", "apache_trace": "unknown"})
}

func TestOldProtocols(t *testing.T) {
	for text, want := range map[string]string{
		"all": "TLSv1 TLSv1.1", "all -TLSv1": "TLSv1.1", "TLSv1.2": "", "all -SSLv3 -TLSv1 -TLSv1.1": "", "+TLSv1 +TLSv1.2": "TLSv1", "TLSv1 TLSv1.3": "", "-all +TLSv1.3": "", "+SSLv3": "SSLv3", "": "",
	} {
		if got := strings.Join(oldProtocols(strings.Fields(text)), " "); got != want {
			t.Errorf("%q gives %q, want %q", text, got, want)
		}
	}
}

// A link of an image must not lead to the files of this computer.
func TestLinksStayInside(t *testing.T) {
	outside := system(t, map[string]string{"etc/nginx/nginx.conf": "autoindex on;\n"})
	root := system(t, map[string]string{"etc/real/nginx.conf": "http { }\n", "usr/x": ""})
	link := func(target, name string) {
		if err := os.Symlink(target, filepath.Join(root, name)); err != nil {
			t.Skip("links cannot be made here:", err)
		}
	}
	link("/etc/real", "etc/nginx") // the root of the image, not of this computer
	expect(t, "link inside", look(t, root), map[string]string{"nginx_listing": "pass"})

	if err := os.Remove(filepath.Join(root, "etc", "nginx")); err != nil {
		t.Fatal(err)
	}
	link("../../../../../../../.."+filepath.ToSlash(strings.TrimPrefix(outside, filepath.VolumeName(outside)))+"/etc/nginx", "etc/nginx")
	if got := look(t, root); len(got) != 0 {
		t.Error("a link led out of the folder:", got)
	}
	link("loop", "etc/loop")
	d := &disk{}
	var err error
	if d.root, err = os.OpenRoot(root); err != nil {
		t.Fatal(err)
	}
	defer d.root.Close()
	if _, err := d.readFile("/etc/loop"); err == nil {
		t.Error("a link to itself was read")
	}
	if _, err := d.readFile("/etc/real"); err == nil {
		t.Error("a folder was read as a file")
	}
}

func TestLimits(t *testing.T) {
	got := look(t, system(t, map[string]string{"etc/nginx/nginx.conf": strings.Repeat("#", maxFile+1)}))
	expect(t, "large", got, map[string]string{"nginx_listing": "unknown: larger than"})
	ctx, stop := context.WithCancel(context.Background())
	stop()
	if _, _, err := Run(ctx, system(t, map[string]string{"etc/nginx/nginx.conf": "http { }\n"})); err == nil {
		t.Error("a stopped run is no error")
	}
	// A prepared file must not grow in memory. The names would stand for 2^40 letters.
	define := "Define A0 0123456789\n"
	for i := range 40 {
		define += fmt.Sprintf("Define A%d ${A%d}${A%d}\n", i+1, i, i)
	}
	for name, text := range map[string]string{"names of names": define, "deep parts": strings.Repeat("<Directory /a>\n", maxParts+1), "long part": "<Directory /" + strings.Repeat("a", maxPart) + ">\n"} {
		got = look(t, system(t, map[string]string{"etc/httpd/conf/httpd.conf": text}))
		expect(t, name, got, map[string]string{"apache_listing": "unknown: too "})
	}
	// Each line must not copy all lines before it. With that, this needs some GB.
	long := system(t, map[string]string{"etc/httpd/conf/httpd.conf": strings.Repeat("a \\\n", 50_000), "etc/postgresql/1/a/postgresql.conf": "", "etc/postgresql/1/a/pg_hba.conf": strings.Repeat("a \\\n", 50_000) + "\n" + strings.Repeat("a ,", 50_000)})
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	look(t, long)
	runtime.ReadMemStats(&after)
	if used := (after.TotalAlloc - before.TotalAlloc) >> 20; used > 200 {
		t.Errorf("small files took %d MiB", used)
	}
	// A folder with too many files is no full answer.
	defer func(n int) { maxNames = n }(maxNames)
	maxNames = 3
	sites := map[string]string{"etc/nginx/nginx.conf": "http { include sites/*; }\n"}
	for i := range 4 {
		sites[fmt.Sprintf("etc/nginx/sites/%d", i)] = "server { }\n"
	}
	expect(t, "many files", look(t, system(t, sites)), map[string]string{"nginx_listing": "unknown: more than 3 files"})
	maxNames = 4
	expect(t, "few files", look(t, system(t, sites)), map[string]string{"nginx_listing": "pass"})
	// Random cuts must never end the program.
	text := "http { server { listen 443 ssl; a 'b\\'c' \"d\" ${e}; x_by_lua_block { { } } } }\n"
	for cut := range len(text) {
		look(t, system(t, map[string]string{"etc/nginx/nginx.conf": text[:cut], "etc/redis/redis.conf": text[:cut], "etc/httpd/conf/httpd.conf": text[cut:], "etc/postgresql/1/a/postgresql.conf": text[:cut], "etc/postgresql/1/a/pg_hba.conf": text[cut:]}))
	}
}
