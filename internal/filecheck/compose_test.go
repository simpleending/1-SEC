package filecheck

import (
	"os"
	"strings"
	"testing"
)

var composeSamples = []sample{
	{"compose-privileged", Fail, "services: {a: {image: 'b:1', privileged: true}}"},
	{"compose-privileged", Fail, "services: {a: {image: 'b:1', privileged: '${P:-true}'}}"},
	{"compose-privileged", Unknown, "services: {a: {image: 'b:1', privileged: '${P}'}}"},
	{"compose-privileged", Pass, "services: {a: {image: 'b:1'}}"},
	{"compose-privileged", Fail, "x-base: &b {privileged: true}\nservices: {a: {<<: *b, image: 'b:1'}}"},
	{"compose-docker-socket", Fail, "services: {a: {volumes: ['/var/run/docker.sock:/var/run/docker.sock:ro']}}"},
	{"compose-docker-socket", Fail, "services: {a: {volumes: ['${SOCK:-/var/run/docker.sock}:/s']}}"},
	{"compose-docker-socket", Fail, "services: {a: {volumes: ['${XDG_RUNTIME_DIR}/docker.sock:/s']}}"},
	{"compose-docker-socket", Fail, "services: {a: {volumes: [{type: bind, source: /run, target: /run}]}}"},
	{"compose-docker-socket", Pass, "services: {a: {volumes: ['data:/var/run/docker.sock', './docker:/x']}}"},
	{"compose-host-path", Fail, "services: {a: {volumes: ['/etc:/host/etc:ro']}}"},
	{"compose-host-path", Fail, "services: {a: {volumes: ['/:/rootfs:ro']}}"},
	{"compose-host-path", Fail, "services: {a: {volumes: ['~/.ssh:/root/.ssh']}}"},
	{"compose-host-path", Fail, "services: {a: {volumes: ['C:\\Users\\me\\.aws:/aws']}}"},
	{"compose-host-path", Fail, "services: {a: {volumes: ['${HOME}/.ssh:/keys']}}"},
	{"compose-host-path", Fail, "services: {a: {volumes: ['$HOME:/home']}}"},
	{"compose-host-path", Fail, "services: {a: {volumes: ['conf:/c']}}\nvolumes: {conf: {driver_opts: {type: none, o: bind, device: /etc}}}"},
	{"compose-host-path", Fail, "services: {a: {volumes: [{type: volume, source: conf, target: /c}]}}\nvolumes: {conf: {driver_opts: {type: none, o: 'rbind,rw', device: '${HOME}/.aws'}}}"},
	{"compose-host-path", Unknown, "services: {a: {volumes: ['conf:/c']}}\nvolumes: {conf: {driver_opts: {o: bind, device: '${DIR}'}}}"},
	{"compose-host-path", Pass, "services: {a: {volumes: ['conf:/c', 'nfs:/n', 'plain:/p', '${HOME}/photos:/p2']}}\nvolumes: {conf: {driver_opts: {o: bind, device: /srv/conf}}, nfs: {driver_opts: {type: nfs, o: 'addr=192.0.2.1', device: ':/etc'}}, plain: }"},
	{"compose-docker-socket", Fail, "services: {a: {volumes: [{type: npipe, source: '\\\\.\\pipe\\docker_engine', target: '\\\\.\\pipe\\docker_engine'}]}}"},
	{"compose-docker-socket", Fail, "services: {a: {volumes: ['run:/r']}}\nvolumes: {run: {driver_opts: {o: bind, device: /var/run}}}"},
	{"compose-host-path", Unknown, "services: {a: {volumes: ['${DATA}:/data']}}"},
	{"compose-host-path", Pass, "services: {a: {volumes: ['./etc:/etc', 'etc:/etc', '/srv/data:/data', '/home/me/photos:/photos', '/etc/localtime:/etc/localtime:ro', '/proc:/host/proc:ro', /data]}}"},
	{"compose-capabilities-added", Fail, "services: {a: {cap_add: [CAP_SYS_ADMIN]}}"},
	{"compose-capabilities-added", Fail, "services: {a: {cap_add: [all]}}"},
	{"compose-capabilities-added", Pass, "services: {a: {cap_add: [NET_BIND_SERVICE, NET_RAW], cap_drop: [ALL]}}"},
	{"compose-host-namespace", Fail, "services: {a: {network_mode: host}}"},
	{"compose-host-namespace", Fail, "services: {a: {pid: host}}"},
	{"compose-host-namespace", Pass, "services: {a: {network_mode: 'service:vpn'}}"},
	{"compose-protection-off", Fail, "services: {a: {security_opt: ['seccomp:unconfined']}}"},
	{"compose-protection-off", Fail, "services: {a: {security_opt: [apparmor=unconfined]}}"},
	{"compose-protection-off", Pass, "services: {a: {security_opt: ['no-new-privileges:true', 'seccomp:./profile.json']}}"},
	{"compose-secret-value", Fail, "services: {a: {environment: {POSTGRES_PASSWORD: hunter22}}}"},
	{"compose-secret-value", Fail, "services: {a: {environment: [POSTGRES_PASSWORD=hunter22]}}"},
	{"compose-secret-value", Fail, "services: {a: {environment: ['POSTGRES_PASSWORD=${PW:-hunter22}']}}"},
	{"compose-secret-value", Fail, "services: {a: {environment: {DB: 'postgres://app:hunter22@${HOST}/x'}}}"},
	{"compose-secret-value", Fail, "services: {a: {command: redis-server --requirepass hunter22}}"},
	{"compose-secret-value", Fail, "services: {a: {command: [redis-server, --requirepass, hunter22]}}"},
	{"compose-secret-value", Pass, "services: {a: {environment: {POSTGRES_PASSWORD: '${PW}', DB_PASSWORD_FILE: /run/secrets/pw, TOKEN: , DB: 'postgres://app:${PW}@db/x'}, command: 'redis-server --requirepass ${PW:?set it}'}}"},
	{"compose-secret-value", Pass, "services: {a: {environment: [DB_PASSWORD, 'X_PASSWORD=${PW:?set it}'], command: 'redis-server --requirepass $$REDIS_PASSWORD'}}"},
	{"compose-open-database", Fail, "services: {a: {ports: ['5432:5432']}}"},
	{"compose-open-database", Fail, "services: {a: {ports: [6379]}}"},
	{"compose-open-database", Fail, "services: {a: {ports: ['27016-27019:27016-27019']}}"},
	{"compose-open-database", Pass, "services: {a: {ports: ['127.0.0.1:27016-27019:27016-27019', '8000-8010:8000-8010']}}"},
	{"compose-open-database", Fail, "services: {a: {ports: ['0.0.0.0:3306:3306/tcp']}}"},
	{"compose-open-database", Fail, "services: {a: {ports: ['[::]:3306:3306']}}"},
	{"compose-open-database", Fail, "services: {a: {ports: [{target: 27017, published: 1}]}}"},
	{"compose-secret-value", Fail, "services: {a: {environment: {DB_PASSWORD: '$$unny9Kettle'}}}"},
	{"compose-secret-value", Pass, "services: {a: {environment: {DB_PASSWORD: '$$DB_PASSWORD', B_PASSWORD: '$${X}'}, command: 'psql --no-password shop', entrypoint: [x, --skip-password, run]}}"},
	{"compose-open-database", Unknown, "services: {a: {ports: ['${IP}:5432:5432']}}"},
	{"compose-open-database", Pass, "services: {a: {ports: ['127.0.0.1:5432:5432', '[::1]:6379:6379', '8080:80', '${PORT:-80}:80', '${WEB}:443'], expose: [5432]}}"},
	{"compose-no-password", Fail, "services: {a: {environment: {POSTGRES_HOST_AUTH_METHOD: trust}}}"},
	{"compose-no-password", Fail, "services: {a: {environment: [xpack.security.enabled=false]}}"},
	{"compose-no-password", Fail, "services: {a: {command: [--api.insecure=true]}}"},
	{"compose-no-password", Pass, "services: {a: {environment: {MYSQL_ALLOW_EMPTY_PASSWORD: 'no'}, command: --api.insecure=false}}"},
	{"compose-root-user", Fail, "services: {a: {user: root}}"},
	{"compose-root-user", Fail, "services: {a: {user: '0:0'}}"},
	{"compose-root-user", Unknown, "services: {a: {user: '${UID}:${GID}'}}"},
	{"compose-root-user", Pass, "services: {a: {user: '1000:1000'}}"},
	{"compose-image-latest", Fail, "services: {a: {image: nginx}}"},
	{"compose-image-latest", Fail, "services: {a: {image: 'nginx:${TAG:-latest}'}}"},
	{"compose-image-latest", Unknown, "services: {a: {image: 'nginx${TAG}'}}"},
	{"compose-image-latest", Pass, "services: {a: {image: 'registry.example:5000/nginx:1.27'}}"},
}

func TestComposeFiles(t *testing.T) {
	r := check1(t, map[string]string{
		"deploy/stack.yml": "services:\n  web:\n    # 1sec:skip compose-privileged it runs on a test computer only\n    privileged: true\n    image: web:1\n  db:\n    image: db:1\n    privileged: true\n",
		"symfony.yaml":     "services:\n  App\\:\n    resource: ../src\n",
		"compose.list.yml": "services: [a, b]\n",
	})
	if r.Read["docker compose"] != 1 || r.Other != 2 {
		t.Errorf("read %v, %d others", r.Read, r.Other)
	}
	if len(r.Findings) != 2 || r.Findings[0].Resource != "service db" || r.Findings[0].Line != 8 || r.Findings[1].Status != Skipped {
		t.Errorf("findings %+v", r.Findings)
	}
}

// A file that Compose could not read either must not pass as if it was fine.
func TestBrokenComposeFileIsNoted(t *testing.T) {
	r := check1(t, map[string]string{"docker-compose.prod.yml": "services:\n  a:\n\tprivileged: true\n", "composer.yml": "a:\n\tb: 1\n"})
	if !r.Incomplete() || len(r.Notes) != 1 || !noted(r, "docker-compose.prod.yml", "not read") {
		t.Errorf("%+v", r.Notes)
	}
}

func TestComposeNamesNoSecret(t *testing.T) {
	r := check1(t, map[string]string{"compose.yml": "services: {a: {environment: {DB_PASSWORD: hunter22}, command: x --password hunter22}}"})
	for _, f := range r.Findings {
		if strings.Contains(f.Detail, "hunter22") {
			t.Errorf("shows the value: %s", f.Detail)
		}
	}
}

func TestOwnComposeFile(t *testing.T) {
	data, err := os.ReadFile("../../deploy/docker/docker-compose.yml")
	if err != nil {
		t.Skip(err)
	}
	r := check1(t, map[string]string{"docker-compose.yml": string(data)})
	for _, f := range r.Findings {
		if f.Status == Fail && f.Severity != Low {
			t.Errorf("%s: %s, line %d", f.Check, f.Detail, f.Line)
		}
	}
}
