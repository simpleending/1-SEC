# Web sites and APIs

This page covers what `injection_shield` and `api_fortress` do for web sites and APIs: where requests come from, how to refuse attacks before they reach your application, how to make exceptions, and which checks you can add. `1sec api` shows the routes that were seen.

No check finds every attack. Keep your programs up to date, and check input and permissions in the application as well.

## Where requests come from

| Source | What 1-SEC sees | Can it refuse? |
|---|---|---|
| Access log of a web server | Address line, status, sometimes head lines | No, the request is over |
| [The web door](#refuse-attacks-before-they-reach-your-application) | Address line and head lines; the body only from Traefik and Envoy | Yes |
| Events from your application or gateway | Everything that you send, also answers | Your program decides |

### Read the logs of your web server

```yaml
collectors:
  enabled: true
  sources:
    - type: nginx              # also Apache with the same form
      log_path: "/var/log/nginx/access.log"
    - type: json               # Caddy, Traefik, Envoy, or nginx with a JSON log
      log_path: "/var/log/caddy/access.log"
      trusted_proxies: ["10.0.0.0/8"]
    - type: haproxy            # option httplog
      log_path: "/var/log/haproxy.log"
    - type: iis                # W3C form, a new file each day
      log_path: 'C:\inetpub\logs\LogFiles\W3SVC1\u_ex*.log'
```

- The visitor is the other end of the connection. If your own proxy or CDN stands in between, list it under `trusted_proxies`. Only then does its `X-Forwarded-For` count, read from the end, so a visitor cannot put another address in front.
- For Caddy, set `mode 0640` in the log settings and give 1-SEC read access. For Envoy, the JSON log needs `method`, `path`, `response_code` and `downstream_remote_address`.
- For nginx as JSON, use `log_format ... escape=json`. Without it a visitor can write fields of his own. If a field stands twice in one line, the line is checked, but nobody is named.
- Values such as `Authorization` and `Cookie` are replaced before the event is written.
- **Not read:** HAProxy's own CLF form, and HAProxy lines sent straight to the syslog listener.

## Refuse attacks before they reach your application

nginx, Caddy, Traefik and Envoy can ask another program before they pass a request on. The web door is that program.

```yaml
web_door:
  enabled: true
  listen: "127.0.0.1:1790"
  trusted_proxies: ["127.0.0.1", "::1"]   # who may ask, and who may name the visitor
  when_unsure: "allow"                     # or "refuse"
  time_limit_ms: 100
  block:
    - path: "/shop/*"
      rules: ["sqli", "cmdi", "path"]
    - path: "/graphql"
      rules: ["graphql_depth", "graphql_cost"]
```

**Without `block` the door refuses nothing.** It reports what it finds. Leave it like this for a week or two, look at the alerts, add [exceptions](#make-an-exception) for harmless ones, and then switch on one path after the other.

- `path` is one page, or a folder that ends in `/*`. `/*` is the whole site. An address that two programs may read differently, such as `/a/..%2fb`, counts as every path.
- `rules` takes names and groups as the alerts show them, or `all`. A group and `all` refuse only HIGH and CRITICAL findings. A MEDIUM finding is refused only when its own name stands there. LOW is never refused.
- The web server must be in `trusted_proxies`. Anybody else gets no decision. Keep the door on the computer itself or in your own network; it has no TLS and no password.
- A refused visitor sees only a number. The alert has the same number as its request ID.
- A wrong name stops the start. `1sec config --validate` finds it before.

`GET /api/v1/status` shows under `web_door` how many requests were asked, refused, reported and unsure.

### What the door cannot see

- nginx and Caddy send **no body**. An attack in a form, in JSON or in an uploaded file passes the door. Send the body as an event from your application if you want it reported.
- Traefik and Envoy can send up to 64 KB of the body. The settings below do that.
- The door does not know the answer. Trying passwords, stolen data and missing pages are found in the log or in events, not at the door.

### When nobody answers

There are two cases, and you choose for both.

1. **The door is there but cannot decide** in `time_limit_ms`, or a request is too long to read completely: `when_unsure`. With an empty `block` list it always lets pass.
2. **1-SEC is stopped or hangs:** your web server decides. Each example shows how.

To let pass keeps the site running, but nobody checks the requests. To refuse keeps attacks out, but the site stops together with 1-SEC.

### nginx

```nginx
upstream onesec { server 127.0.0.1:1790; keepalive 16; }

server {
  location / {
    auth_request /_onesec;
    auth_request_set $onesec_request $upstream_http_x_onesec_request;
    error_page 403 = @refused;
    proxy_pass http://127.0.0.1:8080;      # your application
  }
  location @refused {
    default_type text/plain;
    return 403 "Request refused. Number: $onesec_request\n";
  }
  location = /_onesec {
    internal;
    proxy_pass http://onesec/ask/nginx;
    proxy_http_version 1.1;
    proxy_set_header Connection "";
    proxy_pass_request_body off;
    proxy_set_header Content-Length "";
    proxy_set_header Host $host;
    proxy_set_header X-Original-URI $request_uri;
    proxy_set_header X-Original-Method $request_method;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_connect_timeout 1s;
    proxy_read_timeout 1s;
    error_page 502 504 = @onesec_down;     # remove this line to refuse when 1-SEC is down
  }
  location @onesec_down { return 204; }
}
```

Copy all `proxy_set_header` lines. Without them a visitor could write these fields himself. Use only `502 504` in the last `error_page`: with `500` a visitor could open the door with a broken head line.

### Caddy

```caddyfile
shop.example {
  route {
    forward_auth 127.0.0.1:1790 {
      uri /ask/caddy
      transport http {
        dial_timeout 1s
        response_header_timeout 1s
      }
    }
    reverse_proxy 127.0.0.1:8080
  }
  handle_errors 502 503 504 {              # remove this block to refuse when 1-SEC is down
    reverse_proxy 127.0.0.1:8080
  }
}
```

### Traefik

```yaml
http:
  middlewares:
    onesec:
      forwardAuth:
        address: "http://127.0.0.1:1790/ask/traefik"
        forwardBody: true        # leave both lines out to check only address line and head lines
        maxBodySize: 65536       # Traefik refuses larger bodies itself
```

Traefik has no setting to let requests pass when nobody answers. It always refuses. With `forwardBody`, do not use this middleware on routes for large uploads.

### Envoy

```yaml
- name: onesec
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
    failure_mode_allow: true               # false: refuse when 1-SEC is down
    allowed_headers: {patterns: [{safe_regex: {regex: ".*"}}]}
    with_request_body: {max_request_bytes: 65536, allow_partial_message: true}
    http_service:
      server_uri: {uri: "http://127.0.0.1:1790", cluster: onesec, timeout: 1s}
      path_prefix: /ask/envoy
```

Place it before the router filter, add a cluster `onesec` for `127.0.0.1:1790`, and set `use_remote_address: true` in the connection manager. Without `allowed_headers` the door sees neither cookies nor the visitor.

## Make an exception

If a harmless request raises an alarm, name exactly that place. Do not switch the module off.

```yaml
modules:
  injection_shield:
    settings:
      exceptions:
        - path: "/posts/new"
          parameter: "post.content"
          rules: ["xss"]
          until: 2027-06-30
          reason: "editors write HTML here"
  api_fortress:
    settings:
      exceptions:
        - path: "/export/*"
          rules: ["data_exposure"]
          until: 2027-06-30
          reason: "staff export, checked with the data team"
```

- `path` is one page, or a folder that ends in `/*`. It is never the whole site.
- `parameter` is needed for `injection_shield`. Write the name of the field, `post.content` for a field inside JSON, `header User-Agent` or `cookie theme`. The same attack in another field is still found.
- `rules` takes the names or groups from the alert. A CRITICAL finding needs its exact name.
- `until` is at most one year away. After that day the exception does nothing.
- A mistake stops the start. `1sec api exceptions` lists all exceptions with the number of findings that each kept quiet.
- The web door respects them. Alerts of the optional Rust matcher do not.

## What is checked without any setting

- **Attack texts** in the address line, head lines, cookies, forms, JSON, GraphQL and XML: SQL, scripts, commands, files, LDAP, templates, server requests, packed Java, .NET, Ruby, PHP and Python objects, class names in JSON and YAML, prototype pollution, head lines in addresses, files from other servers, PHP options, ESI and hidden folders such as `/.git`.
- **Files inside a form** that are not what they claim to be, or hide a script. Where the source could not carry every byte, only the search for scripts runs.
- **Somebody who tries many pages** (`web_probing`, 30 missing pages in 30 seconds) **or many sign-ins** (`signin_refusals`, 20 refused ones in a minute) from one address. Change the numbers with `probe_missing_pages` and `probe_refused_signins` under `injection_shield`.
- **GraphQL**, also inside ordinary web requests: depth, aliases, batches, guesses, loops between fragments, list sizes that multiply, repeated fields and very long queries.
- **Texts in answers** that a visitor should not see: database errors, program lines, lists of files, the PHP settings page and the account file of a server. Your application must send `response_body` in an `http_response` event for this.

## GraphQL limits

| Setting under `api_fortress` | Start value | Counts |
|---|---|---|
| `graphql_max_depth` | 10 | Levels, with fragments |
| `graphql_max_aliases` | 20 | Fields with another name |
| `graphql_max_cost` | 500000 | List entries that `first`, `last`, `limit` and similar sizes multiply to |
| `graphql_max_fields` | 10000 | Fields after all fragments are put in |
| `graphql_max_repeats` | 50 | The same field or directive again in one place |
| `graphql_max_length` | 100000 | Characters |

A size in a variable counts when the request shows its value. Otherwise the alert says that more sizes are unknown. Set the cost lower for a small API: a page that shows 50 entries with 20 details each costs about 1,000.

## Routes of your API

1-SEC keeps a list of the routes that answered, with first and last use, whether a sign-in was sent, and which kinds of personal data the answers held. It is kept in `api-routes.json` in the data folder. It holds names of routes and parameters, never values.

```bash
1sec api list                 # all routes
1sec api list --open          # answered without a sign-in
1sec api list --undeclared    # not in your OpenAPI file
1sec api check openapi.yaml   # weak points of the file itself; --strict for an exit code
```

With `openapi_spec` (see the [README](../README.md#opt-in-request-checks-and-canaries)) you also get:

- `open_route`: a route answered although the file demands a sign-in and none was sent. It is judged only if this source has shown this kind of sign-in before.
- `schema_violation`: a request does not fit the file.
- `undeclared_answer_field`: an answer holds fields that the file does not name, or that it marks as `writeOnly`. LOW, or MEDIUM for names such as `salary`. Each field is reported once a day for each route. This needs `response_body`.

The audit gives hints. A file without hints is not a proof that the API is safe.

## Limits for business steps

Some abuse looks like ordinary use, only too often or in the wrong order. This check is off until you name the steps.

```yaml
modules:
  api_fortress:
    settings:
      flows:
        - name: "sign-up"
          path: "/signup"
          max: 5                 # more than 5 raise an alert
          window_minutes: 60
        - name: "basket"
          path: "/cart/*"
        - name: "payment"
          path: "/orders/{id}/pay"
          after: "basket"        # the other step must come first
          window_minutes: 60
```

- `method` is `POST` if you do not write it. `{id}` stands for any one part of a path.
- `per` is `address` (start value) or `person`. Use `person` where you can: an office or a mobile network shares one address. A person is known only when the event has `user_id` or `session_id`.
- `count: all` also counts requests that were refused. Otherwise only an answer from 200 to 399 counts, so the source must report the status.
- The order is judged only for a known person, and not in the first `window_minutes` after a start.
- Alerts are MEDIUM. Nothing is refused. `GET /api/v1/modules` shows under `evidence.flows` how many requests could not be judged, and why.
