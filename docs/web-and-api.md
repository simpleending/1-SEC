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

- The visitor is the other end of the connection. If your own proxy or CDN stands in between, list it under `trusted_proxies`. Only then does its `X-Forwarded-For` count, read from the end, so a visitor cannot put another address in front. If your proxy sends no `X-Forwarded-For`, nobody is named.
- In text logs, `X-Forwarded-For` counts only when it is the last field in quotes, as in the format `main` of nginx: `"$http_user_agent" "$http_x_forwarded_for"`. With `trusted_proxies` and any other text format, requests from a proxy name nobody. In JSON, use the name `http_x_forwarded_for` (Envoy: `x_forwarded_for`).
- For Caddy, set `mode 0640` in the log settings and give 1-SEC read access. For Envoy, the JSON log needs `method`, `path`, `response_code` and `downstream_remote_address`.
- For nginx as JSON, use `log_format ... escape=json`. Without it a visitor can write fields of his own. If a field stands twice in one line, the line is checked, but nobody is named.
- Values of head lines that hold secrets, such as `Authorization`, `Cookie`, `X-Api-Key` or `X-Csrf-Token`, are replaced before the event is written. The web door does the same. It also replaces the values of passwords, keys, tokens and card numbers in forms, JSON, XML and addresses such as `?access_token=...`. A value stays only when the attack stands in it.
- IIS writes the path decoded, with `+` in place of a space, so an address in an alert can look a little different from the request.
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

**Without `block`, one of [your own rules](#refuse-by-address-by-number-or-by-your-own-rule) or a [human check](#ask-the-browser-for-a-small-sum-first) the door refuses nothing. While `enforcement.dry_run` is `true` it refuses nothing either**, and `1sec check`, `1sec status` and the log say so. Without an `enforcement` section the door setting alone counts. It reports what it finds. Leave it like this for a week or two, look at the alerts, add [exceptions](#make-an-exception) for harmless ones, and then switch on one path after the other.

- `path` is one page, or a folder that ends in `/*`. `/*` is everything. Letter size does not matter, and a page also covers what follows after it: `/login` counts for `/Login`, `/login/`, `/login/x` and `/login.json`, but not for `/logins`. An address that two programs may read differently, such as `/a/..%2fb`, counts as every path. A page that `X-Original-URL` or `X-Rewrite-URL` names is compared too, because some programs open that one.
- Blocks and exceptions have no host name. **They count for all sites of this server.**
- `rules` takes names and groups as the alerts show them, or `all`. `web_shell_command` is a system command sent to a script, or a script that the same address just uploaded and now opens. One word alone, such as `?c=hostname`, is only MEDIUM, because it can be the column to sort by. A group and `all` refuse only HIGH and CRITICAL findings. A MEDIUM finding is refused only when its own name stands there. LOW is never refused.
- The web server must be in `trusted_proxies`. Anybody else gets no decision. Keep the door on the computer itself or in your own network; it has no TLS and no password.
- A refused visitor sees only a number. Find it with `1sec events search --text <number>`. The alert carries the same number as `request_id`.
- A wrong name stops the start. `1sec config --validate` finds it before.

`1sec status` shows how many requests were asked, refused, reported and unsure.

### Refuse by address, by number or by your own rule

Behind a CDN or a proxy, a firewall sees only the proxy. The door knows the visitor, so it can refuse the request there. All three are off until you write them down.

```yaml
web_door:
  refuse_addresses: ["blocked", "198.51.100.0/24"]
  limits:
    - {path: "/login", requests: 20, per: "1m"}
    - {path: "/api/*", requests: 600, per: "1m"}
    - {path: "/api/*", requests: 100, per: "1m", by: "cookie:session"}   # each signed-in person
  deny:
    - {path: "/internal/*"}
    - {path: "/*", methods: ["TRACE", "DELETE"]}
    - {path: "/shop/*", user_agent: "oldbot"}
    - {path: "/*", header: "X-Debug: 1"}
    - {path: "/admin/*", not_countries: ["CH", "DE"]}
    - {path: "/login", larger_than_kb: 64}
  ip_country_file: "/etc/1sec/ip-country.csv"                             # only for countries
```

- **`refuse_addresses`**: `blocked` stands for every address that 1-SEC has blocked, for as long as the block lasts. A new or ended block counts after about two seconds. Add your own addresses and ranges beside it.
- **`limits`** count the requests of each visitor to a page or folder, on all sites together. `per` is a time from `1s` to `24h` and begins with the first request. What comes after the number is refused until the time is over. An IPv6 network of the size /64 counts as one visitor. Visitors whose address is not known are never limited. 1-SEC counts 50,000 visitors at the same time; more are let in, and the status says so.
- **`by`** counts each signed-in person, by a cookie (`cookie:session`) or a head line that your own sign-in sets (`header:X-User`). So people who share an address get a limit each, and one account on many addresses gets one. 1-SEC keeps no value, only a hash with a key that is new at each start. A visitor can invent such a value, so **the same path also needs a limit without `by`**, or the engine does not start. A request without the cookie counts for the address only. When such a limit is reached, the alert leads to no block of the address, because other people may use it.
- **`countries` and `not_countries`** in `deny` refuse visitors from these countries, or from every other one. The [file with the countries of addresses](network-logs.md#visitors-from-countries-that-you-do-not-expect) is yours to download. **An address that the file does not know passes**, also one of your own network, and so does one in `enforcement.global_allow_list`. A VPN changes the country, and addresses move: get a new file now and then. The file is read at the start, and `1sec status` warns when it is older than 180 days.
- **`larger_than_kb`** in `deny` looks at the length that a request names. Some requests name none; they pass unless you add `or_no_length: true`. nginx and Caddy need the line `X-Original-Content-Length` of the examples below. Traefik needs `forwardBody`, and Envoy a `max_request_bytes` above your number.
- **`deny`** refuses a request that fits everything in one entry. `user_agent` is a part of the program name, `header` a name alone or a name with a part of its value. `methods` also looks at `X-HTTP-Method-Override`.
- Addresses in `enforcement.global_allow_list` are never refused by the first two. `deny` without a country counts for everybody.
- A limit that is reached raises **one** alert for each visitor, `web_request_limit`, and again after ten minutes at the earliest. The other two write one event. All refusals of a visitor for the same reason in this time show the same number.
- Many people can share one address, for example in an office. Look at your log before you choose a number.
- nginx asks twice about a page that it passes on inside itself, for example with `try_files ... /index.php`. Write the double number there.
- A refused request is not searched for attacks.

### Ask the browser for a small sum first

Programs that try passwords or copy a shop often cannot run a web page. The human check shows a short page that does a sum in the browser, for a second or two, and then opens the page that the visitor wanted. It needs no other company, no account and no pictures to click.

```yaml
web_door:
  human_check:
    - {path: "/login"}                             # every visitor, once an hour
    - {path: "/shop/*", after: 60, per: "1m"}      # only who asks for more than 60 pages a minute
```

- A solved sum stands in the cookie `onesec_check`. It counts for one hour and for this address only (for IPv6, its /64 network), on every path with a check. 1-SEC stores nothing about it. After a restart of the engine everybody is asked once more.
- **Use it only for pages that people open in a browser.** Apps, other servers, feeds, monitors and search engines cannot pass. Leave their paths out, or put their addresses into `enforcement.global_allow_list`.
- Requests that the page itself sends in the background get the check page as an answer. Put the check on the page that people open first, and not only on the address that the page calls.
- A visitor without JavaScript or cookies cannot pass. The page says so and shows the number that the owner can search for.
- A visitor whose address is not known is asked only by an entry without `after`.
- nginx needs the [three extra lines](#nginx) of its example. Caddy, Traefik and Envoy need nothing.
- If your web server adds a `Content-Security-Policy` to every answer, it must not reach this page, or the browser runs no script.
- **It stops simple programs, not every program.** An attacker who drives a real browser, or writes the sum into his program, passes. Keep `limits` for the sign-in page as well: they count also after the check.

### What the door cannot see

- nginx and Caddy send **no body**. An attack in a form, in JSON or in an uploaded file passes the door. Send the body as an event from your application if you want it reported.
- Traefik and Envoy can send up to 64 KB of the body. The settings below do that. A body in gzip or deflate is unpacked first. Another packing, a part in base64 and letters in UTF-16 or UTF-7 cannot be searched: `when_unsure` decides.
- The address line is checked first, then the other parts from short to long. What is found in time counts for the answer. What is found later is still reported, and the alert says that the door had already answered.
- One visitor can use only a part of the door. If he sends more than that, the rest is not searched, and the status counts it as unchecked. Who used the least time comes first, so a few busy visitors wait behind the others. An attack from very many addresses at once can still fill the door.
- The door does not know the answer. Trying passwords, stolen data and missing pages are found in the log or in events, not at the door.

### When nobody answers

There are two cases, and you choose for both.

1. **The door is there but cannot decide** in `time_limit_ms`, or a request is too long or too odd to read completely: `when_unsure`. `refuse` closes only the paths under `block`, so large uploads to other pages still work. Each such refusal is stored as the event `web_door_unsure` with its number. With an empty `block` list the door always lets pass.
2. **1-SEC is stopped or hangs:** your web server decides. Each example shows how.

Keep `time_limit_ms` well below 1000. The examples stop waiting after one second, and from then on the second case counts.

To let pass keeps the site running, but nobody checks the requests. To refuse keeps attacks out, but the site stops together with 1-SEC.

### nginx

```nginx
upstream onesec { server 127.0.0.1:1790; keepalive 16; }

server {
  # Here, and not inside one location: so every location below asks the door.
  auth_request /_onesec;
  auth_request_set $onesec_request $upstream_http_x_onesec_request;
  error_page 403 = @refused;
  error_page 401 = /_onesec_check;         # only for human_check

  location / {
    proxy_pass http://127.0.0.1:8080;      # your application
  }
  # location ~ \.php$ { ... }             # asks too; it needs no line of its own
  location @refused {
    default_type text/plain;
    return 403 "Request refused. Number: $onesec_request\n";
  }
  location = /_onesec_check {              # only for human_check
    internal;
    auth_request off;
    proxy_pass http://onesec/check/nginx;
    proxy_http_version 1.1;
    proxy_set_header Connection "";
    proxy_pass_request_body off;
    proxy_set_header Content-Length "";
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Onesec-Request $onesec_request;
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
    proxy_set_header X-Original-Content-Length $content_length;
    proxy_set_header X-Original-Transfer-Encoding $http_transfer_encoding;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_connect_timeout 1s;
    proxy_read_timeout 1s;
    error_page 502 504 = @onesec_down;     # remove this line to refuse when 1-SEC is down
  }
  location @onesec_down { return 204; }
}
```

A `location` with its own `error_page` must repeat the line with `@refused`, or the visitor sees no number. A `location` with `auth_request off` does not ask. Test it: a request such as `/index.php?id=1%27%20UNION%20SELECT%20a,b%20FROM%20users--` must raise an alert.

Copy all `proxy_set_header` lines. Without them a visitor could write these fields himself. Use only `502 504` in the last `error_page`: with `500` a visitor could open the door with a broken head line.

### Caddy

```caddyfile
shop.example {
  route {
    forward_auth 127.0.0.1:1790 {
      uri /ask/caddy
      header_up X-Original-Content-Length {header.Content-Length}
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

- `path` is one page, or a folder that ends in `/*`. It is never the whole site. It counts only for exactly this spelling: `/Posts/new` and `/posts/new/` are not covered. It counts on all sites of this server.
- `parameter` is needed for `injection_shield`. Write the name of the field, `post.content` for a field inside JSON, `header User-Agent` or `cookie theme`. The same attack in another field is still found.
- `rules` takes the names or groups from the alert. A CRITICAL finding needs its exact name.
- `until` is at most one year away. After that day the exception does nothing.
- A mistake stops the start. `1sec api exceptions` lists all exceptions with the number of findings that each kept quiet.
- The web door respects them. Alerts of the optional Rust matcher do not.

## What is checked without any setting

- **Attack texts** in the address line, head lines, cookies, forms, JSON, GraphQL and XML: SQL, scripts, commands, files, LDAP, templates, server requests, packed Java, .NET, Ruby, PHP and Python objects, class names in JSON and YAML, prototype pollution, head lines in addresses, files from other servers, PHP options, ESI and hidden folders such as `/.git`. `User-Agent`, `Referer`, `Origin`, `X-Forwarded-For`, `X-Forwarded-Host`, `X-Api-Version` and the values of cookies are searched for all of them. Programs write all kinds of signs into the other head lines and into the names of cookies, so these are searched only for what has no harmless reading, such as `${jndi:`, `UNION SELECT` or a script tag.
- **Requests that only fit one old hole** and that no visitor sends (`known_exploit`, `known_auth_bypass`): React Server Components, Next.js, SharePoint, Exchange (ProxyShell and ProxyNotShell), NetScaler and Citrix gateways. `known_exploit` and `known_auth_bypass` under `block` refuse them at the door. The detour of the Citrix hole from 2019 stands in the address itself, so its alert is an `injection_detected` that names the hole. Traefik cleans the address first, so it is not seen there. This is no replacement for updates.
- **Files inside a form** that are not what they claim to be, or hide a script. Where the source could not carry every byte, only the search for scripts runs.
- **Somebody who tries many pages** (`web_probing`, 30 missing pages in 30 seconds) **or many sign-ins** (`signin_refusals`, 20 refused ones in a minute) from one address. Change the numbers with `probe_missing_pages` and `probe_refused_signins` under `injection_shield`.
- **Programs that search for holes** send thousands of attacks. The first ten different ones from one address are alerts, and the tenth says that fewer follow. The same attack again raises no second alert. After that, for up to an hour, you hear only of another kind of attack, a higher severity or the first one that the site answered. All of them stay in the events: `1sec events search --type injection_detected --ip <address>`. Attacks from inside addresses are all told, because such an address can be your own proxy.
- **GraphQL**, also inside ordinary web requests: depth, aliases, batches, guesses, loops between fragments, list sizes that multiply, repeated fields and very long queries. A query that is too deep to read to the end is reported as too deep. On a page whose name contains `graphql` or `gql`, a request that cannot be read counts as unsure at the door.
- **Texts in answers** that a visitor should not see: database errors, program lines, lists of files, the PHP settings page and the account file of a server. Your application must send `response_body` in an `http_response` event for this.

## GraphQL limits

| Setting under `api_fortress` | Start value | Counts |
|---|---|---|
| `graphql_max_depth` | 25 | Levels, with fragments |
| `graphql_max_aliases` | 50 | How often the same field is asked for under other names |
| `graphql_max_cost` | 500000 | List entries that `first`, `last`, `limit` and similar sizes multiply to |
| `graphql_max_fields` | 10000 | Fields after all fragments are put in |
| `graphql_max_repeats` | 50 | The same field or directive again in one place |
| `graphql_max_length` | 100000 | Characters |

Large shops really send queries with 23 levels, so the start values are generous. Look at the queries of your own pages and set lower ones.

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

## Test your own API

`1sec api test` asks your running application whether its routes keep to the OpenAPI file. **Only test an API that is yours or that you may test.** Use a test system with two test users, not the accounts of real people.

```bash
1sec api test openapi.yaml --url http://localhost:8080 --dry-run   # show the plan, send nothing

export ONESEC_API_TEST_TOKEN=...          # of the first test user
export ONESEC_API_TEST_OTHER_TOKEN=...    # of the second one
1sec api test openapi.yaml --url http://localhost:8080 --record order_id=1001 --value product_id=7
```

| Question | A fault when |
|---|---|
| Does a protected route answer without a sign-in? | it answers 200 to 299 |
| Does it answer to a token that is plainly wrong? | it answers 200 to 299 |
| Can the second user read a record of the first one? | both get the same record, and you named it with `--record` |
| What does the answer hold? | fields that the file does not name or calls `writeOnly`, versions of programs, the inside of an error, or no content type |

- It sends GET, or HEAD where the file has nothing else. It never writes and never sends an attack. There is no option for that.
- It asks only the address behind `--url`. It follows no redirect, ignores the servers in the file and uses no proxy. Put a start path such as `/v1` behind the address yourself.
- It sends one request at a time, 2 in a second (`--rate`), at most 500 (`--max-requests`) in 10 minutes (`--max-time`). It stops when the server answers 429. Each request names itself as `1sec-api-test`.
- A GET can change something in a badly made application. Routes with a word such as `logout`, `delete`, `create` or `start` in their name are not asked, also when it is written as in `/deleteUser`. In `/deleteuser` the word is not seen. Leave others out with `--skip /reports/*`.
- Parameters get their value from `--value` or `--record`, or else from an `example`, a `default` or a list in the file.
- A route is protected when the file says so with `security`. Routes with `security: []` are public on purpose. About routes without a word 1-SEC cannot judge; see `1sec api check`.
- A token goes into the place that the file names: a bearer token, a key in a head line, cookie or query, or `user:password` for Basic. Tokens are never shown. Over `http://` they are sent only to this computer and to private addresses.
- What could not be asked is "not tested", never fine: a missing value, 404, a server error, no answer in time. A record that both users can read, but that you did not name with `--record`, is "not clear": a price list is for everybody, an invoice is not.

Exit codes: 0 good, 1 something was found, 2 the test could not run, 3 nothing was found, but a protected route was not tested or is not clear. `--json` gives the result of each question.

It sees only what these few questions show. It does not test writing, rights of administrators, or what happens with unusual input.

## Copies of your sign-in page

A page that copies yours to collect passwords often still loads pictures or styles from your server. The browser of each visitor then names the page in the head line `Referer`. This check is off until you name the files:

```yaml
modules:
  api_fortress:
    settings:
      sign_in_page:
        hosts: ["login.example.com", "*.example.com"]        # all sites that may use these files
        files: ["/static/login.css", "/static/login.*.js"]   # files that only the sign-in page needs
```

| What happened | `sign_in_page_copied` |
|---|---|
| One visitor used a file from a page on a foreign site | Medium |
| Visitors from three addresses did so within a day | High |

- Choose files that only the sign-in page uses. A logo that stands in your mails or on sites of partners raises false alerts. A `*` stands for any signs inside one part of the path.
- `*.example.com` stands for every name below `example.com`, but not for `example.com` itself. Add your other domains and the sites of your sign-in service.
- The alert names the site. The address in it belongs to a visitor who is probably a victim, so no automatic action is taken against it.
- It needs the web log with the `Referer`. nginx and Apache write it in the format `combined`. If a content delivery network answers for these files, use the log of that network, because your server does not see the requests.
- It does not find copies that bring all files with them or hide the `Referer`, and not a relay that passes each request on to your server in its own name. An empty list says nothing.
- Anybody can write a wrong `Referer`. So one visitor gives Medium only, and at most 20 such sites a day are reported. Look at the site before you act.
- Pages on a private address or `localhost`, the Internet Archive, and your own page in Google Translate are left out.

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
