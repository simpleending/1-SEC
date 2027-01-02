# Optional module checks

These checks extend the 16 built-in modules. Each is off until you add its setting, except the [process checks on Linux](#watch-new-processes-without-an-agent). All of them run inside the engine and need no extra program. If you configure a file that is missing, damaged or too large, the engine does not start, so a check is never silently absent. Three inputs that change while the engine runs are treated differently: a bad advisory, a bad account state file or an unreadable dataset history raises an alert, and the rest of the protection starts. Run `1sec config --validate` after you change a setting: it reads the files as the engine will, except the decoy folders, the dataset history and the process sensor.

`GET /api/v1/modules` shows the state of each check under `evidence`: what is loaded, how old it is, and what is still unknown. Unknown is not a pass.

API request checks and ransomware canaries are described in the [README](../README.md#opt-in-request-checks-and-canaries). Web server logs, the web door, exceptions, GraphQL limits and limits for business steps are described in [Web sites and APIs](web-and-api.md).

## Use your own detection rules

1-SEC reads rules in the open [Sigma](https://sigmahq.io/) format, which many products and public collections use.

```yaml
rules:
  paths: ["/etc/1sec/rules"]   # files or folders with .yml files
  disable: ["11111111-2222-3333-4444-555555555555"]   # rule IDs to leave out
```

Test a folder first, without an engine:

```bash
1sec rules check /etc/1sec/rules
1sec rules check /etc/1sec/rules --events saved-events.jsonl
```

Restart the engine after a change. `GET /api/v1/status` shows under `custom_rules` how many rules are loaded, refused and matched, and how many wait for a kind of event that has not arrived.

- **What works:** selections, wildcards, `1 of` and `all of`, `not`, and the modifiers `contains`, `startswith`, `endswith`, `all`, `re`, `cidr`, `lt`, `lte`, `gt`, `gte`, `neq`, `exists`, `cased`, `windash`, `wide`, `base64`, `base64offset` and `fieldref`. Correlation rules of the types `event_count` and `value_count` count events for up to one day.
- **What is refused:** `temporal` correlations, `timeframe`, counting with `|`, filter files, placeholders, and expressions with look-ahead. The engine lists each refused rule with the reason and uses the others.
- **Which events:** started programs, network connections, DNS queries, files, drivers and Run keys from the built-in monitor or your own tools; web requests; sign-in logs; and the original fields of AWS CloudTrail, Kubernetes audit, Azure, Google Cloud and Windows records that arrive through the `json` collector. Passwords, environment values and command arguments in Kubernetes records are hidden before a rule sees them. A rule can use only the fields that the source reports. For any other 1-SEC event, use `product: 1sec` with the event type as `service`, and 1-SEC's own field names.
- **Alerts:** the level of the rule sets the severity. A rule can never start a block. Each rule raises at most 30 alerts a minute; the rest are counted.
- The public SigmaHQ collection of July 2026 (3,302 rules) loads completely. Each automated check of 1-SEC repeats this. A public collection contains rules that are noisy on some computers. Start with a few, and leave out what does not fit.

## Look for known malicious files

```yaml
modules:
  runtime_watcher:
    settings:
      known_bad_files:
        lists: ["/etc/1sec/known-bad.txt"]
        max_file_mb: 64                       # larger files are not read
        yara_program: "/usr/bin/yara"         # optional
        yara_rules: ["/etc/1sec/own.yar"]     # needs yara_program
```

The engine compares each started program, each changed file in the watched folders, and each hash that your other tools report. A list has one SHA-256, SHA-1 or MD5 hash on each line and an optional name. The ClamAV forms `hash:size:name` work too. Up to 5 million hashes are read. Keep the lists up to date yourself: for these settings the engine downloads nothing. It notices a changed list within about a minute, without a restart. Write the new list under another name and then rename it. If it cannot be used, a low alert says why, and the last good lists stay in use.

The checksums in your [threat feeds](#match-threat-feeds) count too, also those that the engine downloads. This works without `known_bad_files`, but it needs `process_monitor: true`, as every check of started programs does.

- A listed file raises a critical alert. A YARA match raises a high alert, because rules can be wrong.
- A file on a threat feed raises a high alert, or a medium one if the feed is older than `stale_after_hours`. It is never stopped or moved, because others wrote the list. If an unchanged file of your system is listed, you get only a note, because then the list is probably wrong. An entry whose end date has passed does not count.
- A program that already runs when you add its hash is compared at its next start.
- The program has already started when the engine reads its file. By itself this check only reports.
- A harmless file is read again only when it changes. A change is noticed also when a program sets the time of the file back. `GET /api/v1/modules` shows how many files were checked, found, skipped and failed.
- A hash finds only exact copies. One changed byte makes another hash.

To stop such a program and move its file away, add both actions for this module. This is off until you add them, and `dry_run: true` only records what would happen.

```yaml
enforcement:
  enabled: true
  dry_run: true               # look at the records first
  policies:
    runtime_watcher:
      enabled: true
      actions:
        - action: kill_process       # first: Windows cannot remove a running program from another drive
          min_severity: HIGH         # CRITICAL leaves out YARA matches
        - action: quarantine_file
          min_severity: HIGH
```

- This policy replaces the one of your preset for this module, and `kill_process` also works for the other alerts of the module that name a program. The stock presets never move these files. Presets that stop programs also stop a known malicious one. A program from your list is stopped in a system folder too, unless a package or Microsoft or Apple supplied its file. A YARA match never stops a program there.
- Only a file that the engine read itself can move: a started program or a changed file in a watched folder. A path or checksum that another tool, a visitor or a log reports is never enough.
- Just before the move, the engine opens the file again and compares its identity and checksum. It follows no links and leaves a file that has more than one name. A changed file stays.
- It never moves files in system folders such as `/usr` (except `/usr/local`), `/etc` and `C:\Windows`, files that a Linux or Homebrew package owns, or files that Microsoft or Apple signed. Replace those with the package manager or a system repair.
- It stops a program only on Linux and Windows, and only when it can prove that this exact run uses the checked file. A script is not such a program: only its file moves.
- Files go to `/var/lib/1sec/quarantine`, or `C:\ProgramData\1sec\quarantine`. On another drive the engine makes a checked copy and then removes the file. You can undo a move while the engine runs (`POST /api/v1/enforce/rollback/` with the id of the record); after a restart, move the file back by hand with the path in the record. As long as the hash is on your list, a file that comes back to a watched folder is moved again. So take the hash off the list, wait until `lists_read_at` under `known_bad_files` in `GET /api/v1/modules` is newer, and then undo the move.

## Match threat feeds

The network module compares addresses, names, TLS fingerprints, certificates and file checksums with lists. The lists are files on disk. If you add `downloads`, the engine fetches those lists itself.

```yaml
modules:
  network_guardian:
    enabled: true
    settings:
      threat_feed:
        files: ["/etc/1sec/feeds/blocklist.txt", "/etc/1sec/feeds/indicators.json"]
        stale_after_hours: 72   # 1 to 8760
        check_seconds: 60       # 1 to 86400
        downloads:              # optional
          - url: "https://lists.example/hosts.txt"
            every_hours: 24     # 1 to 168
          - url_env: "MY_LIST_ADDRESS"   # for an address that holds a key
          - url: "https://taxii.example/api/collections/91a7b528-80eb-42ed-a74d-c6fbd5a26116"
            kind: taxii         # a collection of a TAXII 2.1 server
            token_env: "TAXII_LOGIN"     # optional: the variable with the key or sign-in
            auth: basic         # basic (user:password), bearer, or plain (default: the value is sent as it is)
          - url: "https://misp.example"
            kind: misp
            token_env: "MISP_KEY"
            days: 90            # leave out entries that did not change for longer; 90 is the default
            ca_file: "/etc/1sec/company-ca.pem"   # optional: for a server with a certificate of your own
          - url: "http://127.0.0.1:8080"
            kind: crowdsec      # the addresses that your own CrowdSec blocks
            token_env: "CROWDSEC_KEY"    # the key from: cscli bouncers add 1sec
            every_hours: 1      # the default for this kind
```

A file is either a plain list or a STIX 2.1 bundle. Together, `files` and `downloads` can have 8 lists of at most 16 MiB and 100,000 entries each.

A plain list has one entry per line:

- an IP address or a range
- a name such as `bad.example`. It also matches the names below it. The forms `*.bad.example`, `||bad.example^` and lines of a hosts file work too.
- a JA3 or JA4 fingerprint of a TLS client
- the MD5, SHA-1 or SHA-256 checksum of a file or a certificate
- columns with commas: the first column with one of these is used

Lines of another kind are counted as unsupported. If more than one line in ten is unusable, the list is refused. Names that everybody uses, such as `google.com`, and very wide ranges are never used, also not from STIX. The engine also leaves out loopback, multicast and broadcast addresses, which every hosts file has. Private addresses such as `192.168.0.0/16` are left out of downloaded lists, but used from your own files, because you may list one on purpose. The status (`GET /api/v1/modules`) counts what was left out and why, as `LeftOutNoComputer`, `LeftOutPrivate` and `LeftOutCommon`. From STIX, the engine uses indicators with an exact comparison of an address, a name or a checksum, also several that are joined with OR, and counts the rest as unsupported.

Fingerprints, certificates and files on the network need the logs of Suricata or Zeek ([Read firewall and network logs](network-logs.md)). Checksums are also compared with [the programs that start here](#look-for-known-malicious-files). Names are compared in DNS lookups, in connections that name the server, and in the TLS and web records of Suricata and Zeek.

- A name, address, certificate or file raises a high alert. A JA3 or JA4 match raises a medium alert, because harmless programs can have the same fingerprint. A file that somebody on the internet sends to you also raises a medium alert.
- A name in a request from the internet to your own server is not compared, because the visitor can write any name.
- One connection raises one alert. The same match is not repeated for 10 minutes.

- An expired indicator raises no alert. A match in a file older than the limit is marked stale.
- If a changed file is damaged, the engine keeps the last good copy and raises an alert.
- Only a current match on a public source address can start a configured response.
- **Downloads:** only `https` addresses work, except for a CrowdSec on this computer. The engine sends nothing about your network, but the server sees your address. The list is stored in the `threat-feeds` folder of the data folder and is used after a restart. If a download fails, or the new list cannot be used, the last good copy stays in use, a low alert tells you once a day, and the engine tries again every hour. Alerts and the status show only the computer name of the address. Check the license of a list before you use it.
- **TAXII and MISP:** the engine only reads. From a TAXII collection it fetches the indicators, also over many pages. From MISP it asks for published attributes with the mark "for detection" (`to_ids`), without the ones on MISP's own lists of harmless values. `token_env`, `auth` and `ca_file` also work for a plain list. An address counts in both directions, also if the list calls it only a source or only a destination. STIX indicators of the type `benign` are left out and counted.
- **CrowdSec:** the engine reads the addresses and ranges that your own CrowdSec blocks now, also those from the community list. It tells CrowdSec nothing. Blocks in simulation mode, and blocks of countries or users, are left out. `http` works only for an address of this computer, such as `127.0.0.1`. If the list has more than 100,000 entries, name the sources that you want in the address: `http://127.0.0.1:8080/?origins=crowdsec,CAPI`. A list that the CrowdSec website gives out as plain text is an ordinary list: use `auth: basic` with its user name and password.
- File age is the modification time, so copying an old feed makes it look new. For a download it is the last time the server confirmed the list. Replace feeds by rename, not by writing in place.

## Declare the network segments you expect to see

```yaml
modules:
  network_guardian:
    settings:
      segment_coverage:
        stale_after_minutes: 60
        segments:
          - {name: office, cidr: 10.1.0.0/16}
          - {name: cameras, cidr: 10.2.0.0/16}
```

Each segment is reported as seen, not seen or stale. This covers only the segments you list. It does not discover networks.

## Check devices against an inventory and vendor advisories

```yaml
modules:
  iot_shield:
    enabled: true
    settings:
      device_inventory: /etc/1sec/devices.json
      device_inventory_stale_days: 90
      csaf_advisories: /etc/1sec/advisories   # one CSAF 2.0 file, or a folder of them
```

```json
{"devices":[{"id":"plc-1","ip":"10.0.0.1","mac":"00:11:22:33:44:01","vendor":"Acme","model":"PLC 9",
 "firmware_version":"1.0","firmware_date":"2025-06-30","observed_at":"2026-12-01T08:00:00Z","source":"asset register"}]}
```

The module alerts when a device event comes from an address that is not listed, or when the reported firmware differs from the listed version. An advisory applies only when maker and product have exactly the name in the advisory. Combined products, such as a module in a rack, stay unknown.

The files of [CISA](https://github.com/cisagov/CSAF) (folder `csaf_files/OT/white`, one folder for each year) and of many makers are free. Most name a range of versions, such as `<V4.7` or `>=6.309|<6.334`. 1-SEC compares a version with a range when both are numbers with dots, with or without a leading `V`. The results:

| State | Meaning |
|---|---|
| `affected` | An advisory lists this version, or a range with it |
| `fixed`, `not_affected` | An advisory says so for this version |
| `version_not_listed` | The advisory lists other versions of this product as affected. It does not say that yours is fixed |
| `unknown` | No advisory names the product, or the version cannot be compared: `10.97.2_CFR_3`, `4.7.1` when the advisory says "up to 4.7", or another version than the one that it names as the first or last affected one |

If nothing has the exact name, `SimilarNames` shows up to three products of the same maker with a similar name or the same order number. This is a hint to correct your file, never a result.

The inventory is read at start. 1-SEC looks at the advisory files again every three hours and reports devices that became affected. Up to 5,000 files and 256 MB are read, without folders inside the folder. A file that cannot be used is skipped and reported. An exact copy of an advisory counts once. If the folder holds two revisions of one advisory, both count and the problem is reported: a device that either one lists as affected stays affected until you remove the old file.

If you have no inventory file, use the list of seen devices instead. 1-SEC then compares each device that says its maker, model and version with the advisories:

```yaml
      device_list: true
      csaf_advisories: /etc/1sec/advisories
```

The MEDIUM alert "Seen Devices Listed as Affected" names up to ten devices and comes once for each device and advisory. `1sec devices` shows the result, and `1sec devices show <device>` each advisory and similar names. Few devices say all three things: in network logs mostly those with CIP (EtherNet/IP). They often write the maker or model in another way than the advisory, and then the result is `unknown`, not "safe". To correct the names, export the list and use it as `device_inventory`. For a device in the inventory, only the inventory counts. A device can also say something wrong about itself.

To compare firmware hashes that your devices report, add lists of approved and unwanted files. Quote every value:

```yaml
modules:
  iot_shield:
    enabled: true
    settings:
      known_firmware:
        "Acme:PLC 9":
          - "0000000000000000000000000000000000000000000000000000000000000000"   # your own value
      vulnerable_firmware:
        "1111111111111111111111111111111111111111111111111111111111111111": "withdrawn by the vendor"
```

These lists use `device_id`, `vendor`, `model` and `firmware_hash` from `firmware_check` events. A vendor and model without a list is not judged. The hash comes from the reporter; the engine does not read the device.

## Keep a list of your devices and who talks to them

```yaml
modules:
  iot_shield:
    enabled: true
    settings:
      device_list: true            # remember every device that the events show
      device_list_keep_days: 90    # forget a device that was not seen for so long
      learn_contacts_days: 14      # learn who talks to each controller, then report others
```

1-SEC reads this from the logs of Zeek, Suricata, firewalls and flows, and from events of your own tools. See [Network logs](network-logs.md). It sends nothing to the devices. Changes to these settings need a restart.

```bash
1sec devices                                  # the list, the newest first
1sec devices show 10.20.0.10                  # one device and who talks to it
1sec devices accept 10.20.0.10 10.20.0.66     # this new partner is normal from now on
1sec devices forget 10.20.0.10 10.20.0.66     # this partner was learned by mistake
1sec devices export > devices.json            # a draft for device_inventory
```

To see who made a device that does not say it itself, download a list of hardware addresses and name it:

```yaml
      device_list: true
      maker_files: ["/etc/1sec/oui.csv", "/etc/1sec/mam.csv", "/etc/1sec/oui36.csv"]   # from standards-oui.ieee.org
```

The file `manuf` of Wireshark works too, unpacked and alone. 1-SEC does not download these files. The list then shows the maker of the network card as `Acme (card)`. This is a hint: another company can have built the device, and a hardware address can be copied. An address that a phone made up has no maker. An export leaves the maker of the card out.

The list is kept in the data folder (`iot/devices.json`), so a device is not new again after a restart. Without a data folder it is lost at a restart. Check an export before you use it: it also holds a device that should not be there.

For the first 24 hours of a new list, new devices give no alert, because all of them are new. Look at the list after that day. Later a new device gives a LOW alert, and MEDIUM in a plant zone. Devices outside the plant with a made-up MAC address, as phones use, give none.

Learning starts for each controller when it is first seen. A controller is a device in a zone such as `ot`, `plc` or `scada`, or one that is reached with an industrial protocol. After the learning time:

| Alert `ot_new_contact` | Level |
|---|---|
| A new partner that changes the controller | HIGH |
| A partner that only read and now changes it, a known partner in a new way, or a new partner from an office zone | MEDIUM |
| A new partner that only reads | LOW |

It is repeated each day or week until you accept the partner or `forget` it. A partner that you wrote into `allowed_flows` is never new. The alert blocks nothing.

If one partner reaches many controllers, or many strangers reach one controller, you get the first alert at once. The others follow in one more alert with their addresses. HIGH alerts wait up to one minute for this, and up to ten after three alerts within an hour. Lower ones wait ten times as long.

What was learned belongs to the address of the controller. If another device takes this address, its partners stay known and strangers stay strangers. `device_address_twice` tells you that two devices used one IP address by turns, within ten minutes or, for a controller, within a day. This happens with a wrong setting, and when somebody takes over the address of a controller.

All ports from 49152 up count as one contact, because Windows RPC and OPC Classic pick a new one each time. `1sec devices show` writes `49152+`.

### Hear when an important device goes silent

```yaml
      device_list: true
      important_devices: ["plc-7", "10.20.0.10", "00:11:22:33:44:10"]   # names, IP or MAC addresses
```

Without this list no silence is reported, because laptops and phones go home every day. For the devices in it, 1-SEC learns for 14 days how long they are usually quiet. Then the MEDIUM alert `device_silent` comes once when a device is quiet for more than twice its longest quiet time of the last four weeks, and for at least six hours. It comes again only after the device was back. Devices that fail together are put into one more alert.

- The device must talk on at least seven days in four weeks. A weekend without work is learned as normal. A device that talks once a week is not judged.
- Only what the device sends counts. A connection to it counts when the log shows that it answered. Orders and packets that nobody answered do not.
- Time counts only while the logs that usually show the device go on. When such a log stops too, you learn it from `alerts.silence`, and this check waits. So a device that is alone in its log is not reported here.
- If two sensors of the same kind watch two places and one of them stops, its devices look silent.
- Use the MAC address or a name if the IP address can change. Somebody who takes over the address of a dead device keeps this check quiet.
- `1sec devices` marks important and silent devices, and names those that no log shows. `GET /api/v1/modules` counts them, and those that are still learned.

When a list is full:

- The list of devices holds 20,000. Devices with a made-up MAC address leave first, then devices that were seen for less than an hour. Controllers with learned contacts stay. One alert a day, `device_list_problem`, says that the list is full. A new device in a plant zone is still reported.
- One controller holds 256 contacts. The contact that nobody accepted and that was quiet the longest leaves first. What was learned or accepted stays. `ContactsLost` in `GET /api/v1/modules` counts the others.
- The file holds 256 MB. A longer list is not saved. The last file stays, and `1sec devices` shows the problem.

Limits:

- What happens in the learning time counts as normal. An attacker who is already inside is learned too, so read `1sec devices show` once at the end.
- A device is told apart by its MAC address. Logs that carry only IP addresses cannot show that an address went to another device, for example by DHCP.
- Somebody can copy the MAC and IP address of an allowed station. The list cannot tell them apart.
- A controller that no log mentions is not in the list.

## Say which networks may talk to each other

```yaml
modules:
  iot_shield:
    enabled: true
    settings:
      zones:
        office: [10.1.0.0/16]
        ot: [10.20.0.0/16]
        engineering: [10.20.9.0/24]     # the smaller range wins
      allowed_flows:
        - {from: 10.1.5.7, to: ot, ports: [443]}          # the history server
      forbidden_flows:
        - {from: ot, to: internet}
```

With `zones`, 1-SEC puts the zone into each event by its address. Firewall, flow, Zeek and Suricata records carry no zone, so without this setting they are not compared with zones. A zone that your own tool puts into an event counts only if the address is in no range. If your plant or office has public addresses, write them here. Otherwise 1-SEC takes them for the internet.

`from` and `to` take a zone, an address, a range, or `internet`: every public address that is in none of your zones. Without `ports`, every port counts. `forbidden_flows` is checked first and gives a HIGH alert, `allowed_flows` silences. Other connections are judged by the zone names: a camera or guest network that reaches a plant network, or a plant network that reaches the office, gives a MEDIUM alert, or LOW when nobody answered. Office to plant is common, so it is silent until you forbid it or learn the contacts. Each pair is reported once a day. Names that 1-SEC knows are for example `office`, `corporate`, `guest`, `ot`, `scada`, `plc`, `engineering`, `dmz` and `internet`. Two zones with other names are compared only by your own rules.

Wrong settings stop the start with a message. `1sec check` finds them too.

## Set your own limits for values of a controller

```yaml
modules:
  iot_shield:
    enabled: true
    settings:
      setpoint_limits: /etc/1sec/limits.json
```

```json
{"limits":[
  {"device":"10.20.0.10","name":"reactor temperature","address":100,"scale":0.1,"low":0,"high":400,"unit":"C"},
  {"device":"10.20.0.10","name":"flow","address":110,"type":"float32","high":80},
  {"device":"plc-7","tag":"Line_Speed","low":0,"high":120}
]}
```

- `device` is the name, IP or MAC address of the controller.
- `address` is the register number in the Modbus message, which starts at 0. Many manuals start at 1 or write 40101 for the register 100, so check with one known value. `type` is `uint16` (default), `int16`, `uint32`, `int32` or `float32`. A 32-bit value uses two registers; add `"swap_words": true` if the low one comes first. `unit_id` picks one controller behind a gateway.
- `tag` is the `target` in `ot_command` and `protocol_message` events of your own tools, for every protocol.
- `scale` turns the number in the message into the real one: 4000 with a scale of 0.1 is 400.

A value outside gives a HIGH alert, also the first time and also from a known engineer. Your limit replaces the general ranges and the learned range for this value. A value that cannot be read, for example half of a `float32` or a mask write, gives a MEDIUM alert. The same sender and value are reported once in ten minutes. A value more than twice as far outside the limit is reported at once.

**This is an alarm, not a brake.** 1-SEC sees the write after it happened. Put real limits into the controller or the safety system. For Modbus, 1-SEC reads the values from Suricata, or from Zeek with the CISA add-on. Values in DNP3, S7, CIP, BACnet and OPC UA messages are not in the logs of these tools and need an event from your own tool. The file is read at start. The API (`GET /api/v1/modules`) counts checked values under `setpoint_limits`.

## Import a cryptography inventory

```yaml
modules:
  quantum_crypto:
    enabled: true
    settings:
      cbom:
        file: /etc/1sec/cbom.json        # CycloneDX JSON, 1.6 or later 1.x
        certificate_expiring_days: 30
        stale_after_days: 90
```

The module counts algorithms that a quantum computer could break, and certificates that are expired or close to it. It alerts again when another certificate comes close to its end date. The importer does not scan systems to create this file. `1sec export cbom` can write one for this computer and your servers, as described below.

## Check your servers, certificates and keys

These commands look once. They change nothing and need no engine.

```bash
1sec check tls www.example.com            # versions, ciphers, key exchange, certificate
1sec check tls smtp://mail.example.com    # STARTTLS; also imap, pop3 and postgres
1sec check ssh server1.example.com:2222   # what the SSH server offers, without a sign-in
1sec check crypto                         # certificates, keys and TLS settings in the usual folders
1sec check crypto /srv/certs --json
```

Each result is **pass**, **fail** or **unknown**, with the reason and what to do. Unknown never counts as a pass. The exit code is 1 when a check failed or a server gave no answer.

**Check only servers that are yours or that you may check.** Only the named servers are contacted, with at most about ten connections each. Your DNS server sees the name.

What is checked:

- TLS: versions 1.0 to 1.3, RC4, 3DES, a fresh key for each connection, and hybrid key exchange with ML-KEM, which resists a quantum computer. For the certificate: dates, name, issuer, key size and signature method. Only the chain that a client uses is judged. An old certificate that the server sends besides is named, and is no failure.
- SSH: version 1, old key exchange, host key, cipher and MAC names, and a key exchange that resists a quantum computer. `1sec check --host` reads the same from the SSH settings of this computer on Linux and macOS.
- Files: certificates and keys in PEM and DER form, OpenSSH keys, key stores, and the TLS lines of nginx, Apache and OpenSSL settings. Of a private key only the kind, the size, the file rights and whether a password locks it are kept. The key itself never reaches a report, a log or an alert.

Limits:

- SSLv2, SSLv3, finite-field DHE, export, NULL and anonymous ciphers, unusual key exchange groups such as X448, and servers with only an ML-DSA certificate cannot be tested. The result names them as unknown. Use testssl.sh for an old server.
- This is no test for known flaws such as Heartbleed, and a pass does not mean the server is secure.
- On Windows an issuer that is not in the local list is unknown, because Windows fetches some known issuers only when it needs them. For your own issuer, use `--ca-file`.
- The size of SSH host keys on other servers is not tested. File rights are not read on Windows.
- Key stores: the certificates in Java stores (JKS, JCEKS) stand open and are read. In PKCS#12 files (`.p12`, `.pfx`) they are often behind a password. 1-SEC tries no password, not even an empty one, so it names such a file as not read in full. Private keys in a store are counted and never opened. Other forms, such as BCFKS, are named as not known.
- Windows certificate store: without a folder, `1sec check crypto` also reads the personal and web hosting certificates of the computer and of your user. So does `usual` in the settings below. It does not say whether a private key belongs to them. The lists of trusted issuers, and the keychain of macOS, are not read.
- Keys inside programs and hardware keys are not read.
- At most 100,000 files, 1 MB for each file and 60 seconds. A scan that stops early says so.
- A setting that takes its value from elsewhere, such as `$ciphers` or `PROFILE=SYSTEM`, is unknown.
- An included or later setting can change a line in a settings file. To see what a server really does, use `1sec check tls`.

### Repeat it on a schedule

This is off by default.

```yaml
modules:
  quantum_crypto:
    enabled: true
    settings:
      scan:
        interval_hours: 24      # 1 to 720
        expiring_days: 30       # 1 to 365
        ca_file: /etc/1sec/company-ca.pem   # optional, replaces the list of this computer for tls
        tls: ["www.example.com", "smtp://mail.example.com", "postgres://db.example.com"]
        ssh: ["server1.example.com", "10.0.0.5:2222"]
        files: ["usual", "/srv/certs"]      # "usual" stands for the usual folders
```

The engine checks when it starts and then on this schedule. At most 100 entries in total. It looks at up to 8 servers side by side and gives up on a server that stays silent twice, after about 16 seconds.

- Each new finding raises one alert, not one for each run. It alerts again when the finding gets worse, as when a certificate comes within 7 days of its end and when it ran out. A certificate with a short life is normally renewed late, so it is reported in the last quarter of its life, and as urgent in the last twelfth: about 22 days before the end for one of 90 days, and about 40 hours for one of 6 days. For files, at most 10 alerts for each check in one run; the last one gives the number of the others.
- A server that had a hybrid key exchange and lost it raises a medium alert. One that never had it raises one low alert.
- A repaired finding is forgotten, so it alerts again if it returns. An unknown result changes nothing.
- These alerts only report. They start no response.

What was reported is kept in `crypto-scan.json` in the data folder. The module evidence shows under `scan` the last run, the counts and the servers that gave no answer. The engine reads files with its own rights. A change to these settings needs a restart.

### Write an inventory and a migration plan

```bash
1sec export cbom --tls www.example.com --ssh server1.example.com --output cbom.json
1sec export crypto-plan --tls www.example.com
```

The inventory (CBOM) is CycloneDX 1.6 JSON. It lists what was seen and where, and under `metadata.properties` what was not looked at. Keep it private: it holds file paths and server names. It is not complete for programs that were not looked at.

The plan puts first what is weak today, then key exchange, because recorded traffic can be opened later, then certificates and keys that live long, then the rest. Its dates come from NIST IR 8547 of October 2026: RSA, Diffie-Hellman and elliptic curves of every size are deprecated after 2030 and disallowed after 2035. They bind users of NIST standards. Your laws, customers and contracts can ask for earlier dates. The plan makes nobody compliant.

Suppliers of US National Security Systems follow other rules. `1sec export crypto-plan --rules cnsa2` uses CNSA 2.0 of the NSA: only ML-KEM-1024 for key exchange, ML-DSA-87 for signatures, AES-256, and TLS 1.3. By these rules, hybrids such as X25519MLKEM768 do not fit, although they protect well. The dates are 1 January 2027 for new purchases, the end of 2030 for equipment that cannot change, and the end of 2031 for use everywhere. The scan cannot ask a TLS server for ML-KEM-1024 alone and says so. Check the current paper of the NSA before you rely on a date.

## Watch new processes without an agent

On Linux this is on by default, together with the two checks below it. Set `process_monitor: false` to turn all of it off. On Windows and macOS, `1sec up` without a settings file turns it on. With your own settings file it is off until you set it there.

```yaml
modules:
  runtime_watcher:
    enabled: true
    settings:
      process_monitor: true
      process_poll_seconds: 2              # 1 to 60
      process_max_events_per_minute: 600   # 1 to 6000
```

The engine reads the operating system's process list on Linux, Windows and macOS, and sends each new process through the runtime checks.

- A process that starts and ends between two reads is missed, unless the system announces it: on Linux through the [process notifications](#optional-linux-process-notifications-in-the-072-candidate) below, on Windows through [its own records](#short-programs-on-windows). macOS has nothing of this kind. `short_programs` under `process_monitor` in `GET /api/v1/modules` says whether such programs are seen.
- Without enough permission, some processes have no path or command line. The state then shows `degraded`.
- Command lines are not published to the event bus. When one contains a known command that deletes backups or wipes disks, only that command is passed to the ransomware module. Alerts hide values that look like secrets. That is best effort: an unlabeled short secret can remain.
- Above the limit per minute, new processes are counted but not checked. An alert says so, at most once an hour.
- These alerts never stop a process, because the operating system may have reused its ID.

**With the [Linux service](service.md):** `packaging/systemd/1sec.service` runs the engine as its own user without special rights. It then reads the process list, but not the program path of other users, and the state shows `degraded`. That service also cannot look into the folders of people, so start entries there are not seen and are named in `not_readable`. The check of opened files and the kernel checks below need root or the rights named there, so they are `unavailable` with that service. The process notifications work there on Linux 6.6 or newer. With [`1sec service install --full`](service.md#a-linux-service-that-can-see-and-stop) all of them work.

### Optional Linux process notifications in the 0.7.2 candidate

With the process check on, the engine also asks Linux to announce each program start (the process connector). Set `kernel_process_events: false` in the same settings block to turn this off. Before Linux 6.6 it needs root, or the network administration right (`CAP_NET_ADMIN`). The host must support the connector and accept a subscription from the current namespace and account. No additional service or driver is bundled.

The Runtime Watcher evidence under `process_monitor.kernel_events` shows the subscription state, fork, exec and exit counts, stream loss indicators, extra polls and the number of programs inspected. The engine reads each program as soon as Linux announces it, so it also sees short commands and a process that replaces its own program. If the program has already ended, the engine asks for an earlier table read, up to twice a second. A program that ends within a fraction of a millisecond can still be missed. With notifications on, `process_max_events_per_minute` defaults to 6,000. Thread events and repeated execs mean the counters cannot be compared one for one with process starts.

A missing acknowledgement after three seconds, a temporarily unavailable connector or a closed stream leaves ordinary polling in place while the engine reconnects. Retries wait one second at first and at most one minute. A rejected subscription, a missing permission or an unsupported system is not retried. After a gap the state stays `degraded`, even when notifications resume. Look for `unavailable` or `degraded` in the kernel evidence. A loss indicator describes a gap of unknown size. Zero reported losses cannot prove completeness.

### Short programs on Windows

Windows can write a record for each program that starts (4688, in the Security log). Then the engine also sees programs that end at once, with their command line. Each start still counts once, also when you read the group `processes` of [the Windows logs](connect-your-systems.md#the-event-logs-of-windows) too. Windows writes no such records until somebody asks for them:

```powershell
1sec service install --full          # as administrator; shows the two changes first
1sec service install --full=false    # puts back what was set before, as uninstall does
```

Or turn on "Audit Process Creation" and "Include command line in process creation events" in the policy editor yourself. The engine notices within half a minute.

- Administrators can read the command lines in the Security log, and some programs are given a password in that way.
- The Security log fills faster, so old records are overwritten sooner. Make it larger if you need them.
- The policy of a domain can set both back. `1sec service status` then says that short programs are not seen.
- It needs administrator rights. `process_monitor.kernel_events` shows the state: `auditing_off`, `no_rights` or `records_interrupted` in `reason`, and the number of records in `execs`. Set `kernel_process_events: false` to leave the records alone.

### Who opens password, key and log files

On Linux, the engine is told when a program opens one of these files. Set `sensitive_file_watch: false` in the same settings block to turn this off.

| Files | Alert |
|---|---|
| `/etc/shadow`, `/etc/gshadow`, `/etc/sudoers`, `/etc/sudoers.d`, `/etc/pam.d`, `/etc/pam.conf`, `/etc/security/pwquality.conf` | A program that has no reason to read or change them. Medium; High for a server program that was already running; Low for backup and management tools |
| Private keys in `/root/.ssh` and `/home/*/.ssh` | A program other than SSH and similar tools reads one |
| `authorized_keys` in the same folders | The file was changed. Low |
| `/etc/ld.so.preload` | The file appeared. High |
| Files in `/var/log` and the folders directly below it | A log that held entries was emptied by something other than log rotation |

- It needs root. Without it the state shows `unavailable`, and everything else keeps working.
- The engine only observes. It never holds up or refuses an open.
- To name a very short program, it needs the process notifications above or, for `/etc/shadow`, `/etc/gshadow` and the `sudo` files, the kernel checks below. Of a program that ended at once, the alert may show only the name. WSL and most containers offer no notifications. A program that ended before it could be named is counted in `unnamed_programs` and raises no alert.
- A program that only calls itself `sudo` is not trusted. It must also be installed in a system folder.
- The same command by the same account on the same file is one alert in 10 minutes. The repeats are counted in `alerts_repeated`.
- In containers, the password, `sudo` and sign-in files and the keys of `root` are watched too. A new container is covered after a few seconds.

### What running programs ask the kernel

On Linux 5.8 or newer with an x86-64 or arm64 processor, the engine also asks the kernel to report a few calls. Set `kernel_call_watch: false` in the same settings block to turn this off. It needs the file watch above.

| What a program does | Alert |
|---|---|
| Makes a link, or a second name, for a password file | High |
| Makes a link to `/`, `/etc` or `/root` | Medium |
| Opens a file in `/etc` or an SSH key through a path such as `../../../etc/passwd` | Medium for password and SSH files; High when a web or database server does it; otherwise Low. Not reported for commands typed in a shell |
| Ties its input and output to a network connection | High for a shell or script, otherwise Medium |
| Takes the place of a debugger to keep one away | Low |
| Opens a socket for raw network packets in a container | Medium |
| Connects to the Kubernetes control address from a container | Medium for `kubectl`, `curl`, `wget`, shells and scripts; otherwise Low, once an hour |
| Loads a kernel module | High from a container, by a server program, or when neither the module nor its loader is known. Medium when the module is not installed. Low when somebody loads an installed one by hand, or when it was built outside the kernel. Modules that the system loads itself raise nothing |
| Places a program inside the kernel (eBPF) that sees the calls or the network traffic of everybody | Medium, once an hour. Nothing for programs that a package brought and that are unchanged, and for known monitoring tools; those in a container are Low |
| Becomes root although its file gives no such right, as the one of `sudo` does | High. Medium for a file outside the system folders that gives everybody root rights; High when it lies in a temporary or home folder, except `chrome-sandbox` of Electron apps in a home folder, which stays Medium |
| Writes into the memory of another program | Medium, once an hour for each pair. High for programs that handle passwords or root rights. Nothing for debuggers and for parts of one program |

- It needs root, or the rights `CAP_BPF`, `CAP_PERFMON` and `CAP_NET_ADMIN` together with the right to read `/proc`. Without them the state shows `unavailable`, and everything else keeps working.
- The engine places small read-only probes (eBPF) in the kernel. The kernel checks each probe before it accepts it. They change nothing, hold up no program, and are gone when the engine ends. No driver is installed.
- `process_monitor.kernel_calls` in the Runtime Watcher evidence shows how many of the 11 checks work, the calls seen and the reports lost.

- The last two checks need the kernel's own description of its structures (BTF), which most distributions ship. Without it they are missing and the state is `degraded`.
- An attack that changes the rights of a program directly in the memory of the kernel, without its usual function, is not seen. A rootkit that is already there when the engine starts can lie to it.

**Hidden programs:** a minute after the start and then every 10 minutes, the engine asks the kernel about every possible process number and compares the answers with the list of programs. A program that answers but is missing in the list, or whose entry is covered by another folder, raises a High alert. `process_monitor.hidden_programs` shows the state. This finds rootkits that change only the list. One that also changes the other answer stays hidden. It needs root when `/proc` hides the programs of others.

**Coin miners:** a program that is started with the address of a mining pool (`stratum+tcp://` and similar, or a large public pool with its port), or with two settings that only miners use, raises one High alert per pool and hour. System programs that only show, search or fetch such a text raise nothing. This works on every system and for program starts that other tools send. A miner that reads all of this from a file is not found this way.

**Where a program came from:** alerts about a program carry `ancestors`, up to five programs above it with their process numbers, for example `bash (900) < sshd (812)`. Command lines are left out, because they can hold secrets. A program above that had already ended is missing.

With the process check on, the engine also reports: a program that attaches to another one like a debugger, a program started from `/dev/shm`, a program that was added to a container after it started, a kernel module loaded from a container, searches for private or cloud keys, data wiped with `shred`, and links to password files.

## Watch what starts by itself

On by default on Linux, Windows and macOS. An attacker who wants to stay adds a program to one of the places that start programs: at boot, at sign-in, at a set time or together with another program. The engine learns these places at its first start, says in its log how many entries it found, and from then on reports what is new or changed.

```yaml
modules:
  runtime_watcher:
    settings:
      # autostart_watch: false
      # autostart_poll_seconds: 30    # 2 to 3600
```

| System | Places |
|---|---|
| Linux | cron and at jobs, systemd units, timers and generators of the system and of each person, `rc.local`, `init.d`, shell start files, `authorized_keys`, `ld.so.preload`, `ld.so.conf.d`, udev rules, PAM, desktop autostart, `update-motd.d`, NetworkManager scripts, kernel module lists |
| Windows | run keys of the computer and of signed-in people, Active Setup, services and drivers, scheduled tasks, startup folders, sign-in settings (Winlogon), programs redirected through Image File Execution Options, AppInit and AppCert libraries, libraries of the sign-in service (LSA), WMI subscriptions, PowerShell profiles, SSH key lists |
| macOS | launch agents and daemons, login items (macOS 13 or newer), cron and at jobs, `periodic`, shell start files, `authorized_keys`, PAM |

Each alert says what changed, where, who owns it, what it starts, under which account, and which package or maker the program comes from when that can be told. On Linux it also names the program that wrote the file, when the watch of opened files above works.

| What is new | Severity |
|---|---|
| Starts a file from a temporary or public folder, a hidden file in a system folder, a download, an encoded command or a shell to another computer. A library for every program. A file that a web or database server wrote | High |
| Anything else whose origin cannot be told | Medium |
| A program whose maker signed it, or that a package brought, unchanged. A command of Windows that runs once and only removes files from the program data of one person. A new key in `authorized_keys`. A change to a person's own shell file | Low |

- **Packages:** what a package manager brings is compared with the package's own list of checksums, not with a name. Everything that still matches shares one Low alert. A changed file does not match, and a package does not make a High finding harmless. This works for Debian, Ubuntu, Alpine and systems with RPM. On Arch Linux the origin is unknown, so such entries are Medium.
- An administrator can change those lists of checksums too. The check is as honest as the computer it runs on.
- **After a restart** the engine compares with what it saw last and reports changes made while it was stopped. The record is in `runtime` in the data folder. It holds keyed hashes, not commands, and has a seal. If something else changes or removes it, a High alert says so. Somebody with administrator rights who studies 1-SEC can still forge it.
- **Folders of people:** a link there that leads to something its owner may not read is reported and not followed. Of a file over 1 MB only the start is read, and the alert says so. At most 2,000 files are read in one place of a person. A folder that does not answer, such as one on a server that is switched off, is named as not readable, and the others are still checked.
- Removed entries raise no alert. They are counted in `autostart` in the Runtime Watcher evidence, together with places that could not be read.
- On Windows, WMI subscriptions are read every two minutes.
- Without administrator or root rights, many places cannot be read. The state then shows `degraded` and names them. On Windows, settings of people who are not signed in are read at their next sign-in.
- **macOS:** login items need Full Disk Access for the engine. What lies below `/System` is sealed by macOS and is not read.
- Not covered: browser extensions, Office add-ins, print and network helper libraries of Windows, COM classes that were redirected, and screen savers.
- It only watches. It changes and blocks nothing.

## Watch files for changes

Off by default. Choose ready-made lists of folders, your own folders, or both:

```yaml
modules:
  runtime_watcher:
    settings:
      file_integrity_presets: [system, configuration, web]
      # watch_paths: ["/opt/shop"]              # your own files and folders
      # file_integrity_ignore: ["*.log", "/opt/shop/cache"]
      scan_interval_seconds: 300
```

| List | Linux | Windows | macOS |
|---|---|---|---|
| `system` | `/bin`, `/sbin`, `/usr/bin`, `/usr/sbin`, `/usr/local/bin`, `/usr/local/sbin`, `/boot` | about 20 programs of Windows that attackers replace, such as `cmd.exe` and `sethc.exe` | `/usr/local/bin`, `/usr/local/sbin`, `/Library/PrivilegedHelperTools` |
| `configuration` | `/etc` | `drivers\etc`, group policy, IIS and SSH settings | `/etc`, `/Library/Security`, `/Library/Managed Preferences` |
| `web` | `/var/www`, `/srv/www`, `/srv/http`, `/usr/share/nginx/html` | `C:\inetpub\wwwroot` | the folders of the built-in web server and of Homebrew |

Folders of a list that do not exist when the engine starts are left out. Without any list and without `watch_paths`, no file is compared.

- The engine remembers the SHA-256 hash, size, rights, owner, group and times of each file. An alert names what changed. A new time alone raises no alert.
- **Text files up to 64 KB:** the alert shows up to 8 added and 8 removed lines. Passwords, keys, tokens and long random values are hidden. A line that names a secret is hidden from there to its end, and so are the lines below it when the value stands there. For files that usually hold secrets, such as `/etc/shadow`, `.env`, `wp-config.php`, `settings.php`, `config.php`, `web.config`, `appsettings.json`, keys and credential files, no content is shown at all. A password that stands in a line without any word for it can still be shown. Lines that were removed while the engine was stopped are only counted.
- **Who changed it:** on Linux, when the [watch of opened files](#who-opens-password-key-and-log-files) works. Then a change is also reported after about two seconds instead of at the next pass. Otherwise the alert says that it is not known.
- **After a restart** the engine compares with what it saw last and reports changes made while it was stopped. The record is in `runtime` in the data folder and has a seal, with the same limits as [the record of start entries](#watch-what-starts-by-itself).
- A folder in `watch_paths` can be a link, for example to the current version of a website. Alerts and `file_integrity_ignore` use the name that you wrote. When the link moves to another folder, the files there are compared with the earlier ones.
- **Updates:** on Linux, files that are exactly as their package brought them share one Low alert. Other files that change together, more than 10 at once, share one alert too.
- A file whose times, size and number on the disk did not change is read again only once a day. Somebody who writes to the disk below the file system can hide a change until then.
- Files over 1 GB are not read. Their size and times are compared instead. Of files over 16 MB, at most 64 GB are read in one pass, and the next passes go on from there.
- A link that leads to a file of another owner is followed, but the text of that file is shown only when every account can read it. On Windows it is never shown.
- The first pass reads every file once. For the `system` list on Linux that is often several hundred megabytes.

| Change | Severity |
|---|---|
| A file got the right to run as its owner (setuid). A known sensitive file, such as `/etc/passwd`, `/etc/sudoers` or a start file. A sign-in tool of Windows replaced by another program | High |
| Other contents, a new or removed file, another owner, or everybody may write to it | Medium |
| Other rights only. An unchanged file from a package | Low |

## Watch documents for encryption

```yaml
modules:
  ransomware:
    settings:
      encryption_threshold: 10
      watch_documents: ["/home/anna/Documents", "/srv/shared"]   # full paths
      watch_documents_skip: ["/srv/shared/build"]                # optional
      stop_program: false                                        # see below
```

One alert is raised when files that could be read before hold only random data. It names the folder, the number of files, the time, the new ending and the program if it is known. The name of the new ending does not matter, and a file that keeps its name counts too.

The watch is off until you name folders, because it reads parts of private files: the first, middle and last 4 KB, and up to 64 KB of new text files. It keeps only what kind of content that was, never the content or the name. There is no quiet learning time that an attack could use. First it reads each folder once, slowly. Until a file has been read, its ending says what it should hold.

| System | How a change is noticed | The program in the alert |
| --- | --- | --- |
| Linux 5.9 or later, as administrator | At once | Named with each change |
| Windows | At once | Named when the engine sees it with files open that are lost now. Otherwise the alert says that it is unknown, and nothing is stopped |
| macOS, network folders, older Linux | The folders are compared every few seconds, large ones less often | Unknown |

- **A folder that is missing or closed** does not keep 1-SEC from starting. `1sec config --validate` names it, one medium alert tells you after 30 seconds, and the watch begins by itself when the folder can be read. On Linux and macOS, name a folder inside a mounted disk, not the place where it is mounted: that place stays there, empty, when the disk is away.
- **As a Linux service** 1-SEC may not look into `/home` or stop a program. `sudo 1sec service install --full` [makes a service that may](service.md#a-linux-service-that-can-see-and-stop). On macOS, `Documents`, `Desktop` and `Downloads` need Full Disk Access.
- **When it alerts:** critical when one program made `encryption_threshold` files unreadable, or twice as many if the program is unknown. Files that were renamed with an unknown ending but can still be read raise a medium or high alert. Files that were encrypted with a known program such as gpg, or that were overwritten and deleted, raise a medium alert, because people do this on purpose.
- **What stays quiet:** zip and gzip files, photos, videos, builds, git, database dumps, encrypted copies next to the originals, and Office files that are saved again. Files younger than one hour do not count, so a job that writes a dump, encrypts it and deletes it is no alert.
- **Limits:** 64 folders, 50,000 subfolders and 250,000 files. Files over the limit are judged by their ending only. `evidence.documents` shows how many files are known, over the limit, unreadable or only in the cloud, and whether changes were missed.
- **Ransom notes:** the watch also reads new text and web files (`.txt`, `.html`, `.hta`, `.rtf`, `.md` or no ending) up to 1 MB. One high alert is raised when the same text is new in five folders within ten minutes and it says that your files were taken, asks for money or offers a hidden way to talk, and promises a rescue or threatens. If files are being encrypted at the same time, two folders are enough and the alert is critical. Readme files, licences and built web pages stay quiet. It knows English notes only, and a note with other words in each folder is found only if its name says what it is, such as `how_to_decrypt.txt`. The text is not kept.
- **What it cannot see:** a program that writes a correct file header in front of the encrypted data, data that is encrypted and then written as text, encrypted copies with invented names in a different folder than the deleted originals, fewer files than the threshold, and files younger than one hour. [Decoy files](../README.md#opt-in-request-checks-and-canaries) close a part of this gap. Use both.
- On Windows the engine looks for a few seconds at the open files of other programs after the first lost files. If it finds no program and the attack goes on, it looks again, up to six times. A name that is found later gives a second alert, which can stop the program. Renaming such a file can fail once at that moment.
- Decoys that one program changes, or that change within two seconds, give one alert. `Changed` in `evidence.canaries` lists the last 20 changes, also those that had no alert of their own.

Ransomware groups often copy the files out first. This module sees such an upload only if one of your own tools reports it (`network_egress`, `data_transfer` or `upload` with `bytes`). The network module finds large uploads in NetFlow, Zeek, Suricata and cloud flow records and raises `large_upload`. The two alerts are not joined into one.

### Stop the program

With `stop_program: true`, a response rule may end the program in two cases: it made the files unreadable, or a decoy file that it changed is encrypted now. Deleting or renaming a decoy raises an alert, but is no reason to stop a program. If files are encrypted after that, a second alert comes and allows the stop. Nothing else of these checks can end a program. Three more things are needed: enforcement is on, a policy for `ransomware` has the action `kill_process` (the preset `safe` has it), and `enforcement.dry_run` is `false`. It is `true` at first, and then the history only shows what would have been stopped. If you use approvals, a person still decides.

The engine ends exactly the run that it saw: number, start time and program file must all fit. It never ends itself, its parent, or system programs such as `explorer.exe`, `systemd` or `smbd`. Linux and Windows only, and only when the program is named. Some files are lost before the stop. `stop_program` in `evidence.documents` says `off`, `no_rule`, `dry_run` or `on`.

## See who encrypts files on a network share

A program on another computer can encrypt a share, and then the file server sees only an address and a user. The module reads two logs:

- **Samba:** add this to the share, and send the lines of `smbd_audit` to the [syslog port](connect-your-systems.md) of 1-SEC. The address must be part of the prefix. `%u` is the user that Samba works as. If the share has `force user`, that is the same name for everybody, so write `%U` instead: it is the name that the other computer signed in with.

```ini
vfs objects = full_audit
full_audit:prefix = %u|%I
full_audit:success = renameat unlinkat pwrite openat
full_audit:failure = none
full_audit:facility = local5
```

- **Windows:** event 5145 from the event log reader, if you named its group `shares`. Windows writes this event only when the policy "Audit Detailed File Share" is on. It does not say the new name of a renamed file. So also name the folder of the share in `watch_documents`, or an attack that renames the files is missed.

An alert is raised when one user at one address gives three files the ending of a known ransomware family, or replaces ten files by files with another unknown ending. If files keep their names, or are renamed on a Windows server, only `watch_documents` on the file server can see it. Then that alert also names the address and the user.

```yaml
modules:
  ransomware:
    settings:
      share_clients_allowed: ["10.0.0.9"]   # a backup or migration server that renames many files
      block_share_clients: false
```

An allowed address can encrypt everything without this alert, so list single servers only. Nobody is blocked unless you set `block_share_clients: true`, and a line that came by syslog never leads to a block, because anybody in the network can send one.

## Get a warning about old or missing backups

```yaml
modules:
  ransomware:
    settings:
      backups:
        - name: laptop
          from: restic
          path: /var/lib/backup-records/restic.json
          match: laptop-anna            # only this computer
          max_age_hours: 26             # 48 if you leave it out
          restore_test_file: /var/lib/backup-records/restore-tested
          restore_test_days: 180        # 0 switches this check off
        - name: nas
          from: folder
          path: /mnt/nas/backup
```

| `from` | What is read |
| --- | --- |
| `restic` | A file with the output of `restic snapshots --json`. Let your backup job write it after each run |
| `borg` | A file with the output of `borg list --json`. `match` is the start of the archive name |
| `folder` | The time of the newest file that is not empty |
| `windows` | The last success in the log of Windows Backup |
| `report` | `backup_status` events that you send, with the name in `asset_id` |

Once an hour the engine compares the last backup with your limit. A missing, old or vanished backup raises a medium alert, at most once a day. A backup that was never restored as a test, or not within `restore_test_days`, raises a low alert once a week. Your own test script proves it: update `restore_test_file` only after the restored files were compared, or send a `backup_status` event with `restore_test_result: passed`.

The engine never opens the backup and needs no password. A source that cannot be read is `unknown`, not missing. If a disk is usually unplugged, the last known time counts. The times are kept in `backup_state_file` (`./data/ransomware-backups.json`). A recent time does not show that the backup is complete or clean. Only a restore test does.

## Report removable storage

Off by default. The engine then reports a USB stick, external disk or SD card that is connected while it runs:

```yaml
modules:
  runtime_watcher:
    settings:
      usb_watch: true
      # usb_allowed: ["0781:5581:1a2b3c4d5e6f7a8b"]
```

- The alert names the maker, the product and a hash of the serial number. The serial number itself is not stored.
- Severity is Low. When `usb_allowed` has entries, devices that are not on it are Medium. To allow a device, copy the `allow_as` value of its alert. An entry without the serial hash allows every device of that model. `serial:HASH` allows one serial number.
- It only watches. It reads no file on the device and blocks nothing. To block new storage on Linux, see [below](#block-new-usb-storage-on-linux).
- Devices that were connected when the engine started are not reported. It checks every 5 seconds, so a very short connection can be missed. A change to these settings needs a restart.
- **Linux:** read from `/sys`. No rights are needed.
- **Windows:** drives with a letter. Maker and product are the names the drive reports.
- **macOS:** new local volumes under `/Volumes`. Only the volume name is known, so `allow_as` is `volume:NAME`, and any device with that name passes. A disk image you open can be reported too; downloaded ones are skipped.
- A device can report any maker, product and serial number. The list keeps out noise, not an attacker who copies them.
- At most 30 alerts an hour. The rest are counted in `usb_watch` in the Runtime Watcher evidence.

### Block new USB storage on Linux

A person can keep new USB storage from being used. No alert and no response rule can do this.

```bash
1sec usb                  # what is connected now, and whether new storage is blocked
1sec usb block            # shows what would happen, changes nothing
sudo 1sec usb block --yes --config /etc/1sec/config.yaml
sudo 1sec usb allow       # ends the block
```

- USB sticks, USB disks and card readers that are connected later get no disk, also after a restart. Keyboards, printers and network adapters keep working. Phones and cameras that show their files in another way are not blocked.
- What is connected when you start the block stays allowed, also when you plug it in again. So unplug first what should not be allowed, and leave the disk with your backups connected. To allow one more device later, end the block, connect everything that you want to keep, and block again. A device without a usable serial number allows every device of its model.
- It does nothing while `enforcement.dry_run` is on.
- 1-SEC writes one rule for udev, `/etc/udev/rules.d/10-1sec-usb-storage.rules`. So the block also holds while 1-SEC does not run, and it stays when you remove 1-SEC. Run `1sec usb allow` before that, or delete the file and restart.
- Linux can see such a disk for a moment before the rule switches it off. A device can lie about its name and number, and somebody with root rights can end the block.
- **Windows** has its own switch: the policy "All Removable Storage classes: Deny all access" under Computer Configuration, Administrative Templates, System, Removable Storage Access. 1-SEC does not change it. On a **Mac**, device management can block external disks.

## Accept only fixed JSON choices on a route

This 0.7.2 development feature is for Go applications. `guard.RequireJSON` in `pkg/guard` checks a small JSON request before your handler runs:

```go
handler, err := guard.RequireJSON(guard.JSONContract{
	MaxBytes: 256,
	Fields: map[string][]string{
		"format": {"csv", "json"},
		"period": {"day", "week"},
	},
}, createReport)
```

Every field is required, exactly once, with one of the listed strings. Other fields, numbers, objects, arrays, query strings and compressed bodies are refused. The handler receives the original bytes.

- Put it inside a route that already authenticates the caller. It does not check who sent the request.
- Use it only where the JSON object is the whole input. It does not check the path, cookies or other headers.
- It protects only the routes you wrap. The 1-SEC engine does not add it for you and does not count its refusals.
- The limits are 64 fields and 256 KiB.

## Check a chat before it is passed on

Your application or gateway, for example LiteLLM, can ask about a prompt or an answer and get a verdict in the same call. See [Check a chat before it is passed on](chat-check.md).

## Learn whether your application stopped a flagged request

1-SEC analyzes copies of requests, so it cannot see what your gateway did with the original. Your gateway can report it:

```yaml
modules:
  injection_shield:              # llm_firewall and api_fortress accept the same settings
    enabled: true
    settings:
      outcome_sources: ["sensor/edge-gateway"]
      outcome_timeout_seconds: 60
```

After the request event, send an event with the same `request_id`:

```json
{"module":"external","type":"http_response","source":"edge-gateway","request_id":"r-123","details":{"status_code":403,"enforcement_outcome":"blocked"}}
```

Values are `blocked`, `allowed` and `completed`. An alert is raised when a flagged request was allowed, or when reports disagree. Without a report, the result is `unconfirmed`. The gateway must create the request ID itself, and its source must differ from the source that sent the request. Do not let a gateway decide by looking for an alert: from 0.7.2 on, the same attack again from one address raises no second alert. [Ask about the request itself](web-and-api.md) instead. The name `sensor/edge-gateway` needs a sensor credential of that name, enrolled for module `external` and type `http_response`. A shared key cannot use a `sensor/` name. If you list a plain source name instead, any holder of the shared key can write it.

### Reading application reports in 0.7.2 development

A flagged request starts as pending. At the configured timeout it becomes unconfirmed. A matching application report can update that result for another ten minutes if the tracker still holds the entry. At the cutoff the request leaves the table. Its last result stays in the counters. Reading status just before the cutoff no longer extends the reporting window.

Requests with the same ID in different tenants have separate entries. Send the same tenant label on both observations. Use a unique request ID for each new request. The tracker holds up to 10,000 entries per module. If it fills, the oldest leaves early and an unanswered request becomes unconfirmed. Check the eviction count when interpreting the totals.

Repeated reports of the same result count once. An allowed or completed report and a blocked report for the same entry leave a conflict. An HTTP status alone cannot establish what happened. These counters describe [application reports](security-updates/2026-12-30-v0.7.2-inventory-and-requests.md#application-receipts), so a blocked count is insufficient to establish an independent prevention rate.

## Verify signed build provenance

```yaml
modules:
  supply_chain:
    enabled: true
    settings:
      provenance_verification:
        public_keys: [/etc/1sec/builder.pem]
        policies:
          - artifact: "myapp-*.tgz"        # * does not cross "/"; the first match wins
            subject: "myapp"               # optional; the default is the artifact name
            builder_id: "https://builder.example/release@v1"
            source_uri: "https://github.com/org/repo"
```

Put the DSSE envelope with its SLSA provenance in the `provenance` text of a `build_artifact` or `artifact_deploy` event, and the artifact's SHA-256 in `artifact_digest`. The module checks the signature, builder, source, name and digest. It alerts when one of them does not match, or when it cannot verify the build.

The digest is the one your event reports, because the engine does not read the artifact. Keyless Sigstore signing is not supported. Use your builder's public key. The check names the repository, not the branch, so a build from any branch or pull request of that repository can pass.

## Follow a signed dataset history

```yaml
modules:
  data_poisoning:
    enabled: true
    settings:
      dataset_lineage:
        public_keys: [/etc/1sec/data-publisher.pem]
        manifest_dir: /etc/1sec/lineage          # one signed envelope per version
        state_file: /var/lib/1sec/lineage.json   # needed to notice rollback after a restart
        require_signed: false
        check_seconds: 60
```

Each file is a DSSE envelope with the payload type `application/vnd.1sec.dataset-lineage+json`:

```json
{"dataset_id":"reviews","version":2,"parent_sha256":"<SHA-256 of the parent payload>","created_at":"2026-01-02T00:00:00Z",
 "source":"publisher","files":[{"path":"train.csv","sha256":"<hex>"}]}
```

Leave out `parent_sha256` for version 1. The folder can hold 10,000 signed versions. With a state file, you can remove the oldest ones after a newer version was accepted; content of a removed version is then reported as unknown instead of as a rollback. The module alerts on a bad signature, a rollback, two versions with the same parent, a gap, and a dataset event whose hash is not the current signed version. Protect the state file like the keys: a person who can delete it can hide a rollback.

For a pipeline with routine revisions, enable `require_signed` and keep the state file. Two complete, unscoped observation-only reports can produce an informational `dataset_signed_revision` when each matches its then-current verified manifest and the second is the direct next version from the same publisher. Without a separate local revision plan, unverified changes still raise a hash-change warning. The module compares reported digests. It does not read the dataset contents. See the [candidate checks](security-updates/2026-12-28-v0.7.2-benign-checks.md) for the exact conditions.

## Match a pre-approved batch of unsigned revisions

For an observation-only feed with an independent change record, the 0.7.2 candidate can compare each report with a local schedule. Use signed lineage when the publisher supports it. An unsigned report can repeat a known hash without proving anything about the actual file.

The following fictional example lists the initial batch followed by one planned replacement. Replace the sample digests with those from an independently approved record. Never build this file from the reports being checked.

~~~yaml
modules:
  data_poisoning:
    enabled: true
    settings:
      dataset_revision_plans:
        temperature:
          tenant_id: example-lab
          reporter: local-import
          source: weather-station
          revisions:
            - lineage_id: morning
              hash: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
              record_count: 100
            - lineage_id: afternoon
              hash: "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
              record_count: 110
~~~

`reporter` is the event source. `source` is the dataset source inside the details. Use one plan per dataset ID, up to 4,096 plans and 16,384 total steps. Each plan needs at least two entries with unique lowercase SHA-256 digests. The same configuration cannot also use `dataset_lineage` or `dataset_expectations`.

Run `1sec config --validate` before using the schedule. If you set `trusted_data_sources`, it must include the exact dataset `source` for each plan to advance. In the example above, that is `weather-station`. The `reporter` is `local-import`. Names are case sensitive.

When `data_poisoning` is enabled, validation also checks `trusted_data_sources` for datasets and `trusted_rag_sources` for retrieval. If set, each must be a nonempty list of nonblank text names. A malformed list fails validation even if you have no revision plan.

A well-formed list that excludes a planned dataset source produces a warning on standard error. An otherwise valid configuration still exits successfully. Compare the plan with your independent approval record before changing either setting. Validation never grants trust or verifies file contents.

To locate an error, sort dataset IDs in ascending, case-sensitive ASCII order and count from 1. Within that dataset, count revisions from 1 in their listed order. For a duplicate hash, the message identifies both revisions. The diagnostic omits private names and digests.

The first complete report must match the first entry. A repeat of the current entry is harmless. Only a matching next step earns `dataset_planned_revision` at informational severity. Missing or stale data, an extra host or sensor scope, an event-supplied `expected_hash`, a skipped step, an unexpected digest or a return to an earlier step breaks the plan. Normal integrity checks continue. Other findings such as unexpectedly large changes stay independent.

Progress is in memory. On restart, use the last independently verified revision as the first entry in a fresh plan and report it before the next change. A plan has no durable rollback protection. Keep the settings file private even though ordinary configuration displays omit these entries.

## Check model files and training data

A model file can hold a program that runs when you open it. Read the file first. These two commands work on your computer without a running engine. They run nothing from the file, change nothing and send nothing.

```bash
1sec scan model ./downloaded-model                        # one file or a folder
1sec scan model ./downloaded-model --write-list approved.sha256
1sec scan model ./downloaded-model --list approved.sha256
1sec scan model ./downloaded-model --signature model.sig --key signer.pem
1sec scan model ./downloaded-model --formats safetensors,gguf
```

| Exit code | Meaning |
| --- | --- |
| 0 | No code was found, and the files are as approved |
| 1 | Dangerous, changed, or in a format that is not on your list |
| 2 | The command could not do its work, or the signature is wrong |
| 3 | A person should look, or a part could not be read |

| File | What is read |
| --- | --- |
| Pickle, joblib and PyTorch (new, old and tar form) | Every instruction of protocols 0 to 5, also inside zip, gzip, zlib, bzip2, xz and lzma. The report names the functions that the file would call |
| NumPy `.npy` and `.npz` | The header, and pickles inside |
| safetensors, GGUF | The header, the size, the notes and the chat template |
| Keras `.keras` and HDF5 | The description of the layers, such as Lambda layers with code. Other HDF5 contents are reported as not read |
| ONNX | Weights outside its folder, and operations that need another library |
| TensorFlow (`saved_model.pb`, frozen graphs, `keras_metadata.pb`) | Every step of the graphs and of their own functions. The report names steps that run Python, read or write files, or talk to another computer, steps that need another library, files outside the folder of the model, and Lambda layers of Keras |
| TorchScript | The pickles inside. Its own program is reported as not read |
| `config.json`, `tokenizer_config.json`, `.jinja` | Own Python code that the model asks for, and chat templates |

In a TensorFlow model, a step that reads a file is reported also when the model reads a file of its own this way. Word lists that are loaded as a table are not. The steps that save and restore weights are in every model and are not reported, so a file name that somebody put into them is not seen. The text form (`.pbtxt`) and models in pieces (`.cpb`) are reported as not read.

Files packed with lz4 or zstandard are reported as not read. So is a part that could not be followed to its end, such as a damaged pickle inside an archive. Python files in the folder are counted, not judged. A class that is not known here gives "review", because nobody can tell from the file what your own class does. Clean means that no code was found. It does not mean that the model gives good or honest answers: a backdoor in the numbers cannot be seen this way.

A list has the form of `sha256sum`. The signature is the one of the OpenSSF `model_signing` tool, made with a private key for whole files. Signatures without a key (Sigstore sign-in), certificates, and signatures over parts of files are refused, not skipped.

```bash
1sec scan dataset train.jsonl
1sec scan dataset train.csv --text review --label sentiment --against train-old.csv
```

This reads JSONL, CSV, TSV and JSON lists, also with `.gz`. It lists copies, equal texts with two labels, labels that changed since the older file, the share of each label, hidden text, orders to an assistant, and rows with secrets or personal data. It never shows the secret itself. It also looks for words and short phrases that go with one label while the rest of the text looks like another one, which is how a simple trigger shows. The words are split at spaces, so this last check does not work for Chinese, Japanese or Thai.

The result is a list for a person, not a proof. Poisoned rows that look like all the others are not found. To keep the memory small, the first 2 million texts are remembered for copies and the first 500,000 for almost equal texts. What was left out is listed under "Not checked".

```bash
1sec scan dataset train.csv --odd-labels
```

With `--odd-labels`, each text is also compared with the ten that are closest to it. When nine of them have one other label, the row is named, the clearest first. These are hints: read the text before you change anything.

| Public texts with 2% of the labels turned | Found | Wrong hints | Right among the first 20 |
| --- | --- | --- | --- |
| Short messages, 2 labels | 90% | 32% of all hints | 20 |
| Questions to a bank, 45 labels | 28% | 28% | 17 |
| News, 4 labels (not used to choose the limits) | 47% | 61% | 13 |
| Film reviews, good or bad | none | no hints given | – |

- It works for labels that show in the words, such as a topic. It does not for an opinion: when the closest texts often have different labels, 1-SEC says so and gives no hints.
- Most turned labels can be missed, and labels that were changed for a whole group of similar texts are not found.
- At most 20,000 texts are compared, with the first 256 different words of each. From a larger file a sample is taken, and the result says so. The comparison stops after one minute.
- Labels with fewer than 20 texts, and texts in Chinese, Japanese, Thai and other scripts without spaces, are not judged.

The engine makes the same checks on events. Send a `model_download` event with the file in `raw_data` (a request holds at most 1 MB, which is about 700 KB of the file) and the full size in `file_size`. If you send only the start of a larger file, harmful code in that part is still found, and the rest counts as not fully read. When the whole file came, its real SHA-256 is compared with `hash` and `expected_hash`. Text in `signature` proves nothing and is reported as not checked. The counts are under `model_files` in the module evidence.

For a running model, send `prediction` events with `model_id` and `confidence` from 0 to 1, or the answer in `predicted_class`. The first day with at least 500 answers is taken as normal. After that, each period of at least an hour and 500 answers is compared with it. Two different periods in a row give one Medium alert, and then the engine learns for a day again. Nothing is compared during that day, and a restart starts it anew. A change can have an honest reason, such as new customers.

## Check Content Credentials on images

```yaml
modules:
  deepfake_shield:
    enabled: true
    settings:
      content_credentials:
        trust_anchors: /etc/1sec/c2pa-anchors.pem
```

The module checks C2PA credentials in the images that video events carry: JPEG, PNG, WebP, HEIC and AVIF. It reports trusted, untrusted, altered, unreadable and unsupported credentials. A valid credential shows who signed the image and that it was not changed. It does not show that the content is true. An image without credentials is counted and is not evidence of anything. Certificate revocation and signed time-stamps are not checked.

### See what a file says about its origin

```
1sec check media picture.jpg
```

Some programs write into a picture, recording or video that AI made it. This command shows the mark and where it stands. It needs no settings, and uses `trust_anchors` if they are set.

| Where the mark stands | What it is worth |
|---|---|
| Signed Content Credentials | A signer from your `trust_anchors` says so, and the file is unchanged since |
| Content Credentials whose signer is not confirmed | The file is unchanged since, but anybody can be the signer |
| Content Credentials that could not be checked completely | Somebody signed this, maybe for another file |
| The history in the Content Credentials | An earlier version said so. This part is not verified |
| XMP text | Anybody can write or remove it |

- **No mark means unknown.** Most fakes carry none, and many programs remove marks when they save or send a file.
- **A mark is no attack.** The engine notes it as INFO. It is MEDIUM when a call uses such a picture to show who somebody is, or when a message with such a file talks about money, a password or a code and its sender is not confirmed.
- **File types:** credentials of JPEG, PNG, WebP, HEIC, AVIF, MP4, MOV, M4A and WAV are checked in full. For PDF, TIFF, GIF, MP3 and FLAC, the signature is checked but not whether it belongs to this file, so the answer is `unknown`. Videos that are signed in pieces, and credentials outside the file, are not checked.
- **Exit code:** 1 when the file changed after signing. Files up to 512 MB.

## Say which mail names are yours

```yaml
modules:
  deepfake_shield:
    settings:
      trusted_domains: [partner.example]
      mail:
        servers: [mx.company.example]
        own_domains: [company.example]
        people: ["Anna Boss <anna@company.example>, <anna.boss@gmail.com>"]
        sender_memory: ./data/mail-senders.json
        domain_age: {enabled: true, new_days: 30}
```

These settings sharpen the mail checks. Restart the engine after a change.

- `servers`: your own mail servers. When this is set, only their results about a sender count. See [Read mail from a folder](connect-your-systems.md#read-mail-from-a-folder).
- `own_domains`: your company's domains, when they are not the same as the domain of the receiver.
- `trusted_domains`: real names that must never count as look-alikes.
- `people`: people whose names an impostor would use, each with all addresses that are really theirs, private ones too. Order, accents and look-alike letters in the name make no difference. A first and a last name are needed.
- `sender_memory`: a file that remembers which addresses wrote before. It holds salted hashes, no addresses and no names, for up to 20,000 senders. Without it the engine starts new after each restart. Whoever has the file can still test whether a given address is in it.
- `domain_age`: ask a registry how old a strange domain is. See [the age of a domain](#ask-how-old-a-domain-is). Off by default.

| Alert | When | Level |
|---|---|---|
| Your Own Domain Was Used Without Proof | A message in your name failed the check of your server | MEDIUM. HIGH when it asks for money or a password, or when your DMARC rule says to refuse such mail |
| Own Domain Through A Mailing List | The same, but your server confirmed the mailing list that sent it | INFO, once a day for each list |
| Domain Spoofing Detected | The sender's domain, or the one above it, differs from a known name by a letter or two | HIGH |
| Sender Uses A Known Name | A known name with another word or ending, such as `company-login.example`, together with a request for money, a password or a code | MEDIUM |
| Link To A Look-alike Site | One of the first 20 links leads to such a name | MEDIUM or HIGH |
| Name Of A Colleague On Another Address | A name from `people` comes with an address that is not theirs | MEDIUM. HIGH when it asks for money, a favour or secrecy. Once a day for each address |
| Disguised Or Locked Program In A Message | A program with the name or the ending of a document, also inside an archive. Or a program in a locked archive whose password stands in the message | HIGH or CRITICAL |
| Attachment That Needs A Look | A file of a mail that the engine read itself holds something that can do harm, see below | MEDIUM. HIGH when the sender check failed or the message asks to switch on macros, LOW from confirmed senders who wrote before |
| Short Link That Hides Its Target | A short link, such as one of `bit.ly`, hides where it leads, and the message has another sign: the sender check failed, or a sender who never wrote before asks for money, a password or a code | MEDIUM, once a day for each sender's domain |
| Message With Phishing Signs | Several typical words, or a failed sender check | MEDIUM. HIGH when the sender check failed, LOW for your own office and proven newsletters |

The engine also learns names from confirmed mail of your own domain that it saw on three days. Two people can share such a name, so these alerts are one level lower. An address that wrote on three earlier days without asking for anything stays quiet. So do ticket systems and calendars that write in a colleague's name, when your server confirmed them.

After seven days with `sender_memory`, an alert about a payment, a password or a known name says when the address never wrote before. A MEDIUM one then becomes HIGH. A first message alone is never an alert.

### Check your own mail domain

```
1sec check domain company.example --selector s1,s2 --age
```

The command says what lets others write mail in your name, and which look-alike names can receive mail. Nothing asks DNS unless you run it. The questions go to the DNS server of this computer, or to the one named with `--dns-server`.

- **Records:** MX, SPF (with the limit of 10 lookups), DMARC and its report address, MTA-STS and TLS-RPT. DNS has no list of DKIM keys, so name yours with `--selector`.
- **Look-alikes:** up to 500 names with swapped, missing, added or similar letters, other endings and added words. Only names with a mail server are shown. A registered name without one is not. Many of these names have honest owners. Names in `trusted_domains` and `own_domains` are left out.
- `--age` asks the registry when the name was registered. Without it, nobody is asked. See [the age of a domain](#ask-how-old-a-domain-is).
- `--no-look-alikes` skips that part. `--list-names` only prints the names and asks nobody.
- `--report FILE` sums up the DMARC reports that receivers send you (XML, GZ, ZIP, or a folder of them). It shows which servers wrote in your name without a proof, and asks nobody. One run reads up to 1,000 files with 200,000 records and 200 MB of unpacked text, and says what it left out.
- **Not checked:** the web page with the MTA-STS rule, mail servers themselves, and who owns a name.
- **Exit code:** 1 when a record is weak, or when DNS gave no answer about SPF or DMARC. An answer that did not come is `UNKNOWN`, never good.

#### Let the engine look once a day

```yaml
modules:
  deepfake_shield:
    settings:
      mail:
        watch_domains: [company.example]   # at most 5; off when it is missing
```

The engine then asks the same questions once a day, one after the other, and tells you only what changed. The first look only learns, and the log says how many look-alike names it found.

| Alert | When | Level |
|---|---|---|
| New Look-alike Of Your Domain | A look-alike name that had no mail server before can receive mail now | MEDIUM, one alert for all new names |
| A Mail Record Of Your Domain Became Weaker | SPF, DMARC or MTA-STS protects less than at the last look, for example `p=reject` became `p=none`. 1-SEC asks a second time after two minutes | HIGH when forged mail gets through now, else MEDIUM |

- **An answer that does not come** is no change. A name that DNS never answered for before is not called new, because it may be old.
- **A slow DNS server:** a look that needs more than 20 minutes is given up. The log says so, and the next try is a day later.
- **Honest owners:** put a name that is yours or a partner's into `trusted_domains` or `own_domains`. Then nobody asks about it.
- **Privacy:** your DNS server sees about 500 questions a day for each domain. Nobody else is asked.
- The last answers are kept in `mail/watched-domains.json` in the data folder. They hold only names and levels.

### See who got certificates for your domain

Issuers write every certificate that browsers accept into public logs. Somebody who takes over a forgotten subdomain or your DNS usually gets one for it first.

```bash
1sec check domain company.example --certificates                                   # all that have not ended
1sec check domain company.example --certificates --remember /var/lib/1sec/certs.json   # only what is new
```

Let a daily job run the second form. The first time it writes the file and shows the whole list, so read that yourself. After that, it names each name that had no certificate before, and each issuer that a name never had.

- **Off unless you run it**, because it tells others which domain you look at. It asks Cert Spotter, and crt.sh if that gives no answer or not the whole list. No account is needed. Cert Spotter allows about ten questions an hour.
- **Renewals** by the issuer that a name already has are not shown, since there is one every few weeks. So somebody who gets a certificate for a known name from your usual issuer is not seen. A CAA record in your DNS with your issuer and your account there stops that.
- **Exit code:** 1 when something is new, and also when neither service answered. Then the file stays as it is. With `--remember`, it is also 1 when neither service gave the whole list, because a new certificate can stand in the rest.
- Both services are free and can be busy or lack an entry. A list without a surprise is not a proof. The two do not know quite the same certificates, so the first look at the other service can name some that are not new. The output says when that is so. At most 8 pages of Cert Spotter are read, the oldest certificates first. A large domain has more, and then the list of crt.sh counts. The output says when the list is not complete.
- Certificates of a company's own issuer do not stand in these logs.

### Ask how old a domain is

Many frauds use a domain that is a few days old. With `domain_age`, or `1sec check domain NAME --age`, 1-SEC asks the registry of the domain over RDAP, the successor of WHOIS.

**This tells others which domains you look at.** The registry, and sometimes the registrar it sends the question on to, sees the domain and your internet address. The mail itself, the sender's address and the full link are never sent. IANA is asked once a day for the list of registries. That is why this is off by default.

- **Which domains:** only those in a message that already raised an alert, and only strange ones: the sender, and up to three links. Your own domains, `trusted_domains`, the receiver's domain and free mail services are never asked about.
- **What changes:** the alert names the day of registration when the domain is younger than `new_days` (30, from 1 to 365). A MEDIUM alert about a payment, a password, a help desk, gift cards, a phone number to call, or a look-alike name then becomes HIGH. A new domain alone is never an alert, because every honest company starts with one.
- **Limits:** 60 questions an hour and three seconds for each message. Answers are kept in memory for a day. A server that does not answer is left alone for ten minutes or longer. The status of the module counts what was asked, unknown and not asked.
- **Unknown stays unknown:** some country endings have no RDAP, or only one without encryption, which is not used. Names below a provider, such as `shop.myshopify.com`, have no day of their own. An unknown age changes no alert.
- **Network:** only HTTPS to public addresses, at most three redirects, and no proxy. Where a proxy is the only way out, the age is unknown.
- `1sec check mail` never asks.

An old domain proves nothing. Thieves buy old names and break into honest mailboxes.

### What is looked for in attachments

This works for mail that the engine or `1sec check mail` reads from files. Other sources name attachments but do not send their contents. Nothing is run, unpacked to disk or opened from the network.

- **Programs, scripts and disk images**, by their content and by their name, also inside ZIP, GZIP and TAR, and in an archive inside an archive. In an archive with more than ten files, a program is LOW and scripts are ignored.
- **Office macros**, and documents that load a template from another computer.
- **Web pages** that put a file together in the browser, hide their code, ask for a password or only lead elsewhere, and **SVG drawings** with code. Some honest reports and encrypted-mail services work the same way, so look before you delete.
- **QR codes** in attached and inline PNG, JPEG and GIF pictures. The address in a code is checked like a link in the text, and an alert about a look-alike site says that it came from a code. A code alone is no finding.
- **Limits of the QR reader:** it reads clean codes that a program made, in any size, turned or mirrored, in any two colours that differ. It reads no photographed or artistic codes, no pictures above about 4 million points (a phone photo has more), no codes made of text signs, and no codes in PDF or Office files. A moving GIF is read up to its tenth picture, and one with more counts as not read completely. `1sec check mail` shows pictures that were not read, and the status of the module counts them.
- **Not seen:** the contents of RAR, 7z and locked files, old Excel 4 macros, and exploits in PDF or Office files. Such an archive is counted as not read, and `1sec check mail` says so. At most 32 MB are unpacked and 4 MB of web pages and drawings searched for each message. What is beyond that is counted as not read too. A file without a finding is not proven safe.

A forwarded message can fail the check although it is honest. So can a service that sends for you and is not set up yet. That is why a failed check alone is not a proof, and the alert says so. The list of endings that several owners share, such as `co.uk`, is short. Under a rare one, a name below it can be taken for the whole name.

## Follow Okta sign-ins and sessions

```yaml
collectors:
  enabled: true
  state_dir: ./data/collectors
  sources:
    - {type: okta, log_path: example.okta.com, tag: okta}
modules:
  auth_fortress:
    settings:
      session_state: {enabled: true, max_sessions: 20000, expiry_minutes: 720}
```

Set `OKTA_API_TOKEN` to the token of a read-only administrator. The engine reads the Okta System Log every minute. With `session_state`, it alerts when a session is used after it ended, or by a different user. Alerts show a short hash, never the session ID. Set `state_dir`, or a restart reads only the last five minutes.

For what it finds, and for Keycloak and Microsoft Entra ID, see [Watch sign-ins and accounts](identity.md).

## Follow accounts after offboarding

```yaml
modules:
  identity_monitor:
    settings:
      account_lifecycle:
        enabled: true
        state_file: ./data/account-lifecycle.json
        max_accounts: 10000
        dormant_days: 90      # 0 turns this part off
```

It also reports the first sign-in of an account that nobody used for `dormant_days`. See [Accounts that nobody used](identity.md#accounts-that-nobody-used).

The module alerts when a disabled or offboarded account is used, and when a name now belongs to a different account ID. Without an ID, it says that it cannot tell whether the account is the same. When all places are taken, accounts deleted more than 180 days ago make room. If that is not enough, an alert says that new accounts are not tracked.

To report changes from your own directory or identity provider, send these events:

| What happened | `type` | `details` |
|---|---|---|
| Account created | `user_created` | `user_id`, `email`, `name`, `created_by` |
| Account disabled, enabled or deleted | `user_updated` | `user_id`, `mutation_type`: `disabled`, `enabled` or `deleted`, `event_time` |
| Role or permission given | `role_change` | `user_id`, `old_role`, `new_role`, `granted_by` |
| Sign-in | `login_success` or `login_failure` | `user_id`, `username`; for a service account also `account_type: service_account` |

- Use the same kind of ID in `user_id`, `created_by`, `granted_by` and `initiated_by`. With a name in one and an ID in the other, a change to the own account looks like the work of somebody else, and a role that people give themselves is missed.
- `event_time` (RFC 3339) decides the order of the changes, not the time of the event.
- Send `tenant_id` with all events of an account or with none. Each tenant has its own history.

## Limit agent tools by role

```yaml
modules:
  ai_containment:
    settings:
      role_policy_file: /etc/1sec/agent-roles.yaml
```

```yaml
default: deny          # observe: count unknown agents without an alert
agents: {agent-7: reader}
roles:
  reader:
    tools:
      search:          # no value: any target
      fetch: {hosts: [docs.example.com]}
      read_file: {paths: [/srv/data]}
```

Send each call as a `tool_call` event with `agent_id` and `tool` in its details. The module alerts when an agent uses a tool or target outside its role. Roles named in an event are ignored. This check reports the call; your tool runner must refuse it. For Claude Code, Codex, Cursor and local MCP servers, [1sec agent-hook and 1sec mcp-gateway](ai-agents.md) ask before the call and can refuse it.

`hosts` and `paths` check the `target` and `url` fields of an event. The hook and the gateway also check every argument with a usual name for a file, folder or address, such as `file_path`, `path` or `url`.

More limits for one tool:

```yaml
agents:
  claude-code: developer
  mail-agent: mailer
roles:
  developer:
    tools:
      Bash:
        per_hour: 200                 # 1 to 1000 allowed calls of this agent
        arguments:                    # an argument that is not listed is refused
          command:
            pattern: '(go|git) [\w ./-]+'   # must match the whole value
            max_length: 200
          description: {}             # any value
          timeout: {equals: ["60000", "120000"]}
      mcp__files__read_file:
        arguments:
          path: {paths: [/srv/shared]}
  mailer:
    no_sending_after_outside_text: true
    tools:
      read_page: {reads_outside: true}
      send_mail: {sends_out: true, per_hour: 20}
```

- A rule for an argument can use `equals`, `pattern`, `max_length`, `hosts` and `paths`. All that are set must hold. Every item of a list must fit. An argument that is missing is allowed.
- `pattern` uses [RE2 syntax](https://github.com/google/re2/wiki/Syntax). A shell can do a lot with few characters, so leave out `;`, `&`, `|`, `$`, quotes, brackets and line breaks. A command that looks harmless can still run other programs, for example through a script in the project.
- With `no_sending_after_outside_text`, a tool marked `sends_out` is refused once the same session used a tool marked `reads_outside`. Text from a web page or a message can hold orders for the agent. This lasts until a new session starts, or 24 hours. Events without `session_id` count as one session of the agent. Only tools that you mark are known.
- The counts and marks start again with the engine.

Let a person decide about single calls:

```yaml
      deploy: {ask: true}                          # refused where nobody can be asked
      WebFetch: {ask: true, cannot_ask: allow}     # runs where nobody can be asked
```

`ask` works together with the other limits. A call outside them is refused, and nobody is asked. [Ask a person](ai-agents.md#ask-a-person-about-a-call) says which assistants can ask. Asking raises no alert. For a `tool_call` event from elsewhere, 1-SEC only counts that the call needed a person, because the event does not show whether one agreed.

## Approve the tools an AI agent may load

```yaml
modules:
  ai_containment:
    settings:
      approved_tools:
        search: "0000000000000000000000000000000000000000000000000000000000000000"   # your own value
```

The value is the SHA-256 of the tool's description, a `|`, and its parameters text:

```bash
printf '%s' 'Search the docs|{"query":"string"}' | sha256sum
```

Report tools as `tool_register` events with `tool_name`, `server_name`, `description` and `parameters` in the details. The module alerts when a listed tool has a different description or parameters, and once for each tool that is not on the list. If a report sends its own `description_hash`, that value is compared instead, so use only reporters you trust. The check does not run or block tools.

## List the MCP servers an agent may use

```yaml
modules:
  ai_containment:
    settings:
      allowed_mcp_servers:
        - api.githubcopilot.com/mcp     # this host, and only this path and below it
        - "*.tools.example.com"         # every name below it, not tools.example.com itself
        - https://mcp.example.com       # https only
        - mcp.example.com:8443          # another port must be written out
```

- Without the list, each new remote MCP server gives one Low alert. With the list, each server that is not on it gives one Medium alert. Servers on this computer are always allowed.
- The alert is High when the agent read a page with hidden orders within the last hour. An address that hands out cloud keys is Critical, also when it is on the list.
- The address is read from the fields `mcp_server_url` and `server_url`, from `target` or `url` when the action adds a server, from commands such as `claude mcp add`, and from an assistant's settings file that the agent writes. A web address in other text does not count.
- `api_fortress` uses the same list for requests that add a server to your own application. A server that both modules see gives one alert.
- After a restart of the engine, a server can be reported once more. The check reports; it does not cut the connection.

## List the sources and people you trust

Each of these lists is optional. Without the list, its alert never appears. Quote every value.

```yaml
modules:
  ai_containment:
    settings:
      allowed_domains: ["example.com"]         # also covers docs.example.com
  data_poisoning:
    enabled: true
    settings:
      trusted_data_sources: ["warehouse"]
      trusted_rag_sources: ["wiki", "handbook"]
      allowed_model_formats: ["safetensors", "gguf"]
      allowed_model_publishers: ["meta-llama"]
  supply_chain:
    enabled: true
    settings:
      pipeline_users: ["release-bot", "alice"]
  cloud_posture:
    enabled: true
    settings:
      resource_baselines:
        "bucket/invoices": "private"
```

| Setting | Event and field | Alert |
| --- | --- | --- |
| `allowed_domains` | `agent_web_fetch`: `domain`, or the host in `url` | `agent_unauthorized_domain` |
| `trusted_data_sources` | `dataset_update`: `source` | `untrusted_data_source` |
| `trusted_rag_sources` | `rag_retrieval`: `sources`, with `retrieved_content` | `rag_untrusted_source` |
| `allowed_model_formats` | `model_download`: the file itself, or else the ending of `filename` | `model_not_allowed` |
| `allowed_model_publishers` | `model_download`: the part of `model_name` before the `/`, or else `author` | `model_not_allowed` |
| `pipeline_users` | `cicd_event` or `pipeline_run`: `user` | `unauthorized_cicd_change` |
| `resource_baselines` | `config_change`: `resource` and `new_value` | `config_drift` |

Names must match exactly, except that upper and lower case are equal in domains. An event that leaves the field out raises no alert, except for the two model lists: a model whose format or maker is not known is reported too. The model formats are `gguf`, `hdf5`, `keras`, `numpy`, `onnx`, `pickle`, `pytorch`, `safetensors`, `tensorflow` and `torchscript`. The maker of a model is what the event says, so use only reporters you trust. A change of these lists needs a restart. These checks judge what the event says; they do not stop the action.

## Change the limits of a check

```yaml
modules:
  api_fortress:
    enabled: true
    settings:
      bola_threshold: 20        # different records one user may open
      api_max_rpm: 200          # requests per minute for one address and path
      graphql_max_depth: 10        # the start values are 25 and 50
      graphql_max_aliases: 20
  iot_shield:
    enabled: true
    settings:
      behavior_spike_threshold: 3   # times the usual activity of a device
```

In the 0.7.2 development build, run `1sec config --validate` to check these limits. For enabled modules, validation checks these fields before opening optional module files. Omit a field to keep its default.

| Setting | Accepted value |
| --- | --- |
| `bola_threshold`, `api_max_rpm`, and the [GraphQL limits](web-and-api.md#graphql-limits) | Whole number from 1 through 2,147,483,647 |
| `behavior_spike_threshold` | Positive number up to 2,147,483,647, including fractions such as `2.5` |

Write numbers without quotes. For example, `api_max_rpm: 12.5` fails validation because the module would use 12. The same decimal is valid for `behavior_spike_threshold`. A quoted number, zero, a negative number or an out-of-range value also fails validation. The check leaves the file and the modules' runtime behavior unchanged.

## Read AWS account settings

Cloud Posture Manager can read the settings of one AWS account, or of [several](#read-several-accounts), every six hours and report 37 kinds of fault. It is off until you add the source:

```yaml
collectors:
  enabled: true
  state_dir: "/var/lib/1sec/collectors"   # keeps the known findings over a restart
  sources:
    - {type: aws_posture, log_path: "us-east-1,eu-west-1", tag: aws}
```

List every region that you use, and best also the ones that you do not: a forgotten machine is often in the region that nobody looks at. At most 32 regions. China, GovCloud and the isolated partitions are not supported.

1-SEC needs a way to [sign in to AWS](connect-your-systems.md#sign-in-to-aws). Make an own user or role for this and give it only this policy. It lists exactly the calls that 1-SEC makes, and none of them changes a setting. `GenerateCredentialReport` only makes AWS refresh a report. The check `unused_rights` needs two more, see below.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "OneSecReadOnlyCheck",
      "Effect": "Allow",
      "Action": [
        "sts:GetCallerIdentity",
        "iam:GetAccountSummary",
        "iam:GenerateCredentialReport",
        "iam:GetCredentialReport",
        "iam:GetAccountAuthorizationDetails",
        "iam:GetAccountPasswordPolicy",
        "s3:GetAccountPublicAccessBlock",
        "s3:ListAllMyBuckets",
        "s3:GetBucketPublicAccessBlock",
        "s3:GetBucketPolicyStatus",
        "s3:GetBucketAcl",
        "ec2:DescribeSecurityGroups",
        "ec2:DescribeNetworkInterfaces",
        "ec2:DescribeSnapshots",
        "ec2:DescribeImages",
        "ec2:DescribeInstances",
        "ec2:GetEbsEncryptionByDefault",
        "rds:DescribeDBInstances",
        "rds:DescribeDBSnapshots",
        "rds:DescribeDBSnapshotAttributes",
        "rds:DescribeDBClusterSnapshots",
        "rds:DescribeDBClusterSnapshotAttributes",
        "cloudtrail:DescribeTrails",
        "cloudtrail:GetTrailStatus",
        "cloudtrail:GetEventSelectors",
        "guardduty:ListDetectors",
        "guardduty:GetDetector",
        "lambda:ListFunctions",
        "lambda:ListFunctionUrlConfigs",
        "lambda:GetPolicy",
        "lambda:ListAliases",
        "lambda:ListVersionsByFunction",
        "eks:ListClusters",
        "eks:DescribeCluster"
      ],
      "Resource": "*"
    }
  ]
}
```

The answers of `lambda:ListFunctions` and `lambda:ListVersionsByFunction` also hold the environment variables of your functions. 1-SEC takes only the names and version numbers from them and stores nothing else, but whoever steals this key can read those variables.

### Rights that nobody uses

One check is off by default, because it needs more rights and more calls. With it, 1-SEC asks AWS when each user and role with broad rights last used each service:

```yaml
collectors:
  enabled: true
  sources:
    - {type: aws_posture, log_path: "us-east-1,eu-west-1", tag: aws, unused_rights: true}
```

Add this statement to the policy. The first call only makes AWS write a report and changes no setting:

```json
{
  "Sid": "OneSecUnusedRights",
  "Effect": "Allow",
  "Action": [
    "iam:GenerateServiceLastAccessedDetails",
    "iam:GetServiceLastAccessedDetails"
  ],
  "Resource": "*"
}
```

Without these two rights `unused_rights` is `unknown`. Without the setting the check is not in the status at all. A change needs a restart. `1sec collect aws_posture` on the command line leaves this check out.

### Rights that lead to full rights

Some small rights are enough to get all the others. `rights_lead_to_admin` names each user and role that can do one of these, and says which:

- change one of its own policies, or give another policy to itself or to its group
- join a group with full rights
- make an access key or set a password for a user with full rights
- use a role with full rights, or change who may use it
- pass a role with full rights to a machine, function, container, CloudFormation stack, Glue job, CodeBuild project or SageMaker notebook that it starts

It also follows several steps, such as a role that leads to a second role. What is not counted: rights and role trust with a condition (except `iam:PassedToService`), old versions of a policy, and machines and functions that run already. A refusal counts only when it has no condition. The rights in the policies of AWS are known only for those named under [limits](#limits). An organization's own rules can close a way that is shown here.

### Read several accounts

Without this setting 1-SEC reads the account that it signs in to. With `roles` it reads the accounts in the list instead, each through a role in it:

```yaml
    - type: aws_posture
      log_path: "us-east-1,eu-west-1"
      roles:
        - arn: arn:aws:iam::111111111111:role/1sec-reader
          external_id: "a-long-word-of-your-own"   # only if the role asks for one
        - arn: arn:aws:iam::222222222222:role/1sec-reader
```

1. In each account, make a role with the read-only policy above. Its trust policy names the user or role that 1-SEC [signs in](connect-your-systems.md#sign-in-to-aws) with:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {"AWS": "arn:aws:iam::333333333333:role/1sec-engine"},
      "Action": "sts:AssumeRole",
      "Condition": {"StringEquals": {"sts:ExternalId": "a-long-word-of-your-own"}}
    }
  ]
}
```

2. Allow the identity of 1-SEC `sts:AssumeRole` on exactly these roles. It needs no other right.

- **Only the list is read.** To read the account of the sign-in too, make a role there and add it. An account that you move into the list reports its open findings once more.
- **Each finding names its account:** in the alert, in the status and in `1sec check --aws`.
- **An account that refuses does not stop the others.** Its checks are `unknown` and name `sts:AssumeRole`. What was found there before stays open with `confirmed: false`. After an hour 1-SEC also raises an alert that names the account.
- The keys of a role end after one hour and are renewed. The external ID is in no log, alert or status.
- `1sec check --accounts` reads the users of every account in the list.
- At most 50 roles, one for each account. Four accounts are read at the same time, and each may take 30 minutes.
- **Tested** with three accounts in Moto, an imitation of AWS. Moto lets everybody take on a role, so a small test server judged the trust policy and the external ID. Not tried with real accounts.

### What it reports

| Finding | At most | When |
|---|---|---|
| `root_without_mfa` | Critical | The root user can sign in without a second factor. An account without a root password and without root keys passes. |
| `root_access_key` | High | The root user has an access key. |
| `account_public_access_block_incomplete` | Low | The account-wide S3 block is not fully on. |
| `public_access_block_incomplete` | Medium | A bucket is not fully blocked, and the account-wide block does not close it either. |
| `bucket_policy_public` | Medium | AWS rates the bucket policy as public, and no block holds it back. |
| `bucket_acl_public` | High | The access list of a bucket lets everybody read (Medium) or change (High) it. |
| `public_database` | Medium | A database has a public address. |
| `database_unencrypted` | Medium | The storage of a database or cluster is not encrypted. |
| `public_db_snapshot` | High | A database snapshot is shared with everybody. |
| `public_db_cluster_snapshot` | High | A cluster snapshot is shared with everybody. |
| `public_disk_snapshot` | High | A disk snapshot is shared with everybody. |
| `public_image` | Medium | A machine image is shared with everybody. |
| `user_without_mfa` | High | A user has a password but no second factor. High when the user has full rights. Users without a password are left out. |
| `unused_access_key` | Medium | An active key was not used for 90 days. A new key gets 90 days first. |
| `old_access_key` | Low | A key that is in use is older than 90 days. |
| `unused_console_password` | Low | No sign-in and no password change for 90 days. |
| `admin_access_key` | Medium | A user with full rights has an active key. |
| `admin_policy_custom` | Medium | One of your own policies allows everything, or everything in IAM, and is in use. |
| `admin_compute_role` | Medium | A role for machines, functions or containers has `AdministratorAccess` or `IAMFullAccess`. |
| `rights_lead_to_admin` | Medium | A user or role without full rights can get them in [a few steps](#rights-that-lead-to-full-rights). |
| `open_ingress` | Critical | Any address may reach a port for administration, a database or a control service. See below for the severity. |
| `all_ports_open` | Critical | A rule opens every port to any address. |
| `no_trail` | High | No CloudTrail trail covers a region. |
| `trail_not_logging` | High | A trail is switched off, and no other running trail covers one of its regions. |
| `trail_delivery_failing` | Medium | A trail runs but its last delivery failed. |
| `trail_misses_management_events` | Medium | No running trail in a region records account changes. |
| `trail_without_validation` | Low | A running trail writes no digest files, so a changed record would not show. |
| `guardduty_off` | Medium | GuardDuty is off in a region. |
| `imdsv1_allowed` | Medium | A machine answers metadata requests without a token. |
| `disk_encryption_default_off` | Low | New disks in a region are not encrypted by default. |
| `role_trusts_anyone` | Critical | Any AWS account can take over a role. High when there is a condition that does not say who. |
| `role_trusts_outside_account` | Medium | Another account can use a role. Low with an external ID, or when a whole organization is trusted. |
| `role_trusts_any_github_repo` | High | A role accepts GitHub Actions without naming the owner of the repository. |
| `public_function_url` | Medium | A function address needs no sign-in, and its policy lets everybody in. |
| `public_function_policy` | High | Any account may run a function, or one alias or version of it. |
| `eks_public_endpoint` | Medium | Any address may reach the control address of a Kubernetes cluster. This is the AWS default. |
| `weak_password_policy` | Low | Passwords with fewer than 14 characters are allowed. Passes when no user has a password. |
| `unused_rights` | Medium | Only with the setting of the same name. A user or role has broad rights to services that it did not use for 90 days. Low, unless it may use every service and used none. |

`open_ingress` and `all_ports_open` also look at who uses the security group. With a public address the alert is High for administration ports such as SSH and remote desktop, and Critical for databases, container control and all ports. Without a public address it is Medium, because a load balancer may still lead there. A group that nothing uses is Low. If that could not be read, the higher severity stays. Address ranges shorter than /8 (IPv6: /16) count as "any address", so two halves of the internet do not slip through.

Each check is `pass`, `fail` or `unknown`. A call that AWS refuses, or that still fails after its retries, makes the checks that need it `unknown`, and the status names the call, so you can add the permission. It never reads as a pass.

### Alerts and fixes

Each new finding raises one alert. A finding that stays raises no second one, unless it gets more serious. Four things share an alert: several open ports of one security group, several outside accounts of one role, several open statements of one function with its aliases and versions, and the same setting in several regions. When one kind has more than 20 new alerts in one scan, the last of them covers all the rest and says how many.

The alert says why the finding matters, what the change can break, and the AWS CLI commands that fix it. 1-SEC never runs them. Words in capital letters, such as `YOUR_KEY_ID`, are for you to fill in. Read the warning first: many of these commands cut somebody's access.

`1sec check --aws` shows the last result: what failed, what is unknown and what you accepted. `--format html --output aws.html` writes a page with the reasons and commands, and `--format csv` a table for a spreadsheet. The exit code is 1 with open findings and 2 when something is unknown or the scan is old.

`GET /api/v1/status` shows under `aws_posture` every check with its result, the open findings with their commands, the accepted ones, and the last 100 that were resolved. An open finding that could not be read again stays open with `confirmed: false`. Each list shows at most 100 entries; the totals are exact. A finding also counts as resolved when the resource was deleted.

Without `state_dir` a restart reports the open findings once more.

### Accept a finding

A public website needs a public bucket, and an emergency user may be left unused on purpose. Name such a finding, and it raises no alert until the day you choose:

```yaml
collectors:
  accepted_findings:
    - finding: bucket_policy_public
      resource: example-website
      reason: "public website, holds nothing else"
      until: 2027-06-30
    - finding: open_ingress
      resource: sg-0123456789abcdef0/22
      reason: "jump host with key and second factor"
      until: 2027-03-31
```

With several roles, every entry for AWS also needs `account: "111111111111"`, because two accounts can have the same names.

Copy `resource` from the status. It is exact and cannot be a pattern: another port, account or bucket is a new finding. The finding stays in the status as accepted, with your reason. After the last day (UTC) it counts as a finding again and raises an alert at the next scan. An exception that matches nothing is shown as `accepted_without_finding`. Changes need a restart. Do not accept more than you have looked at: an accepted finding also stays quiet when it gets more serious.

### Limits

- It reads settings, not events. What happens between two scans is a matter of the [CloudTrail rules](connect-your-systems.md). The user report of AWS can be four hours old.
- Accounts are not found by themselves: name each one in `roles`. Organization-wide rules, service control policies and permission boundaries are not weighed. A user or role with a boundary is left out of the full-rights checks.
- Full rights means a policy that allows everything, or all of IAM, on every resource without a condition. A list of single rights counts when it holds one of the steps of `rights_lead_to_admin`.
- `unused_rights` looks at users and roles that are older than 90 days. Broad means a policy that allows everything in a service, on every resource and without a condition. Your own policies are read for this. Of the policies of AWS, only these count: `AdministratorAccess`, `PowerUserAccess`, `IAMFullAccess`, and the full-access policies for S3, EC2, RDS, DynamoDB, Lambda, SQS, SNS, Systems Manager and CloudWatch Logs. Users and roles with a boundary, and the roles of IAM Identity Center, are left out.
- AWS does not record every use (`iam:PassRole` for example), counts refused attempts as use, and does not say when a right was given. So a right from last week can show as unused. At most 200 users and roles are asked in one scan, for at most 10 minutes. With more, those without a finding stay `unknown`. When an alert already says that a user or role has full rights, this finding stands only in the status.
- Trust is checked for AWS accounts and GitHub Actions, not for other outside sign-in services.
- Open ports are checked for security groups and TCP. Prefix lists, network access lists and other firewalls are not read.
- At most 1000 buckets, functions, clusters and snapshots of each kind are checked one by one, in each region for the regional ones, and 10000 findings are kept. What goes over is `unknown` or counted in `findings_not_kept`. New findings find no place before old ones are gone.
- Every alias and every published version of a Lambda function can have a policy of its own. At most 3000 of them are read in each region, aliases first and then the newest versions. With more, `public_function_policy` stays `unknown`, and a fixed finding of this kind is not reported as resolved. Delete versions that nobody needs.
- A scan stops after 30 minutes. What it did not reach is `unknown`.
- 1-SEC has no AWS account to test with. The requests and answers follow the public AWS documentation and are tested against an imitation (our own test server, and [Moto](https://github.com/getmoto/moto) on a throwaway machine). An imitation is not a real account.

`remote_sources` in the same status shows the last poll state of Okta, Keycloak, Entra ID and AWS sources. Only `current` means that the last poll was complete and recent.
