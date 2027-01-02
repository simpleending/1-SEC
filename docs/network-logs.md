# Read firewall and network logs

1-SEC finds scans, tunnels, timed calls to a server, and moves from computer to computer in the records of your network. This page shows how to give it those records.

Everything here is off until you add it. All of these records are observations: they raise alerts, but they never make 1-SEC block an address. Anyone can send a packet, or a syslog line, that names somebody else as its sender.

| What you have | What to use |
|---|---|
| A Linux server with UFW, iptables or nftables | `type: firewall` |
| pfSense or OPNsense | Its remote log by syslog, or `type: pfsense` for a file |
| FortiGate or Cisco ASA | Its syslog, or `type: firewall` for a file |
| Suricata | `type: suricata` with its `eve.json` |
| Zeek | `type: zeek` with the folder of its current logs |
| A router or switch that sends NetFlow or IPFIX | `type: netflow` |
| A network in AWS | `type: vpc_flow` with its flow logs |

## Firewall logs

### Linux: UFW, iptables, nftables

The kernel writes a line for each packet that a `LOG` rule matches. UFW adds such rules itself. Use `ufw logging high`: the lower levels write only about three lines in a minute, which is too few to see a scan.

```yaml
collectors:
  enabled: true
  sources:
    - type: firewall
      log_path: /var/log/ufw.log     # or /var/log/kern.log
```

Without `log_path`, 1-SEC reads the lines of the kernel from the systemd journal (Linux only). It needs the same rights as the [`journald` source](connect-your-systems.md#sign-ins-from-the-systemd-journal). This is the better choice, because a local user cannot write a false line in the name of the kernel there.

Name the verdict in the prefix of your own rules, because the kernel does not write it:

```bash
iptables -A INPUT -m limit --limit 20/second --limit-burst 100 -j LOG --log-prefix "DROP: "
iptables -A INPUT -j DROP
```

Words such as `BLOCK`, `DROP`, `DENY` and `REJECT` mean stopped; `ACCEPT`, `ALLOW` and `PASS` mean let through. Without such a word the verdict is unknown, and the alert says so.

### pfSense and OPNsense

Send the log by syslog, and turn on the syslog input of 1-SEC (`syslog.enabled: true`):

- pfSense: *Status > System Logs > Settings > Remote Logging Options*, with *Firewall Events*.
- OPNsense: *System > Settings > Logging > Remote*, with the application *filterlog*.

Both forms, with and without the name of the firewall, are read. To follow a local copy of the file, use `type: pfsense` with `log_path`.

### FortiGate and Cisco ASA

Let the firewall send to the syslog input of 1-SEC (`syslog.enabled: true`). To follow a file that another log server writes, use `type: firewall` with its `log_path`.

- FortiGate: *Log & Report > Log Settings > Syslog*, in the default format. CEF and CSV are not read. Turn on *Log Allowed Traffic* for all sessions, if you want to see what was let through.
- Cisco ASA: `logging host inside 192.0.2.10 udp/1514`, `logging trap informational` and `logging enable`.

| | FortiGate | Cisco ASA |
|---|---|---|
| Blocked | Traffic logs with `action="deny"` | 106001, 106006, 106007, 106010, 106014, 106015, 106023, 106100, 710003 |
| Let through | Traffic logs at the end of a session | 302013, 302015, 106100 |
| Refused sign-in | Administrators, SSL VPN, users at a policy | 113005, 113015, 605004 |
| Accepted sign-in | The same, and IPsec with a user name | 605005, 716001, 722022 |

- Each connection is one event. For this reason the start of a FortiGate session and the end of an ASA connection (302014, 302016) are not read.
- Web filter and attack records of a FortiGate (`type="utm"`), IPsec errors and the connection events of Firepower (430002) are kept as plain syslog events without an address.
- A line that holds a field twice names nobody, because a typed name can hold a second address. ASA versions that do not write `user IP` in 113005 and 113015 cannot be protected like this. Update them.
- **Tested** only with documented samples, not with a real device.

### Syslog over TLS

Plain syslog can be read and changed on its way. The syslog input can also take TLS connections (RFC 5425):

```yaml
syslog:
  enabled: true
  protocol: udp             # or "tls": then only the TLS port is open
  tls_port: 6514
  tls_cert: /etc/1sec/syslog.pem
  tls_key: /etc/1sec/syslog.key
  tls_client_ca: /etc/1sec/senders-ca.pem   # optional
```

- With `tls_client_ca`, only senders that show a certificate of this authority can connect. Without it, every computer that reaches the port can send, as with plain syslog.
- TLS 1.2 or newer. Each record can have its length in front, as the standard says, or end with a line break.
- `max_connections` and `read_timeout_seconds` apply to TCP and TLS together. A sender that stays quiet for longer than `read_timeout_seconds` is disconnected and has to connect again. A record that it sends at that moment can be lost, so use a higher number for quiet senders.
- 1-SEC refuses to start when the certificate and the key do not fit. Restart it after you renew the certificate. Restart it also after any change of these settings.
- Refused connections are written to the log of 1-SEC, at most twice a minute with their number.
- A certificate proves who sent a record, not that the record is true. Alerts from syslog still never block anything by themselves.

With rsyslog as the sender. Install `rsyslog-gnutls`, and keep the certificate of your authority in `/etc/rsyslog.d`: on Ubuntu, AppArmor does not let rsyslog read it from most other folders.

```
global(DefaultNetstreamDriverCAFile="/etc/rsyslog.d/1sec-ca.pem")
action(type="omfwd" target="1sec.example.internal" port="6514" protocol="tcp" TCP_Framing="octet-counted"
       StreamDriver="gtls" StreamDriverMode="1" StreamDriverAuthMode="x509/name"
       StreamDriverPermittedPeers="1sec.example.internal")
```

### Logs of other servers by syslog

The syslog input also reads the sign-ins of [databases, mail, VPN and FTP servers](connect-your-systems.md#sign-ins-of-databases-mail-vpn-and-ftp-servers). Let each server send to syslog, and forward its lines with rsyslog or another relay. In PostgreSQL leave `syslog_sequence_numbers` on, which is the default. Alerts from syslog never block anything by themselves.

### What you see

- **A scan from the internet that was stopped** gives one MEDIUM alert for each address and hour (LOW when it was slow). After 20 addresses in an hour, one more alert says so, and the rest are kept as events.
- **A scanner that then reached an open service** gives a HIGH alert with the port. Ports 80 and 443 do not count. The firewall must also log the connections that it lets through.
- **A scan from a computer inside** gives a HIGH alert, also when the firewall stopped it.
- A stopped packet from an address on your threat list gives a LOW alert.

What the server with the firewall sends itself is ordinary work and not counted as a scan, unless the firewall stopped it. So a program on that server that scans others is not seen in a log without verdicts (`[UFW AUDIT]`).

Late answers of servers, announcements of devices, pings and single knocks are not counted as scans. A scan that looks like late answers, for example with the `ACK` flag set, is not seen. The API (`GET /api/v1/modules`) shows under `firewall_logs` how many packets were read.

## Suricata and Zeek

Both are free programs that watch the traffic itself, mostly at the port of a switch or router that copies all traffic. 1-SEC reads their JSON logs, on the same computer or from a folder that you share with it. They are optional and run on their own.

```yaml
collectors:
  enabled: true
  sources:
    - type: suricata
      log_path: /var/log/suricata/eve.json
    - type: zeek
      log_path: /opt/zeek/logs/current   # the folder, or one file
```

Zeek writes tables by default. Turn JSON on in `local.zeek` and run `zeekctl deploy`:

```
redef LogAscii::use_json=T;
```

What 1-SEC does with the records:

| Records | Use |
|---|---|
| Alerts of Suricata, notices and list matches of Zeek | Shown once as "Rule Match From Another Security Tool", with the name of the tool and its rule. From MEDIUM up they give an alert |
| Connections | Scans, calls to a server on a timer, large uploads, one computer that reaches very many others |
| Name lookups | Tunnels, generated names, a computer that asks for 100 or more different domains that do not exist within ten minutes |
| TLS, certificates, the name of a web server | Old TLS and weak ciphers, certificates of attack tools and of programs that read traffic, expiry and a start date that lies ahead (own servers only), servers in the internet whose certificate no known authority signed (Zeek only), use of AI services nobody approved |
| Kerberos, NTLM, SMB, remote desktop, SSH | Weak tickets, moves from computer to computer, wrong passwords, Windows services open to the internet |
| Orders to controllers, from Modbus, DNP3, S7, CIP, BACnet and OPC UA | See [Industrial networks](#industrial-networks) |
| DHCP and ARP | The [list of your devices](optional-checks.md#keep-a-list-of-your-devices-and-who-talks-to-them), if it is on |
| MQTT (Suricata) | A client that asks for all topics (`#`) or for the topics of the broker itself, MEDIUM. Dashboards do this too. Messages and passwords are not read |
| Files with a checksum | Compared with your [threat lists](optional-checks.md#match-threat-feeds), and kept as events for searches and your own rules |

Kerberos tickets with the old RC4 encryption give a critical alert when one computer asks for those of five services within ten minutes. In some domains that is a normal morning, because service accounts without an encryption setting still get RC4. Set `msDS-SupportedEncryptionTypes` of these accounts to AES (24) and change their passwords: this ends the false alerts, and AES tickets are much harder to crack.

The levels: a Suricata alert of severity 1 is HIGH, 2 is MEDIUM and 3 is LOW. It goes one level down when Suricata blocked the traffic, and it stays at MEDIUM or LOW when the rule calls itself minor or informational. Scans that Zeek notices are kept without an alert, because 1-SEC finds them in the connections by itself.

Good to know:

- Turn on `ja3-fingerprints` and `ja4-fingerprints` in `suricata.yaml` (both in Zeek need an add-on) if you want those fingerprints in the events and compared with your threat lists.
- 1-SEC does not keep web addresses, because they can contain secrets. It keeps the name of the server.
- Large uploads are judged only after the engine has run for 24 hours without a restart, because it first learns where your computers usually send much. An upload counts from 5 GB a day to one place.
- Suricata must log DNS questions, not only answers. This is its default.
- For certificates that no known authority signed, Zeek must load `protocols/ssl/validate-certs`. The usual `local.zeek` does. 1-SEC tells each server once in 30 days as LOW, and only when the computer went on with it. Servers inside your network are left out, because companies have their own authority. TLS 1.3 hides the certificate, so this works only for older connections. A server that forgets to send a part of its proof looks the same.
- If 1-SEC reads the sign-ins of a server already, for example from Windows, and Zeek sees the same wrong passwords, both are counted.
- When Zeek or Suricata runs on a server with a public address, the connections that this server makes count as coming from outside.
- The API (`GET /api/v1/status`) shows the kinds of records that no check reads, under `records_without_a_check`.

### Industrial networks

Both programs can read the language of controllers. Some of it is off at first, or needs an add-on:

| Language | Suricata | Zeek |
|---|---|---|
| Modbus | Set `enabled: yes` under `app-layer.protocols.modbus`, and add `- modbus` to the `types` of `eve-log` | Built in, without values. `icsnpp-modbus` adds the registers and values |
| DNP3 | The same with `dnp3` | Built in. `icsnpp-dnp3` adds which switch was moved |
| EtherNet/IP and CIP | The same with `enip` (version 8 or later) | `icsnpp-enip` |
| S7 and S7comm-plus | Not read | `icsnpp-s7comm` |
| BACnet | Not read | `icsnpp-bacnet` |
| OPC UA | Not read | `icsnpp-opcua-binary`. Nothing is visible when the connection is encrypted |
| IEC 60870-5-104 | Not read | No parser from CISA. 1-SEC checks the orders if your own tool sends them |
| ARP | Set `arp` to `enabled: yes` in `eve-log` (version 8 or later) | Not read |

The add-ons are free and come from [CISA](https://github.com/cisagov/ICSNPP). Install them with `zkg`. Without the right parser, 1-SEC sees only that there was a connection, and says nothing about the orders in it.

What you get, without any other setting:

| Order | Level |
|---|---|
| Stop of an S7 controller, restart by DNP3, reset of a CIP device, reset by IEC 104, restart or file write by BACnet | CRITICAL |
| Program load, start or block change on S7, stop or delete by CIP, switching by DNP3 or IEC 104, a coil by Modbus, a write or file read by BACnet | HIGH or MEDIUM |
| Other writes | MEDIUM |
| Any change that comes from the internet, or from an office if you set `zones` | "Plant Control From Outside", HIGH or CRITICAL |
| Reads, questions, answers, confirmations, and numbers that 1-SEC does not know | No alert |

Each kind of order from one sender to one controller is reported once a day, and LOW after it came on four days. Better is to [learn who talks to your controllers](optional-checks.md#keep-a-list-of-your-devices-and-who-talks-to-them): then ordinary orders of known partners are quiet, and strangers stand out. A CRITICAL order and the first program load are always reported. Planned maintenance does both.

If one sender gives the same order to many controllers, the first is reported at once. The others follow in one more alert that names up to 50 controllers and counts the rest. For HIGH and CRITICAL it comes after one minute, and after ten minutes if three alerts came within the last hour. For lower levels it takes ten times as long. An order with a higher level than the first does not wait.

- The same order to the same place counts once a minute. The API counts the others under `records_without_a_check` as `same_order_within_a_minute`. A flood of equal orders is not noticed here.
- With Modbus over TCP, the unit number 0 is not called a message to all controllers, because many programs use 0 for the controller itself.
- The name of a computer comes from DHCP. Zeek has it more often than Suricata, which logs only the answer of the DHCP server. Any device can choose its own name, so it is a hint and no proof.
- A tool that reads a mirror port can miss packets. 1-SEC cannot know about an order that is not in the log.

For events of your own tools, send `protocol_message` with `protocol` (`s7comm`, `cip`, `iec104` and so on), `function_code` and, if you have them, `object_class` (CIP), `cause` (IEC 104) and `direction: response` for answers.

## NetFlow and IPFIX

Routers, switches and programs such as `softflowd` can report each connection with its addresses, ports and size, but without its content. 1-SEC receives NetFlow version 5, version 9 and IPFIX over UDP.

```yaml
collectors:
  enabled: true
  sources:
    - type: netflow
      listen: "0.0.0.0:2055"            # address of this computer and port
      senders: ["192.0.2.1"]            # the routers; ranges work too
```

- Records from other senders are not read. UDP has no sign-in, so somebody in the same network could still send records in the name of a router. Use a network for management, or a firewall rule, if that matters to you.
- From the records come scans, calls on a timer, large uploads, unusual ports and one computer that reaches very many others.
- When a connection began is read from the records, so a router that sends them late or in groups does not hide calls on a timer. IPFIX routers that count from their own start must also send when that was (`systemInitTimeMilliseconds`, an option record), as `softflowd` does. Otherwise the time of arrival counts.
- The two directions of a connection are joined. 1-SEC waits up to 90 seconds for the second one. More records about a connection that stays open do not count as new connections.
- A scan is seen by its TCP flags: the router must send them. With sampling (one packet in many), scans and sizes are not judged, because most packets are missing. The router must announce the sampling, which most do.
- UDP scans are not seen in NetFlow.
- After a start, records of version 9 and IPFIX can only be read when the router has sent its template again, mostly within some minutes. Set a short template time on the router.

## VPC flow logs of AWS

1-SEC reads the text form of the logs from a file. Bring them to the computer with the tools of AWS, for example:

```bash
aws logs tail my-flow-log-group --follow >> /var/log/vpc-flow.log
```

```yaml
collectors:
  enabled: true
  sources:
    - type: vpc_flow
      log_path: /var/log/vpc-flow.log    # a pattern such as /data/flows/*.log works too
```

- Without a line with field names, the standard format of AWS counts. For your own format, put its field names in the first line of each file. Files from S3 have that line. Unpack them first, because packed files are not read.
- Add `tcp-flags` to the format if you can. Without it, 1-SEC judges by the ports who began a connection.
- Packets that a security group or network ACL rejected are treated like [firewall logs](#what-you-see).
- AWS writes the logs some minutes late, so alerts come late too.

For both sources, the API (`GET /api/v1/status`) counts what could not be used under `records_without_a_check`, for example `netflow waiting_for_template`, `netflow other_sender` or `vpc skipped_by_aws`.

## Visitors from countries that you do not expect

```yaml
modules:
  network_guardian:
    settings:
      blocked_countries: ["KP", "BY"]              # two-letter codes or names; "NO" needs its quotes
      # geo_mode: allow                            # or the other way round:
      # allowed_countries: ["DE", "AT", "CH"]      # everything else is reported
      ip_country_file: /etc/1sec/ip-country.csv
```

Logs of firewalls, networks and web servers hold addresses and no countries. So the check needs a file with `first address,last address,country code` in each line, as the free "IP to Country Lite" list of DB-IP has it. 1-SEC does not ship, load or update this file. If `sign_in_history` of `auth_fortress` already names one, it is used here too. Without a file only events that name a country themselves are compared, and `1sec config --validate` says so. The file is read when the engine starts.

- The MEDIUM alert `geo_fence` comes once an hour for each address. After 20 addresses of one country in an hour, the rest are only counted (`countries` in `GET /api/v1/modules`).
- It covers the sender in web logs, sign-ins and network records, and the other side when a computer inside talks to such a country. Packets that a firewall stopped and connections that nobody answered are left out.
- The name of the setting promises more than it does: the alert alone blocks nothing. With the `strict` preset, or your own rule with `block_ip` at MEDIUM for `network_guardian`, the address of a web visitor or a sign-in is blocked, but never an address that is only in a firewall or network log. Check your own travel and your remote staff first. To keep a whole country out, use your firewall or the service in front of your site.
- A VPN or a rented server hides the real country, and country lists have mistakes. Take this alert as a hint.
