# Read firewall and network logs

1-SEC finds scans, tunnels, timed calls to a server, and moves from computer to computer in the records of your network. This page shows how to give it those records.

Everything here is off until you add it. All of these records are observations: they raise alerts, but they never make 1-SEC block an address. Anyone can send a packet, or a syslog line, that names somebody else as its sender.

| What you have | What to use |
|---|---|
| A Linux server with UFW, iptables or nftables | `type: firewall` |
| pfSense or OPNsense | Its remote log by syslog, or `type: pfsense` for a file |

## Firewall logs

### Linux: UFW, iptables, nftables

The kernel writes a line for each packet that a `LOG` rule matches. UFW adds such rules itself (`ufw logging on`).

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
iptables -A INPUT -m limit --limit 10/second -j LOG --log-prefix "DROP: "
iptables -A INPUT -j DROP
```

Words such as `BLOCK`, `DROP`, `DENY` and `REJECT` mean stopped; `ACCEPT`, `ALLOW` and `PASS` mean let through. Without such a word the verdict is unknown, and the alert says so.

### pfSense and OPNsense

Send the log by syslog, and turn on the syslog input of 1-SEC (`syslog.enabled: true`):

- pfSense: *Status > System Logs > Settings > Remote Logging Options*, with *Firewall Events*.
- OPNsense: *System > Settings > Logging > Remote*, with the application *filterlog*.

Both forms, with and without the name of the firewall, are read. To follow a local copy of the file, use `type: pfsense` with `log_path`.

### What you see

- **A scan from the internet that was stopped** gives one MEDIUM alert for each address and hour (LOW when it was slow). After 20 addresses in an hour, one more alert says so, and the rest are kept as events.
- **A scanner that then reached an open service** gives a HIGH alert with the port. Ports 80 and 443 do not count. The firewall must also log the connections that it lets through.
- **A scan from a computer inside** gives a HIGH alert, also when the firewall stopped it.
- A stopped packet from an address on your threat list gives a LOW alert.

Late answers of servers, announcements of devices, pings and single knocks are not counted as scans. A scan that looks like late answers, for example with the `ACK` flag set, is not seen. `1sec status` shows under `firewall_logs` how many packets were read.
