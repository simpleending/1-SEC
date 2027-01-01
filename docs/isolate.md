# Cut a computer off the network

During an attack, `1sec isolate` closes the network of this computer for a limited time. Only the addresses that you named can still reach it. So an attacker loses the connection, and you keep yours.

A person runs it. No alert, policy, AI assistant or API request can start it.

## Prepare it before you need it

It is off until the settings allow it:

```yaml
enforcement:
  dry_run: false
  isolate:
    allowed: true
    management: ["192.0.2.10", "198.51.100.0/28"]
```

`management` takes up to 64 addresses and ranges, not names. The widest range is a `/16` for IPv4 and a `/48` for IPv6. Use an address that does not change, for example the one of your VPN or jump host. With `enforcement.dry_run: true`, the command shows the plan and changes nothing.

Try it once in a quiet hour, with a second way into the computer, such as the web console of your provider.

## Use it

```sh
sudo 1sec isolate --for 2h          # shows the plan, changes nothing
sudo 1sec isolate --for 2h --yes    # does it
sudo 1sec isolate status
sudo 1sec isolate end
```

On Windows, open the terminal as administrator and leave out `sudo`. `--for` takes 5 minutes to 24 hours. The default is one hour.

In a terminal, a trial of two minutes comes first. 1-SEC asks whether you can still read the text. Without your `yes`, the isolation ends again. A script gets no trial.

If you sit at the computer, `--at-machine` needs no management address. 1-SEC refuses it when it sees that you work over SSH or Remote Desktop.

1-SEC also refuses if your SSH address is not in `management`. It cannot see your address in Remote Desktop, in an old `tmux` session, or after `sudo` on a Mac. In Remote Desktop, add `--from` and your address. In the other cases, check the plan yourself.

## What stays open

- The management addresses, in both directions.
- The computer with itself, so the dashboard and the commands of 1-SEC work on it.
- DHCP, and what IPv6 needs to find its neighbors and the router.
- From this computer, the log servers, webhooks and other receivers in your 1-SEC settings, if you wrote them as a number such as `192.0.2.20:6514`.

Everything else is closed, also DNS. Malware can talk through DNS, so a receiver with a name gets no alerts until the isolation ends. The plan lists these names. Alerts wait in the queue of the engine, which holds a limited number and tries for a limited time. To keep them over a restart of the engine, set `alerts.delivery_dir`.

Your own firewall rules stay as they are. The rules of 1-SEC only refuse traffic, and your own rules still apply to the management addresses.

## How it ends

| System | Rules | What ends it, also if 1-SEC crashes |
| --- | --- | --- |
| Linux with `nft` | one table, `onesec_isolate` | The kernel, by a time limit in the table |
| Linux without `nft` | three chains, `1SEC-ISOLATE-...` | The kernel, by a date in the rule. If the clock is set back, it takes longer |
| macOS | one anchor, `com.apple/1sec_isolate` | A job of launchd. A sleeping Mac ends it after waking up |
| Windows | rules with the name `1SEC-ISOLATE` | A task in the Task Scheduler |

A restart of the computer ends it on every system. A running engine with administrator rights also looks each minute and removes what is left.

If the Task Scheduler of Windows is switched off, nothing ends it but `1sec isolate end`, the running 1-SEC service, or this command:

```bat
netsh advfirewall firewall delete rule name=1SEC-ISOLATE
```

By hand on Linux: `sudo nft delete table inet onesec_isolate`. On a Mac: `sudo pfctl -a com.apple/1sec_isolate -F rules`.

## Limits

- Somebody with administrator rights on the computer can end the isolation or go around it. It helps against an attacker outside and against programs without these rights.
- It does not stop a program that encrypts files on this computer.
- An attacker who controls a management address keeps the connection.
- On Linux and macOS, containers and other computers that use this one as a router lose the network too. On Windows, virtual machines, WSL and containers can have their own network that stays open. In a trial with Docker on Windows Server, containers were closed too, and one of them reached this computer only after the computer's own address on the container network was in `management` as well.
- On Windows, local broadcast and multicast messages still go out. No answer can come back.
- On a Mac, open connections are cut and made again. With your own `pf` rules, an SSH connection can hang, and you must connect again within the trial.
- On Windows, 1-SEC refuses if Windows Firewall is off or ignores local rules. On a Mac, it refuses if `/etc/pf.conf` has no line `anchor "com.apple/*"`.
- Firewalls of other makers are not checked.

To get encrypted files back, see [Get files back after ransomware](restore.md).
