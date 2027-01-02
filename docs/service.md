# Run 1-SEC as a service

With `1sec up` the protection ends when the window closes. As a service, the system starts 1-SEC with the computer and again after a crash.

```sh
1sec service install --dry-run     # show every file and command, change nothing
sudo 1sec service install          # shows the same list, then asks
1sec service status
```

On Windows, open the terminal with "Run as administrator" and leave out `sudo`. In a script, use `--yes` instead of the question.

| System | What starts it | Runs as |
| --- | --- | --- |
| Linux with systemd 240 or later | a systemd unit | its own account `onesec`, without special rights; with `--full` root with a list of rights |
| macOS | a launchd daemon | root |
| Windows | a Windows service | the system account, with five of its rights. `--full` also lets Windows [record each program start](#windows-every-program-start) |

Other init systems such as OpenRC and runit are not supported. There, let your init system start `1sec up --config FILE --quiet`.

## What install does

1. It copies the running program to a place that only administrators can change, and refuses if others can. On many Macs and some servers `/usr/local` is open to other accounts; the message names the command that closes it.
2. It writes settings, if there are none. They only warn: `enforcement.dry_run` is `true`. Nobody outside this computer can connect.
3. It registers the service, starts it and waits until it answers.

If a step fails, the steps before it are taken back. Your settings are never overwritten. If you changed the unit file, yours stays and the new one is written next to it with the ending `.new`. A service or program that something else put there is not touched.

| | Linux | macOS | Windows |
| --- | --- | --- | --- |
| Program | `/usr/local/bin/1sec` | `/Library/Application Support/1-SEC/bin/1sec` | `C:\Program Files\1-SEC\1sec.exe` |
| Settings | `/etc/1sec/config.yaml` | `config.yaml` in `/Library/Application Support/1-SEC` | `config.yaml` in `C:\ProgramData\1-SEC` |
| Data | `/var/lib/1sec` | `data` in the same folder | `data` in the same folder |
| Log | `journalctl -u 1sec` | `1sec.log` in the same folder | `1sec.log` in the same folder; problems also in the Event Viewer under Application, source 1-SEC |
| Service | `/etc/systemd/system/1sec.service` | `/Library/LaunchDaemons/dev.1-sec.engine.plist` | `1sec` |

The log file keeps at most 10 MB and one older file of the same size (`1sec up --log-file` does this without a service too). Every user of the computer can read the Windows event log, so alerts are not written there, and at most 20 problems per minute.

## Change settings, update, remove

- **Settings:** edit the file, check it with `sudo 1sec up --config FILE --dry-run`, then `sudo 1sec service stop` and `sudo 1sec service start`.
- **Commands:** `sudo 1sec alerts` and others work without an API key for an administrator of this computer.
- **Update:** run `service install` with the newer 1sec. It replaces the program and keeps the rest. If the [Linux installer](../README.md) put the program in `/usr/local/bin`, its `1sec update` refuses while the service exists. Then run `sudo 1sec service uninstall`, `sudo 1sec update` and `sudo 1sec service install`.
- **Remove:** `sudo 1sec service uninstall`. Settings and data stay. With `--purge` they are deleted too, and so is the account, if install made it. Files that you changed are kept with the ending `.saved`.

`1sec service status` ends with exit code 3 when the service does not run. `--json` gives the same as JSON.

## What the service cannot see or do

- **Linux:** it reads sign-ins from the systemd journal and the list of programs. It has no root rights, so it misses programs that end within two seconds on Linux before 6.6, cannot see the program path of other users' processes, cannot look into home folders, and cannot block an address or stop a program. [`--full`](#a-linux-service-that-can-see-and-stop) changes that.
- **macOS:** it reads SSH sign-ins only after you add the source [`macos_signins`](connect-your-systems.md#ssh-sign-ins-on-a-mac). Folders such as Desktop and Documents stay closed unless you give the program Full Disk Access.
- **Windows:** the system account also reads the Security log. Programs that end within two seconds are missed, unless you use [`--full`](#windows-every-program-start).
- A stopped service protects nothing and sends no message. An administrator can always stop it.

## A Linux service that can see and stop

```sh
sudo 1sec service install --full          # shows what changes, then asks
sudo 1sec service install --full=false    # back to the small rights
```

`--full` works for a new service and for one that runs already. Your settings stay. An update without the option keeps what you chose, and `1sec service status` says which kind you have.

| | Normal | With `--full` |
| --- | --- | --- |
| Runs as | `onesec`, no rights | root, with 11 rights instead of all |
| Sign-ins from the journal | yes | yes |
| Programs | name and command, on Linux before 6.6 only those that run for 2 seconds | each start, also with its path |
| [Kernel checks](optional-checks.md#what-running-programs-ask-the-kernel), readers of password files, hidden programs | no | yes |
| [Documents](optional-checks.md#watch-documents-for-encryption) and decoys in `/home` | no | yes, if you name the folders |
| Block an address, stop a program, move a listed file away | no | only if [your settings](#allow-it-to-block) allow it |
| Close an account | no | no |

- It writes one file, `/etc/systemd/system/1sec.service.d/30-full.conf`. `service uninstall` deletes it. A file with that name that you wrote or changed is never touched.
- `/usr`, `/boot` and `/etc` stay closed for writing, so 1-SEC cannot move a file out of them or close an account.
- **The price:** the service can read every file and program of this computer. A fault in 1-SEC would weigh more than with the normal service.
- The rights alone change nothing. The first settings still only warn.
- With the deb or rpm package, `service install --full` changes only the rights. Everything else stays with the package.

## Windows: every program start

`1sec service install --full` changes two settings of Windows: it records each program start, and the command line with it. 1-SEC then also sees programs that end at once. Both are shown before, and `--full=false` or `service uninstall` puts back what was there. [What this means for your Security log](optional-checks.md#short-programs-on-windows).

## Allow it to block

Watch for some days what it would do: `sudo 1sec enforce history`. Put your own addresses in `enforcement.global_allow_list`, then set `enforcement.dry_run: false` and restart the service. On macOS and Windows that is all.

On Linux, blocking an address needs root. A service with [`--full`](#a-linux-service-that-can-see-and-stop) has what it needs. To block addresses and give nothing more, use root with three rights instead. Write this to `/etc/systemd/system/1sec.service.d/30-blocking.conf`:

```ini
[Service]
User=root
Group=root
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_DAC_OVERRIDE
ReadWritePaths=/run
```

Then run `sudo systemctl daemon-reload` and restart the service. `CAP_DAC_OVERRIDE` lets it read and write files of every account, so a fault in 1-SEC would weigh more than before. The service still cannot stop a process or close an account. To go back, delete the file and run both commands again.

Blocks end only while 1-SEC runs. Before you remove the service, undo them with `sudo 1sec enforce undo`.

## The deb and rpm packages

From version 0.7.2 on, each [release](https://github.com/simpleending/1-SEC/releases) has a deb and an rpm for amd64 and arm64, with the same unit file and settings and the same program as the archive. There is no package server for apt or dnf, so download each new version yourself. Both files are in `checksums.txt`, which is signed. Check that first, with [Cosign](https://docs.sigstore.dev/cosign/system_config/installation/) and the version you downloaded in place of `v0.7.2`:

```sh
cosign verify-blob --bundle checksums.txt.sigstore.json \
  --certificate-identity "https://github.com/simpleending/1-SEC/.github/workflows/release.yml@refs/tags/v0.7.2" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com checksums.txt
sha256sum --check --ignore-missing checksums.txt
```

The packages themselves carry no signature, so dnf may ask for `--nogpgcheck`. Do that only after the check above. Installing one starts nothing:

```sh
sudo apt install ./1sec_VERSION_amd64.deb     # or: sudo dnf install ./1sec-VERSION.x86_64.rpm
sudo 1sec service start                       # now and with every start of the computer
```

- The program is `/usr/bin/1sec`. Update and remove it with apt or dnf, not with `1sec update` or `1sec service uninstall`.
- An update keeps your `/etc/1sec/config.yaml` and restarts the service if it runs.
- Removing the package stops the service and keeps your data. `sudo apt purge 1sec` also deletes `/etc/1sec`, `/var/lib/1sec` and the account. rpm has no such command; delete them by hand, and `/etc/systemd/system/1sec.service.d` if you used `--full`.
