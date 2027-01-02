# Get files back after ransomware

`1sec restore` finds copies of a folder that exist already, shows what differs, and copies the files out into a new folder. 1-SEC makes no backups itself. Without a copy from before the attack, it cannot help.

## First stop the attack

Files that you put back while the attacker is still there are lost again. Stop the program, close the way in, and change passwords. To keep the computer off the network meanwhile, see [Cut a computer off the network](isolate.md). Do not delete the encrypted files yet: an expert or a later key could need them.

## Use it

```sh
sudo 1sec restore list /srv/files --before "2027-01-02 14:30"
sudo 1sec restore preview /srv/files --copy zfs:daily-3
sudo 1sec restore copy /srv/files --copy zfs:daily-3 --to /mnt/clean/files
```

- **`list`** shows each copy and its time, and marks the last one before the time. With `--alert ID` the time comes from an alert of the running engine.
- **`preview`** counts the files that are only in the copy, that have another size or time, and that are only in the folder now. Files with the same size and time count as the same; their content is not compared.
- **`copy`** writes into a folder that does not exist yet or is empty. It must lie outside the folder that you want back. Instead of `--copy`, you can also use `--before` or `--alert`.

All three only read the folder itself. `enforcement.dry_run` does not matter here, because only you start a copy. To try without writing, use `preview`.

## Where the copies come from

| Source | System | What it needs |
| --- | --- | --- |
| ZFS snapshots (`.zfs/snapshot`) | Linux | The program `zfs` for the times. Without it, the copies are listed without a time |
| snapper snapshots (`.snapshots`) on Btrfs | Linux | Usually root |
| Shadow copies | Windows | A terminal as administrator. Windows PowerShell gives the list |
| restic | all | `--with restic`, and your installed program |
| borg 1.x | Linux, macOS | `--with borg`, and your installed program |

`--with` also takes a full path. `--repo` names the repository, if `RESTIC_REPOSITORY` or `BORG_REPO` does not. The password comes from the settings of restic or borg, such as `RESTIC_PASSWORD_FILE` or `BORG_PASSCOMMAND`. 1-SEC does not ask for it, and the program gets no keyboard to ask you either. With `sudo`, these variables can be missing.

Local snapshots of Time Machine, LVM, and other Btrfs tools are not read. Use their own programs.

## Is the copy good?

**1-SEC cannot tell for sure whether a copy was made after the encryption began.** An attack can begin days before the first alert. So look at the newest copy before the alert, and at an older one.

As a help, 1-SEC looks at three small pieces of each file, the same check that `watch_documents` uses. It warns about files with random bytes where a document should be, and about endings that ransomware uses. It can be wrong both ways: a file that you encrypted yourself can get a warning, and a file that was encrypted only in some parts can get none. With restic and borg, this check runs during `copy`, not in `preview`. Open some files yourself.

## Limits

- Links are never followed or copied. With borg, and with restic if it writes them so, a second name of the same file is such a link. The report counts everything that was left out, with the reason and up to 20 names for each.
- restic and borg do not list a name that is not UTF-8 as it is. `preview` counts such a file as only in the copy and as only in the folder. `copy` writes it with its real name.
- Two files whose names differ only in capital letters cannot both be copied to most Windows and macOS disks. The second one is left out and counted.
- Owners, rights and extended attributes are not restored. The files belong to the account that runs the command, and only it can read them. On Windows this is so for a new folder. In a folder that was there before, its own rights say who can read them.
- 1-SEC checks the free space first and keeps 256 MB free. If the copy breaks off, the files that are done stay, and the report says "Not complete".
- A file system that is mounted below the folder has its own snapshots. Name its folder.
- restic stores the path as it was. If the path has changed or goes through a link, use the old one with the program itself.
- On Windows, ransomware often deletes the shadow copies first. Then the list is empty.
