# Scan a project, its history or a container image

These commands read files on this computer. They need no server and no account. The first three run nothing that they find and call no package manager.

| Command | What it reads |
| --- | --- |
| `1sec scan project <folder>` | Lock files, SBOMs and GitHub build files |
| `1sec scan secrets <folder>` | Passwords and keys in files and in the Git history |
| `1sec scan image <file>` | The packages of a container image saved with `docker save` |
| `1sec scan install npm install ...` | What npm or pip would install, before it is installed |

## Known weaknesses and hostile packages

```bash
1sec scan project . --update        # fetch what this project needs, then scan
1sec scan project .                 # use the data that is already there
```

Without `--update` nothing is fetched. With it, whole advisory files come from [OSV](https://osv.dev) and the [CISA list of weaknesses that are attacked now](https://www.cisa.gov/known-exploited-vulnerabilities-catalog). Whole files mean that no package name leaves this computer. The files of npm and Debian have 100 to 250 MB, Ubuntu about 1 GB, those of Red Hat, SUSE and openSUSE 25 to 55 MB, the others far less. The output says how old the data is. Data older than 7 days counts as not checked; `--max-data-days` changes that.

These files are read:

| Language | Files |
| --- | --- |
| JavaScript | `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml`, `bun.lock` |
| Python | `poetry.lock`, `uv.lock`, `pdm.lock`, `pylock.toml`, `Pipfile.lock`, `requirements*.txt` with fixed versions |
| Go | `go.mod` |
| Ruby | `Gemfile.lock`, `gems.locked` |
| Java | `gradle.lockfile`, and the packages that a `pom.xml` names itself |
| .NET, PHP, Rust | `packages.lock.json`, `composer.lock`, `Cargo.lock` |
| Any | CycloneDX and SPDX files in JSON |

A project file without a lock file, a file that cannot be read and a version that cannot be compared are listed as **not checked**. They never count as safe.

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Nothing at the chosen level, and everything was checked |
| 1 | The command did not run |
| 2 | Something was found at the level of `--fail-on` or above |
| 3 | Nothing was found, but a part was not checked. `--allow-unchecked` turns this into 0 |

`--fail-on` is `critical`, `high` (the default), `medium`, `low` or `never`. A package that OSV lists as hostile fails at every level except `never`. `--ignore-dev` keeps packages that are only for development from failing the scan. They are still shown. It has no effect on `yarn.lock`, `uv.lock` and the lock files of Poetry 2, because 1-SEC cannot tell there which packages are only for development.

### In a build

```yaml
- run: 1sec scan project . --update --format sarif --output scan.sarif
```

`--format` is `table`, `json` or `sarif`. SARIF is the form that GitHub code scanning reads.

### Without a connection

`1sec exposure update --ecosystem npm,PyPI` fetches data on its own. On a computer without a connection, copy the files and use `1sec exposure update --import npm=all.zip`. `1sec exposure update --show` lists what is there. `--data-dir` names another folder; the default is `1sec/advisories` in the cache folder of the user.

### Chance of an attack (EPSS)

`1sec exposure update --epss` also fetches the [EPSS scores](https://www.first.org/epss/) of FIRST. They are shown beside a finding with their source and change no exit code. They are off because the page of FIRST names no licence for the data. Read its terms before you use them in a product.

### Very new releases

```bash
1sec scan project . --min-age-days 7
```

Most hostile releases are found and taken down within days. With `--min-age-days`, 1-SEC asks npm, PyPI and RubyGems when each release in your lock files came out, and lists those younger than that. They give exit code 2, except with `--fail-on never`, and also when they are only for development, because installing them is enough to run them.

- It is off by default. The registries learn the names and versions of your packages, as they do when you install them. **A private package whose lock file names no registry of its own is asked for too**: files of pnpm, for example, do not name one. A package with another registry in the lock file is not asked for.
- A release that the public registry does not have is listed as not checked. It is private, or it was taken down.
- On PyPI the newest file of the release counts, because a file can be added to an old release.
- Go, Java, .NET, PHP and Rust packages are not looked up, and the output says so. Packages of a Linux distribution are left out.
- An urgent repair is new too. Then install it, and do not wait.

### Where your source uses a package

```bash
1sec scan project . --usage
```

With `--usage`, 1-SEC reads your own Go, JavaScript, TypeScript, Python and Rust files and says for each finding where they import the package. This helps to choose what to repair first.

| Your source | Meaning |
|---|---|
| calls `html.Parse` in `main.go:12` | The advisory names this function. Only the Go list of OSV names functions |
| imported in `main.go:5` | The package, or the weak part of it, is imported. With Go this also stands for methods, which cannot be told apart without building |
| only other parts are imported | Go: you import the module, but none of the parts that the advisory names |
| no import seen in your source | Mostly a package that another package needs |
| not known | Another language, or no source beside this lock file |

- **It is a hint and not an all-clear.** The package can still be used by another package, by a build step, or in a way that is not written as an import. So findings are never left out, and the exit code stays the same.
- Nothing is built or run, and nothing leaves this computer. Folders such as `node_modules`, `vendor` and `.venv` are not read.
- Python packages are often imported under another name. 1-SEC knows the usual ones, such as `yaml` for PyYAML. Otherwise it looks for the name of the package.
- The functions of Go come with the advisory data. Fetch data that is older than this version once more with `--update`.

For Go, [govulncheck](https://go.dev/blog/govulncheck) of the Go project can follow calls through other packages. 1-SEC reads its output:

```bash
govulncheck -format json ./... > calls.json
1sec scan project . --govulncheck calls.json
```

| Your source | Meaning |
|---|---|
| your code reaches `html.Parse`, from `main.go:12` | There is a way from your code to the weak function, maybe through other packages |
| govulncheck sees no way from your code to it | The package is there, but no call was found. Calls that are made in an unusual way can be missed |

A finding stays in the list either way. An answer for another version of a package is not used, and the output says for how many findings govulncheck says nothing. `--govulncheck` and `--usage` can be used together.

### Names that look like a well-known package

`1sec scan project` also compares the packages that you name yourself with the names of well-known ones, such as `lodahs` with `lodash`. It reads them from `package.json`, `pyproject.toml` and `requirements*.txt`. The list has some hundred names of npm and PyPI. A similar name is only a hint and changes the exit code only with `--fail-on low`. Most such packages are harmless.

## Check packages before they are installed

Many hostile packages do their harm while they are being installed. `1sec scan install` looks first:

```bash
1sec scan install --update npm install express
1sec scan install --min-age-days 3 npm ci
1sec scan install --update pip install -r requirements.txt
```

1. npm or pip says what it would install. npm works in a copy of your package files and starts no scripts. pip uses `--dry-run`.
2. 1-SEC compares that list with the public lists, as `scan project` does.
3. When a package is known as hostile, nothing is installed, and the exit code is 2. The same holds for releases younger than `--min-age-days` and for weaknesses at the level of `--fail-on`, which is `never` here if you do not set it.
4. When something was not checked, such as a package from Git or when no list is on this computer, nothing is installed, and the exit code is 3. `--allow-unchecked` installs anyway.
5. Otherwise your command runs, with the versions that were checked. Its exit code is passed on.

Write the options of 1-SEC before `npm` or `pip`. `--check-only` stops after the check. `--update` fetches the public lists first; that of npm has 100 to 250 MB, so once a day is enough.

Limits:

- It knows hostile packages that somebody has already reported. `--min-age-days` helps against new ones, and then npm or PyPI is asked for the age.
- Only `npm install`, `npm add`, `npm ci` and `pip install` (also as `python -m pip install`, pip 22.2 or newer) are understood. For others, such as Yarn, pnpm, Poetry and uv, write the lock file without installing and use `1sec scan project`.
- pip has to run code of packages that only come as source, before it knows what they need. So they are refused. `--allow-source` allows them, and then that code runs before the check. Your own folder (`pip install .`) is built for the check. What pip fetches to build it is not checked.
- The files behind `-r` and `-c`, and the files that they name, are read before pip starts. A line that can make pip run code is refused too: an address, a path or an archive, `-e`, `--no-binary`, and `--extra-index-url` or `--find-links` with a place other than PyPI. Write such a place behind `pip install` yourself when you trust it. A file that cannot be read, or that is a web address, is refused as well. `--allow-source` allows all of this. The settings files of pip (`pip.conf`) are yours and are not read.
- npm can run code of a package that comes straight from Git while it looks at it.
- With a `node_modules` folder but without a lock file, npm can keep other versions than the check saw. Keep a lock file.
- It is no barrier: whoever calls npm or pip without it is not stopped.

## GitHub build files

`1sec scan project` also reads `.github/workflows` and `action.yml` files. It reports:

- commands that are partly written by strangers, such as the title of an issue
- code of strangers that runs with the secrets of the project (`pull_request_target`)
- an action, a shared workflow or a `docker://` image that is named by a tag or a branch, so its owner can change it later
- all secrets handed to the workflow of somebody else
- pull requests that run on a runner of your own
- write access to everything, and files that set no access at all

Most of these are low or medium. They name a weak place and are no sign of an attack.

Actions of GitHub itself may be named by tag. Add your own with `--trusted-action-owners your-company`, or for the engine:

```yaml
modules:
  supply_chain:
    settings:
      trusted_action_owners: ["your-company"]
```

Only GitHub files are read this way. Reusable workflows in other repositories are not opened.

## List of packages and licences

```bash
1sec scan project . --sbom cyclonedx --sbom-file bom.json
1sec scan project . --licenses
1sec scan project . --allow-licenses MIT,Apache-2.0,BSD-3-Clause
```

`--sbom` writes CycloneDX 1.6 or SPDX 2.3 in JSON. It lists what was read. Parts that were not read are missing from it and are named in the output.

`--allow-licenses` takes SPDX names and can be repeated. A package under another licence gives exit code 2. `MIT OR GPL-3.0-only` passes when one side is allowed, `AND` needs both. `--licenses` only shows a list and changes no exit code. This is no legal advice.

Most lock files name no licence. Then 1-SEC reads the copies that package managers keep on this computer, and sends nothing:

| Packages | Where it looks |
| --- | --- |
| npm | `node_modules` of the project |
| Python | `.venv` and `venv` of the project, and the active virtual environment |
| Go | `vendor` of the project, and the module folder of Go. Run `go mod download` first |
| Rust | The package folder of Cargo. Run `cargo fetch` first |
| .NET | The package folder of NuGet |
| Java | The folders of Maven and Gradle, with the parents of each package |

With `--ask-registries`, npm, PyPI, RubyGems, crates.io, NuGet and Maven Central are asked for the licences that are still open. This is off by default, because the registries learn the names and versions of your packages. Go has no registry that names licences.

- Go has only the text of the licence. 1-SEC knows the texts of the usual licences word for word. When something else stands in the file, such as an exception, a choice or a second text that it does not know, the licence stays **not known**. The JSON output says `license_from` for each package.
- A name that fits several licences, such as "BSD" or "Apache Software License", counts as not known. With `--allow-licenses` such a package is **not checked**.
- Several licence texts in one package count as all of them together. The text of the GPL does not say whether later versions are allowed too, so it counts as `-only`.
- Only the licence of the package itself is read, not of code that somebody copied into it.

## Passwords and keys

```bash
1sec scan secrets .                  # the files as they are
1sec scan secrets . --history        # and every version in the Git history
1sec scan secrets . --install-hook   # check each new commit
```

A secret is never shown, stored, sent or tried out. The output names the kind, the file and the line. Change a secret that was found, also when it is only in the history: taking it out of the file does not make it safe again.

Keys of about 30 services are known by their form. Passwords in addresses and in settings are found by their place, such as `password = "..."`. Sample values and names of variables are left out. In tests and documents such a password counts as low. Files that Git does not hold are listed, but do not fail the scan.

`--staged` reads only what the next commit adds. `--install-hook` writes a hook that runs this. An existing hook is kept, and the command says so.

To leave out findings that were looked at:

```bash
1sec scan secrets . --write-known-findings known.txt --reason "sample keys of the tests"
1sec scan secrets . --known-findings known.txt
```

The file holds fingerprints and no secrets. The fingerprint of a password comes from its place, because a short password could be guessed from a hash. So a new password at the same place stays left out.

Limits:

- The Git history is read from the repository itself, without running Git. Commits that no branch and no tag reaches are not read. When a part of the history is not on this computer, the output says how much.
- Packed files such as ZIP and PDF are not opened. Files above 10 MB are listed as not read.
- A plain `token = ...` and JSON Web Tokens are not reported, because most of them are no lasting secret.

## Container images

```bash
docker save -o image.tar nginx:1.27
1sec scan image image.tar --update
```

It reads the packages of Debian, Ubuntu, Alpine, Red Hat, Rocky Linux, AlmaLinux, SUSE and openSUSE, and installed packages of npm, Python, Ruby, PHP, Java and Go programs. An OCI archive works as well. Options are the same as for `scan project`, without `--exclude`, `--usage`, `--govulncheck` and `--trusted-action-owners`.

Limits:

- Other systems, such as Fedora, CentOS Stream, Amazon Linux and Wolfi, are named as not known. Their images give exit code 3 and still show packages of languages.
- The package lists of RPM are read in all three forms: SQLite, ndb and Berkeley DB. No `rpm` program is needed. A damaged record, and a log file with newer changes, are named as not checked.
- Modules of Red Hat 8 and 9, such as `nodejs:18`, are listed as not decided. The public data does not say which stream a repaired version belongs to.
- A Red Hat system on extended support (EUS) is compared with the repairs of the ordinary release. It can show a weakness that the extended support already repaired under another number.
- The public data of Rocky Linux, AlmaLinux and SUSE often names no severity. Such a weakness counts as high.
- A Java archive is known by the notes that Maven leaves in it. Others are listed as not checked. Programs in Rust and C are not recognised.
- An image file that is packed as a whole is not read. Unpack it first.
- One image in each file. At most 64 GB unpacked, another 16 GB from inside Java archives, and programs or Java archives up to 256 MB. The output names what was not checked.
- A Python or Ruby package that came with a system package is judged by the advisories of the system, because the system repairs it without a new number. The output counts these.

## What this does not do

It compares names and versions with public lists. `--usage` shows imports, not whether your program really reaches the weak code. It does not find new weaknesses, and a clean result is no proof of safety. For Go, `go.mod` names the lowest Go version, not the one you build with.
