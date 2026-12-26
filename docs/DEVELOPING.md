# Developing Spoke-Vigil

## The parts

| Folder | What it holds |
|---|---|
| `src/Spoke.Vigil.Cli` | `vigil.exe`: the commands and the exit codes |
| `src/Spoke.Vigil.Core/Checks` | One file or more for each check |
| `src/Spoke.Vigil.Core/Data` | The lists that the checks use |
| `src/Spoke.Vigil.Core/Targets` | Reads a running PC (`LiveTarget`) or a switched-off Windows (`OfflineTarget`) |
| `tests` | The tests, and `Start-Packed.ps1`, which checks the packed program |

Vigil never writes to the PC that it checks. For a switched-off Windows, it copies each registry hive and its change logs
to a temporary folder, and reads the copy.

## The commands

```
vigil startup --live --json startup.json        # every startup entry on this PC, "Looks fine" too, and the boot time
vigil check --target D:\ --json result.json     # a switched-off Windows on drive D:
vigil check --live --json -                     # this PC, JSON on the screen
vigil check --target D:\ --known way.rustdesk   # marks a program that the caller set up itself as Known
```

| Exit code | Meaning |
|---|---|
| `0` | Nothing to look at |
| `1` | Some "Look at this" |
| `2` | Some "Suspicious" |
| `10` | Vigil could not run. The reason is on standard error |

## The JSON

The report holds `mode`, `target`, `at`, `exitCode`, `notes` and `findings`. `notes` lists what Vigil could not read.

| Field of a finding | What it holds |
|---|---|
| `id` | The check or list entry, for example `spy.refog` |
| `area` | The group, for example `Startup` |
| `mark` | `Known`, `LooksFine`, `LookAtThis` or `Suspicious` |
| `title` | What was found |
| `reason` | Why, and what to do, as one text |
| `reasons` | The parts of `reason`, one text each, so that a caller can translate them (from 0.1.0.2) |
| `where` | The path, service or registry key |
| `source` | The public page behind a list entry |
| `off` | For some startup entries on a running PC: where the entry is, so that a caller can turn it off |

## How Roda uses it

Roda loads no code from Vigil. It starts `vigil.exe` and reads the JSON from the screen, so a new Vigil needs no new Roda.

| What | Rule |
|---|---|
| `vigil check --live` | Roda's check of this PC |
| `vigil startup --live --no-boot [--new]` | The startup list. Roda uses `--new` when it asks about an entry because it is new |
| The JSON | **Add fields, but never rename or remove them.** |
| `id` and `off` | Keep their form. Roda remembers the entries that the user keeps by `id`, and turns entries off by `off` |
| `part.json` | The channel that these rules make up, and the oldest Roda that follows them. A change that breaks the rules needs a new channel number |

Roda's setup has a starting copy, built from the git submodule `Spokes/Spoke-Vigil`. Roda's Spokes page puts a newer release
in a folder of its own, and Roda runs the newer of the two. For what it reads as administrator, Roda uses the starting
copy. Thus nothing outside Roda's own folder runs with those rights.

## The words Vigil shows

Roda and Ianitor show the titles and reasons to the user, so write them for the user.

- Say what is true, and what the user can do. Do not frighten: many of these things are normal.
- When you change a text, also change its translation in Roda's `texts.json`.
- **Do not change the names of the startup groups** (`RunCategory` and the others in `StartupCheck*.cs`). They are part of each `id`.
  If a name changes, Roda forgets the entries that the user keeps.
- Do not change the endings " starts by itself" and " is switched off". Roda cuts them off to get the name of the entry.

## How the checks work

- **Virus protection** reads Windows Security Center and, for Microsoft Defender, its own status. Microsoft does not document
  the bits of `productState`; their meaning comes from the community. Vigil marks a virus list that is more than 7 days old.
- **Internet connections** reads the open TCP connections. It checks signatures with WinVerifyTrust, and does not look up
  revoked certificates on the internet. `--names` adds a name for each address, and asks the internet for it.
- **Startup** was ported from Ianitor's Startup doctor. On a running PC, some scheduled tasks can only be read as
  administrator. Vigil does not yet tell a broken signature from a missing one.
- **Boot time** reads the events that Windows measures (Diagnostics-Performance, 100-110), which needs administrator rights.
  Without them, it gives a rough time from the System log. It never uses the mark "Suspicious".

## The lists

Never make up an entry. Each entry in `monitoring-list.json` and `remote-access-list.json` names the public page that it comes from.
If the page is old or from a third party, `sourceNote` says so. What has no source is in `docs/*-notfound.txt`.

| List | Where it comes from |
|---|---|
| `windows-roots.json` | `certutil -generateSSTFromWU`. You can make it again at any time |
| `windows-required-roots.json` | The roots that Microsoft says Windows needs, kept by hand |

## Build and test

```powershell
dotnet test SpokeVigil.slnx
.\Publish-Vigil.ps1            # vigil.exe, one file that needs no .NET
```

The tests make a switched-off Windows in a temporary folder, with real registry files. Many tests need Windows to run.
On Linux or macOS, add `-p:EnableWindowsTargeting=true` to compile.

`git config core.hooksPath .githooks` turns on a build before each commit, and the tests before each push.

### Make a release

GitHub makes the releases (`.github/workflows/release.yml`).

1. In a pull request, change the version in `Directory.Build.props`.
2. In the same pull request, write the release notes in `docs/release-notes/<version>.md`.
3. Merge the pull request when its check passes.

After the merge, GitHub runs the tests again on Windows, checks the packed program (`tests/Start-Packed.ps1`), and
publishes the release. If a step fails, it publishes nothing. A version that already has a tag is not published again.

`pack.ps1` makes the release files: the zip, a small zip whose name ends in `-net10`, `part.json` and `SHA256SUMS`. The small
one has no .NET in it: it runs on the .NET that Roda's Spokes share.
