# Spoke-Vigil

The PC's watchman. It finds what is wrong with a PC and says so in plain words, with three marks:
**Looks fine**, **Look at this**, **Suspicious** (and **Known** for things the caller set up itself).

Vigil is a program of its own for [Roda](https://github.com/Erlbon/Roda) (live, on the running PC) and for Ianitor
(offline, on a switched-off Windows). It only reads; it never changes the PC it checks.

## What is in the first build

| Check | What it does | List |
|---|---|---|
| Known monitoring programs (2500A) | keyloggers, "employee" and "parental" monitors, stalkerware | `src/Spoke.Vigil.Core/Data/monitoring-list.json`, every entry with its public source |
| Ways into this PC (2501B) | remote-control programs, Remote Desktop, an SSH server, Tailscale, shared folders | `remote-access-list.json`, every entry with its public source |
| Added root certificates (2502A) | trusted roots that are not in Microsoft's own list, for the PC and each user | `windows-roots.json` (545 thumbprints, from `certutil -generateSSTFromWU`; regenerate freely) and `windows-required-roots.json` (the 12 roots Microsoft says Windows requires, kept by hand) |

Live only (skipped on an offline target):

| Check | What it does |
|---|---|
| Virus protection (2504A) | which antivirus Windows reports, real-time on or off, age of the definitions (Defender's own date; for other products only their "out of date" flag). "Look at this" if off or more than 7 days old. Read from Security Center; the `productState` bit layout is community-documented, not Microsoft's |
| Internet connections (2505A) | programs with open TCP connections: program file, where to, signed or not (WinVerifyTrust, embedded signature or Windows catalog, no online revocation lookup). Unsigned = "Look at this". `--names` adds a reverse-DNS name (asks the internet). Country is "not found": Vigil has no address-to-country list |

| Startup (2514A) | what starts by itself, ported from Ianitor's PowerShell Startup doctor, with plain-words reasons and the three marks. Reads Run keys, startup folders (shortcuts read), Winlogon, IFEO, AppInit DLLs, services and drivers that start by themselves, scheduled tasks (live, tasks need administrator rights), and the browsers: Chrome and Edge extensions, search engine and start pages, Firefox add-ons, start page and proxy, browser policies, the Windows proxy and the hosts file. Also Active Setup, Office add-ins, LSA packages, print monitors, network providers, BootExecute, Explorer icon overlays and ShellExecute hooks, codecs, Winsock providers and (live only) WMI event subscriptions; where a place normally holds only Windows' own files, those are left out, unless a Windows program there is handed something else to run. On a switched-off Windows, where most of Windows' signatures cannot be checked, files that only say they are Windows' own are listed as "Looks fine". The report lists only what to look at; `vigil startup` lists every entry. An entry switched off in Task Manager does not start by itself and is left out, like a disabled task or service; only a suspicious one stays, named as switched off. Read only: "Turn off" stays in Ianitor. |
| Boot time (4004A) | how long Windows took to start, the typical figure over the last 10 starts Windows measured, and the programs, drivers and services it named as slowing them. "Look at this" only when Windows marked the newest start as slower, or named the same thing more than once; never "Suspicious". Windows' own measurements (Diagnostics-Performance events 100-110) need administrator rights; without them a rough time to sign-in from the System log. Offline, read from the target's log files |

Not yet: the live watcher (2503C, Roda's side), the last of the Startup doctor port (a broken signature is not told from "not signed"), viruses (ClamAV is called as its own program, never built in),
overheating (Spoke-Sincere reads the sensors, Vigil judges).

## Calling it

```
vigil startup --live --json startup.json        # every startup entry on this PC, "Looks fine" too, and the start-up times
vigil check --target D:\ --json result.json     # a switched-off Windows on drive D:
vigil check --live --json -                     # this PC, JSON on the screen
vigil check --target D:\ --known way.rustdesk   # a program the caller set up itself is marked Known
```

Exit codes: `0` nothing to look at, `1` some "Look at this", `2` some "Suspicious", `10` could not run.
The JSON holds `mode`, `target`, `at`, `exitCode`, `notes` (what could not be read) and `findings`
(`id`, `area`, `mark`, `title`, `reason`, `where`, `source`, and on a live PC for some Startup entries `off`: where the entry lives, so a caller can turn it off; Vigil itself never writes).

## How Roda uses it

As a separate program. Roda loads none of this code: it starts `vigil.exe` and reads the JSON from the screen. A release
of Vigil can therefore be put in place without a new Roda. Between the two:

| What | Rule |
|---|---|
| `vigil check --live` | "Check this PC" |
| `vigil startup --live --no-boot [--new]` | The Startup list; `--new` for Roda's watcher, which asks about an entry because it is new |
| Exit codes `0`, `1`, `2` | The JSON is on the screen. Anything else: the reason is on standard error |
| The JSON | Fields are added, never renamed or removed. `mark` stays one of the four, and an entry's `id` and `off` keep their form: Roda remembers kept entries by `id` and turns entries off by `off` |
| `part.json` | The channel these rules make up, and the oldest Roda that follows them. A change that breaks them needs a new channel number |

Roda's setup carries a starting copy, built from the git submodule `Spokes/Spoke-Vigil`. Roda's Spokes page puts a newer
release in a folder of its own, and Roda runs whichever of the two is newer. What Roda reads as administrator it reads
with the starting copy, so nothing outside Roda's own folder is run with those rights.

Offline, Vigil copies each registry hive (and its change logs) to a scratch folder and reads the copy.
The target is never written to.

## Build and test

```
dotnet test SpokeVigil.slnx
.\pack.ps1                     # release\: the zip, part.json and SHA256SUMS for a GitHub release
.\Publish-Vigil.ps1            # vigil.exe: self-contained .NET 10, one file, runs where no .NET is installed
```

The tests build a fake offline Windows in a temp folder, with real registry hive files, and check every finding.
`git config core.hooksPath .githooks` turns on the commit and push checks (build, then tests).

## Data rules

No entry is made up. Every list entry carries the public page it comes from. What could not be sourced is
in `docs/*-notfound.txt`. Some sources are old removal guides or third-party pages; the entry says so in `sourceNote`.

## Licence

Apache-2.0 (see `LICENSE`). Third-party parts: `THIRD-PARTY-NOTICES.md`.
