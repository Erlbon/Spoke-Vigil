# Spoke-Vigil

Vigil checks a Windows PC and tells you, in plain words, what to look at. It only reads. It never changes the PC that it checks.

It is a part of [Roda](https://github.com/Erlbon/Roda), which shows what it finds. Ianitor uses it to check a Windows that is switched off.

## What it checks

| Check | What it looks for |
|---|---|
| Monitoring programs | Programs that record what you do: keyloggers, programs that watch employees or children, and spyware |
| Ways into this PC | Remote-control programs, Remote Desktop, an SSH server, Tailscale and shared folders |
| Certificates | Root certificates that are not on Microsoft's own list |
| Storage space | Drives that are almost full |
| Virus protection | If your antivirus program is on, and how old its virus list is |
| Internet connections | Programs that are connected now, and if they have a valid digital signature |
| Startup | Everything that starts by itself: programs, services, tasks and browser extensions. Also your browser's start page, search engine and proxy |
| Boot time | How long Windows takes to start, and what makes it slower |

Vigil checks virus protection and internet connections only on a PC that is running.

## What the marks mean

| Mark | Meaning |
|---|---|
| **Looks fine** | Vigil found nothing unusual. |
| **Look at this** | This can be normal. Check that you know it. |
| **Suspicious** | Ordinary programs seldom do this. Find out what it is. |
| **Known** | You, or the program that started Vigil, said that this is yours. |

Vigil does not search files for viruses. **Looks fine** does not prove that a PC is safe. Use an antivirus program too.

## Use it in Roda

Roda has Vigil built in, so you do not have to install it. In the Roda menu, you can check this PC and open the list of startup programs.

Roda's Spokes page can get a newer Vigil.

## Privacy

Vigil sends nothing about your PC to anyone. It uses the internet only if you start it yourself with `--names`. Then it asks your DNS server for the names of the addresses that your programs are connected to.

## Use it from a command line

You need 64-bit Windows. You do not need to install .NET.

```
vigil check --live                  # this PC
vigil startup --live                # everything that starts by itself on this PC
vigil check --target D:\            # a switched-off Windows on drive D:
```

Vigil answers in JSON. `vigil help` shows all the options. Some parts of Windows can only be read as administrator. Vigil lists what it could not read.

## For developers

See [docs/DEVELOPING.md](https://github.com/Erlbon/Spoke-Vigil/blob/main/docs/DEVELOPING.md).

## Licence

Apache-2.0 (see `LICENSE`). Third-party parts: `THIRD-PARTY-NOTICES.md`.
