# Third-party notices

- **Registry** (Eric Zimmerman), MIT, https://github.com/EricZimmerman/Registry : reads offline registry hive files. Its dependencies: Serilog (Apache-2.0), System.Text.Encoding.CodePages (MIT).
- **New-TestHive.ps1** (tests only), from the Ianitor project's tests (MIT, same author): writes small registry hive files for the fake Windows used in tests.
- **Windows root list**: thumbprints of Microsoft's trusted root certificates, fetched with `certutil -generateSSTFromWU`, and of the roots Microsoft's KB 293781 lists as required by Windows. Facts, not code.
- **Program lists**: names, folders and services of monitoring and remote-control programs, taken from the public pages named in each entry. Facts, not code.
- ClamAV (GPL-2.0) is never built into Vigil; it is started as its own program (card 2507A).
