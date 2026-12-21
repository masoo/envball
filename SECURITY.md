# Security Policy

## Supported Versions

Only the latest release is supported. Security fixes are made on `main` and
shipped in the next release. Older releases do not receive backported fixes.

## Reporting a Vulnerability

Please do not open a public issue, pull request, or discussion for a suspected
vulnerability.

Report it privately through GitHub:

1. Open <https://github.com/masoo/envball/security/advisories/new>
   (or the repository's **Security** tab, then **Report a vulnerability**).
2. Describe the issue and submit the form. Only the maintainer and the people
   added to the report can see it.

Where possible, include:

- the affected version or commit (`envball version`)
- the OS and architecture
- steps to reproduce, or a proof of concept
- the impact: what an attacker gains, and what access they need first

Never include real secrets, real token files, or a bundle that contains
production values. Reproduce the issue with dummy values instead.

## What to Expect

- The maintainer aims to acknowledge a report within 7 days.
- Fixes are prepared privately, then published together with a GitHub Security
  Advisory. Please keep the details private until then.
- Reporters are credited in the advisory unless they ask not to be.

envball is maintained by one person, and there is no bug bounty program.

## Scope

[docs/threat-model.md](docs/threat-model.md) describes what envball defends
against and what it does not. Reports of particular interest include:

- recovering env names or values from a bundle without its token
- a token or decrypted value reaching disk, logs, command output, or the
  environment of an unintended process
- tampering with a bundle that `envball verify` or the runtime should detect
  but does not
- memory-safety, parsing, or resource-exhaustion bugs triggered by a crafted
  bundle or env file

Limitations already listed in the threat model, such as malware running as the
same OS user, are generally not treated as vulnerabilities. If you have found a
way to make one of them worse than documented, please report it.
