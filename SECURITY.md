# Security policy

## Supported versions

nodusDNS is in beta. Security fixes go into the next release: only the
[latest release](https://github.com/mikeleord/nodusDNS/releases) is supported.
Earlier versions do not get separate fixes, so please update first.

The version you are running is at the bottom of the panel, once you are
logged in, or on the server:

```bash
nodusdns -version
```

## Reporting a vulnerability

**Please do not open a public issue for a security problem.** Use the private
form on GitHub instead:

[Report a vulnerability](https://github.com/mikeleord/nodusDNS/security/advisories/new)

Only the maintainer, and the people the maintainer invites, can read the
report.

Please include, as far as you can:

- the nodusDNS version and the operating system;
- the part involved: panel, encrypted DNS, `install.sh`, API, plugins, Home
  Assistant integration;
- the steps to reproduce it;
- what an attacker could do with it, and from where: the Internet, the home
  network, a read-only user.

Leave out passwords, API tokens, private keys and backups. Replace your real
domain, public IP address and device IDs with examples such as
`dns.example.com`.

## What happens next

nodusDNS is maintained by one person in their spare time, so there is no
guaranteed response time. Reports are read and answered as soon as possible.
If the problem is confirmed, the fix goes into a new release and the details
are published only after that. You are credited if you want to be.

There is no bug bounty.

## Testing

Test only on your own installation, never on someone else's server.

## Problems in other software

nodusDNS uses dnsdist and PowerDNS Recursor, which it installs but does not
develop. A vulnerability in one of them should be reported to
[PowerDNS](https://www.powerdns.com/). If you are not sure where the problem
is, report it here.
