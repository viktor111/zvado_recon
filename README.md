# zrecon

`zrecon` looks up what public sources already know of an IP address, a domain,
the software of a site or a project, or a CVE, and ranks the vulnerabilities by
what to fix first: the ones that are being exploited, then the ones that are
likely to be.

```
$ zrecon ip scanme.nmap.org
╭─ scanme.nmap.org ────────────────────────────────────────────── 3 EXPLOITED ─╮
│ Address   45.33.32.156                                                       │
│ Network   Akamai Connected Cloud (AS63949), 45.33.32.0/19                    │
│ Ports     22, 80, 123, 9929, 31337                                           │
│ Software  ntp 3, apache http server 2.4.7, openbsd openssh 6.6.1p1,          │
│           canonical ubuntu linux                                             │
│ Tags      self-signed, cloud                                                 │
│ Fix now   CVE-2021-40438  EPSS 99.9%  CVSS  9.0  KEV 2021-12-01  ransomware  │
│           CVE-2024-38475  EPSS 99.9%  CVSS  9.1  KEV 2025-05-01              │
│           CVE-2024-38474  EPSS  4.4%  CVSS  9.8  KEV 2026-12-16              │
│ Next      CVE-2021-44790  EPSS 96.8%  CVSS  9.8                              │
│           CVE-2017-9798   EPSS 95.0%  CVSS  7.5                              │
│           …                                                                  │
│           + 128 more: 51 high EPSS (--all)                                   │
╰──────────────────────────────────────────────────────────────────────────────╯
```

It sends nothing to the address itself. It resolves names through your DNS,
and asks the sources below about the rest. No keys or accounts are needed.

## Install

```
cargo install zvado_recon
```

The crate is called `zvado_recon`; the command it installs is `zrecon`.
Building needs a C compiler, because the cryptography library (aws-lc) is
compiled from source.

To build from a checkout instead:

```
git clone https://github.com/viktor111/zvado_recon
cd zvado_recon
cargo install --path .
```

## Usage

```
zrecon ip 45.33.32.156                      # ports, software, network and CVEs
zrecon ip example.com --all-addresses       # every address of the name
zrecon ip -f servers.txt -o table           # targets from a file, one row each
zrecon domain example.com                   # its subdomains, and where they lead
zrecon domain example.com -o table          # one row per subdomain
zrecon domain example.com --diff            # only what changed since last time
zss example.com -o json | zrecon stack -    # the software zss finds on a site
zrecon deps                                 # the packages of the project here
zrecon cve CVE-2021-44228 CVE-2024-3094     # what is known of these CVEs
trivy image nginx | zrecon cve -f -         # rank what another scanner found
zrecon cve -f report.txt -o json            # for scripts
```

- **`zrecon ip`** takes addresses, host names and URLs. In a file, there is one
  per line, and `#` starts a comment.
- **`zrecon domain`** takes domains (see [Domains](#domains)).
- **`zrecon stack`** takes the JSON of `zss` (see [Software of a site](#software-of-a-site)).
- **`zrecon deps`** takes lockfiles, or directories to search for them (see
  [Packages of a project](#packages-of-a-project)).
- **`zrecon cve`** takes CVE IDs. In a file, it finds every CVE that is named,
  whatever else the file holds: a report, a log, JSON.

### Options

| Option | Default | Meaning |
|---|---|---|
| `-f, --file <PATH>` | | Read more targets or CVEs from a file; `-` reads stdin |
| `--all-addresses` | | `ip` only: look up all addresses of a name (at most 16), and not only the first |
| `--limit <N>` | 500 | `domain` only: most names to check for each domain, those with the newest certificates first, and most addresses to look up |
| `--allow-unchecked` | | `deps` only: do not fail for packages that were not looked up, such as private ones |
| `--assume-public` | | `deps` only: look up packages from other registries as if they were from the public one, which tells OSV their names |
| `-d, --diff` | | Show only what changed since the last run with this option (see [Changes](#changes)) |
| `--fail-on <WHAT>` | `any` for `deps`, else `exploited` | What makes the exit code 1: `exploited`, `high-epss` or `any` |
| `-a, --all` | | Show everything on the cards, and not only the most urgent |
| `-o, --output <FORMAT>` | `card` | `card`, `table` or `json` |
| `-t, --timeout <SECONDS>` | 10 | Time allowed for each request; crt.sh, which is slow, always has at least 45 |
| `-r, --retries <N>` | 1 | Extra attempts for a request that fails |
| `--no-cache` | | Ask the sources anew, and do not cache what they say |

## Domains

Every certificate that a public authority issues is written to public logs,
along with the names it is for. `zrecon domain` reads the names under a domain
from there, asks the DNS where each leads, and looks up the addresses:

```
$ zrecon domain example.com
╭─ example.com ──────────────────────────────────────────────────── EXPLOITED ─╮
│ Names     41 names from certificate logs (crt.sh)                            │
│           12 online, 1 private, 1 dangling, 27 gone                          │
│ Look at   staging-old.example.com                                            │
│ Dangling  shop.example.com → shops.host.example, which is gone               │
│ Private   intranet.example.com → 10.0.0.5                                    │
│ Addresses 192.0.2.7   1 exploited  staging-old.example.com                   │
│           192.0.2.10  no cves      example.com +10                           │
╰──────────────────────────────────────────────────────────────────────────────╯
```

A card for each address with exploited CVEs or a high EPSS score follows.

| State | Meaning |
|---|---|
| `online` | It leads to an address on the internet |
| `private` | It leads to private addresses only, which it gives away |
| `dangling` | It is an alias for a name that is gone. If someone else can get that name, they can take over this one |
| `gone` | It has no address any more |
| `unsure` | The DNS gave no answer about it |
| `skipped` | It was left out for being past `--limit` |

**Look at** lists the online names with a telling word in them, such as
`staging`, `old`, `admin` or `jenkins`.

- The logs only have names that got a certificate of their own. A host that is
  covered by a wildcard, or has no certificate, does not show up.
- crt.sh is often overloaded. When it fails, Cert Spotter is asked, which knows
  only names with a certificate that is still valid, and answers about 10 such
  requests per hour without an account. A note says when this happened, and the
  next run tries crt.sh again.
- At most 16 addresses of a name are looked up, so that a domain with thousands
  does not use up your requests. A note says what was left out.

## Software of a site

[`zss`](https://github.com/viktor111/zvado_stack_scanner), the stack scanner,
tells what a site is built with. `zrecon stack` looks up each version that it
found:

```
$ zss example.com -o json | zrecon stack -
╭─ example.com ────────────────────────────────────────────────── 2 EXPLOITED ─╮
│ Checked   jQuery 1.9.0, nginx 1.18.0                                         │
│ Unchecked 2: React (no version), IIS 10.0 (no source covers it)              │
│                                                                              │
│           nginx 1.18.0  30 known, fixed in 1.30.9, which has 1 of its own    │
│ Fix now   CVE-2023-44487   EPSS 99.9%  high      KEV 2023-10-10  The HTTP/2… │
│ Next      CVE-2026-123007  EPSS 90.6%  critical  NGINX ngx_http_v2_module v… │
│           CVE-2026-42945   EPSS 69.8%  critical  NGINX ngx_http_rewrite_mod… │
│           CVE-2021-23017   EPSS 53.5%  high      A security issue in nginx … │
│           CVE-2026-27654   EPSS 30.5%  high      NGINX ngx_http_dav_module … │
│           + 25 more (--all)                                                  │
│                                                                              │
│           jQuery 1.9.0  3 known, fixed in 3.5.0                              │
│ Fix now   CVE-2020-11023  EPSS 84.9%  moderate  KEV 2025-01-23  Potential X… │
│ Next      CVE-2019-11358  EPSS 86.8%  moderate  XSS in jQuery as used in Dr… │
│           CVE-2015-9251   EPSS 29.7%  moderate  Cross-Site Scripting (XSS) … │
│                                                                              │
│ Note      This goes by version numbers. Distributions fix vulnerabilities    │
│           without changing the number, so one that is listed may be fixed    │
│           already.                                                           │
╰──────────────────────────────────────────────────────────────────────────────╯
```

- **Fixed in** is the version to go to: of the later ones that fix something,
  the closest of those with the least known against them. Each is looked up
  before it is named. If there is none without any, the card says how many it
  fixes and how many it has of its own, and `-o json` lists them as
  `known_in_fixed`.
- **Unchecked** names what could not be looked up, and why: `zss` found no
  version, or only a part of it, or no source has that software.
- **Missing** says what a source left open by not answering. A site with
  nothing known is then `partly checked`, and the exit code is 1.
- A flaw without a CVE goes by the ID of its advisory and has no EPSS score.
  Those that are neither exploited nor likely to be are therefore ranked by
  severity first.
- CVEs from before 2020 come from CVEDB, which goes by version lists and not
  by ranges, and is less exact.

## Packages of a project

`zrecon deps` looks up every package that a project is locked to:

```
$ zrecon deps
╭─ packages.lock.json ─────────────────────────────────────────── 1 HIGH EPSS ─╮
│ Checked   Newtonsoft.Json 12.0.1, Serilog 3.1.1, System.Text.Json 8.0.0      │
│                                                                              │
│           Newtonsoft.Json 12.0.1  1 known, fixed in 13.0.1                   │
│ Next      CVE-2024-21907  EPSS 32.9%  high      Improper Handling of Except… │
│                                                                              │
│           System.Text.Json 8.0.0  2 known, fixed in 8.0.5                    │
│ Later     CVE-2024-43485  EPSS  3.1%  high      Microsoft Security Advisory… │
│           CVE-2024-30105  EPSS  2.9%  high      Microsoft Security Advisory… │
╰──────────────────────────────────────────────────────────────────────────────╯

1 target looked up: 1 high EPSS
```

- It reads `Cargo.lock`, `package-lock.json`, `npm-shrinkwrap.json` and NuGet's
  `packages.lock.json`. Directories are searched, but for hidden ones and
  `node_modules`, `target` and `vendor`. Lockfiles of other kinds are named in
  a note.
- Only packages from crates.io and the npm registry are looked up. The names of
  those from elsewhere stay on your machine, and are listed as **Unchecked**.
  NuGet's lockfile does not say where a package is from, so all of them are
  looked up.
- npm lockfiles do not always say where a package is from either. One without
  an address is looked up only if the others show that it is public: some of
  its scope (`@scope/`) are from the public registry, or it has no scope and
  all registries in the file are public.
- npm installs what is at the address in the lockfile, whatever version the
  lockfile states next to it. If the two differ, both are looked up.
- A package that was not looked up makes the exit code 1, since nobody can say
  that it is fine. `--allow-unchecked` accepts that, for projects with packages
  of their own. If they are all public, but come through a mirror or have no
  addresses at all, `--assume-public` looks them up as well, which tells OSV
  their names.
- **Warnings** are about packages that nobody maintains, or whose API is
  unsound. They do not change the exit code.
- A package that is itself malicious counts as exploited.
- A lockfile also names what is only used for development, or on another
  system. What is listed need not be a part of what you ship.

As a check in CI, any known vulnerability fails the run, and so does a package
that was not checked. This is less strict:

```
zrecon deps --fail-on exploited --allow-unchecked
```

## Changes

With `--diff`, a target is compared with how it was at the last run with
`--diff`, and only what changed is shown:

```
$ zrecon domain example.com --diff
╭─ example.com ──────────────────────────────────────────────────── 4 CHANGES ─╮
│ Since     2026-12-25 06:12:33 UTC, 1 day ago                                 │
│ New       CVE-2021-44228           exploited  on 192.0.2.7                   │
│           staging-new.example.com  online  → 192.0.2.7                       │
│           port 8443                on 192.0.2.7                              │
│ Gone      old.example.com  online → gone                                     │
╰──────────────────────────────────────────────────────────────────────────────╯

1 target compared: 1 changed
```

The first run has nothing to compare with, and shows everything as usual.
After that, the exit code is 0 when nothing changed and 1 when something did,
which suits a daily cron job:

```
zrecon domain example.com --diff > changes.txt || mail -s "example.com changed" me < changes.txt
```

- Ports, software, CVEs, addresses and names are compared. A CVE that was
  there before is shown again only when it has become more urgent: when its
  EPSS score passed 10%, or when it is now exploited.
- When a source fails, what it would have said counts as unknown, not as gone.
  The run exits with 1, and the next one compares with the last answer.
- Names that once led somewhere are checked at every run, even if they are in
  no certificate log any more. When the DNS stops answering about one, the run
  exits with 1.
- A vulnerability that gets a CVE later, or another one, is still the same.
- A package that is not looked up is shown when it is new.
- When an address is looked up for the first time because of `--all-addresses`
  or a higher `--limit`, it is not new. Only its CVEs that are exploited or
  likely to be are shown, as no run has shown them before.
- An address that a target used to have is remembered for 30 days, so that
  names that take turns between addresses do not look new every time. The
  addresses of CDNs do not count for a domain.
- `zrecon cve --diff` follows CVEs: list the ones that concern you, and it
  tells you when one becomes exploited.
- The sources are not live, and answers are cached for up to 20 hours. More
  than one run a day shows little more.

## How CVEs are ranked

| Shown as | Status | Meaning |
|---|---|---|
| Fix now | `exploited` | In CISA's KEV catalog: it has been used in attacks |
| Next | `high-epss` | EPSS gives it 10% or more to be used in attacks within 30 days |
| Later | `known` | Neither |
| Unknown | `unknown` | No source had anything on it |

Within each, a higher EPSS score comes first, then a higher CVSS score. A CVE
without an EPSS score comes after those with one. New CVEs have none for a
while, so a note names them.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Nothing was found that `--fail-on` is about: by default, a CVE that is exploited, and for `deps` any vulnerability |
| 1 | Something was, or something could not be looked up, or no source could say whether a CVE is exploited |
| 2 | Usage error, or the results could not be written |

With `--diff`, a target that was looked up before counts as fine when nothing
changed, even if a CVE there is exploited.

This makes `zrecon` usable as a check in cron or CI:

```
zrecon ip -f servers.txt -o table || notify-someone
```

A source that fails and only costs a detail, such as the network's name, is a
note on stderr and does not change the exit code.

## Sources

| Source | Gives | Refreshed | Kept for |
|---|---|---|---|
| [Shodan InternetDB](https://internetdb.shodan.io) | Ports, software, host names, CVEs of an address | Weekly | 20 hours |
| [Shodan CVEDB](https://cvedb.shodan.io) | CVSS, description, CVEs of old server software | Daily | 20 hours |
| [EPSS](https://www.first.org/epss/) | How likely a CVE is to be exploited | Daily | 12 hours |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Which CVEs are exploited | As they are found | 6 hours |
| [RIPEstat](https://stat.ripe.net) | The network of an address | | 7 days |
| [OSV.dev](https://osv.dev) | Known vulnerabilities of software, by version | Continuously | 6 hours |
| [crt.sh](https://crt.sh), else [Cert Spotter](https://sslmate.com/ct_search_api/) | The names under a domain | Continuously | 20 hours |

KEV is read from [the copy CISA keeps on GitHub](https://github.com/cisagov/kev-data),
and from cisa.gov when that fails. When KEV or EPSS does not answer, CVEDB is
used in its place, and a note says so.

**Terms of use.** InternetDB and CVEDB are free for non-commercial use only,
commercial use of RIPEstat needs the RIPE NCC's written permission, and Cert
Spotter without an account is for personal use and evaluation. That applies to
whoever runs `zrecon`, whatever its own license allows. `deps` needs none of
these but CVEDB, and that only for a CVE whose severity OSV does not have, or
when KEV or EPSS does not answer.

**What others learn.** Each source sees what you ask it about: Shodan and RIPE
the addresses, Shodan and FIRST the CVEs, crt.sh or Cert Spotter the domains,
OSV, which Google runs, and Shodan the names and versions of software. The name
servers of a domain see the names that are resolved. Private addresses are
never sent.

**The cache** is in `~/.cache/zrecon` (`~/Library/Caches/zrecon` on macOS,
`%LOCALAPPDATA%\zrecon` on Windows), readable by you alone on Linux and macOS.
It can be deleted at any time.

**What `--diff` compares with** is in `~/.local/state/zrecon`
(`~/Library/Application Support/zrecon` on macOS,
`%LOCALAPPDATA%\zrecon\state` on Windows), in one file per target. Deleting a
file makes the next run the first one for that target.

## Limitations

- **A CVE that is listed may not be there.** InternetDB does not say how it
  knows of one. Where it goes by a version number, it cannot see that a
  distribution has patched the package without changing the version.
- **It is not live.** InternetDB is refreshed about once a week, so a port that
  was closed today can still be listed.
- **No data does not mean safe.** InternetDB holds what Shodan's scans came
  across. An address it knows nothing of may well have open ports.
- **Behind a CDN**, a name leads to the CDN's address, and what is listed is the
  CDN's. A note says so for the well-known ones.
- CVEDB is asked about at most 500 new CVEs per run, the most urgent first.
- Ranges such as `192.0.2.0/24` are not supported.

## Development

```
cargo test
cargo clippy --all-targets
```

The tests start a local web server in place of the sources and need no network
access.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.
