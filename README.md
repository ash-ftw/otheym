# Sentinel

Sentinel shows what `npm install` does on your machine. It runs the install,
records the programs started, files opened and network connections made by every
process in it, and warns about the ones that look wrong.

```
sudo sentinel run -- npm install some-package
```

It uses eBPF, so install scripts need no changes and child processes cannot opt
out. The install itself runs as you, never as root.

> **Sentinel warns. It does not protect you.** A malicious script has already run
> by the time you read the report. Use a disposable virtual machine for packages
> you do not trust.

## Status

Version 0.1 is in development. It supports npm on Ubuntu 24.04, x86_64, and is
tested there with kernel 6.8. It also passes its tests in WSL 2 with kernel 6.18.
Other systems are untested, including other kernels that `sentinel check` accepts.

## Build

On Ubuntu 24.04, with Go 1.26 or later:

```
sudo apt install clang libbpf-dev make
make build
sudo ./sentinel check
```

The result is one static binary. To use it from anywhere:
`sudo install sentinel /usr/local/bin/`.

## Use

```
sudo sentinel run [--policy FILE] [--json FILE] -- npm install <pkg>
sudo sentinel check
sentinel report FILE
```

`sudo` replaces your `PATH`. If you installed Node with a version manager such as
nvm, pass yours through:

```
sudo env "PATH=$PATH" sentinel run -- npm install <pkg>
```

| Exit code | Meaning |
|---|---|
| 0 | The install succeeded and nothing was found |
| 1 | The install command failed |
| 2 | Findings were reported |
| 3 | Sentinel could not monitor reliably. Do not trust the result. |

If several apply, the highest number is used.

## What it reports

| Rule | Meaning |
|---|---|
| `sensitive-read` | Opened SSH keys, cloud credentials, `.npmrc`, `.env` or a browser profile |
| `sensitive-write` | Changed, moved or linked one of those files |
| `persistence-write` | Changed shell startup files, cron jobs, user services or autostart entries |
| `unexpected-connection` | Contacted an address that is not on the allowlist |
| `service-socket` | Contacted Docker, systemd or D-Bus, which can run work elsewhere |
| `left-running` | Left a process running after the install finished. Sentinel stops it after two seconds. |
| `left-monitoring` | Was moved out of the monitored group. The run is marked incomplete. |

npm may read `.npmrc` itself. Its install scripts may not.

For connections, the report shows the names that were looked up during the install,
for example `tcp 135.235.149.144:443, looked up as github.com`. Treat a name as a
hint. Many sites can share one address, so a script can look up a harmless name and
then contact another site there. Names never decide whether a connection is allowed.
No name is shown if the program used an address directly, an encrypted DNS service,
DNS over TCP, or a DNS server that your system is not set up to use.

The JSON report lists everything recorded, not only findings. It never contains
file contents. Tokens in command lines are redacted where they can be recognised,
so check a report before you share it.

## Policy

Without a policy file, Sentinel uses the defaults in
[`internal/policy/policy.go`](internal/policy/policy.go). In a policy file, each
key you include replaces the default list for that key.

```yaml
version: 1
allow_hosts:
  - registry.npmjs.org
  - npm.example.com:443
sensitive_paths:
  - ~/.ssh/**
  - "**/.env"
on_violation: warn
```

The other keys are `persistence_paths` and `service_sockets`. Patterns start with
`/`, `~/` or `**/`; `*` matches within one name, and `**` matches any depth.

Host names are resolved before and after the install. A CDN that answers with
other addresses in between can cause a false warning.

## Limits

- No findings does not mean a package is safe.
- Code that runs when the package is imported or started later is not observed.
- Work handed to another service is not visible, although contacting Docker,
  systemd or D-Bus is reported.
- Data can leave through an allowed host. DNS queries to your own resolver are
  allowed, and can carry data too.
- Opens that the kernel refuses, such as a missing file, are not recorded.
- A sensitive file under a `**/` pattern is recognised by its path only. Files
  under a fixed path such as `~/.ssh/**` are also recognised through hard links.
- An attacker who already has root can defeat Sentinel.
- If you are in the `docker` group or have passwordless `sudo`, install scripts
  may have a route to root. Sentinel warns about this.

Setuid programs cannot gain rights inside a monitored install, so `sudo` and
`crontab` fail there.

## False alerts

On 1 January 2027, 24 popular packages were installed one by one with the default
policy, using Node 18 and npm 9 from Ubuntu. Twelve of the installs ran scripts. No
event was lost. Ubuntu 24.04 and WSL 2 gave the same results.

- 23 gave no findings: react, express, lodash, typescript, webpack, eslint, jest,
  next, axios, vite, tailwindcss, commander, esbuild, core-js, protobufjs, bcrypt,
  better-sqlite3, bufferutil, @parcel/watcher, @swc/core, nx, ssh2 and es5-ext.
- `sqlite3` gave two `unexpected-connection` findings. Its install script downloads
  a prebuilt binary from GitHub, which is not an allowed host.

Expect the same finding from other packages that download binaries. Packages that
compile code may also fetch Node's headers from nodejs.org. That did not happen
here, because Ubuntu's Node package includes them.

## Overhead

Sentinel adds a fixed one to two seconds to each run, mostly for removing its kernel
programs, and little during the install itself. These are medians of six runs each
for an offline install of 300 packages, with about 13,300 files recorded and none
lost:

| System | Without | With |
|---|---|---|
| Ubuntu 24.04, kernel 6.8, in a virtual machine | 3.8 s | 5.5 s |
| WSL 2, kernel 6.18 | 2.8 s | 3.8 s |

## Licence

Apache-2.0, except the kernel programs in `bpf/`, which are
`GPL-2.0 OR BSD-2-Clause`.
