# Otheym

Otheym shows what `npm install` does on your machine. It runs the install,
records the programs started, files opened and network connections made by every
process in it, and warns about the ones that look wrong.

```
sudo otheym run -- npm install some-package
```

It uses eBPF, so install scripts need no changes and child processes cannot opt
out. The install itself runs as you, never as root.

> **Otheym warns. It does not protect you.** A malicious script has already run
> by the time you read the report. Use a disposable virtual machine for packages
> you do not trust.

![Otheym explained in 44 seconds: a demo package reads an SSH key, changes .bashrc and opens a connection during npm install, and Otheym reports all three with the package name.](docs/demo.gif)

The package is a harmless one made for this demo. The report is real, shortened to
fit. You can also [download the video in full size](https://github.com/ash-ftw/otheym/raw/main/docs/demo.mp4)
(MP4, 1.8 MB, no sound) or [read the transcript](ACCESSIBILITY.md#video-transcript).

## Status

Version 0.2.0 is an early release. It supports npm on Ubuntu 24.04, x86_64, and is
tested there with kernels 6.8 and 7.0. It also passes its tests in WSL 2 with kernel
6.18. Other systems are untested, including other kernels that `otheym check`
accepts.

Version 0.1.0 was released under the name InstallWitness.

## Install

```
curl -LO https://github.com/ash-ftw/otheym/releases/download/v0.2.0/otheym-0.2.0-linux-amd64.tar.gz
curl -LO https://github.com/ash-ftw/otheym/releases/download/v0.2.0/SHA256SUMS
sha256sum -c SHA256SUMS
tar -xzf otheym-0.2.0-linux-amd64.tar.gz
sudo install otheym-0.2.0-linux-amd64/otheym /usr/local/bin/
sudo otheym check
```

To confirm that GitHub built the archive from this repository, run
`gh attestation verify otheym-0.2.0-linux-amd64.tar.gz -R ash-ftw/otheym`.

## Build

On Ubuntu 24.04, with Go 1.26 or later:

```
sudo apt install git clang libbpf-dev make
git clone https://github.com/ash-ftw/otheym.git
cd otheym
make build
sudo ./otheym check
```

The result is one static binary. To use it from anywhere:
`sudo install otheym /usr/local/bin/`.

## Use

```
sudo otheym run [--policy FILE] [--json FILE] -- npm install <pkg>
sudo otheym check
otheym report FILE
otheym diff OLD NEW
```

`sudo` replaces your `PATH`. If you installed Node with a version manager such as
nvm, pass yours through:

```
sudo env "PATH=$PATH" otheym run -- npm install <pkg>
```

| Exit code | Meaning |
|---|---|
| 0 | The install succeeded and nothing was found |
| 1 | The install command failed |
| 2 | Findings were reported |
| 3 | Otheym could not monitor reliably. Do not trust the result. |

If several apply, the highest number is used.

## What it reports

| Rule | Meaning |
|---|---|
| `sensitive-read` | Opened SSH keys, cloud credentials, `.npmrc`, `.env` or a browser profile |
| `sensitive-write` | Changed, moved or linked one of those files |
| `persistence-write` | Changed shell startup files, cron jobs, user services or autostart entries |
| `unexpected-connection` | Contacted an address that is not on the allowlist |
| `service-socket` | Contacted Docker, systemd or D-Bus, which can run work elsewhere |
| `left-running` | Left a process running after the install finished. Otheym stops it after two seconds. |
| `left-monitoring` | Was moved out of the monitored group. The run is marked incomplete. |

npm may read `.npmrc` itself. Its install scripts may not.

For connections, the report shows the names that were looked up during the install,
for example `tcp 135.235.149.144:443, looked up as github.com`. Treat a name as a
hint. Many sites can share one address, so a script can look up a harmless name and
then contact another site there. Names never decide whether a connection is allowed.
No name is shown if the program used an address directly, an encrypted DNS service,
DNS over TCP, or a DNS server that your system is not set up to use.

Each finding names the package whose install script caused it, when that is known:

- `Package: sqlite3@6.0.1` means npm started the script in that package's folder, and
  the package's own name agrees.
- `(probably)` means only part of that is known, or the package claims a different
  name from the folder npm gave it. The folder name is shown.
- No package is shown for what npm does itself.

This helps you find the cause. It is not proof, because one package can change the
files of another before that one's script runs.

The JSON report lists everything recorded, not only findings. It never contains
file contents. Tokens in command lines are redacted where they can be recognised,
so check a report before you share it.

## Compare two versions

Attacks often arrive as a new version of a package that people already trust.
`otheym diff` shows what the new version does during installation that the old one did
not. It is new since version 0.2.0, so for now you need to build Otheym yourself.

```
mkdir old new
cd old && sudo otheym run --json ../old.json -- npm install --cache ./cache some-package@1.0.0
cd ../new && sudo otheym run --json ../new.json -- npm install --cache ./cache some-package@1.1.0
cd .. && otheym diff old.json new.json
```

It lists new findings, connections, programs and files. The separate caches matter: if a
download is already in your npm cache, the connection for it does not happen and is
missing from the report.

The exit codes are the same as for `run`: 2 means that the new install did something new,
and 3 that one of the reports is incomplete.

- What npm does itself is left out, except for findings and connections.
- Names that differ only in a version number or a random part count as the same. So do
  addresses with the same host name.
- Files that scripts only read in system folders or `node_modules` are left out.
- Nothing new does not mean a package is safe. The old version may do the same harm.

## Policy

Without a policy file, Otheym uses the defaults in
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
- An attacker who already has root can defeat Otheym.
- If you are in the `docker` group or have passwordless `sudo`, install scripts
  may have a route to root. Otheym warns about this.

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

Expect the same finding from other packages that download binaries. If the binary is
already in your npm cache, nothing is downloaded and nothing is reported. Packages that
compile code may also fetch Node's headers from nodejs.org. That did not happen
here, because Ubuntu's Node package includes them.

## Overhead

On Ubuntu 24.04 with kernel 6.8, in a virtual machine, Otheym adds about half a
second to each run. An offline install of 300 packages took a median of 4.2 s with
Otheym and 3.7 s without, over six runs each. It recorded 13,311 files and lost no
events.

Kernels older than 6.7, and kernels without `kprobe.multi` such as the one in WSL 2,
use a slower way to attach that adds one to two seconds. `otheym check` shows which
one is used.

## Contributing

Bug reports, new rules and tests on other kernels are welcome. See
[CONTRIBUTING.md](CONTRIBUTING.md) and the [code of conduct](CODE_OF_CONDUCT.md).
Report security problems privately, as described in [SECURITY.md](SECURITY.md).
[ACCESSIBILITY.md](ACCESSIBILITY.md) says what to expect and how to report a barrier.
The plan for later versions is in [PRD.md](PRD.md).

## Licence

Apache-2.0, except the kernel programs in `bpf/`, which are
`GPL-2.0 OR BSD-2-Clause`.
