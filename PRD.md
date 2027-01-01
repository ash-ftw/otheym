# InstallWitness: Product Requirements Document

Version 0.2 (draft), 1 January 2027. The project was first called Sentinel, and was renamed because several security products use that name.

## 1. Abstract

Modern software depends on third-party packages, and package managers can run code from those packages during installation. A malicious or compromised package can use this step to read credentials, launch programs or contact remote servers before the developer has used it. Dependency scanners mainly rely on known vulnerabilities and static analysis, while general runtime security tools can require rules and infrastructure that individual developers may not set up. InstallWitness is an open-source Linux command-line tool that uses eBPF to observe what happens during a package installation. It runs the install inside a dedicated control group, records the files opened, processes executed and network connections made by every process in that group, and compares this activity with a policy. The objectives are to make install-time behaviour visible, warn about access to sensitive files and unexpected network destinations, and, in a later release, optionally block such actions using BPF Linux Security Module hooks. Key functionalities include a single-command wrapper, readable terminal and JSON reports, configurable policies and exit codes suited to continuous integration. Kernel programs are written in C, while the command-line tool is written in Go. The first release targets npm, with pip and Cargo support planned later. The tool will be evaluated in a virtual machine using harmless test packages that imitate malicious behaviour, measuring detection coverage, false alerts and installation overhead. The expected outcome is a practical developer tool that helps users inspect and restrict package installations without changing the packages themselves.

## 2. Problem

A developer who runs `npm install` sees which packages were added, but not what their install scripts did. Those scripts run with the developer's own permissions.

## 3. Users

| User | Need |
|---|---|
| Individual developer | Check an unfamiliar package before trusting it |
| Open-source maintainer | See what a dependency update changes in behaviour |
| CI owner | Fail a build when an install does something unexpected |

## 4. Goals and non-goals

**Goals**
- One command, useful with no configuration.
- Record activity across the whole install process tree.
- Explain each finding in plain language.
- Never run the package manager as root.

**Non-goals**
- Proving a package is safe.
- Static code analysis or a vulnerability database.
- Monitoring the application after installation.
- Windows or macOS support.
- A hosted service.

## 5. Threat model

The attacker controls the code of a package, including its install scripts, and that code runs as an unprivileged user. The kernel and InstallWitness are trusted.

Out of scope:
- An attacker who already has root.
- Behaviour that starts only when the package is later imported or run.
- Work handed to a process outside the control group, such as through a Docker socket, `systemd` or an existing daemon. Access to these sockets should be reported where it can be detected.
- Data sent through an allowed destination, such as the package registry itself.

Users in the `docker` group or with passwordless `sudo` give install scripts a route to root. InstallWitness must warn about this.

## 6. Functional requirements

P0 is needed for the first release, P1 follows it, P2 is optional.

| ID | Requirement | Priority |
|---|---|---|
| F1 | `installwitness run -- <command>` creates a cgroup and starts the command inside it | P0 |
| F2 | Drop privileges to the invoking user and set that user's environment before starting the command | P0 |
| F3 | Record process execution with arguments and parent process | P0 |
| F4 | Record file opens, marking read or write | P0 |
| F5 | Record outbound TCP and UDP connections over IPv4 and IPv6 | P0 |
| F6 | Flag access to sensitive paths: SSH keys, cloud credentials, `.npmrc`, `.env`, browser profiles | P0 |
| F7 | Flag writes to persistence locations: shell startup files, cron, user services | P0 |
| F8 | Flag connections to destinations outside the allowlist | P0 |
| F9 | Print a summary report and write full JSON | P0 |
| F10 | Warn if any events were lost, and mark the run incomplete | P0 |
| F11 | Load a YAML policy file | P1 |
| F12 | Experimental `--block` mode that denies matching file opens and connections | P2 |
| F13 | Show domain names for addresses where DNS lookups were observed | P1 |
| F14 | Attribute a finding to a package, on a best-effort basis | P1 |
| F15 | pip and Cargo presets | P2 |
| F16 | GitHub Action that comments findings on a pull request | P2 |
| F17 | Web report comparing two package versions | P2 |

## 7. Command line

```
installwitness run [--block] [--policy FILE] [--json FILE] -- npm install <pkg>
installwitness check        # verify kernel support
installwitness report FILE  # re-render a JSON report
```

`--block` is not part of v0.1. Invoke the tool with `sudo`. The tool loads the BPF programs, then runs the command as the original user.

| Exit code | Meaning |
|---|---|
| 0 | Install succeeded, no findings |
| 1 | The install command failed |
| 2 | Findings were reported |
| 3 | InstallWitness could not monitor reliably |

Code 3 takes precedence over 2, and 2 over 1.

## 8. Example policy

```yaml
version: 1
sensitive_paths:
  - ~/.ssh/**
  - ~/.aws/credentials
  - ~/.npmrc
  - "**/.env"
allow_hosts:
  - registry.npmjs.org
on_violation: warn   # warn | block
```

npm may itself need to read `.npmrc`, so rules must be able to tell the package manager apart from its child scripts.

## 9. Architecture

```
installwitness CLI (Go, cilium/ebpf)
  ├─ creates cgroup, loads BPF, starts the command
  ├─ policy engine
  └─ reporter (terminal, JSON)
           ▲ ring buffer
BPF programs (C, CO-RE)
  ├─ tracepoints: process exec and exit
  ├─ LSM hooks: file_open, socket_connect, socket_sendmsg
  └─ maps: target cgroup, block rules, lost-event counter
```

**Design decisions**
- Filter by cgroup, so that reparented processes stay tracked.
- Include child cgroups, and deny or report attempts to move out.
- Make blocking decisions inside the kernel. Reacting from user space would be too late.
- Match blocked files by device and inode where possible, since paths can be disguised with links. Handle files created during the run separately.
- Resolve allowed host names to addresses before the run. Shared and changing CDN addresses make this imperfect.

**Requirements:** Linux 5.15 or later with BTF and cgroup v2. Blocking also needs BPF LSM enabled in the kernel's active LSM list; `installwitness check` reports this. v0.1 is tested only on Ubuntu 24.04, x86_64; other systems are unsupported until tested.

## 10. Report format

```json
{
  "command": "npm install example-pkg",
  "complete": true,
  "findings": [
    {
      "rule": "sensitive-read",
      "severity": "high",
      "process": ["npm", "sh", "node"],
      "target": "/home/dev/.ssh/id_rsa",
      "action": "warned",
      "package": "example-pkg"
    }
  ]
}
```

Reports must not contain file contents, and must redact tokens found in command arguments.

## 11. Non-functional requirements (targets, not results)

| Area | Target |
|---|---|
| Install time overhead | Under 10% on a typical project |
| Lost events | Zero on the test projects |
| Setup | Single static binary |
| Cleanup | No programs or cgroups left behind after exit or interruption |
| Privacy | No telemetry; reports stay on the machine |

## 12. Testing

Use local test packages served from a local registry. Each reads a dummy secret, connects to a local test server, writes to a startup file in a temporary home, or spawns a detached child. Never use real malware or real credentials.

Measure detection rate on these cases, false alerts on a set of popular packages, and install time with and without the tool.

## 13. Milestones

Durations are estimates for one developer working part time.

| Stage | Weeks | Done when |
|---|---|---|
| 1. Cgroup wrapper and process tracing | 1–2 | The full process tree is listed |
| 2. File and network events | 3–5 | F4 and F5 work |
| 3. Rules and reports | 6–7 | All P0 requirements pass |
| 4. Public v0.1 | 8 | README, demo GIF, releases |
| 5. Blocking (experimental, optional) | 9–11 | F12 passes the test cases in a VM |
| 6. Extensions | 12 onward | P1 and P2 as time allows |

## 14. Open-source plan

- Licence: Apache-2.0 for user space; dual GPL-2.0/BSD for BPF code, since some kernel helpers require a GPL-compatible licence.
- Include `README`, `CONTRIBUTING`, `SECURITY` and a code of conduct.
- State the limitations from section 5 in the README.
- Label small tasks for new contributors, such as rules and package manager presets.

## 15. Risks and mitigations

### Scope of v0.1
To keep risk low, v0.1 **detects and warns only**, supports **npm only**, and is tested on **Ubuntu 24.04 x86_64 only**. Blocking, other package managers, the GitHub Action and the web report come later.

| Risk | Mitigation | Check before release |
|---|---|---|
| Install runs with root rights | Drop user, group and supplementary groups before starting the command; abort if this fails or the caller is root | Test that the child cannot regain root |
| Bug in the privileged tool | Keep privileged code small; validate all event data, paths and policy input; escape terminal output | Fuzz the event and policy parsers |
| Package escapes monitoring | Warn if the user is in `docker` or has passwordless `sudo`; report access to service sockets | Test detached and re-parented processes |
| Lost events give a clean report | Count drops; mark the run incomplete and exit 3 | Force drops in a test |
| Clean report is read as "safe" | Say "no findings observed", never "safe"; list the limits in every report | Review report wording |
| False alerts | Narrow default rules; separate the package manager from its scripts | Run on a set of popular packages |
| Secrets leak through reports | Never record file contents; redact arguments; write reports readable only by the user | Test with dummy tokens |
| Malicious package harms the developer | Advise a disposable VM for untrusted packages; the tool warns and does not protect | State this in the README |
| Unsupported kernel | `installwitness check` runs first and stops with a clear message | Test with a missing feature |
| Testing causes real harm | Dummy secrets, local registry and local server only | Review every test package |
| Project grows too large | Ship the P0 requirements before starting anything else | Milestone review |
| Name confusion with existing products | Search names and trademarks; use a distinct repository name | Before first publish |

These measures reduce risk but do not remove it. The limits in section 5 still apply.

## 16. Resolved questions

1. **Default action: warn.** When blocking ships, it is enabled with `--block`. If blocking is requested but BPF LSM is inactive, exit with code 3 without running the install.
2. **CI support: detect at run time.** Do not rely on a runner label. Check that `bpf` appears in `/sys/kernel/security/lsm` before offering blocking. Ubuntu 24.04 has not enabled it by default, and reports on current GitHub-hosted runners differ, so test on the target runner. Self-hosted runners or VMs can enable it at boot.
3. **Package attribution: best effort, with a confidence level.**
   - High: the process descends from a lifecycle script whose `npm_package_name` was captured.
   - Medium: inferred from a working directory under `node_modules`.
   - Unknown: report the process tree only.

   Accuracy is still to be measured with the test packages. Package code can change its environment or directory, so attribution is a debugging aid, not proof.
