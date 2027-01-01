# Contributing

Build and unit tests need Linux, Go 1.26 or later, clang and libbpf headers
(`sudo apt install clang libbpf-dev make` on Ubuntu 24.04).

```
make build
make test
```

The integration tests load BPF programs, create and delete a user named
`installwitness-test`, and install the packages in `test/packages`. Run them as root in
a disposable VM that has npm:

```
sudo make integration
```

GitHub runs all of these tests on every pull request.

## Test packages

Every package in `test/packages` must be harmless. Use dummy secrets, the local
registry and local servers only. Never add real malware or real credentials.

## Where things are

| Path | Contents |
|---|---|
| `bpf/` | Kernel programs, which only record |
| `internal/monitor` | The privileged part: cgroup, loading, dropping privileges |
| `internal/trace` | Decodes events and applies rules |
| `internal/policy` | Policy file, path patterns, host allowlist |
| `internal/report` | JSON, terminal output, redaction |

Keep `internal/monitor` small, since it runs as root. `bpf/installwitness.bpf.c` and
`internal/trace/event.go` describe the same event layout and must change together.

Default rules in `internal/policy/policy.go` are a good first contribution.
Please add a case to `TestRules` for each new kind of rule.
