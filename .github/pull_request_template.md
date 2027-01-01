## What and why

<!-- What changes, and what problem does it solve? Link the issue if there is one. -->

## How you tested it

<!-- Which commands did you run, and on which distribution and kernel? -->

## Checklist

Delete the lines that do not apply.

- [ ] `make test` passes.
- [ ] Changes to `bpf/`, `internal/monitor` or `internal/trace`: `sudo make integration` passes in a disposable VM.
- [ ] A new kind of rule has a case in `TestRules`.
- [ ] Test packages are harmless: no real malware, no real credentials, local servers only.
- [ ] The README matches the new behaviour, including its limits.
- [ ] New output makes sense as plain text, without colour or symbols.

<!-- Found a security problem? Please do not describe it here. See SECURITY.md. -->
