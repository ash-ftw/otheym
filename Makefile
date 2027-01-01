CLANG ?= clang
GO ?= go
BPF_OBJ := internal/monitor/installwitness.bpf.o
VERSION ?= 0.1.0-dev
DIST = installwitness-$(VERSION)-linux-amd64

.PHONY: all build test integration fuzz dist clean

all: build

$(BPF_OBJ): bpf/installwitness.bpf.c bpf/kernel.h
	$(CLANG) -g -O2 -Wall -Werror -target bpf -mcpu=v3 -D__TARGET_ARCH_x86 \
		-I/usr/include/x86_64-linux-gnu -c $< -o $@

build: $(BPF_OBJ)
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o installwitness ./cmd/installwitness

test: $(BPF_OBJ)
	$(GO) vet ./...
	$(GO) test ./...

# Loads BPF programs and installs the packages in test/packages. Needs root and
# npm; use a disposable VM. INSTALLWITNESS_TEST_UID picks the unprivileged user
# of the kernel tests, which is nobody by default.
integration: build
	$(GO) test -count=1 -tags integration ./test/...
	$(GO) test -count=1 -tags integration -run Integration ./internal/monitor/

# Counts inputs instead of seconds, because Go can report the end of a time limit
# as a failure. Each takes about 20 to 40 seconds.
fuzz:
	$(GO) test ./internal/trace -run '^$$' -fuzz FuzzParse -fuzztime 2500000x
	$(GO) test ./internal/policy -run '^$$' -fuzz FuzzParse -fuzztime 400000x

# The release archive, with the licences of everything in the binary. Stops if
# dist already exists, so that old files never end up in a release.
dist: build
	mkdir dist
	mkdir -p dist/$(DIST)/third_party/go
	cp -r installwitness README.md LICENSE LICENSES dist/$(DIST)/
	cp "$$($(GO) env GOROOT)/LICENSE" dist/$(DIST)/third_party/go/
	$(GO) list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Dir}}{{end}}{{end}}' ./cmd/installwitness | sort -u | \
	while read -r path dir; do \
		mkdir -p "dist/$(DIST)/third_party/$$path" && \
		cp "$$dir"/LICENSE* "dist/$(DIST)/third_party/$$path/" || exit 1; \
		if [ -f "$$dir/NOTICE" ]; then cp "$$dir/NOTICE" "dist/$(DIST)/third_party/$$path/"; fi; \
	done
	tar -C dist --sort=name --owner=0 --group=0 --numeric-owner -czf dist/$(DIST).tar.gz $(DIST)
	cd dist && sha256sum $(DIST).tar.gz > SHA256SUMS

clean:
	rm -f installwitness $(BPF_OBJ)
