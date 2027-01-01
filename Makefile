CLANG ?= clang
GO ?= go
BPF_OBJ := internal/monitor/sentinel.bpf.o
VERSION ?= 0.1.0-dev

.PHONY: all build test integration fuzz clean

all: build

$(BPF_OBJ): bpf/sentinel.bpf.c bpf/kernel.h
	$(CLANG) -g -O2 -Wall -Werror -target bpf -mcpu=v3 -D__TARGET_ARCH_x86 \
		-I/usr/include/x86_64-linux-gnu -c $< -o $@

build: $(BPF_OBJ)
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o sentinel ./cmd/sentinel

test: $(BPF_OBJ)
	$(GO) vet ./...
	$(GO) test ./...

# Loads BPF programs and installs the packages in test/packages. Needs root and
# npm; use a disposable VM. SENTINEL_TEST_USER names the unprivileged user.
integration: build
	$(GO) test -count=1 -tags integration ./test/...
	$(GO) test -count=1 -tags integration -run Integration ./internal/monitor/

fuzz:
	$(GO) test ./internal/trace -run '^$$' -fuzz FuzzParse -fuzztime 20s
	$(GO) test ./internal/policy -run '^$$' -fuzz FuzzParse -fuzztime 20s

clean:
	rm -f sentinel $(BPF_OBJ)
