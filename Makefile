GO ?= go
CLANG ?= clang
CC ?= cc
VERSION ?= $(shell git describe --tags --exact-match 2>/dev/null || echo dev)
COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || true)
BUILD_TIME ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
BPF_IMAGE ?= clatch-bpf-builder
BPF_OBJECT := internal/guard/gateway_bpfel.o
BPF_HEADERS ?= /usr/include/$(shell $(CC) -dumpmachine)
BINARIES := dist/clatch-linux-amd64 dist/clatch-linux-arm64 dist/clatch-linux-armv7 dist/clatch-linux-riscv64
MACOS_BINARY := dist/clatch-darwin-$(shell $(GO) env GOARCH)
BUILD_SOURCES := $(shell find cmd internal -name '*.go') go.mod go.sum
LDFLAGS := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.buildTime=$(BUILD_TIME)

.PHONY: all bpf bpf-container macos test clean
all: $(BINARIES)

macos: $(MACOS_BINARY)
dist/clatch-darwin-%: $(BUILD_SOURCES)
	mkdir -p dist
	CGO_ENABLED=0 GOOS=darwin GOARCH=$* $(GO) build -trimpath -ldflags='$(LDFLAGS)' -o $@ ./cmd/clatch

bpf: $(BPF_OBJECT)
$(BPF_OBJECT): bpf/guard.bpf.c bpf/guard.h
	$(CLANG) -O2 -g -Wall -Werror -target bpfel -I$(BPF_HEADERS) -c $< -o $@

bpf-container:
	docker build -f Dockerfile.build -t $(BPF_IMAGE) .
	docker run --rm --user "$$(id -u):$$(id -g)" -v "$$(pwd):/src" -w /src $(BPF_IMAGE) \
		sh -ec 'clang -O2 -g -Wall -Werror -target bpfel -I/usr/include/$$(cc -dumpmachine) -c bpf/guard.bpf.c -o $(BPF_OBJECT)'

dist/clatch-linux-armv7: $(BPF_OBJECT) $(BUILD_SOURCES)
	mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=7 $(GO) build -tags embedded_bpf -trimpath -ldflags='$(LDFLAGS)' -o $@ ./cmd/clatch

dist/clatch-linux-%: $(BPF_OBJECT) $(BUILD_SOURCES)
	mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=$* $(GO) build -tags embedded_bpf -trimpath -ldflags='$(LDFLAGS)' -o $@ ./cmd/clatch

test:
	$(GO) test ./...

clean:
	$(RM) dist/clatch-* dist/SHA256SUMS $(BPF_OBJECT)
