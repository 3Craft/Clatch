.DEFAULT_GOAL := build

GO ?= go
GOFMT ?= gofmt
CLANG ?= clang
CC ?= cc
DOCKER ?= docker
PYTHON ?= python3

DIST_DIR ?= dist
VERSION ?= $(shell git describe --tags --exact-match 2>/dev/null || echo dev)
COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || true)
BUILD_TIME ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)

HOST_OS := $(shell $(GO) env GOOS)
HOST_ARCH := $(shell $(GO) env GOARCH)
HOST_ARTIFACT_ARCH := $(if $(and $(filter linux,$(HOST_OS)),$(filter arm,$(HOST_ARCH))),armv7,$(HOST_ARCH))
HOST_BINARY := $(DIST_DIR)/clatch-$(HOST_OS)-$(HOST_ARTIFACT_ARCH)$(if $(filter windows,$(HOST_OS)),.exe)

BPF_MODE ?= auto
BPF_IMAGE ?= clatch-bpf-builder
BPF_OBJECT := internal/guard/gateway_bpfel.o
BPF_SOURCES := bpf/guard.bpf.c bpf/guard.h
BPF_CFLAGS := -O2 -g -Wall -Werror -target bpfel
BPF_HEADERS ?= /usr/include/$(shell $(CC) -dumpmachine)

LINUX_ARCHES := amd64 arm64 armv7 riscv64
DARWIN_ARCHES := arm64 amd64
WINDOWS_ARCHES := amd64 arm64
LINUX_BINARIES := $(addprefix $(DIST_DIR)/clatch-linux-,$(LINUX_ARCHES))
DARWIN_BINARIES := $(addprefix $(DIST_DIR)/clatch-darwin-,$(DARWIN_ARCHES))
WINDOWS_BINARIES := $(patsubst %,$(DIST_DIR)/clatch-windows-%.exe,$(WINDOWS_ARCHES))
WINDOWS_DESKTOP_BINARIES := $(patsubst %,$(DIST_DIR)/clatch-desktop-windows-%.exe,$(WINDOWS_ARCHES))
RELEASE_BINARIES := $(LINUX_BINARIES) $(DARWIN_BINARIES) $(WINDOWS_BINARIES) $(WINDOWS_DESKTOP_BINARIES)
CHECKSUMS_FILE := $(DIST_DIR)/SHA256SUMS

GO_SRC_DIRS := cmd internal
BUILD_SOURCES := $(shell find $(GO_SRC_DIRS) -name '*.go') go.mod go.sum
OPENWRT_SCRIPTS := deploy/openwrt/clatch_static.sh deploy/openwrt/generate-dhcp.sh

LINUX_GO_TARGETS := linux/amd64 linux/arm64 linux/arm/7 linux/riscv64
CROSS_NONLINUX_TARGETS := darwin/arm64 darwin/amd64 freebsd/amd64 $(addprefix windows/,$(WINDOWS_ARCHES))
VET_TARGETS := $(LINUX_GO_TARGETS) $(CROSS_NONLINUX_TARGETS)

LDFLAGS := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.buildTime=$(BUILD_TIME)
GO_BUILD_FLAGS := -trimpath -ldflags='$(LDFLAGS)'
TEST_FLAGS ?= -race
SMOKE_BIN ?=
SMOKE_EXPECT_BPF ?= 0

ifeq ($(filter auto native container,$(BPF_MODE)),)
$(error Invalid BPF_MODE '$(BPF_MODE)': expected auto, native, or container)
endif

define build_go
	@mkdir -p $(dir $(1))
	CGO_ENABLED=0 $(2) $(GO) build $(3) $(GO_BUILD_FLAGS) -o $(1) ./cmd/clatch
endef

define build_bpf_container
	$(DOCKER) build -f Dockerfile.build -t $(BPF_IMAGE) .
	$(DOCKER) run --rm --user "$$(id -u):$$(id -g)" -v "$$(pwd):/src" -w /src $(BPF_IMAGE) \
		sh -ec 'clang $(BPF_CFLAGS) -I/usr/include/$$(cc -dumpmachine) -c bpf/guard.bpf.c -o $(BPF_OBJECT)'
endef

.PHONY: help build linux darwin windows windows-desktop bpf bpf-container release checksums verify-checksums clean \
	fmt fmt-check vet vet-all vet-bpf test test-bpf bench check-cross check-sh smoke verify verify-quick \
	all macos macos-all release-binaries

##@ Build

build: $(HOST_BINARY) ## Build native binary for the current host (default)

linux: $(LINUX_BINARIES) ## Build all Linux/OpenWrt binaries with embedded eBPF

darwin: $(DARWIN_BINARIES) ## Build all macOS binaries (arm64, amd64)

windows: $(WINDOWS_BINARIES) $(WINDOWS_DESKTOP_BINARIES) ## Build Windows CLI and desktop executables (amd64, arm64)

windows-desktop: $(WINDOWS_DESKTOP_BINARIES) ## Build standalone Windows desktop executables (amd64, arm64)

bpf: $(BPF_OBJECT) ## Build eBPF object (BPF_MODE=auto|native|container)

bpf-container: ## Force-rebuild eBPF object inside the Debian container
	$(build_bpf_container)

release: $(RELEASE_BINARIES) $(CHECKSUMS_FILE) ## Build all release binaries and SHA256SUMS

checksums: $(CHECKSUMS_FILE) ## Generate dist/SHA256SUMS for release binaries

verify-checksums: $(CHECKSUMS_FILE) ## Verify dist/SHA256SUMS
	@printf '==> verify checksums\n'
	@if command -v sha256sum >/dev/null 2>&1; then \
		(cd $(DIST_DIR) && sha256sum -c $(notdir $(CHECKSUMS_FILE))); \
	else \
		(cd $(DIST_DIR) && shasum -a 256 -c $(notdir $(CHECKSUMS_FILE))); \
	fi

clean: ## Remove built binaries, checksums, and eBPF object
	$(RM) $(DIST_DIR)/clatch-* $(CHECKSUMS_FILE) $(BPF_OBJECT)

# Backward-compatible aliases
all: linux
macos: $(DIST_DIR)/clatch-darwin-$(HOST_ARCH)
macos-all: darwin
release-binaries: $(RELEASE_BINARIES)

$(BPF_OBJECT): $(BPF_SOURCES)
ifeq ($(BPF_MODE),native)
	$(CLANG) $(BPF_CFLAGS) -I$(BPF_HEADERS) -c $< -o $@
else ifeq ($(BPF_MODE),container)
	$(build_bpf_container)
else
ifeq ($(HOST_OS),linux)
	$(CLANG) $(BPF_CFLAGS) -I$(BPF_HEADERS) -c $< -o $@
else
	$(build_bpf_container)
endif
endif

$(DIST_DIR)/clatch-darwin-%: $(BUILD_SOURCES)
	$(call build_go,$@,GOOS=darwin GOARCH=$*,)

$(DIST_DIR)/clatch-windows-%.exe: $(BUILD_SOURCES)
	$(call build_go,$@,GOOS=windows GOARCH=$*,)

$(DIST_DIR)/clatch-desktop-windows-%.exe: $(BUILD_SOURCES) cmd/clatch-desktop/clatch-mark.png
	@mkdir -p $(dir $@)
	CGO_ENABLED=0 GOOS=windows GOARCH=$* $(GO) build -trimpath -ldflags='-s -w -H=windowsgui' -o $@ ./cmd/clatch-desktop

$(DIST_DIR)/clatch-linux-armv7: $(BPF_OBJECT) $(BUILD_SOURCES)
	$(call build_go,$@,GOOS=linux GOARCH=arm GOARM=7,-tags embedded_bpf)

$(DIST_DIR)/clatch-linux-%: $(BPF_OBJECT) $(BUILD_SOURCES)
	$(call build_go,$@,GOOS=linux GOARCH=$*,-tags embedded_bpf)

ifeq ($(filter linux darwin windows,$(HOST_OS)),)
$(HOST_BINARY): $(BUILD_SOURCES)
	$(call build_go,$@,GOOS=$(HOST_OS) GOARCH=$(HOST_ARCH),)
endif

$(CHECKSUMS_FILE): $(RELEASE_BINARIES)
	@if command -v sha256sum >/dev/null 2>&1; then \
		(cd $(DIST_DIR) && sha256sum $(notdir $(RELEASE_BINARIES)) > $(notdir $(CHECKSUMS_FILE))); \
	else \
		(cd $(DIST_DIR) && shasum -a 256 $(notdir $(RELEASE_BINARIES)) > $(notdir $(CHECKSUMS_FILE))); \
	fi

##@ Verification & Quality

fmt: ## Format Go source files with gofmt
	$(GOFMT) -w $(GO_SRC_DIRS)

fmt-check: ## Check Go source formatting
	@printf '==> gofmt check\n'
	@set -e; \
	unformatted="$$($(GOFMT) -l $(GO_SRC_DIRS))"; \
	if [ -n "$$unformatted" ]; then \
		printf 'Unformatted Go files:\n%s\n' "$$unformatted"; \
		exit 1; \
	fi

vet: ## Run go vet for the current host
	@printf '==> go vet (%s/%s)\n' "$(HOST_OS)" "$(HOST_ARCH)"
	$(GO) vet ./...

vet-all: ## Run go vet across all target platforms
	@printf '==> go vet (all target platforms)\n'
	@set -e; \
	for target in $(VET_TARGETS); do \
		os="$${target%%/*}"; \
		rest="$${target#*/}"; \
		arch="$${rest%%/*}"; \
		arm=""; \
		if [ "$$rest" != "$$arch" ]; then arm="$${rest#*/}"; fi; \
		if [ -n "$$arm" ]; then \
			printf '    GOOS=%s GOARCH=%s GOARM=%s\n' "$$os" "$$arch" "$$arm"; \
			GOOS="$$os" GOARCH="$$arch" GOARM="$$arm" $(GO) vet ./...; \
		else \
			printf '    GOOS=%s GOARCH=%s\n' "$$os" "$$arch"; \
			GOOS="$$os" GOARCH="$$arch" $(GO) vet ./...; \
		fi; \
	done

vet-bpf: $(BPF_OBJECT) ## Run Linux go vet with embedded_bpf tag
	@printf '==> go vet -tags embedded_bpf (linux/amd64)\n'
	GOOS=linux GOARCH=amd64 $(GO) vet -tags embedded_bpf ./...

test: ## Run Go unit tests (override flags with TEST_FLAGS)
	@printf '==> go test (%s/%s)\n' "$(HOST_OS)" "$(HOST_ARCH)"
	$(GO) test $(TEST_FLAGS) ./...

TEST_BPF_DEPS := $(if $(filter linux,$(HOST_OS)),$(BPF_OBJECT),)
test-bpf: $(TEST_BPF_DEPS) ## Run eBPF-embedded guard unit tests (Linux only)
ifneq ($(HOST_OS),linux)
	@printf 'error: test-bpf requires a Linux host (current host: %s/%s); run "make vet-bpf" for offline verification\n' "$(HOST_OS)" "$(HOST_ARCH)" >&2
	@exit 1
else
	@printf '==> go test -tags embedded_bpf\n'
	$(GO) test $(TEST_FLAGS) -tags embedded_bpf ./internal/guard/...
endif

bench: ## Run Go benchmarks across all packages
	$(GO) test -run='^$$' -bench=. -benchmem ./...

check-cross: ## Cross-compile check across Linux, macOS, FreeBSD, and Windows
	@printf '==> cross-compile check\n'
	@set -e; \
	for target in $(CROSS_NONLINUX_TARGETS); do \
		os="$${target%%/*}"; \
		arch="$${target#*/}"; \
		printf '    build GOOS=%s GOARCH=%s\n' "$$os" "$$arch"; \
		CGO_ENABLED=0 GOOS="$$os" GOARCH="$$arch" $(GO) build -o /dev/null ./cmd/clatch; \
		if [ "$$os" = windows ]; then \
			CGO_ENABLED=0 GOOS=windows GOARCH="$$arch" $(GO) build -ldflags='-H=windowsgui' -o /dev/null ./cmd/clatch-desktop; \
		fi; \
	done; \
	if [ -f "$(BPF_OBJECT)" ]; then \
		printf '    found %s -> checking Linux targets with -tags embedded_bpf\n' "$(BPF_OBJECT)"; \
		GOOS=linux GOARCH=amd64 $(GO) vet -tags embedded_bpf ./...; \
		tags="-tags embedded_bpf"; \
	else \
		printf '    %s not present -> checking Linux targets without embedded_bpf\n' "$(BPF_OBJECT)"; \
		tags=""; \
	fi; \
	for target in $(LINUX_GO_TARGETS); do \
		os="$${target%%/*}"; \
		rest="$${target#*/}"; \
		arch="$${rest%%/*}"; \
		arm=""; \
		if [ "$$rest" != "$$arch" ]; then arm="$${rest#*/}"; fi; \
		if [ -n "$$arm" ]; then \
			printf '    build GOOS=%s GOARCH=%s GOARM=%s %s\n' "$$os" "$$arch" "$$arm" "$$tags"; \
			CGO_ENABLED=0 GOOS="$$os" GOARCH="$$arch" GOARM="$$arm" $(GO) build $$tags -o /dev/null ./cmd/clatch; \
		else \
			printf '    build GOOS=%s GOARCH=%s %s\n' "$$os" "$$arch" "$$tags"; \
			CGO_ENABLED=0 GOOS="$$os" GOARCH="$$arch" $(GO) build $$tags -o /dev/null ./cmd/clatch; \
		fi; \
	done

check-sh: ## Check OpenWrt POSIX shell script syntax
	@printf '==> shell syntax check\n'
	@set -e; \
	for script in $(OPENWRT_SCRIPTS); do \
		sh -n "$$script"; \
		printf '    ok: %s\n' "$$script"; \
	done

smoke: ## Validate CLI JSON contracts (version, help, schema)
	@printf '==> CLI machine-contract smoke checks\n'
	@set -e; \
	tmpdir="$$(mktemp -d)"; \
	trap 'rm -rf "$$tmpdir"' EXIT; \
	bin="$(SMOKE_BIN)"; \
	if [ -z "$$bin" ]; then \
		bin="$$tmpdir/clatch"; \
		CGO_ENABLED=0 $(GO) build -o "$$bin" ./cmd/clatch; \
	fi; \
	"$$bin" version --json > "$$tmpdir/version.json"; \
	"$$bin" help --json > "$$tmpdir/help.json"; \
	"$$bin" schema --list --json > "$$tmpdir/schema-list.json"; \
	if command -v $(PYTHON) >/dev/null 2>&1; then \
		if [ "$(SMOKE_EXPECT_BPF)" = "1" ]; then \
			$(PYTHON) -c 'import json, sys; d = json.load(open(sys.argv[1])); assert d.get("embedded_bpf") is True, d; print("    ok: version --json (embedded_bpf=true)")' "$$tmpdir/version.json"; \
		else \
			$(PYTHON) -m json.tool "$$tmpdir/version.json" >/dev/null; \
			printf '    ok: version --json\n'; \
		fi; \
		$(PYTHON) -m json.tool "$$tmpdir/help.json" >/dev/null; \
		printf '    ok: help --json\n'; \
		$(PYTHON) -m json.tool "$$tmpdir/schema-list.json" >/dev/null; \
		printf '    ok: schema --list --json\n'; \
	elif command -v jq >/dev/null 2>&1; then \
		if [ "$(SMOKE_EXPECT_BPF)" = "1" ]; then \
			jq -e '.embedded_bpf == true' "$$tmpdir/version.json" >/dev/null; \
			printf '    ok: version --json (embedded_bpf=true)\n'; \
		else \
			jq empty "$$tmpdir/version.json" >/dev/null; \
			printf '    ok: version --json\n'; \
		fi; \
		jq empty "$$tmpdir/help.json" >/dev/null; \
		printf '    ok: help --json\n'; \
		jq empty "$$tmpdir/schema-list.json" >/dev/null; \
		printf '    ok: schema --list --json\n'; \
	else \
		if [ "$(SMOKE_EXPECT_BPF)" = "1" ]; then \
			printf 'error: %s or jq is required when SMOKE_EXPECT_BPF=1\n' "$(PYTHON)" >&2; \
			exit 1; \
		fi; \
		printf '    warn: neither %s nor jq found; skipped JSON parse check\n' "$(PYTHON)"; \
	fi

verify: fmt-check vet-all test check-cross check-sh smoke ## Run full local verification gate (matches CI)
	@printf '\nAll verification gates passed.\n'

verify-quick: fmt-check vet test check-sh smoke ## Run fast verification gate
ifneq ($(HOST_OS),linux)
	@printf '==> go vet (linux/amd64)\n'
	GOOS=linux GOARCH=amd64 $(GO) vet ./...
endif
	@printf '\nQuick verification gate passed.\n'

##@ macOS menu client

.PHONY: macos-menu
macos-menu: ## Build the optional native menu bar app (macOS 13+)
	mkdir -p "$(DIST_DIR)/ClatchMenu.app/Contents/MacOS"
	mkdir -p "$(DIST_DIR)/ClatchMenu.app/Contents/Resources"
	cp -R macos/ClatchMenu/*.lproj "$(DIST_DIR)/ClatchMenu.app/Contents/Resources/"
	cp macos/ClatchMenu/Info.plist "$(DIST_DIR)/ClatchMenu.app/Contents/"
	xcrun swiftc -target "$$(uname -m)-apple-macosx13.0" -swift-version 6 -O \
		macos/ClatchMenu/*.swift -o "$(DIST_DIR)/ClatchMenu.app/Contents/MacOS/ClatchMenu"
	codesign --force --sign - "$(DIST_DIR)/ClatchMenu.app"

##@ Help

help: ## Show available targets and configurable variables
	@printf 'Clatch build and verification targets (host=%s/%s)\n' "$(HOST_OS)" "$(HOST_ARCH)"
	@awk 'BEGIN { FS = ":.*## " } \
		/^##@/ { printf "\n%s\n", substr($$0, 5); next } \
		/^[a-zA-Z0-9_-]+:.*## / { printf "  %-18s %s\n", $$1, $$2 }' $(MAKEFILE_LIST)
	@printf '\nVariables:\n'
	@printf '  %-18s %s (default: %s)\n' 'VERSION' 'Embedded binary version' "$(VERSION)"
	@printf '  %-18s %s (default: %s)\n' 'BPF_MODE' 'eBPF build mode: auto | native | container' "$(BPF_MODE)"
	@printf '  %-18s %s (default: %s)\n' 'TEST_FLAGS' 'Extra flags for go test' "$(TEST_FLAGS)"
	@printf '  %-18s %s (default: %s)\n' 'SMOKE_BIN' 'Existing binary path for make smoke' '<temp host build>'
	@printf '  %-18s %s (default: %s)\n' 'SMOKE_EXPECT_BPF' 'Require embedded_bpf=true in make smoke (0|1)' "$(SMOKE_EXPECT_BPF)"
