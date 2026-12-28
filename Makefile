.DEFAULT_GOAL := build

GO ?= go
GOFMT ?= gofmt
CLANG ?= clang
CC ?= cc
DOCKER ?= docker
PYTHON ?= python3

# The desktop and gateway must build independently, even inside a go.work.
export GOWORK := off
DIST_DIR ?= dist
DESKTOP_DIR := apps/desktop
CLATCH_PREVIEW_DIR ?= $(DIST_DIR)/previews
MACOS_ZIP_SUFFIX ?= -adhoc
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
LINUX_DESKTOP_ARCHES := amd64 arm64
DARWIN_ARCHES := arm64 amd64
WINDOWS_ARCHES := amd64 arm64
LINUX_BINARIES := $(addprefix $(DIST_DIR)/clatch-linux-,$(LINUX_ARCHES))
DARWIN_BINARIES := $(addprefix $(DIST_DIR)/clatch-darwin-,$(DARWIN_ARCHES))
WINDOWS_BINARIES := $(patsubst %,$(DIST_DIR)/clatch-windows-%.exe,$(WINDOWS_ARCHES))
WINDOWS_DESKTOP_BINARIES := $(patsubst %,$(DIST_DIR)/clatch-desktop-windows-%.exe,$(WINDOWS_ARCHES))
LINUX_DESKTOP_PACKAGES := $(patsubst %,$(DIST_DIR)/clatch-desktop-linux-%.tar.gz,$(LINUX_DESKTOP_ARCHES))
MACOS_DESKTOP_ZIPS := $(patsubst %,$(DIST_DIR)/clatch-desktop-darwin-%$(MACOS_ZIP_SUFFIX).zip,$(DARWIN_ARCHES))
CLI_BINARIES := $(LINUX_BINARIES) $(DARWIN_BINARIES) $(WINDOWS_BINARIES)
RELEASE_BINARIES := $(CLI_BINARIES) $(WINDOWS_DESKTOP_BINARIES) $(LINUX_DESKTOP_PACKAGES)
CHECKSUMS_FILE := $(DIST_DIR)/SHA256SUMS

GO_SRC_DIRS := cmd internal
BUILD_SOURCES := $(shell find $(GO_SRC_DIRS) -name '*.go') go.mod go.sum
OPENWRT_SCRIPTS := deploy/openwrt/clatch_static.sh deploy/openwrt/generate-dhcp.sh deploy/openwrt/clatch-reconnect.init

LINUX_GO_TARGETS := linux/amd64 linux/arm64 linux/arm/7 linux/riscv64
CROSS_NONLINUX_TARGETS := darwin/arm64 darwin/amd64 freebsd/amd64 $(addprefix windows/,$(WINDOWS_ARCHES))
VET_TARGETS := $(LINUX_GO_TARGETS) $(CROSS_NONLINUX_TARGETS)

LDFLAGS := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.buildTime=$(BUILD_TIME)
GO_BUILD_FLAGS := -trimpath -ldflags='$(LDFLAGS)'
DESKTOP_BUILD_FLAGS := -trimpath -tags=mygo_noinspector,mygo_nodownload
DESKTOP_VERSION := -X clatch-gateway/internal/desktopupdate.buildStamp=clatch-desktop-version[$(VERSION)]
DESKTOP_LDFLAGS := -s -w -X github.com/egoist/mygo.production=1 $(DESKTOP_VERSION)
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

.PHONY: help build linux linux-desktop darwin windows windows-cli windows-desktop bpf bpf-container release release-cli checksums verify-checksums finalize-release clean \
	fmt fmt-check vet vet-all vet-bpf test test-bpf bench check-cross check-sh smoke verify verify-quick \
	all macos macos-all release-binaries

##@ Build

build: $(HOST_BINARY) ## Build native binary for the current host (default)

linux: $(LINUX_BINARIES) ## Build all Linux/OpenWrt binaries with embedded eBPF

linux-desktop: $(LINUX_DESKTOP_PACKAGES) ## Package the Linux desktop, helper and gateway installer (amd64, arm64)

darwin: $(DARWIN_BINARIES) ## Build all macOS binaries (arm64, amd64)

windows: windows-cli $(WINDOWS_DESKTOP_BINARIES) ## Build Windows CLI and desktop executables (amd64, arm64)

windows-cli: $(WINDOWS_BINARIES) ## Build Windows CLI executables (amd64, arm64)

windows-desktop: ## Package Windows executables with icons and manifests (amd64, arm64)
	@GO="$(GO)" MYGO_LDFLAGS="$(DESKTOP_VERSION)" bash $(DESKTOP_DIR)/packaging/windows/package.sh "$(abspath $(DIST_DIR))" "$(VERSION)"

bpf: $(BPF_OBJECT) ## Build eBPF object (BPF_MODE=auto|native|container)

bpf-container: ## Force-rebuild eBPF object inside the Debian container
	$(build_bpf_container)

release-cli: $(CLI_BINARIES) ## Build the eight CLI binaries without the desktop toolchain

release: $(RELEASE_BINARIES) $(CHECKSUMS_FILE) ## Build CLI, Windows and Linux desktop releases with SHA256SUMS

checksums: $(CHECKSUMS_FILE) ## Generate dist/SHA256SUMS for release binaries

verify-checksums: ## Verify the current SHA256SUMS without regenerating it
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
macos: $(DIST_DIR)/clatch-darwin-$(HOST_ARCH) ## Build only the macOS CLI for the current architecture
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

# Only a Mac can sign and notarize Mach-O binaries. Stage each CLI so a
# signing failure never replaces an existing release asset with unsigned bytes.
ifeq ($(shell $(GO) env GOHOSTOS),darwin)
.PHONY: force-darwin-sign
force-darwin-sign:

$(DIST_DIR)/clatch-darwin-%: force-darwin-sign
	$(call build_go,$(@D)/.unsigned/$(@F),GOOS=darwin GOARCH=$*,)
	@bash $(DESKTOP_DIR)/packaging/macos/package.sh cli "$(@D)/.unsigned/$(@F)" "$(@D)" "$(VERSION)"
	@mv -f "$(@D)/.unsigned/$(@F)" "$@"
else
$(DIST_DIR)/clatch-darwin-%: $(BUILD_SOURCES)
	$(call build_go,$@,GOOS=darwin GOARCH=$*,)
endif

$(DIST_DIR)/clatch-windows-%.exe: $(BUILD_SOURCES)
	$(call build_go,$@,GOOS=windows GOARCH=$*,)

$(DIST_DIR)/clatch-linux-armv7: $(BPF_OBJECT) $(BUILD_SOURCES)
	$(call build_go,$@,GOOS=linux GOARCH=arm GOARM=7,-tags embedded_bpf)

$(DIST_DIR)/clatch-linux-%: $(BPF_OBJECT) $(BUILD_SOURCES)
	$(call build_go,$@,GOOS=linux GOARCH=$*,-tags embedded_bpf)

ifeq ($(filter linux darwin windows,$(HOST_OS)),)
$(HOST_BINARY): $(BUILD_SOURCES)
	$(call build_go,$@,GOOS=$(HOST_OS) GOARCH=$(HOST_ARCH),)
endif

# Hash only explicitly selected assets. The publication job receives completed
# binaries and signed packages from other runners and must never rebuild them.
define write_checksums
	@set -e; cd "$(DIST_DIR)"; \
	tmp="$$(mktemp .SHA256SUMS.XXXXXX)"; trap 'rm -f "$$tmp"' EXIT; \
	if command -v sha256sum >/dev/null 2>&1; then \
		sha256sum $(notdir $(1)) > "$$tmp"; \
	else \
		shasum -a 256 $(notdir $(1)) > "$$tmp"; \
	fi; \
	chmod 0644 "$$tmp"; mv "$$tmp" SHA256SUMS
endef

$(CHECKSUMS_FILE): $(RELEASE_BINARIES)
	$(call write_checksums,$(RELEASE_BINARIES))

finalize-release: ## Hash all prebuilt CLI and desktop packages without rebuilding
	$(call write_checksums,$(RELEASE_BINARIES) $(MACOS_DESKTOP_ZIPS))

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

verify: fmt-check vet-all test check-cross check-sh smoke ## Verify the root module without desktop dependencies
	@printf '\nRoot module verification passed.\n'

verify-all: verify desktop-verify ## Verify the root and desktop modules

verify-quick: fmt-check vet test check-sh smoke ## Run fast verification gate
ifneq ($(HOST_OS),linux)
	@printf '==> go vet (linux/amd64)\n'
	GOOS=linux GOARCH=amd64 $(GO) vet ./...
endif
	@printf '\nQuick verification gate passed.\n'

##@ MyGo desktop

.PHONY: desktop-verify desktop-preview macos-menu macos-packages force-desktop

# Let Go track embedded resources and local module dependencies. A static
# Makefile list of .go files misses icon, translation and other asset changes.
force-desktop:

$(WINDOWS_DESKTOP_BINARIES): windows-desktop
	@test -s "$@"

# Reuse the release CLI byte for byte. Initial gateway setup needs its embedded
# BPF and must leave the managed CLI path available for `clatch install`.
$(LINUX_DESKTOP_PACKAGES): $(DIST_DIR)/clatch-desktop-linux-%.tar.gz: $(DIST_DIR)/clatch-linux-% force-desktop
	@mkdir -p "$(@D)"
	@set -e; umask 022; \
	work="$$(mktemp -d "$(abspath $(@D))/.desktop-$*.XXXXXX")"; \
	trap 'rm -rf "$$work"' EXIT; \
	name="clatch-desktop-linux-$*"; \
	dir="$$work/$$name"; mkdir "$$dir"; \
	export CGO_ENABLED=0 GOOS=linux GOARCH=$*; \
	$(GO) build -C $(DESKTOP_DIR) $(DESKTOP_BUILD_FLAGS) -ldflags='$(DESKTOP_LDFLAGS)' -o "$$dir/clatch-desktop" .; \
	$(GO) build -trimpath -ldflags='-s -w $(DESKTOP_VERSION)' -o "$$dir/clatch-desktop-helper" ./cmd/clatch-desktop-helper; \
	install -m 0755 "$<" "$$dir/clatch-installer"; \
	install -m 0755 $(DESKTOP_DIR)/packaging/linux/install.sh "$$dir/install.sh"; \
	install -m 0644 $(DESKTOP_DIR)/packaging/linux/clatch-desktop.desktop "$$dir/clatch-desktop.desktop"; \
	install -m 0644 $(DESKTOP_DIR)/assets/clatch-mark.png "$$dir/clatch-desktop.png"; \
	printf '%s\n' "$*" > "$$dir/ARCH"; \
	if tar --version | grep -q bsdtar; then set -- --uid 0 --gid 0; else set -- --owner=0 --group=0; fi; \
	COPYFILE_DISABLE=1 tar --format=ustar --numeric-owner "$$@" -czf "$$work/package.tar.gz" -C "$$work" "$$name"; \
	mv "$$work/package.tar.gz" "$@"; \
	printf 'Built %s\n' "$@"

$(DIST_DIR)/clatch-reader-darwin-%: force-desktop
	@mkdir -p "$(dir $@)"
	CGO_ENABLED=0 GOOS=darwin GOARCH=$* $(GO) build -trimpath -ldflags='-s -w -X main.version=$(VERSION)' -o "$@" ./cmd/clatch-reader
	@bash $(DESKTOP_DIR)/packaging/macos/package.sh reader "$@" "$(@D)" "$(VERSION)"

# Bind the installer and both signed payloads to this exact desktop build.
$(DIST_DIR)/clatch-desktop-darwin-%: force-desktop $(DIST_DIR)/clatch-reader-darwin-% $(DIST_DIR)/clatch-darwin-%
	@mkdir -p "$(dir $@)"
	@set -e; hashes="$$(shasum -a 256 $(DESKTOP_DIR)/packaging/macos/install-reader.sh "$(@D)/clatch-reader-darwin-$*" "$(@D)/clatch-darwin-$*")"; \
	pins="$$(printf '%s\n' "$$hashes" | cut -d ' ' -f 1 | paste -sd, -)"; \
	cd $(DESKTOP_DIR) && CGO_ENABLED=0 GOOS=darwin GOARCH=$* $(GO) build $(DESKTOP_BUILD_FLAGS) \
		-ldflags="$(DESKTOP_LDFLAGS) -X clatch-gateway/internal/client/maccli.componentVersion=$(VERSION) -X clatch-gateway/internal/client/maccli.componentDigests=$$pins" -o "$(abspath $@)" .

desktop-verify: ## Check desktop formatting, native tests, vet and all desktop targets
	@set -e; cd $(DESKTOP_DIR); \
	for script in packaging/*/*.sh; do bash -n "$$script"; done; \
	unformatted="$$($(GOFMT) -l .)"; \
	if [ -n "$$unformatted" ]; then printf 'Unformatted desktop files:\n%s\n' "$$unformatted"; exit 1; fi; \
	$(GO) test ./...; \
	for target in $(addprefix darwin/,$(DARWIN_ARCHES)) $(addprefix windows/,$(WINDOWS_ARCHES)) $(addprefix linux/,$(LINUX_DESKTOP_ARCHES)); do \
		export CGO_ENABLED=0 GOOS="$${target%/*}" GOARCH="$${target#*/}"; \
		printf '    vet/build desktop %s\n' "$$target"; \
		$(GO) vet ./...; \
		flags='$(DESKTOP_LDFLAGS)'; \
		if [ "$$GOOS" = windows ]; then flags="$$flags -H=windowsgui"; fi; \
		$(GO) build $(DESKTOP_BUILD_FLAGS) -ldflags="$$flags" -o /dev/null .; \
		if [ "$$GOOS" = linux ]; then $(GO) build -C ../.. -o /dev/null ./cmd/clatch-desktop-helper; fi; \
	done

desktop-preview: ## Render desktop fixtures without touching live protection
	@mkdir -p "$(CLATCH_PREVIEW_DIR)"
	cd $(DESKTOP_DIR) && CLATCH_PREVIEW_DIR="$(abspath $(CLATCH_PREVIEW_DIR))" $(GO) test -count=1 -run '^TestRenderPreviews$$' ./internal/ui
	@set -e; for view in windows windows-list menu whitelist blocks macos linux diagnostics settings update downloading setup paused; do for lang in en zh; do \
		png="$(CLATCH_PREVIEW_DIR)/$$view-$$lang.png"; \
		test -s "$$png" || { echo "Missing desktop preview: $$png" >&2; exit 1; }; \
	done; done

macos-menu: $(DIST_DIR)/clatch-desktop-darwin-$(HOST_ARCH) ## Build a native Clatch.app (macOS 13+)
	@bash $(DESKTOP_DIR)/packaging/macos/package.sh app "$<" "$(DIST_DIR)" "$(VERSION)"

macos-packages: $(addprefix $(DIST_DIR)/clatch-desktop-darwin-,$(DARWIN_ARCHES)) ## Package both Mac architectures, ad hoc unless signing is configured
	@set -e; for binary in $^; do \
		bash $(DESKTOP_DIR)/packaging/macos/package.sh zip "$$binary" "$(DIST_DIR)" "$(VERSION)"; \
	done

##@ Local macOS upgrade

.PHONY: macos-upgrade-plan macos-upgrade macos-local-build
MACOS_LOCAL_DIR := $(DIST_DIR)/macos-local
MACOS_LOCAL_VERSION = $(if $(filter file,$(origin VERSION)),$(shell git describe --tags --always --dirty 2>/dev/null || echo dev),$(VERSION))

# Keep release assets and any running dist/Clatch.app intact. Local builds
# use the same signing rules but never submit the checkout for notarization.
macos-local-build: ## Build the native CLI, Clatch Sentinel and menu in a separate macos-local directory
	@test "$$(uname -s)" = Darwin && test "$$($(GO) env GOOS)" = darwin && \
		test "$$($(GO) env GOARCH)" = "$(HOST_ARCH)" && test "$(HOST_ARCH)" = "$$($(GO) env GOHOSTARCH)" || \
		{ echo "Run on macOS with native GOOS and GOARCH." >&2; exit 1; }
	@test "$$(id -u)" != 0 || { echo "Run make as the desktop user without sudo." >&2; exit 1; }
	@$(MAKE) -s --no-print-directory macos macos-menu DIST_DIR="$(MACOS_LOCAL_DIR)" \
		VERSION="$(MACOS_LOCAL_VERSION)" MACOS_NOTARY_PROFILE=

macos-upgrade-plan: macos-local-build ## Build and preview a local upgrade without elevation or installation
	@bash $(DESKTOP_DIR)/packaging/macos/upgrade-local.sh plan "$(MACOS_LOCAL_DIR)/clatch-darwin-$(HOST_ARCH)"

macos-upgrade: macos-local-build ## Upgrade the installed CLI, Clatch Sentinel and menu from this checkout (run without sudo)
	@bash $(DESKTOP_DIR)/packaging/macos/upgrade-local.sh apply "$(MACOS_LOCAL_DIR)/clatch-darwin-$(HOST_ARCH)"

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
	@printf '  %-18s %s (default: %s)\n' 'CLATCH_PREVIEW_DIR' 'Desktop preview destination' "$(CLATCH_PREVIEW_DIR)"
	@printf '  %-18s %s (default: %s)\n' 'MACOS_SIGN_IDENTITY' 'Developer ID Application identity' 'ad hoc'
	@printf '  %-18s %s (default: %s)\n' 'MACOS_NOTARY_PROFILE' 'Notarytool keychain profile' 'not notarized'
