BINARY := f0-deception-agent
VERSION ?= $(shell git describe --tags --always 2>/dev/null || echo dev)
# Base64 of the raw 32-byte Ed25519 public key that verifies update manifests.
# Without it the agent never applies an update.
UPDATE_PUBKEY ?=
LDFLAGS := -s -w -X main.version=$(VERSION)
ifneq ($(UPDATE_PUBKEY),)
LDFLAGS += -X github.com/f0rt1ka/f0-deception-agent/internal/update.UpdatePublicKey=$(UPDATE_PUBKEY)
endif
OUT := bin

PLATFORMS := \
	linux/amd64 linux/arm64 \
	darwin/amd64 darwin/arm64 \
	windows/amd64

.PHONY: build release packages msi vet fmt clean

build:
	CGO_ENABLED=0 go build -ldflags '$(LDFLAGS)' -o $(OUT)/$(BINARY) .

vet:
	go vet ./...

fmt:
	gofmt -l -w .

release:
	@mkdir -p $(OUT)
	@for p in $(PLATFORMS); do \
		os=$${p%/*}; arch=$${p#*/}; \
		suffix=""; [ "$$os" = "windows" ] && suffix=".exe"; \
		echo "== $$os/$$arch"; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch \
			go build -trimpath -ldflags '$(LDFLAGS)' \
			-o $(OUT)/$(BINARY)-$$os-$$arch$$suffix . || exit 1; \
	done
	@printf '%s\n' '$(VERSION)' >$(OUT)/.version
	@ls -la $(OUT)
	@if [ -n "$(RELEASE_PRIVKEY)" ]; then \
		RELEASE_VERSION="$(VERSION)" ./sign_release.sh $(RELEASE_PRIVKEY) $(OUT)/f0-deception-agent-*; \
	fi

# The deb and rpm packages of the Linux binaries `make release` built, byte
# for byte, named f0-deception-agent-<version>-linux-<arch>.<deb|rpm>, where
# <version> is VERSION without its "v". VERSION must be a release tag
# (check_release_tag.sh) and the one `make release` wrote to $(OUT)/.version.
# File times are SOURCE_DATE_EPOCH, by default the time of the last commit,
# so a commit always gives the same bytes. nfpm is $(NFPM), a static binary
# that runs in a container with no network (packaging/in-container.sh), so
# docker is needed; see packaging/README.md.
NFPM ?= nfpm
PACKAGE_ARCHS := amd64 arm64
SOURCE_DATE_EPOCH ?= $(shell git log -1 --format=%ct 2>/dev/null)

packages:
	@./check_release_tag.sh '$(VERSION)'
	@built=$$(cat $(OUT)/.version 2>/dev/null || echo "(none recorded)"); [ "$$built" = '$(VERSION)' ] || { \
		echo "$(OUT) holds the binaries of version $$built, not $(VERSION): run make release VERSION=$(VERSION) first" >&2; exit 1; }
	@[ -n '$(SOURCE_DATE_EPOCH)' ] || { echo "no SOURCE_DATE_EPOCH: set it, or build from a git checkout" >&2; exit 1; }
	@for arch in $(PACKAGE_ARCHS); do \
		[ -f $(OUT)/$(BINARY)-linux-$$arch ] || { \
			echo "no $(OUT)/$(BINARY)-linux-$$arch: run make release VERSION=$(VERSION) first" >&2; exit 1; }; \
	done
	@SOURCE_DATE_EPOCH='$(SOURCE_DATE_EPOCH)' ./packaging/in-container.sh build '$(OUT)' '$(patsubst v%,%,$(VERSION))' '$(NFPM)'

# The MSI of the Windows binary `make release` built, byte for byte,
# $(OUT)/f0-deception-agent-<version>-windows-amd64.msi (packaging/
# f0-deception-agent.wxs). VERSION as for `make packages`; the MSI's
# ProductVersion is VERSION without its "v", padded to three numbers. wixl
# 0.106 runs in a container with no network (packaging/in-container.sh), so
# docker is needed. The MSI is not reproducible: wixl stamps each build with
# a new revision UUID and the time it ran.
msi:
	@./check_release_tag.sh '$(VERSION)'
	@built=$$(cat $(OUT)/.version 2>/dev/null || echo "(none recorded)"); [ "$$built" = '$(VERSION)' ] || { \
		echo "$(OUT) holds the binaries of version $$built, not $(VERSION): run make release VERSION=$(VERSION) first" >&2; exit 1; }
	@[ -f $(OUT)/$(BINARY)-windows-amd64.exe ] || { \
		echo "no $(OUT)/$(BINARY)-windows-amd64.exe: run make release VERSION=$(VERSION) first" >&2; exit 1; }
	@./packaging/in-container.sh msi '$(OUT)' '$(patsubst v%,%,$(VERSION))'

clean:
	rm -rf $(OUT)
