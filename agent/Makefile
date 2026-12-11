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

.PHONY: build release vet fmt clean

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
			-o $(OUT)/$(BINARY)-$$os-$$arch$$suffix .; \
	done
	@ls -la $(OUT)
	@if [ -n "$(RELEASE_PRIVKEY)" ]; then \
		RELEASE_VERSION="$(VERSION)" ./sign_release.sh $(RELEASE_PRIVKEY) $(OUT)/f0-deception-agent-*; \
	fi

clean:
	rm -rf $(OUT)
