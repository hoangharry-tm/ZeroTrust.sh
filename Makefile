# ZeroTrust.sh v2 developer tasks.
# The go.mod `go 1.26.x` directive drives toolchain selection; with
# GOTOOLCHAIN=auto (the default) `go` fetches the pinned toolchain on demand.

GO ?= go
BIN := build/zerotrust
PKGS := ./...

.PHONY: all build test race test-integration vet lint fmt fmt-check tidy tools clean

all: build test vet lint

build:
	$(GO) build -o $(BIN) ./cmd/zerotrust

# Race detector on by default: the agent and sandbox slices are concurrent.
test race:
	$(GO) test -race $(PKGS)

# Tests that drive real dependencies: Docker (sandbox), the pinned scanners
# (recon; `make tools` first) and a system Chrome (oracle). Each test skips
# when its dependency is absent; tests that bail out through internal/itest
# fail instead when ZT_REQUIRE_INTEGRATION is set, as CI does. .tools/bin goes
# first on PATH so recon uses the pinned scanners rather than older system
# installs.
test-integration:
	PATH="$(CURDIR)/.tools/bin:$$PATH" $(GO) test -race -count=1 -tags integration -timeout 45m $(PKGS)

vet:
	$(GO) vet $(PKGS)

# Requires golangci-lint v2 (see .golangci.yml).
lint:
	golangci-lint run $(PKGS)

fmt:
	$(GO) fmt $(PKGS)

# Non-mutating format check for CI.
fmt-check:
	@unformatted=$$(gofmt -l $$($(GO) list -f '{{.Dir}}' $(PKGS))); \
	if [ -n "$$unformatted" ]; then \
		echo "gofmt needed on:"; echo "$$unformatted"; exit 1; \
	fi

tidy:
	$(GO) mod tidy

# Download the pinned, checksum-verified scanners into ./.tools/bin (gitignored).
# `zerotrust doctor` finds them there automatically.
tools:
	bash scripts/install-tools.sh

clean:
	rm -rf build
