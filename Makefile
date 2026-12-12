# ZeroTrust.sh v2 developer tasks.
# The go.mod `go 1.26.x` directive drives toolchain selection; with
# GOTOOLCHAIN=auto (the default) `go` fetches the pinned toolchain on demand.

GO ?= go
BIN := build/zerotrust
PKGS := ./...

.PHONY: all build test race vet lint fmt fmt-check tidy clean

all: build test vet lint

build:
	$(GO) build -o $(BIN) ./cmd/zerotrust

# Race detector on by default: the agent and sandbox slices are concurrent.
test race:
	$(GO) test -race $(PKGS)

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

clean:
	rm -rf build
