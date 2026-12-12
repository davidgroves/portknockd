CGO_ENABLED ?= 0
GOTOOLCHAIN ?= auto
GOFLAGS ?= -trimpath -buildvcs=false
LDFLAGS ?= -s -w
export GOTOOLCHAIN
BIN_DIR ?= bin

# Dynamic version from git tags (uv-dynamic-versioning style). See scripts/git-version.sh.
GIT_VERSION_SCRIPT := ./scripts/git-version.sh
VERSION ?= $(shell $(GIT_VERSION_SCRIPT) version)
COMMIT  ?= $(shell $(GIT_VERSION_SCRIPT) commit)
DATE    ?= $(shell $(GIT_VERSION_SCRIPT) date)

LDFLAGS_FULL = $(LDFLAGS) \
	-X github.com/davidgroves/portknockd/internal/version.Version=$(VERSION) \
	-X github.com/davidgroves/portknockd/internal/version.Commit=$(COMMIT) \
	-X github.com/davidgroves/portknockd/internal/version.Date=$(DATE)

.PHONY: all build build-daemon build-client test lint vet integration image clean tidy version

all: build

version:
	@echo "version=$(VERSION)"
	@echo "commit=$(COMMIT)"
	@echo "date=$(DATE)"

build: build-daemon build-client

build-daemon:
	@chmod +x $(GIT_VERSION_SCRIPT)
	CGO_ENABLED=$(CGO_ENABLED) go build $(GOFLAGS) -ldflags '$(LDFLAGS_FULL)' -o $(BIN_DIR)/portknockd ./cmd/portknockd

build-client:
	@chmod +x $(GIT_VERSION_SCRIPT)
	CGO_ENABLED=$(CGO_ENABLED) go build $(GOFLAGS) -ldflags '$(LDFLAGS_FULL)' -o $(BIN_DIR)/portknock ./cmd/portknock

test:
	CGO_ENABLED=$(CGO_ENABLED) go test ./... -count=1

vet:
	go vet ./...

lint:
	@command -v golangci-lint >/dev/null && golangci-lint run ./... || echo "golangci-lint not installed; skipping"

integration:
	chmod +x ./scripts/integration.sh $(GIT_VERSION_SCRIPT)
	./scripts/integration.sh

e2e-up:
	chmod +x ./scripts/e2e/*.sh $(GIT_VERSION_SCRIPT)
	./scripts/e2e/up.sh

e2e-test:
	chmod +x ./scripts/e2e/*.sh $(GIT_VERSION_SCRIPT)
	./scripts/e2e/test.sh

e2e-down:
	chmod +x ./scripts/e2e/*.sh
	./scripts/e2e/down.sh

image:
	chmod +x $(GIT_VERSION_SCRIPT)
	docker build \
		--build-arg VERSION="$(VERSION)" \
		--build-arg COMMIT="$(COMMIT)" \
		--build-arg DATE="$(DATE)" \
		-t portknockd:local .

tidy:
	go mod tidy

clean:
	rm -rf $(BIN_DIR) dist
