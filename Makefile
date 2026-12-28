.PHONY: all build build-web build-helper build-go build-linux build-linux-go build-macos build-macos-go build-all test clean dev-backend dev-frontend test-cluster-up test-cluster-down

BINARY := bin/webops
VERSION ?= dev
COMMIT := $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
BUILD_TIME := $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.buildTime=$(BUILD_TIME)

all: build

build-web:
	cd web && npm install && npm run build
	rm -rf internal/embed/dist
	mkdir -p internal/embed/dist
	cp -R web/dist/* internal/embed/dist/

build-helper:
	mkdir -p internal/netdebug/helperbin/assets
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o internal/netdebug/helperbin/assets/webops-nethelper-linux-amd64 ./cmd/webops-nethelper
	gzip -9 -f internal/netdebug/helperbin/assets/webops-nethelper-linux-amd64
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags="-s -w" -o internal/netdebug/helperbin/assets/webops-nethelper-linux-arm64 ./cmd/webops-nethelper
	gzip -9 -f internal/netdebug/helperbin/assets/webops-nethelper-linux-arm64
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -ldflags="-s -w" -o internal/netdebug/helperbin/assets/webops-nethelper-darwin-arm64 ./cmd/webops-nethelper
	gzip -9 -f internal/netdebug/helperbin/assets/webops-nethelper-darwin-arm64
	CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -ldflags="-s -w" -o internal/netdebug/helperbin/assets/webops-nethelper-darwin-amd64 ./cmd/webops-nethelper
	gzip -9 -f internal/netdebug/helperbin/assets/webops-nethelper-darwin-amd64

build-go: build-helper
	mkdir -p bin
	CGO_ENABLED=0 go build -ldflags="$(LDFLAGS)" -o $(BINARY) ./cmd/webops

build: build-web build-go
	@echo "Built single-binary WebOps at ./$(BINARY)"

build-linux-go: build-helper
	mkdir -p bin
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="$(LDFLAGS)" -o bin/webops-linux-amd64 ./cmd/webops
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags="$(LDFLAGS)" -o bin/webops-linux-arm64 ./cmd/webops

build-macos-go: build-helper
	mkdir -p bin
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -ldflags="$(LDFLAGS)" -o bin/webops-darwin-arm64 ./cmd/webops
	CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -ldflags="$(LDFLAGS)" -o bin/webops-darwin-amd64 ./cmd/webops

build-linux: build-web build-linux-go
	@echo "Built Linux binaries: bin/webops-linux-amd64, bin/webops-linux-arm64"

build-macos: build-web build-macos-go
	@echo "Built macOS binaries: bin/webops-darwin-arm64, bin/webops-darwin-amd64"

build-all: build-web build-linux-go build-macos-go
	@echo "Built all binaries in ./bin/:"
	@ls -lh bin/webops-*

test:
	go test -v -race ./...

dev-backend:
	go run ./cmd/webops --dev --tls=false --listen :8080 --data-dir ./data

dev-frontend:
	cd web && npm run dev

test-cluster-up:
	docker compose -f deploy/docker-compose.test.yml up -d --build

test-cluster-down:
	docker compose -f deploy/docker-compose.test.yml down -v

clean:
	rm -rf bin web/dist internal/embed/dist/*
	printf '<!doctype html><html><body>Build frontend with make build</body></html>\n' > internal/embed/dist/index.html
