BIN     ?= locker
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: build install test cross clean

build:
	go mod tidy
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN) ./cmd/locker

install: build
	install -Dm755 $(BIN) $(HOME)/.local/bin/$(BIN)

test:
	go test ./...

# static binaries for the machines you use (the Python version needed a
# separately compiled liboqs per architecture; Go does not)
cross:
	GOOS=linux  GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BIN)-linux-amd64  ./cmd/locker
	GOOS=linux  GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BIN)-linux-arm64  ./cmd/locker
	GOOS=darwin GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BIN)-darwin-arm64 ./cmd/locker

clean:
	rm -rf $(BIN) dist
