VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo 0.1.0-dev)
LDFLAGS := -s -w -X main.version=$(VERSION)
BIN     := bin

.PHONY: all test linux-amd64 linux-arm64 run clean

all: test linux-amd64 linux-arm64

test:
	go vet ./...
	go test ./... -count=1

# Pure-Go SQLite (modernc.org/sqlite) => CGO off => fully static binary.
linux-amd64:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN)/wakepc-linux-amd64 ./cmd/wakepc

linux-arm64:
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN)/wakepc-linux-arm64 ./cmd/wakepc

run:
	go run ./cmd/wakepc serve -db wakepc.db

clean:
	rm -rf $(BIN)
