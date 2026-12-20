.PHONY: build build-all test clean

VERSION ?= 0.1.0
LDFLAGS := -s -w -X github.com/udayagravat371/ktshost/internal/protocol.Version=$(VERSION)

build:
	mkdir -p dist
	CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/termshare ./cmd/termshare

build-all:
	mkdir -p dist
	CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/termshare-linux-amd64 ./cmd/termshare
	CGO_ENABLED=0 GOOS=linux   GOARCH=arm64 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/termshare-linux-arm64 ./cmd/termshare
	CGO_ENABLED=0 GOOS=darwin  GOARCH=amd64 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/termshare-darwin-amd64 ./cmd/termshare
	CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/termshare-darwin-arm64 ./cmd/termshare
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/termshare-windows-amd64.exe ./cmd/termshare

test:
	go test -race -v ./...

clean:
	rm -rf dist
