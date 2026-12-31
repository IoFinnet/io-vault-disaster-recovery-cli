all: build

# Release builds use go.mod and go.sum only: GOWORK=off ignores any go.work file, and
# -mod=readonly fails instead of editing go.mod or go.sum and never builds from a vendor
# directory, even one that exists.
GOBUILD = GOWORK=off go build -mod=readonly -trimpath

build: build-win build-mac build-linux-amd64 build-linux-arm64 build-freebsd-amd64 build-freebsd-arm64

format:
	go fmt -x ./...

build-win:
	GOOS=windows GOARCH=amd64 $(GOBUILD) -o ./bin/recovery-tool.exe ./

build-mac:
	GOOS=darwin GOARCH=arm64 $(GOBUILD) -o ./bin/recovery-tool-mac ./

build-linux-amd64:
	GOOS=linux GOARCH=amd64 $(GOBUILD) -o ./bin/recovery-tool-linux-amd64 ./

build-linux-arm64:
	GOOS=linux GOARCH=arm64 $(GOBUILD) -o ./bin/recovery-tool-linux-arm64 ./

build-linux: build-linux-amd64 build-linux-arm64

build-freebsd-amd64:
	GOOS=freebsd GOARCH=amd64 $(GOBUILD) -o ./bin/recovery-tool-freebsd-amd64 ./

build-freebsd-arm64:
	GOOS=freebsd GOARCH=arm64 $(GOBUILD) -o ./bin/recovery-tool-freebsd-arm64 ./

build-freebsd: build-freebsd-amd64 build-freebsd-arm64

sandbox:
	sh ./try-sandbox.sh

test:
	go test -race ./...

.PHONY: build build-win build-linux-amd64 build-linux-arm64 build-linux build-freebsd-amd64 build-freebsd-arm64 build-freebsd build-mac sandbox test
