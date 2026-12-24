all: build

# Release builds are reproducible: the same commit gives byte-identical binaries on any machine.
# CI builds every target twice, in two different environments, and fails if any byte differs
# (see docs/release.md).
#
# - GOTOOLCHAIN: exactly the toolchain named by the toolchain line in go.mod. A different
#   local Go downloads that toolchain (checked against sum.golang.org) instead of building
#   with itself. Override with `make build GOTOOLCHAIN=local` to build with whatever Go is
#   installed; the result is then not the release build.
# - GOWORK=off and -mod=readonly: go.mod and go.sum only; no go.work file, no vendor
#   directory, and the build fails instead of editing go.mod or go.sum.
# - GOFLAGS is cleared so flags from the environment cannot change the build.
# - CGO_ENABLED=0: no C toolchain, so nothing depends on the host's compiler or libc.
# - GOAMD64 and GOARM64 are the defaults, written out so the environment cannot raise them.
# - -trimpath and -buildvcs=false: no file system paths and no git state in the binary.
# - -ldflags "-s -w -buildid=": no symbol table, no DWARF and an empty build ID. Stack traces
#   in panics still name functions and lines.
#
# The tool prints no version, so nothing reads the VCS information this leaves out.
GO_TOOLCHAIN := $(shell sed -n 's/^toolchain //p' go.mod)
$(if $(GO_TOOLCHAIN),,$(error go.mod has no toolchain line: the release build needs an exact toolchain, such as "toolchain go1.27.5"))
GOTOOLCHAIN := $(GO_TOOLCHAIN)
GOBUILD = GOTOOLCHAIN=$(GOTOOLCHAIN) GOWORK=off GOFLAGS= CGO_ENABLED=0 GOAMD64=v1 GOARM64=v8.0 \
	go build -mod=readonly -trimpath -buildvcs=false -ldflags="-s -w -buildid="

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
