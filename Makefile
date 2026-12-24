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

# CycloneDX SBOM generator, pinned by version. `go install` checks the module against go.sum
# data from sum.golang.org, so the pinned version is also a pinned checksum.
CYCLONEDX_GOMOD_VERSION := v1.12.0
# The directory names the version, so changing CYCLONEDX_GOMOD_VERSION installs it again.
CYCLONEDX_GOMOD_BIN := $(CURDIR)/.tools/cyclonedx-gomod-$(CYCLONEDX_GOMOD_VERSION)
CYCLONEDX_GOMOD := $(CYCLONEDX_GOMOD_BIN)/cyclonedx-gomod
# The same build constraints as GOBUILD, so each SBOM lists the modules linked into its binary.
SBOM = GOTOOLCHAIN=$(GOTOOLCHAIN) GOWORK=off GOFLAGS= CGO_ENABLED=0 \
	$(CYCLONEDX_GOMOD) app -json -licenses -std -noserial -notimestamp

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

# One CycloneDX SBOM per release binary, in bin/sbom/<binary>.cdx.json: the modules differ by
# target. No serial number or timestamp, so the same commit gives the same SBOMs. Run it from a
# git clone (not a linked worktree): cyclonedx-gomod derives a pseudo-version for the main
# module from git. scripts/release/package.sh replaces it with the release version in the
# published copies (make dist does the same with VERSION); bin/sbom keeps the derived one.
sbom: $(CYCLONEDX_GOMOD)
	mkdir -p bin/sbom
	GOOS=windows GOARCH=amd64 $(SBOM) -output bin/sbom/recovery-tool.exe.cdx.json .
	GOOS=darwin GOARCH=arm64 $(SBOM) -output bin/sbom/recovery-tool-mac.cdx.json .
	GOOS=linux GOARCH=amd64 $(SBOM) -output bin/sbom/recovery-tool-linux-amd64.cdx.json .
	GOOS=linux GOARCH=arm64 $(SBOM) -output bin/sbom/recovery-tool-linux-arm64.cdx.json .
	GOOS=freebsd GOARCH=amd64 $(SBOM) -output bin/sbom/recovery-tool-freebsd-amd64.cdx.json .
	GOOS=freebsd GOARCH=arm64 $(SBOM) -output bin/sbom/recovery-tool-freebsd-arm64.cdx.json .

$(CYCLONEDX_GOMOD):
	GOBIN=$(CYCLONEDX_GOMOD_BIN) GOTOOLCHAIN=$(GOTOOLCHAIN) GOWORK=off GOFLAGS= \
		go install github.com/CycloneDX/cyclonedx-gomod/cmd/cyclonedx-gomod@$(CYCLONEDX_GOMOD_VERSION)

# The files a release publishes, in dist/ (which must not exist yet): archives, SBOMs and
# SHA256SUMS (see scripts/release/package.sh). VERSION is required and checked before anything
# is built; SOURCE_DATE_EPOCH defaults to the commit time. Needs GNU tar, gzip and coreutils
# (Linux) and jq.
dist:
	@test -n "$(VERSION)" || { echo "usage: make dist VERSION=1.2.3" >&2; exit 2; }
	@test ! -e dist || { echo "error: dist/ already exists; remove it first" >&2; exit 2; }
	$(MAKE) build sbom
	SOURCE_DATE_EPOCH=$${SOURCE_DATE_EPOCH:-$$(git log -1 --format=%ct)} \
		./scripts/release/package.sh "$(VERSION)" bin dist

sandbox:
	sh ./try-sandbox.sh

test:
	go test -race ./...

.PHONY: build sbom dist build-win build-linux-amd64 build-linux-arm64 build-linux build-freebsd-amd64 build-freebsd-arm64 build-freebsd build-mac sandbox test
