all: build

build: build-win build-mac build-linux-amd64 build-linux-arm64 build-freebsd-amd64 build-freebsd-arm64

# The binaries a release publishes: each one runs the known-answer set on a hosted runner before it
# is published. FreeBSD has no such runner, so it is built from source and not published.
build-release: build-win build-mac build-linux-amd64 build-linux-arm64

format:
	go fmt -x ./...

build-win:
	GOOS=windows GOARCH=amd64 go build -trimpath -o ./bin/recovery-tool.exe ./

build-mac:
	GOOS=darwin GOARCH=arm64 go build -trimpath -o ./bin/recovery-tool-mac ./

build-linux-amd64:
	GOOS=linux GOARCH=amd64 go build -trimpath -o ./bin/recovery-tool-linux-amd64 ./

build-linux-arm64:
	GOOS=linux GOARCH=arm64 go build -trimpath -o ./bin/recovery-tool-linux-arm64 ./

build-linux: build-linux-amd64 build-linux-arm64

build-freebsd-amd64:
	GOOS=freebsd GOARCH=amd64 go build -trimpath -o ./bin/recovery-tool-freebsd-amd64 ./

build-freebsd-arm64:
	GOOS=freebsd GOARCH=arm64 go build -trimpath -o ./bin/recovery-tool-freebsd-arm64 ./

build-freebsd: build-freebsd-amd64 build-freebsd-arm64

sandbox:
	sh ./try-sandbox.sh

test:
	go test -race ./...

.PHONY: build build-release build-win build-linux-amd64 build-linux-arm64 build-linux build-freebsd-amd64 build-freebsd-arm64 build-freebsd build-mac sandbox test
