PREFIX ?= $(HOME)/.local
BIN := $(PREFIX)/bin/james
VERSION ?= $(patsubst v%,%,$(shell git describe --tags --always --dirty 2>/dev/null || echo dev))
ARCHIVE := james-darwin-arm64.tar.gz

# Set with flags because Go's build cache ignores MACOSX_DEPLOYMENT_TARGET.
CGO_MIN_MACOS := -O2 -g -mmacosx-version-min=14.0

.PHONY: build install test dist release

# The hardened runtime keeps other processes, even root, from reading the daemon's memory.
build:
	CGO_CFLAGS="$(CGO_MIN_MACOS)" CGO_LDFLAGS="$(CGO_MIN_MACOS)" \
		go build -trimpath -ldflags "-X main.version=$(VERSION)" -o bin/james ./cmd/james
	codesign --force --sign - --options runtime --entitlements cmd/james/entitlements.plist bin/james

# Replace rather than overwrite: rewriting a signed binary in place gets it killed.
install: build
	mkdir -p $(PREFIX)/bin
	cp bin/james $(BIN).tmp
	mv -f $(BIN).tmp $(BIN)

test:
	go test ./...

dist: build
	rm -rf dist
	mkdir dist
	COPYFILE_DISABLE=1 tar -czf dist/$(ARCHIVE) LICENSE README.md -C bin james
	cd dist && shasum -a 256 $(ARCHIVE) > SHA256SUMS
	scripts/check-dist.sh dist/$(ARCHIVE) "$(VERSION)"

# VERSION must be given here: the git describe default also looks like a version.
release:
	scripts/release.sh "$(if $(filter file,$(origin VERSION)),,$(VERSION))"
