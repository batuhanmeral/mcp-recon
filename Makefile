GO ?= go
VERSION ?= dev
PLATFORMS ?= linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64
DIST ?= dist
# VERSION may come from a git tag: recipes read it from the environment and
# validate it before use instead of expanding it into shell source.
export VERSION PLATFORMS DIST GO

.PHONY: build test lint check fmt release clean
build:
	$(GO) build -trimpath -o bin/mcp-recon ./cmd/mcp-recon

test:
	$(GO) test -race -count=1 ./...

lint:
	@test -z "$$(gofmt -l cmd internal)" || (gofmt -l cmd internal; exit 1)
	$(GO) vet ./...

check: lint test build

fmt:
	gofmt -w cmd internal

# Cross-compiles static binaries and writes one archive per platform plus SHA256SUMS.
# Requires GNU tar, zip and sha256sum; archive metadata is normalized so that
# rebuilding the same commit with the same toolchain yields identical archives.
release:
	@set -e; \
	ver=$${VERSION#v}; \
	if ! printf '%s\n' "$$ver" | grep -Eqx '[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?'; then \
		echo "VERSION must be semantic, e.g. make release VERSION=v1.0.0"; exit 1; \
	fi; \
	rm -rf "$$DIST"; \
	for platform in $$PLATFORMS; do \
		os=$${platform%/*}; arch=$${platform#*/}; \
		name=mcp-recon_$${ver}_$${os}_$${arch}; \
		ext=; [ "$$os" = windows ] && ext=.exe; \
		mkdir -p "$$DIST/$$name"; \
		echo "building $$name"; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch "$$GO" build -trimpath \
			-ldflags "-s -w -buildid= -X github.com/batuhanmeral/mcp-recon/internal/model.Version=$$ver" \
			-o "$$DIST/$$name/mcp-recon$$ext" ./cmd/mcp-recon; \
		cp LICENSE README.md "$$DIST/$$name/"; \
		touch -d @0 "$$DIST/$$name" "$$DIST/$$name"/*; \
		if [ "$$os" = windows ]; then \
			(cd "$$DIST" && LC_ALL=C TZ=UTC zip -qX -D "$$name.zip" $$(LC_ALL=C ls -d "$$name"/* | sort)); \
		else \
			tar -C "$$DIST" --sort=name --owner=0 --group=0 --numeric-owner --mtime=@0 -cf - "$$name" | gzip -n > "$$DIST/$$name.tar.gz"; \
		fi; \
		rm -rf "$$DIST/$$name"; \
	done; \
	cd "$$DIST" && sha256sum mcp-recon_* > SHA256SUMS

clean:
	rm -rf bin $(DIST)
