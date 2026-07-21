MODULE := github.com/deeproot/cpni-strip
BIN    := bin/cpni-strip
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
LDFLAGS := -X main.version=$(VERSION) -X main.commit=$(COMMIT)

.PHONY: all build test vet fmt tidy run clean bench fuzz-smoke fuzz-nightly

all: build

build:
	@mkdir -p bin
	go build -ldflags "$(LDFLAGS)" -o $(BIN) ./cmd/cpni-strip

test:
	go test ./...

bench:
	go test ./internal/pipeline/ -bench=BenchmarkPipeline -benchmem -count=1

# Short fuzz run for CI / local smoke (T9.1).
fuzz-smoke:
	go test ./internal/dissect/sip/ -fuzz=FuzzSanitizeMessage -fuzztime=5s -run=^$
	go test ./internal/dissect/diameter/ -fuzz=FuzzSanitizeMessage -fuzztime=5s -run=^$
	go test ./internal/pcapio/ -fuzz=FuzzOpenReaderBytes -fuzztime=5s -run=^$

# ~1h nightly fuzz budget split across packages.
fuzz-nightly:
	go test ./internal/dissect/sip/ -fuzz=FuzzSanitizeMessage -fuzztime=20m -run=^$
	go test ./internal/dissect/diameter/ -fuzz=FuzzSanitizeMessage -fuzztime=20m -run=^$
	go test ./internal/pcapio/ -fuzz=FuzzOpenReaderBytes -fuzztime=20m -run=^$

vet:
	go vet ./...

fmt:
	gofmt -w .

tidy:
	go mod tidy

run: build
	./$(BIN) --help

clean:
	rm -rf bin dist coverage.out
