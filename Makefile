BINARY := warden
# La version vient de l'etiquette posee sur le commit. Hors etiquette, le
# binaire se declare dev au lieu d'annoncer une version qui n'existe pas.
VERSION ?= $(or $(patsubst v%,%,$(shell git describe --tags --exact-match --dirty 2>/dev/null)),dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: fmt vet test build check clean

fmt:
	gofmt -w .

vet:
	go vet ./...

test:
	go test ./... -count=1

build:
	go build -ldflags "$(LDFLAGS)" -o $(BINARY) ./cmd/warden

check: fmt vet test build

clean:
	rm -f $(BINARY) $(BINARY).exe
	rm -rf dist
