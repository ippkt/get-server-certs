BINARY := get-server-certs
CGO_ENABLED := 0

.PHONY: all build test clean

all: build

build:
	CGO_ENABLED=$(CGO_ENABLED) go build -ldflags="-s -w" -o $(BINARY) .

test:
	CGO_ENABLED=$(CGO_ENABLED) go test -v ./...

clean:
	rm -f $(BINARY) cert*.cer
