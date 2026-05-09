.PHONY: test vet build docker-build clean

test:
	go test -race ./...

vet:
	go vet ./...

build:
	mkdir -p bin
	CGO_ENABLED=0 go build -trimpath -ldflags="-w -s" -o bin/omniparser-bridge ./cmd/omniparser-bridge

docker-build:
	docker build -t omniparser-bridge:local .

clean:
	rm -rf bin coverage.out
