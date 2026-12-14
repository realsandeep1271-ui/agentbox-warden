.PHONY: build test demo scan clean

build:
	go build -o bin/warden ./cmd/warden

test:
	go test ./...

demo: build
	./bin/warden demo

scan: build
	./bin/warden scan --workspace .

clean:
	rm -rf bin
