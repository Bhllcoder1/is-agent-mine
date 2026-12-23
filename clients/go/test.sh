#!/bin/sh
# Run gofmt, go vet and go test in Docker, against the vectors and a real Python
# server. Nothing is written to the project and no port is opened on this machine.
# Usage: sh test.sh [Go image]
set -eu
export MSYS_NO_PATHCONV=1 # for Git Bash on Windows
root=$(cd "$(dirname "$0")/../.." && (pwd -W 2>/dev/null || pwd))
go=${1:-golang:1.25-alpine}
name=${TEST_PREFIX:-is-agent-mine-go}-$$

cleanup() {
	docker rm -f "$name-h11" "$name-httptools" >/dev/null 2>&1 || true
	docker network rm "$name" >/dev/null 2>&1 || true
	docker volume rm "$name-h11" "$name-httptools" >/dev/null 2>&1 || true
}
trap cleanup EXIT
trap 'exit 1' INT TERM

docker network create "$name" >/dev/null
for http in h11 httptools; do
	docker run -d --name "$name-$http" --network "$name" --network-alias "$http" \
		-v "$root:/project:ro" -v "$name-$http:/shared" \
		-e PYTHONPATH=/project/src -e PYTHONDONTWRITEBYTECODE=1 python:3.12-slim \
		sh -c "pip install -q --root-user-action=ignore uvicorn httptools && exec python /project/clients/go/testdata/server.py /shared $http" \
		>/dev/null
done
for http in h11 httptools; do
	i=0
	until docker exec "$name-$http" python -c "import socket; socket.create_connection(('127.0.0.1', 8000), 1)" 2>/dev/null; do
		i=$((i + 1))
		if [ "$i" -ge 60 ]; then
			docker logs "$name-$http"
			exit 1
		fi
		sleep 1
	done
done
docker run --rm --name "$name-go" --network "$name" -v "$root:/project:ro" -w /project/clients/go \
	-v "$name-h11:/shared/h11:ro" -v "$name-httptools:/shared/httptools:ro" -e IS_AGENT_MINE_TEST_SERVERS=/shared "$go" \
	sh -c 'go version && test -z "$(gofmt -l . | tee /dev/stderr)" && go vet ./... && go test -count=1 -v -cover ./...'
