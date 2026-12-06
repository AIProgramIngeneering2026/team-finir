#!/bin/sh
set -eu

coverage_file="$(mktemp)"
trap 'rm -f "$coverage_file"' EXIT HUP INT TERM

go test -race -coverprofile="$coverage_file" ./internal/core
coverage="$(go tool cover -func="$coverage_file" | awk '$1 == "total:" { gsub("%", "", $3); print $3 }')"
if [ -z "$coverage" ]; then
	echo "could not read internal/core coverage" >&2
	exit 1
fi
if ! awk -v coverage="$coverage" 'BEGIN { exit !(coverage >= 75) }'; then
	echo "internal/core coverage ${coverage}% is below the 75% threshold" >&2
	exit 1
fi
echo "internal/core coverage: ${coverage}% (minimum 75%)"

go test -race ./...
