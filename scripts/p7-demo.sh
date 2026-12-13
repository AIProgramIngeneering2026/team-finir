#!/bin/sh
set -eu

base_url="${BASE_URL:-http://localhost:${APP_PORT:-8080}}"
manifest="$(dirname "$0")/../examples/p7-demo/go.mod"
request_id="p7-demo-create-$(date +%s)"

created="$(curl --fail --silent --show-error \
	-H "X-Request-ID: $request_id" \
	-F 'project=p7-demo' \
	-F "file=@$manifest;filename=go.mod" \
	"$base_url/v1/scans")"
scan_id="$(printf '%s' "$created" | sed -n 's/.*"id":"\([^"]*\)".*/\1/p')"
if [ -z "$scan_id" ]; then
	echo "create response did not contain a scan id: $created" >&2
	exit 1
fi

attempt=0
while [ "$attempt" -lt 30 ]; do
	status_body="$(curl --fail --silent --show-error \
		-H "X-Request-ID: p7-demo-get-$attempt-$(date +%s)" \
		"$base_url/v1/scans/$scan_id")"
	case "$status_body" in
		*'"status":"done"'*|*'"status":"partial"'*)
			printf '%s\n' "$status_body"
			exit 0
			;;
		*'"status":"failed"'*|*'"status":"cancelled"'*)
			printf '%s\n' "$status_body" >&2
			exit 1
			;;
	esac
	attempt=$((attempt + 1))
	sleep 1
done

echo "scan $scan_id did not finish within 30 seconds" >&2
exit 1
