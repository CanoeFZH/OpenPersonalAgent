#!/bin/sh
# Shared lightweight health probe for pa-billing-gateway and pa-pay-portal.
# Uses curl + jq (~4 MiB RSS, ~15ms) instead of spawning a Python interpreter inside a 128 MiB / 0.25 CPU container.
# Zero temp files (compatible with strict read-only rootfs), strict IPv4/port validation without globbing,
# HTTP 200 + JSON `.ok == true` + exact `.service`, zero proxies, zero redirects, hard byte cap even on chunked bodies.
#
# Usage:
#   billing_health.sh --supports-role
#   billing_health.sh --role billing [BILLING_PORT]
#   billing_health.sh --role portal [PAY_IP] [PAY_PORT]
#   billing_health.sh [PAY_IP [PAY_PORT [BILLING_PORT]]]   # legacy combined mode
set -eu

MAX_BODY_BYTES=16384

validate_port() {
    case "$1" in
        ''|*[!0-9]*|0[0-9]*|??????*) return 1 ;;
    esac
    [ "$1" -ge 1 ] && [ "$1" -le 65535 ]
}

validate_ipv4() {
    ip="$1"
    case "$ip" in
        ''|*[!0-9.]*|.*|*.|*..*) return 1 ;;
    esac
    old_ifs="$IFS"
    set -f
    IFS='.'
    set -- $ip
    IFS="$old_ifs"
    set +f
    [ "$#" -eq 4 ] || return 1
    for oct in "$1" "$2" "$3" "$4"; do
        case "$oct" in
            ''|0[0-9]*|????*) return 1 ;;
        esac
        [ "$oct" -ge 0 ] && [ "$oct" -le 255 ] || return 1
    done
    return 0
}

probe_one() {
    url="$1"
    expected_service="$2"
    # Keep binary body bytes out of shell variables. A short transfer can emit
    # HTTP 200 before curl exits nonzero. Mark that failure inside the pipeline.
    # Read one extra byte past the largest valid body + four-byte status suffix
    # so clipping can never turn an oversized stream into an accepted response.
    {
        curl -q --silent --noproxy '*' --max-redirs 0 \
            --connect-timeout 2 --max-time 4 --max-filesize "$MAX_BODY_BYTES" \
            --write-out '\n%{http_code}' "$url" || printf '\nfailed'
    } | head -c "$((MAX_BODY_BYTES + 5))" | jq -Rse \
        --arg svc "$expected_service" --argjson limit "$MAX_BODY_BYTES" '
        utf8bytelength <= ($limit + 4) and endswith("\n200") and
        (.[0:-4] | fromjson | type == "object" and .ok == true and .service == $svc)
    ' >/dev/null 2>&1
}

case "${1:-}" in
    --supports-role)
        [ "$#" -eq 1 ] || exit 1
        exit 0
        ;;
    --role)
        ROLE="${2:-}"
        case "$ROLE" in
            billing)
                [ "$#" -le 3 ] || exit 1
                BILLING_PORT="${3:-8790}"
                validate_port "$BILLING_PORT" || exit 1
                probe_one "http://127.0.0.1:${BILLING_PORT}/health" "billing-gateway" || exit 1
                exit 0
                ;;
            portal)
                [ "$#" -le 4 ] || exit 1
                PAY_IP="${3:-127.0.0.1}"
                PAY_PORT="${4:-8791}"
                validate_ipv4 "$PAY_IP" && validate_port "$PAY_PORT" || exit 1
                probe_one "http://${PAY_IP}:${PAY_PORT}/health" "billing-pay-portal" || exit 1
                exit 0
                ;;
            *)
                exit 1
                ;;
        esac
        ;;
    --*)
        exit 1
        ;;
esac

BILLING_PORT="${3:-8790}"
PAY_IP="${1:-}"
PAY_PORT="${2:-8791}"

validate_port "$BILLING_PORT" || exit 1
if [ -n "$PAY_IP" ]; then
    validate_ipv4 "$PAY_IP" && validate_port "$PAY_PORT" || exit 1
fi
probe_one "http://127.0.0.1:${BILLING_PORT}/health" "billing-gateway" || exit 1

if [ -n "$PAY_IP" ]; then
    probe_one "http://${PAY_IP}:${PAY_PORT}/health" "billing-pay-portal" || exit 1
fi

exit 0
