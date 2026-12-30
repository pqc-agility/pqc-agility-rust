#!/usr/bin/env bash
# =============================================================================
# Two certificate revocation lists for the TLS tests, from a disposable CA in DIR
# (DIR/ca.crt, DIR/ca.key and DIR/server.crt): DIR/none-revoked.crl revokes nothing, and
# DIR/server-revoked.crl revokes the server certificate. Both valid for 2 days.
#
#   bash ci/test-crls.sh DIR
# =============================================================================
set -euo pipefail
d=$1
w=$(mktemp -d)
trap 'rm -rf "$w"' EXIT
: > "$w/index"
echo 1000 > "$w/crlnumber"
cat > "$w/ca.cnf" <<CNF
[ca]
default_ca = test_ca
[test_ca]
database = $w/index
crlnumber = $w/crlnumber
certificate = $d/ca.crt
private_key = $d/ca.key
default_md = sha256
default_crl_days = 2
CNF
openssl ca -config "$w/ca.cnf" -gencrl -out "$d/none-revoked.crl" 2>/dev/null
openssl ca -config "$w/ca.cnf" -revoke "$d/server.crt" 2>/dev/null
openssl ca -config "$w/ca.cnf" -gencrl -out "$d/server-revoked.crl" 2>/dev/null
echo "Test revocation lists ready"
