#!/usr/bin/env bash
# Quick smoke test against a running instance.
# Usage: BASE_URL=http://localhost:8000 ./examples.sh
set -e
BASE_URL="${BASE_URL:-http://localhost:8000}"

echo "1) Creating a free API key..."
KEY=$(curl -s -X POST "$BASE_URL/v1/keys" \
  -H "Content-Type: application/json" \
  -d '{"email":"you@example.com","plan":"free"}' | python3 -c "import sys,json;print(json.load(sys.stdin)['api_key'])")
echo "   Key: $KEY"

echo
echo "2) Detecting PII in a sample message..."
curl -s -X POST "$BASE_URL/v1/detect" \
  -H "Content-Type: application/json" -H "X-API-Key: $KEY" \
  -d '{"text":"Please call me at 415-555-0134 or email jane@acme.com."}' | python3 -m json.tool

echo
echo "3) Redacting the same message..."
curl -s -X POST "$BASE_URL/v1/redact" \
  -H "Content-Type: application/json" -H "X-API-Key: $KEY" \
  -d '{"text":"Please call me at 415-555-0134 or email jane@acme.com.","mask":"type"}' | python3 -m json.tool

echo
echo "4) Checking today's usage..."
curl -s "$BASE_URL/v1/usage" -H "X-API-Key: $KEY" | python3 -m json.tool
