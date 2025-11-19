#!/usr/bin/env bash
set -euo pipefail

FILE="arte.png"

echo "[KyFrog quick test] Using file: $FILE"

if [ ! -f "$FILE" ]; then
  echo "ERROR: $FILE not found in current directory."
  exit 1
fi

echo "[1/5] Building..."
make

echo "[2/5] Cleaning previous test artifacts..."
rm -f public.pem private.pem \
      "${FILE}.kfenc" \
      "${FILE}.sha256.before" \
      "${FILE}.sha256.after"

echo "[3/5] Generating and validating keys..."
./bin/kyfrog --generate-keys
./bin/kyfrog --validate-keys

echo "[4/5] Encrypting and decrypting..."
sha256sum "$FILE" > "${FILE}.sha256.before"
./bin/kyfrog --crypt "$FILE"
./bin/kyfrog --decrypt "${FILE}.kfenc"
sha256sum "$FILE" > "${FILE}.sha256.after"

echo "[5/5] Checking integrity..."
if diff "${FILE}.sha256.before" "${FILE}.sha256.after" > /dev/null; then
  echo "[OK] KyFrog end-to-end test passed: decrypted == original."
  exit 0
else
  echo "[FAIL] Mismatch between original and decrypted file."
  exit 1
fi
