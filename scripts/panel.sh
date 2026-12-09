#!/bin/sh
# Canlı paneli yerelde açar. --build ile WebAssembly modülünü yeniden derler
# (gerekenler: wasm-pack ve wasm32-unknown-unknown hedefi).
set -eu
cd "$(dirname "$0")/.."

if [ "${1:-}" = "--build" ]; then
  wasm-pack build crates/mahfuz-wasm --release --target web \
    --out-dir ../../docs/pkg --no-typescript
  rm -f docs/pkg/.gitignore docs/pkg/package.json
fi

echo "Panel: http://localhost:8000  (durdurmak için Ctrl+C)"
exec python3 -m http.server 8000 --directory docs
