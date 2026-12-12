#!/bin/sh
# Download the pinned private grainvision_core wheel into vendor/ and verify it
# against the hash in requirements.lock. Uses your own `gh auth login` session;
# no token is written to disk or passed into Docker builds.
set -eu
cd "$(dirname "$0")/.."
VERSION=0.1.0
WHEEL="grainvision_core-${VERSION}-py3-none-any.whl"
mkdir -p vendor
[ -f "vendor/$WHEEL" ] || gh release download "v$VERSION" --repo PhilRice-Group-N/ai-model \
  --pattern "$WHEEL" --dir vendor
want=$(grep -A1 "^grainvision-core==$VERSION" requirements.lock | sed -n 's/.*sha256:\([0-9a-f]*\).*/\1/p')
got=$(python3 -c 'import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "vendor/$WHEEL")
[ "$want" = "$got" ] || { echo "hash mismatch for $WHEEL: $got != $want" >&2; rm -f "vendor/$WHEEL"; exit 1; }
echo "OK vendor/$WHEEL sha256=$got"
