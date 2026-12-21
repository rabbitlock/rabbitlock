#!/usr/bin/env bash
# Runs the Linux user-isolation test (test/ci-isolation.test.mjs) in a throwaway Docker
# container with the capabilities GitHub's runners have: root, iptables, setfacl.
set -euo pipefail
repo="$(cd "$(dirname "$0")/.." && pwd)"
docker run --rm --cap-add NET_ADMIN -v "$repo:/src:ro" -w /src/packages/cli node:24-bookworm bash -c '
  set -e
  apt-get update -qq >/dev/null && apt-get install -y -qq iptables acl sudo >/dev/null
  RABBITLOCK_TEST_ISOLATION=1 node --test --test-timeout=120000 test/ci-isolation.test.mjs
'
