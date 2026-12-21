#!/usr/bin/env bash
# Runs the Linux user-isolation tests (test/ci-isolation.test.mjs) in throwaway Docker containers
# that look like the runners RabbitLock supports:
#   debian         root with iptables, setfacl and sudo (like a self-hosted runner in a container)
#   debian-sudo    a non-root runner user with passwordless sudo (like GitHub's ubuntu runners)
#   alpine         root on Alpine/BusyBox: adduser instead of useradd, no sudo
#   alpine-no-ipv6 the same with IPv6 disabled and no ip6tables: IPv6 rules are skipped
#   no-net-admin   a container without NET_ADMIN: ci run must stop with an actionable error
# Usage: scripts/test-ci-isolation.sh [debian|debian-sudo|alpine|no-net-admin]...  (default: all)
set -euo pipefail
repo="$(cd "$(dirname "$0")/.." && pwd)"
test_cmd='node --test --test-timeout=120000 test/ci-isolation.test.mjs'
run() { docker run --rm "$@"; }

for variant in ${@:-debian debian-sudo alpine alpine-no-ipv6 no-net-admin}; do
  echo "== $variant"
  case "$variant" in
    debian)
      run --cap-add NET_ADMIN -v "$repo:/src:ro" -w /src/packages/cli node:24-bookworm bash -c "
        set -e
        apt-get update -qq >/dev/null && apt-get install -y -qq iptables acl sudo >/dev/null
        RABBITLOCK_TEST_ISOLATION=1 $test_cmd" ;;
    debian-sudo)
      run --cap-add NET_ADMIN -v "$repo:/src:ro" -w /src/packages/cli node:24-bookworm bash -c "
        set -e
        apt-get update -qq >/dev/null && apt-get install -y -qq iptables acl sudo >/dev/null
        useradd --create-home runner && echo 'runner ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/runner
        sudo -u runner -H env RABBITLOCK_TEST_ISOLATION=1 PATH=\"\$PATH\" $test_cmd" ;;
    alpine)
      run --cap-add NET_ADMIN -v "$repo:/src:ro" -w /src/packages/cli node:24-alpine sh -c "
        set -e
        apk add -q iptables ip6tables acl >/dev/null
        RABBITLOCK_TEST_ISOLATION=1 $test_cmd" ;;
    alpine-no-ipv6)
      run --cap-add NET_ADMIN --sysctl net.ipv6.conf.all.disable_ipv6=1 -v "$repo:/src:ro" -w /src/packages/cli node:24-alpine sh -c "
        set -e
        apk add -q iptables acl >/dev/null && rm -f /usr/sbin/ip6tables*
        RABBITLOCK_TEST_ISOLATION=1 $test_cmd" ;;
    no-net-admin)
      run -v "$repo:/src:ro" -w /src/packages/cli node:24-bookworm bash -c "
        set -e
        apt-get update -qq >/dev/null && apt-get install -y -qq iptables acl >/dev/null
        RABBITLOCK_TEST_NO_NET_ADMIN=1 $test_cmd" ;;
    *) echo "unknown variant $variant" >&2; exit 2 ;;
  esac
done
