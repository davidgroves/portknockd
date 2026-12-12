#!/bin/bash
set -euo pipefail
# Create timeout-capable sets; wire them into iptables yourself.
ipset create knock_ssh4 hash:ip family inet timeout 0 -exist
ipset create knock_ssh6 hash:ip family inet6 timeout 0 -exist
iptables -C INPUT -m set --match-set knock_ssh4 src -p tcp --dport 22 -j ACCEPT 2>/dev/null || \
  iptables -I INPUT -m set --match-set knock_ssh4 src -p tcp --dport 22 -j ACCEPT
ip6tables -C INPUT -m set --match-set knock_ssh6 src -p tcp --dport 22 -j ACCEPT 2>/dev/null || \
  ip6tables -I INPUT -m set --match-set knock_ssh6 src -p tcp --dport 22 -j ACCEPT
