#!/usr/bin/env bash
# Print the software/hardware environment so results can be reproduced.
set -u
echo "date:      $(date -u +%FT%TZ)"
echo "host:      $(uname -n)"
echo "os:        $(. /etc/os-release 2>/dev/null && echo "$PRETTY_NAME")"
echo "kernel:    $(uname -r)"
echo "cpu:       $(grep -m1 'model name' /proc/cpuinfo 2>/dev/null | cut -d: -f2 | xargs) x$(nproc 2>/dev/null)"
echo "mem:       $(free -h 2>/dev/null | awk '/Mem:/{print $2}')"
echo "go:        $(go version 2>/dev/null)"
echo "quic-go:   $(grep -oE 'quic-go/quic-go v[0-9.]+' "$(dirname "$0")/../go.mod" | awk '{print $2}')"
echo "iproute2:  $(ip -V 2>/dev/null)"
echo "openssl:   $(openssl version 2>/dev/null)"
echo "tshark:    $(tshark --version 2>/dev/null | head -1)"
echo "python:    $(python3 --version 2>/dev/null)"
echo "sch_netem: $(lsmod 2>/dev/null | grep -q sch_netem && echo loaded || echo not-loaded)"
echo "rmem_max:  $(sysctl -n net.core.rmem_max 2>/dev/null)"
echo "clocksrc:  $(cat /sys/devices/system/clocksource/clocksource0/current_clocksource 2>/dev/null)"
