#!/bin/sh
# Contract: make the test container of tests/install/run.sh look like a host that ran
#   nft-geoblock 3.0: a running syslog-ng with the 3.0 snippet of this tool, its logrotate
#   file, and syslog-ng and logrotate configuration that belongs to something else.
#   Inputs: none; the 3.0 files are read from /src/test/legacy-3.0 (this directory, mounted
#     read-only).
#   Must not: run anywhere but inside that container. It writes under /etc/syslog-ng and
#     /etc/logrotate.d and starts syslog-ng, so it refuses to run unless the marker of the
#     container's init (/sbin/ngbt-init, created by the image of run.sh) exists.
set -eu
if [ ! -x /sbin/ngbt-init ] || [ ! -d /src/test/legacy-3.0 ]; then
    echo "legacy-host.sh: not inside the install test container" >&2
    exit 6
fi

mkdir -p /run/ngbt /etc/syslog-ng/conf.d
mkfifo /run/ngbt/kmsg
printf '%s\n' \
    '@version: 4.2' \
    'source s_kernel { pipe("/run/ngbt/kmsg"); };' \
    '@include "/etc/syslog-ng/conf.d/*.conf"' \
    > /etc/syslog-ng/syslog-ng.conf
printf '%s\n' \
    'destination d_other { file("/var/log/other.log"); };' \
    'log { source(s_kernel); destination(d_other); };' \
    > /etc/syslog-ng/conf.d/50-other.conf
sed 's/@SYSLOG_NG_SOURCE@/s_kernel/' /src/test/legacy-3.0/syslog-ng-nft-geoblock.conf \
    > /etc/syslog-ng/conf.d/10-nft-geoblock.conf
sed 's|@SYSLOG_NG_REOPEN@|/usr/bin/systemctl kill -s HUP syslog-ng.service|' \
    /src/test/legacy-3.0/logrotate-nft-geoblock > /etc/logrotate.d/nft-geoblock
printf '%s\n' '/var/log/other.log {' '    weekly' '    missingok' '}' > /etc/logrotate.d/other
syslog-ng --syntax-only
systemctl enable --now syslog-ng.service
