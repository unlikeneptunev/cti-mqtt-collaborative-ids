#!/bin/sh
ip addr add 198.51.100.10/32 dev lo 2>/dev/null
netstat -ltn | grep -q ':80 ' && exit 0
cd /opt/icn/www
nohup python3 -m http.server 80 >/opt/icn/http.log 2>&1 &
