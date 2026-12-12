#!/bin/sh
ps | grep -q '[m]onitor.py' || (while ! nc -w 1 10.10.10.20 1883 </dev/null >/dev/null 2>&1; do sleep 1; done; python3 /opt/icn/monitor.py >/dev/null 2>&1 &)