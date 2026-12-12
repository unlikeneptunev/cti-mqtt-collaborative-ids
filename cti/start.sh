#!/bin/sh
netstat -ltn | grep -q ':1883 ' || { mosquitto -c /opt/icn/mosquitto.conf -d; sleep 1; }
ps | grep -q '[v]alidator.py' || (python3 /opt/icn/validator.py >/dev/null 2>&1 &)