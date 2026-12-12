#!/bin/sh
T=${1:-10.10.10.10}
for i in 1 2 3 4 5 6; do
  /opt/icn/sshpass -p salah ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=3 testuser@$T true 2>/dev/null
  sleep 1
done
