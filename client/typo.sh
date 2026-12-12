#!/bin/sh
[ -n "$SSH_PASS" ] || { echo "SSH_PASS is not set"; exit 1; }
T=${1:-10.10.10.10}
N=${2:-1}
i=0
while [ $i -lt $N ]; do
  /opt/icn/sshpass -p salah ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=3 testuser@$T true 2>/dev/null
  i=$((i+1))
  sleep 1
done
/opt/icn/sshpass -p "$SSH_PASS" ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=3 testuser@$T true 2>/dev/null
echo rc=$?
