#!/bin/sh
[ -n "$SSH_PASS" ] || { echo "SSH_PASS is not set"; exit 1; }
grep -q '^PerSourcePenalties no' /etc/ssh/sshd_config || echo 'PerSourcePenalties no' >> /etc/ssh/sshd_config
[ -f /etc/ssh/ssh_host_ed25519_key ] || ssh-keygen -A >/dev/null
id testuser >/dev/null 2>&1 || { adduser -D testuser; echo "testuser:$SSH_PASS" | chpasswd; }
netstat -ltn | grep -q ':22 ' || /usr/sbin/sshd -E /opt/icn/sshd.log
nft delete table inet icn 2>/dev/null
nft -f /opt/icn/fw.nft
ps | grep -q '[a]gent.py' || (python3 /opt/icn/agent.py >/dev/null 2>&1 &)