#!/bin/bash
P=$(docker ps --format '{{.Names}}' | grep '^GNS3.Server-A\.' | cut -d. -f3-)
SSHO="-o BatchMode=yes -o ConnectTimeout=3 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null"
X() { docker exec "GNS3.$1.$P" "${@:2}"; }
sets() { for n in Server-A Server-B Server-C; do echo "$n: $(X $n nft list set inet icn blocklist | grep elements || echo kosong)"; done; }
hdr() { echo; echo "=== $1"; echo "Fungsi  : $2"; echo "Expected: $3"; echo; }
setttl() { X Server-A sed -i "s/^TTL=.*/TTL=$1/" /opt/icn/lab.conf; X Server-A pkill -f agent.py; docker exec -d "GNS3.Server-A.$P" python3 /opt/icn/agent.py; sleep 2; }
waitempty() { for n in Server-A Server-B Server-C; do while X $n nft list set inet icn blocklist | grep -q elements; do sleep 3; done; done; }


siap() {
    echo "Persiapan: TTL demo 300 detik"
    setttl 300
    waitempty
}


t1() {
    hdr "1. Kondisi awal" "Cek blocklist semua server." "Tiga baris kosong."
    sets
}


t2() {
    hdr "2. User normal salah ketik (S5)" "Client-A dan Client-B salah password 2 kali, lalu login benar." "rc=0 dua kali, jumlah detect tidak bertambah."
    A0=$(X Server-A grep -c detect /opt/icn/agent.jsonl)
    B0=$(X Server-B grep -c detect /opt/icn/agent.jsonl)
    X Client-A sh /opt/icn/typo.sh 10.10.10.10 2
    X Client-B sh /opt/icn/typo.sh 10.10.20.10 2
    sleep 3
    echo "detect Server-A: $A0 -> $(X Server-A grep -c detect /opt/icn/agent.jsonl)"
    echo "detect Server-B: $B0 -> $(X Server-B grep -c detect /opt/icn/agent.jsonl)"
}


t3() {
    hdr "3. Serangan dan penyebaran (S1)" "Client-C brute force SSH ke Server-A, lalu cek blocklist." "10.10.31.11 masuk blocklist A, B, C."
    X Client-C sh /opt/icn/bf.sh 10.10.10.10
    sleep 2
    sets
}


t4() {
    hdr "4. Timeline pipeline (S2, S3)" "Urutan tahap satu kejadian dari monitor.jsonl." "detect, local_block, publish, recv, forward, lalu applied di B dan C."
    ID=$(X Server-A grep detect /opt/icn/agent.jsonl | tail -n 1 | grep -o '"id": "[^"]*"' | cut -d'"' -f4)
    X Monitoring-Server grep "$ID" /opt/icn/monitor.jsonl | python3 -c 'import sys,json
r=[json.loads(l)["payload"] for l in sys.stdin]
r=[p for p in r if "stage" in p]
t=min(p["ts"] for p in r)
for p in sorted(r,key=lambda p:p["ts"]):print("%6.1f ms  %-8s %s"%((p["ts"]-t)*1000,p["node"],p["stage"]))'
}


t5() {
    hdr "5. Penolakan SSH (S4)" "Client-C coba SSH ke Server-B dan Server-C." "Connection refused dua kali."
    for ip in 10.10.20.10 10.10.30.10; do echo "-> $ip"; X Client-C ssh $SSHO testuser@$ip true 2>&1; done
}


t6() {
    hdr "6. Pesan palsu (S7c, S8)" "Server-B kirim pesan dengan origin palsu, lalu pesan dengan src_ip router R1." "Validator: reject source dan reject allowlist, blocklist tidak berubah."
    X Server-B sh -c 'PW=$(grep "^PASSWORD=" /opt/icn/lab.conf | cut -d= -f2-); T=$(date +%s); mosquitto_pub -q 1 -h 10.10.10.20 -u agent-b -P "$PW" -t cti/raw/agent-b -m "{\"id\":\"demo-1-$T\",\"origin\":\"agent-a\",\"type\":\"ssh_bruteforce\",\"src_ip\":\"10.10.31.11\",\"ts\":$T,\"ttl\":120}"; mosquitto_pub -q 1 -h 10.10.10.20 -u agent-b -P "$PW" -t cti/raw/agent-b -m "{\"id\":\"demo-2-$T\",\"origin\":\"agent-b\",\"type\":\"ssh_bruteforce\",\"src_ip\":\"10.10.100.1\",\"ts\":$T,\"ttl\":120}"'
    sleep 1
    X CTI-Server tail -n 4 /opt/icn/validator.jsonl
}


t7() {
    hdr "7. Kedaluwarsa (S9)" "Tunggu blocklist habis oleh TTL, lalu uji SSH Client-C lagi." "Hitung mundur expires, ketiga server kosong, SSH kembali Permission denied."
    while X Server-A nft list set inet icn blocklist | grep -q elements; do sets; echo; sleep 30; done
    sleep 2
    sets
    X Client-C ssh $SSHO testuser@10.10.10.10 true 2>&1
}


pulih() {
    echo "Pemulihan: TTL kembali 120 detik"
    setttl 120
}


if [ -n "$1" ]; then "$1"; exit; fi
siap
for t in t1 t2 t3 t4 t5 t6; do $t; read -r -p "[Enter] " _; done
t7
pulih