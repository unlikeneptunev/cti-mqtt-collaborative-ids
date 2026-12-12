import ipaddress
import json
import os
import re
import subprocess
import threading
import time
from collections import defaultdict
import paho.mqtt.client as mqtt

CONF_PATH = "/opt/icn/lab.conf"
LOG_PATH = "/opt/icn/sshd.log"
OUT_PATH = "/opt/icn/agent.jsonl"
WINDOW = 60.0
THRESHOLD = 5
PATTERN = re.compile(r"Failed password for (?:invalid user )?(\S+) from (\d{1,3}(?:\.\d{1,3}){3}) port \d+")


# Baca param config berformat KEY=VALUE dari lab.conf
def load_conf(path):
    cfg = {}
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if "=" in line:
                    k, v = line.split("=", 1)
                    cfg[k.strip()] = v.strip()
    return cfg


# Validasi format IPv4 dan menolak alamat khusus (loopback, multicast, broadcast, reserved)
def valid_ip(ip_str):
    if not isinstance(ip_str, str):
        return False
    try:
        ip = ipaddress.IPv4Address(ip_str)
        return not (
            ip.is_unspecified
            or ip.is_loopback
            or ip.is_multicast
            or ip.is_reserved
            or str(ip) == "255.255.255.255"
        )
    except ValueError:
        return False


# Pasang blokir IP sementara ke set blocklist nftables tanpa shell (buat cegah command injection)
def block_local(ip_str, ttl):
    if not valid_ip(ip_str) or not (10 <= int(ttl) <= 3600):
        return 1
    elem = f"{{ {ip_str} timeout {int(ttl)}s }}"
    res = subprocess.run(
        ["nft", "add", "element", "inet", "icn", "blocklist", elem],
        capture_output=True,
        text=True,
        check=False,
    )
    return res.returncode


# Simpan catatan event ke file JSONL lokal (thread-safe) dan kirim ke topik log MQTT
def record_event(client, node, record, lock):
    payload = json.dumps(record)
    with lock:
        with open(OUT_PATH, "a", encoding="utf-8") as f:
            f.write(payload + "\n")
            f.flush()
    client.publish(f"log/{node}", payload, qos=1)


def main():
    # Init config node, lock sinkronisasi thread, dan struktur pelacakan serangan
    cfg = load_conf(CONF_PATH)
    node = cfg.get("NAME", "agent-a")
    broker = cfg.get("BROKER", "10.10.10.20")
    password = cfg.get("PASSWORD", "")
    ttl = int(cfg.get("TTL", "120"))

    state_lock = threading.Lock()
    file_lock = threading.Lock()
    failures = defaultdict(list)
    blocked_until = {}
    seen_ids = set()
    seq = 0

    # Subscribe topik cti/validated secara otomatis setiap kali terhubung ke broker
    def on_connect(client, userdata, flags, rc):
        if rc == 0:
            client.subscribe("cti/validated", qos=1)

    # Callback penerap blokir: memvalidasi pesan terverifikasi dari CTI Server lalu menerapkan aturan nftables
    def on_message(client, userdata, msg):
        now = time.time()
        try:
            data = json.loads(msg.payload.decode("utf-8"))
        except Exception:
            return
        if not isinstance(data, dict):
            return
        msg_id = data.get("id")
        src_ip = data.get("src_ip")
        msg_ttl = data.get("ttl")
        if not isinstance(msg_id, str) or not valid_ip(src_ip):
            return
        if not isinstance(msg_ttl, int) or isinstance(msg_ttl, bool) or not (10 <= msg_ttl <= 3600):
            return

        record_event(client, node, {
            "ts": round(now, 6),
            "node": node,
            "stage": "recv_validated",
            "id": msg_id,
            "src_ip": src_ip,
        }, file_lock)

        # Cegah eksekusi ulang jika ID pesan duplikat atau IP sudah diblokir secara lokal
        with state_lock:
            if msg_id in seen_ids:
                skip_reason = "duplicate"
            elif blocked_until.get(src_ip, 0) > now:
                seen_ids.add(msg_id)
                skip_reason = "already_blocked"
            else:
                seen_ids.add(msg_id)
                blocked_until[src_ip] = now + msg_ttl
                skip_reason = None

        if skip_reason:
            record_event(client, node, {
                "ts": round(time.time(), 6),
                "node": node,
                "stage": "skip",
                "id": msg_id,
                "reason": skip_reason,
            }, file_lock)
            return

        rc = block_local(src_ip, msg_ttl)
        record_event(client, node, {
            "ts": round(time.time(), 6),
            "node": node,
            "stage": "applied",
            "id": msg_id,
            "src_ip": src_ip,
            "ttl": msg_ttl,
            "rc": rc,
        }, file_lock)

    # Menjalankan klien MQTT di thread latar belakang dengan reconnect otomatis
    client = mqtt.Client(client_id=node)
    client.username_pw_set(node, password)
    client.reconnect_delay_set(min_delay=1, max_delay=10)
    client.on_connect = on_connect
    client.on_message = on_message
    client.connect_async(broker, 1883, keepalive=30)
    client.loop_start()

    # Tunggu hingga file log sshd tersedia sebelum mulai watch
    while not os.path.exists(LOG_PATH):
        time.sleep(0.2)

    # Loop deteksi: baca baris baru sshd.log secara real-time (mirip tail -f)
    with open(LOG_PATH, "r", encoding="utf-8", errors="replace") as f:
        f.seek(0, os.SEEK_END)
        while True:
            line = f.readline()
            if not line:
                # Reset posisi baca ke awal jika file log terpotong atau dirotasi
                if os.path.exists(LOG_PATH) and os.stat(LOG_PATH).st_size < f.tell():
                    f.seek(0)
                time.sleep(0.2)
                continue
            m = PATTERN.search(line)
            if not m:
                continue
            ip = m.group(2)
            now = time.time()

            # Hitung percobaan gagal dalam jendela waktu WINDOW dan picu alert saat mencapai THRESHOLD
            with state_lock:
                if blocked_until.get(ip, 0) > now:
                    continue
                failures[ip] = [t for t in failures[ip] if now - t <= WINDOW]
                failures[ip].append(now)
                if len(failures[ip]) < THRESHOLD:
                    continue
                seq += 1
                alert_id = f"{node}-{int(now)}-{seq}"
                blocked_until[ip] = now + ttl
                failures[ip] = []

            # Urutan respons: catat deteksi -> blokir lokal langsung ->  lapor ke CTI-Server
            record_event(client, node, {
                "ts": round(now, 6),
                "node": node,
                "stage": "detect",
                "id": alert_id,
                "src_ip": ip,
                "count": THRESHOLD,
            }, file_lock)
            rc = block_local(ip, ttl)
            record_event(client, node, {
                "ts": round(time.time(), 6),
                "node": node,
                "stage": "local_block",
                "id": alert_id,
                "src_ip": ip,
                "ttl": ttl,
                "rc": rc,
            }, file_lock)
            alert_msg = json.dumps({
                "id": alert_id,
                "origin": node,
                "type": "ssh_bruteforce",
                "src_ip": ip,
                "ts": round(now, 6),
                "ttl": ttl,
            })
            client.publish(f"cti/raw/{node}", alert_msg, qos=1)
            record_event(client, node, {
                "ts": round(time.time(), 6),
                "node": node,
                "stage": "publish",
                "id": alert_id,
                "src_ip": ip,
            }, file_lock)


if __name__ == "__main__":
    main()
