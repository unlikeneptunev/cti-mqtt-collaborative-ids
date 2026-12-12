import ipaddress
import json
import os
import time
import paho.mqtt.client as mqtt  # ty: ignore[import-not-found]

CONF_PATH = "/opt/icn/lab.conf"
ALLOW_PATH = "/opt/icn/allowlist.txt"
OUT_PATH = "/opt/icn/validator.jsonl"
ALLOWED_AGENTS = {"agent-a", "agent-b", "agent-c"}


# Baca parameter konfigurasi berformat KEY=VALUE dari lab.conf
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


# Load daftar IP infras yang di-exclude dari pemblokiran (router, server inti)
def load_allowlist(path):
    ips = set()
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                s = line.strip()
                if s:
                    ips.add(s)
    return ips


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


# Simpan log keputusan validasi ke validator.jsonl dan mengirimkannya ke topik log/cti
def record_event(client, node, record):
    payload = json.dumps(record)
    with open(OUT_PATH, "a", encoding="utf-8") as f:
        f.write(payload + "\n")
        f.flush()
    client.publish(f"log/{node}", payload, qos=1)


def main():
    # Load config broker, daftar allowlist, dan himpunan ID untuk pencegahan duplikasi
    cfg = load_conf(CONF_PATH)
    node = cfg.get("NAME", "cti")
    broker = cfg.get("BROKER", "127.0.0.1")
    password = cfg.get("PASSWORD", "")
    allowlist = load_allowlist(ALLOW_PATH)
    seen_ids = set()

    # Berlangganan seluruh laporan mentah dari semua agent melalui wildcard cti/raw/#
    def on_connect(client, userdata, flags, rc):
        if rc == 0:
            client.subscribe("cti/raw/#", qos=1)

    # Pipeline pemeriksaan berlapis untuk setiap laporan ancaman yang masuk
    def on_message(client, userdata, msg):
        now = time.time()
        topic = msg.topic
        raw = msg.payload
        data = None

        # 1. Batasi ukuran payload max 512 byte dan parse struktur JSON
        if len(raw) <= 512:
            try:
                parsed = json.loads(raw.decode("utf-8"))
                if isinstance(parsed, dict):
                    data = parsed
            except Exception:
                data = None

        msg_id = str(data.get("id", "")) if data else ""
        origin = str(data.get("origin", "")) if data else ""

        # Catat tiap pesan masuk terlebih dahulu sebagai jejak audit (recv)
        record_event(client, node, {
            "ts": round(now, 6),
            "node": node,
            "stage": "recv",
            "id": msg_id,
            "origin": origin,
            "topic": topic,
        })

        # Tolak kalau payload bukan objek JSON valid atau lebih dari 512 byte
        if data is None:
            record_event(client, node, {
                "ts": round(time.time(), 6),
                "node": node,
                "stage": "reject",
                "id": msg_id,
                "reason": "format",
            })
            return

        # 2. Verifikasi keaslian pengirim
        parts = topic.split("/")
        topic_origin = parts[2] if len(parts) == 3 and parts[0] == "cti" and parts[1] == "raw" else ""
        if origin not in ALLOWED_AGENTS or origin != topic_origin:
            record_event(client, node, {
                "ts": round(time.time(), 6),
                "node": node,
                "stage": "reject",
                "id": msg_id,
                "reason": "source",
            })
            return

        # 3. Validasi scheme, tipe data, IPv4, selisih waktu maksimal 300 detik, dan rentang TTL
        raw_id = data.get("id")
        msg_type = data.get("type")
        src_ip = data.get("src_ip")
        ts_val = data.get("ts")
        ttl_val = data.get("ttl")

        ok_id = isinstance(raw_id, str) and 0 < len(raw_id) < 64
        ok_type = msg_type == "ssh_bruteforce"
        ok_ip = valid_ip(src_ip)
        ok_ts = isinstance(ts_val, (int, float)) and not isinstance(ts_val, bool) and abs(now - ts_val) <= 300
        ok_ttl = isinstance(ttl_val, int) and not isinstance(ttl_val, bool) and 10 <= ttl_val <= 3600

        if not (ok_id and ok_type and ok_ip and ok_ts and ok_ttl):
            record_event(client, node, {
                "ts": round(time.time(), 6),
                "node": node,
                "stage": "reject",
                "id": msg_id,
                "reason": "format",
            })
            return

        # 4. Cegah blokir ke alamat infrastruktur penting di allowlist
        if src_ip in allowlist:
            record_event(client, node, {
                "ts": round(time.time(), 6),
                "node": node,
                "stage": "reject",
                "id": raw_id,
                "reason": "allowlist",
            })
            return

        # 5. Tolak laporan yang ID-nya sudah pernah diproses sebelumnya alias dupe
        if raw_id in seen_ids:
            record_event(client, node, {
                "ts": round(time.time(), 6),
                "node": node,
                "stage": "reject",
                "id": raw_id,
                "reason": "duplicate",
            })
            return

        # 6. Publish ulang pesan bersih yang isinya cuma 6 field standar ke seluruh branch via cti/validated
        seen_ids.add(raw_id)
        clean_msg = json.dumps({
            "id": raw_id,
            "origin": origin,
            "type": msg_type,
            "src_ip": src_ip,
            "ts": ts_val,
            "ttl": ttl_val,
        })
        client.publish("cti/validated", clean_msg, qos=1)
        record_event(client, node, {
            "ts": round(time.time(), 6),
            "node": node,
            "stage": "forward",
            "id": raw_id,
            "src_ip": src_ip,
        })

    # Main loop client MQTT CTI-Server
    client = mqtt.Client(client_id=node)
    client.username_pw_set(node, password)
    client.reconnect_delay_set(min_delay=1, max_delay=10)
    client.on_connect = on_connect
    client.on_message = on_message
    client.connect(broker, 1883, keepalive=30)
    client.loop_forever()


if __name__ == "__main__":
    main()
