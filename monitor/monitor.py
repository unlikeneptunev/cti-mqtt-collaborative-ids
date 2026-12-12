import json
import os
import time
import paho.mqtt.client as mqtt

CONF_PATH = "/opt/icn/lab.conf"
OUT_PATH = "/opt/icn/monitor.jsonl"


# Bacap param config berformat KEY=VALUE dari lab.conf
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


def main():
    # Load credential dan alamat broker dari lab.conf
    cfg = load_conf(CONF_PATH)
    node = cfg.get("NAME", "monitor")
    broker = cfg.get("BROKER", "10.10.10.20")
    password = cfg.get("PASSWORD", "")

    # Subscribe semua topik MQTT (#) untuk rekam seluruh traffic pesan sistem
    def on_connect(client, userdata, flags, rc):
        if rc == 0:
            client.subscribe("#", qos=1)

    # Simpan setiap pesan masuk beserta timestamp terima (recv_ts) dan topiknya ke monitor.jsonl
    def on_message(client, userdata, msg):
        now = time.time()
        raw = msg.payload.decode("utf-8", errors="replace")
        try:
            payload = json.loads(raw)
        except Exception:
            payload = raw
        record = {
            "recv_ts": round(now, 6),
            "topic": msg.topic,
            "payload": payload,
        }
        with open(OUT_PATH, "a", encoding="utf-8") as f:
            f.write(json.dumps(record) + "\n")
            f.flush()

    # Loop utama client MQTT Monitoring-Server
    client = mqtt.Client(client_id=node)
    client.username_pw_set(node, password)
    client.reconnect_delay_set(min_delay=1, max_delay=10)
    client.on_connect = on_connect
    client.on_message = on_message
    client.connect(broker, 1883, keepalive=30)
    client.loop_forever()


if __name__ == "__main__":
    main()
