import time, threading
from collections import defaultdict, deque
import numpy as np
import pandas as pd
import joblib
from scapy.all import sniff, IP, TCP, UDP, Raw
import warnings
warnings.filterwarnings('ignore')

model        = joblib.load('models/ids_rf_model.pkl')
scaler       = joblib.load('models/scaler.pkl')
cat_encoders = joblib.load('models/cat_encoders.pkl')
label_encoder = joblib.load('models/label_encoder.pkl')
FEATURE_NAMES = joblib.load('models/feature_names.pkl')

WINDOW = 2.0
CHECK_INTERVAL = 2.0
packet_buffer = deque()

PORT_TO_SERVICE = {
    20: 'ftp_data', 21: 'ftp', 22: 'ssh', 23: 'telnet',
    25: 'smtp', 53: 'domain', 80: 'http', 110: 'pop_3',
    143: 'imap4', 443: 'https'
}

def get_flag(packets):
    syn = any(TCP in p and (p[TCP].flags & 0x02) for p in packets)
    ack = any(TCP in p and (p[TCP].flags & 0x10) for p in packets)
    if syn and not ack: return 'S0'
    elif ack: return 'SF'
    return 'OTH'

def build_record(connections):
    feat = {name: 0.0 for name in FEATURE_NAMES}
    total = len(connections)
    if total == 0:
        return np.array([feat[n] for n in FEATURE_NAMES]).reshape(1, -1), set()

    srv_map = defaultdict(int)
    sport_set = set()
    flags = set()
    for conn in connections:
        dport = conn[3]
        sport = conn[2]
        svc = PORT_TO_SERVICE.get(dport, f'{dport}')
        srv_map[svc] += 1
        sport_set.add(sport)
        # Collect flag types from all connections
        flags.add(get_flag(conn[5]))

    most_common = max(srv_map, key=srv_map.get)
    srv_count = srv_map[most_common]

    feat['count'] = total
    feat['srv_count'] = srv_count
    feat['same_srv_rate'] = srv_count / total
    feat['diff_srv_rate'] = (total - srv_count) / total
    feat['dst_host_count'] = total
    feat['dst_host_srv_count'] = srv_count
    feat['dst_host_same_srv_rate'] = feat['same_srv_rate']
    feat['dst_host_diff_srv_rate'] = feat['diff_srv_rate']
    feat['dst_host_same_src_port_rate'] = 1.0 if len(sport_set) == 1 else 1.0 / len(sport_set)
    feat['srv_diff_host_rate'] = 0.0
    feat['dst_host_srv_diff_host_rate'] = 0.0

    # Byte counts
    src_bytes = dst_bytes = 0
    for conn in connections:
        for pkt in conn[5]:
            if pkt.haslayer(Raw):
                length = len(pkt[Raw].load)
                if pkt[IP].src == conn[0]:
                    src_bytes += length
                else:
                    dst_bytes += length
    feat['src_bytes'] = src_bytes
    feat['dst_bytes'] = dst_bytes

    first = connections[0]
    first_pkt = first[5][0] if first[5] else None
    proto_num = first_pkt[IP].proto if (first_pkt and IP in first_pkt) else 0
    proto_str = 'tcp' if proto_num == 6 else 'udp' if proto_num == 17 else 'icmp' if proto_num == 1 else 'other'
    service_str = PORT_TO_SERVICE.get(first[3], f'{first[3]}')
    flag_str = get_flag(first[5])

    for col, raw in zip(['protocol_type','service','flag'], [proto_str, service_str, flag_str]):
        le = cat_encoders[col]
        try:
            feat[col] = le.transform([raw])[0]
        except ValueError:
            feat[col] = 0

    # 🔥 Error rates – set high for pure SYN floods (half‑open connections)
    if flag_str == 'S0' and total > 10 and feat['same_srv_rate'] > 0.99:
        feat['serror_rate'] = 1.0
        feat['srv_serror_rate'] = 1.0
        feat['dst_host_serror_rate'] = 1.0
        feat['dst_host_srv_serror_rate'] = 1.0
    else:
        # zero for normal/scan traffic
        for err in ['serror_rate','srv_serror_rate','rerror_rate','srv_rerror_rate',
                    'dst_host_serror_rate','dst_host_srv_serror_rate',
                    'dst_host_rerror_rate','dst_host_srv_rerror_rate']:
            feat[err] = 0.0

    return np.array([feat[n] for n in FEATURE_NAMES]).reshape(1, -1), sport_set

def packet_handler(packet):
    if IP not in packet:
        return
    if TCP in packet and (packet[TCP].flags & 0x04):   # RST filter
        return
    if TCP in packet:
        proto = 'tcp'
        sport, dport = packet[TCP].sport, packet[TCP].dport
    elif UDP in packet:
        proto = 'udp'
        sport, dport = packet[UDP].sport, packet[UDP].dport
    else:
        return
    flow_key = (packet[IP].src, packet[IP].dst, sport, dport, proto)
    packet_buffer.append((time.time(), flow_key, packet))

def process_window():
    global packet_buffer
    while True:
        time.sleep(CHECK_INTERVAL)
        now = time.time()
        while packet_buffer and packet_buffer[0][0] < now - WINDOW:
            packet_buffer.popleft()
        if not packet_buffer:
            continue

        host_flows = defaultdict(lambda: defaultdict(list))
        for ts, fk, pkt in packet_buffer:
            dst_ip = fk[1]
            host_flows[dst_ip][fk].append(pkt)

        for dst_ip, flows in host_flows.items():
            connections = [(fk[0], fk[1], fk[2], fk[3], fk[4], pkts)
                           for fk, pkts in flows.items()]
            feat_vec, sport_set = build_record(connections)
            feat_df = pd.DataFrame(feat_vec, columns=FEATURE_NAMES)
            feat_scaled = scaler.transform(feat_df)
            pred = model.predict(feat_scaled)
            label = label_encoder.inverse_transform(pred)[0]

            count_val = feat_vec[0, FEATURE_NAMES.index('count')]
            diff_val  = feat_vec[0, FEATURE_NAMES.index('diff_srv_rate')]
            print(f"Host {dst_ip} | {len(connections)} conns | count={count_val:.0f} diff_srv_rate={diff_val:.2f} → {label}")

        packet_buffer.clear()

if __name__ == '__main__':
    print("AI‑IDS (DoS error rates enabled) – run a SINGLE attack type.")
    threading.Thread(target=process_window, daemon=True).start()
    sniff(iface='Software Loopback Interface 1', prn=packet_handler, store=False)