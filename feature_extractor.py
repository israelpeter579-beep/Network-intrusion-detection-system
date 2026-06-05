# feature_extractor.py
import numpy as np
from scapy.all import IP, TCP, UDP
import joblib

# Load the encoders fitted during training
cat_encoders = joblib.load('models/cat_encoders.pkl')
FEATURE_NAMES = joblib.load('models/feature_names.pkl')

# Map common ports to the NSL-KDD service names
PORT_TO_SERVICE = {
    21: 'ftp',
    22: 'ssh',
    23: 'telnet',
    25: 'smtp',
    53: 'domain',
    80: 'http',
    110: 'pop_3',
    143: 'imap4',
    443: 'https',
    993: 'imap4',
    995: 'pop_3',
    # add more as needed
}

def extract_flow_features(packets):
    """
    Given a list of packets belonging to the same flow,
    return a feature vector that matches the NSL‑KDD training format.
    """
    feat = {name: 0.0 for name in FEATURE_NAMES}

    if not packets:
        return np.array([feat[name] for name in FEATURE_NAMES]).reshape(1, -1)

    first = packets[0]
    proto = 'other'           # protocol_type string
    service = 'other'         # service string
    flag = 'OTH'              # flag string
    src_bytes = 0
    dst_bytes = 0
    syn_count = 0
    ack_count = 0
    psh_count = 0

    # Analyse all packets in the flow
    for pkt in packets:
        if IP not in pkt:
            continue

        # Determine protocol once from the first packet
        if proto == 'other' and pkt == first:
            proto_num = pkt[IP].proto
            if proto_num == 6:
                proto = 'tcp'
            elif proto_num == 17:
                proto = 'udp'
            elif proto_num == 1:
                proto = 'icmp'
            else:
                proto = 'other'

        # Count bytes (approximate: payload length)
        payload = pkt[IP].payload
        if payload:
            length = len(payload)
            # Simple heuristic: first packet's payload counts as src_bytes,
            # the rest as dst_bytes.
            if pkt == first:
                src_bytes += length
            else:
                dst_bytes += length

        # TCP specific
        if TCP in pkt:
            # Service from destination port (use first packet's destination port)
            if service == 'other' and pkt == first:
                dport = pkt[TCP].dport
                service = PORT_TO_SERVICE.get(dport, 'other')

            flags = pkt[TCP].flags
            if flags & 0x02:   # SYN
                syn_count += 1
            if flags & 0x10:   # ACK
                ack_count += 1
            if flags & 0x08:   # PSH
                psh_count += 1

        # UDP specific
        elif UDP in pkt and service == 'other' and pkt == first:
            dport = pkt[UDP].dport
            service = PORT_TO_SERVICE.get(dport, 'other')

    # Determine the flag category (mimicking NSL-KDD)
    if proto == 'tcp':
        if syn_count > 0 and ack_count == 0:
            flag = 'S0'        # only SYN seen (typical scan)
        elif ack_count > 0:
            flag = 'SF'        # completed handshake
        else:
            flag = 'OTH'
    elif proto == 'udp':
        flag = 'SF'            # UDP flows are usually labelled SF
    else:
        flag = 'OTH'

    # Encode categorical features using the saved LabelEncoders
    for col in ['protocol_type', 'service', 'flag']:
        le = cat_encoders[col]
        raw_val = locals().get(col)   # proto, service, flag
        try:
            encoded = le.transform([raw_val])[0]
        except ValueError:
            # If the value wasn't seen in training, use the most frequent class (0)
            encoded = 0
        feat[col] = encoded

    # Flow statistics
    feat['count'] = len(packets)
    feat['src_bytes'] = src_bytes
    feat['dst_bytes'] = dst_bytes
    feat['same_srv_rate'] = 1.0          # all packets go to the same service (this flow)

    # Destination host statistics (single flow = single host)
    feat['dst_host_count'] = 1
    feat['dst_host_srv_count'] = 1
    feat['dst_host_same_srv_rate'] = 1.0

    # diff_srv_rate: low for a single flow, the model will see many flows for a scan
    feat['diff_srv_rate'] = 0.0

    # Error rates (none in our simulated traffic)
    feat['serror_rate'] = 0.0
    feat['srv_serror_rate'] = 0.0
    feat['rerror_rate'] = 0.0
    feat['srv_rerror_rate'] = 0.0

    # Return the features in the exact order the model expects
    return np.array([feat[name] for name in FEATURE_NAMES]).reshape(1, -1)