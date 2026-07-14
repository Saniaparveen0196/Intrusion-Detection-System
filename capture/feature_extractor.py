import statistics
from scapy.layers.inet import IP, TCP


def extract_features(flow):

    packets = flow["packets"]

    if len(packets) == 0:
        return None

    times = [p.time for p in packets]

    duration = max(times) - min(times)

    if duration <= 0:
        duration = 0.000001

    lengths = [len(p) for p in packets]

    total_bytes = sum(lengths)

    packet_count = len(packets)

    flow_bytes_sec = total_bytes / duration

    flow_packets_sec = packet_count / duration

    protocol = flow["protocol"]

    syn = ack = fin = rst = psh = urg = 0

    forward_packets = 0
    backward_packets = 0

    forward_bytes = 0
    backward_bytes = 0

    src = flow["src_ip"]

    iats = []

    for i in range(1, len(times)):
        iats.append(times[i] - times[i - 1])

    for p in packets:

        if IP not in p:
            continue

        if p[IP].src == src:
            forward_packets += 1
            forward_bytes += len(p)
        else:
            backward_packets += 1
            backward_bytes += len(p)

        if TCP in p:

            flags = p[TCP].flags

            if flags & 0x02:
                syn += 1

            if flags & 0x10:
                ack += 1

            if flags & 0x01:
                fin += 1

            if flags & 0x04:
                rst += 1

            if flags & 0x08:
                psh += 1

            if flags & 0x20:
                urg += 1

    features = {

        "Protocol": protocol,

        "Flow Duration": duration,

        "Total Fwd Packets": forward_packets,

        "Total Backward Packets": backward_packets,

        "Fwd Packets Length Total": forward_bytes,

        "Bwd Packets Length Total": backward_bytes,

        "Flow Bytes/s": flow_bytes_sec,

        "Flow Packets/s": flow_packets_sec,

        "Packet Length Min": min(lengths),

        "Packet Length Max": max(lengths),

        "Packet Length Mean": statistics.mean(lengths),

        "Packet Length Std": statistics.stdev(lengths) if len(lengths) > 1 else 0,

        "Packet Length Variance": statistics.variance(lengths) if len(lengths) > 1 else 0,

        "Flow IAT Mean": statistics.mean(iats) if len(iats) else 0,

        "Flow IAT Std": statistics.stdev(iats) if len(iats) > 1 else 0,

        "Flow IAT Max": max(iats) if len(iats) else 0,

        "Flow IAT Min": min(iats) if len(iats) else 0,

        "SYN Flag Count": syn,

        "ACK Flag Count": ack,

        "FIN Flag Count": fin,

        "RST Flag Count": rst,

        "PSH Flag Count": psh,

        "URG Flag Count": urg,

        "Avg Packet Size": statistics.mean(lengths),

        "Down/Up Ratio": (
            backward_packets / forward_packets
            if forward_packets > 0
            else 0
        ),
    }

    return features