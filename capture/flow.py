import time
from scapy.layers.inet import IP, TCP, UDP

MIN_PACKETS = 5
FLOW_TIMEOUT = 10

flows = {}


def get_flow_key(packet):

    if IP not in packet:
        return None

    proto = packet[IP].proto

    src = packet[IP].src
    dst = packet[IP].dst

    sport = 0
    dport = 0

    if TCP in packet:
        sport = packet[TCP].sport
        dport = packet[TCP].dport

    elif UDP in packet:
        sport = packet[UDP].sport
        dport = packet[UDP].dport

    endpoint1 = (src, sport)
    endpoint2 = (dst, dport)

    if endpoint1 <= endpoint2:
        return (endpoint1, endpoint2, proto)
    else:
        return (endpoint2, endpoint1, proto)


def update_flow(packet):

    key = get_flow_key(packet)

    if key is None:
        return

    now = time.time()

    src = packet[IP].src
    dst = packet[IP].dst

    sport = 0
    dport = 0

    if TCP in packet:
        sport = packet[TCP].sport
        dport = packet[TCP].dport

    elif UDP in packet:
        sport = packet[UDP].sport
        dport = packet[UDP].dport

    if key not in flows:

        flows[key] = {

            "packets": [],
            "start": now,
            "last": now,

            "src_ip": src,
            "dst_ip": dst,

            "src_port": sport,
            "dst_port": dport,

            "protocol": packet[IP].proto
        }

    flows[key]["packets"].append(packet)
    flows[key]["last"] = now


def get_finished_flows():

    finished = []

    now = time.time()

    expired = []

    for key, flow in flows.items():

        if now - flow["last"] >= FLOW_TIMEOUT:

            if len(flow["packets"]) >= MIN_PACKETS:
                finished.append(flow)

            expired.append(key)

    for key in expired:
        del flows[key]

    return finished