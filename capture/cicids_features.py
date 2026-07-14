import statistics
from scapy.layers.inet import IP, TCP


class CICFeatureExtractor:

    def __init__(self, flow):

        self.flow = flow
        self.packets = flow["packets"]

        self.src = flow["src_ip"]
        self.dst = flow["dst_ip"]

        self.fwd = []
        self.bwd = []

        for p in self.packets:

            if IP not in p:
                continue

            if p[IP].src == self.src:
                self.fwd.append(p)
            else:
                self.bwd.append(p)

    def packet_lengths(self, packets):

        if len(packets) == 0:
            return [0]

        return [len(p) for p in packets]

    def inter_arrival(self, packets):

        if len(packets) <= 1:
            return [0]

        packets = sorted(packets, key=lambda p: p.time)

        iats = []

        for i in range(1, len(packets)):
            iats.append(packets[i].time - packets[i - 1].time)

        return iats

    def get_statistics(self, values):

        if len(values) == 0:
            values = [0]

        return {
            "min": min(values),
            "max": max(values),
            "mean": statistics.mean(values),
            "std": statistics.stdev(values) if len(values) > 1 else 0,
            "var": statistics.variance(values) if len(values) > 1 else 0,
            "total": sum(values)
        }

    def extract(self):

        if len(self.packets) == 0:
            return [0] * 77

        flow_duration = 0

        if len(self.packets) > 1:
            flow_duration = self.packets[-1].time - self.packets[0].time

        if flow_duration <= 0:
            flow_duration = 0.000001

        fwd_lengths = self.packet_lengths(self.fwd)
        bwd_lengths = self.packet_lengths(self.bwd)
        all_lengths = self.packet_lengths(self.packets)

        fwd_stats = self.get_statistics(fwd_lengths)
        bwd_stats = self.get_statistics(bwd_lengths)
        all_stats = self.get_statistics(all_lengths)

        flow_iat = self.inter_arrival(self.packets)
        fwd_iat = self.inter_arrival(self.fwd)
        bwd_iat = self.inter_arrival(self.bwd)

        flow_iat_stats = self.get_statistics(flow_iat)
        fwd_iat_stats = self.get_statistics(fwd_iat)
        bwd_iat_stats = self.get_statistics(bwd_iat)

        total_bytes = sum(all_lengths)

        flow_bytes_sec = total_bytes / flow_duration
        flow_packets_sec = len(self.packets) / flow_duration

        fwd_packets_sec = len(self.fwd) / flow_duration
        bwd_packets_sec = len(self.bwd) / flow_duration

        syn = fin = rst = psh = ack = urg = ece = cwe = 0

        fwd_psh = 0
        bwd_psh = 0

        fwd_urg = 0
        bwd_urg = 0

        fwd_header = 0
        bwd_header = 0

        init_fwd_win = 0
        init_bwd_win = 0

        fwd_data_packets = 0

        fwd_seg_size_min = 0

        for p in self.packets:

            if TCP not in p:
                continue

            flags = p[TCP].flags

            if flags & 0x01:
                fin += 1

            if flags & 0x02:
                syn += 1

            if flags & 0x04:
                rst += 1

            if flags & 0x08:
                psh += 1

            if flags & 0x10:
                ack += 1

            if flags & 0x20:
                urg += 1

            if flags & 0x40:
                ece += 1

            if flags & 0x80:
                cwe += 1

            if p[IP].src == self.src:

                fwd_header += p[IP].ihl * 4

                if flags & 0x08:
                    fwd_psh += 1

                if flags & 0x20:
                    fwd_urg += 1

                if init_fwd_win == 0:
                    init_fwd_win = p[TCP].window

                if len(p[TCP].payload) > 0:
                    fwd_data_packets += 1

                if fwd_seg_size_min == 0:
                    fwd_seg_size_min = len(p)

            else:

                bwd_header += p[IP].ihl * 4

                if flags & 0x08:
                    bwd_psh += 1

                if flags & 0x20:
                    bwd_urg += 1

                if init_bwd_win == 0:
                    init_bwd_win = p[TCP].window

        avg_packet_size = all_stats["mean"]

        down_up_ratio = 0

        if len(self.fwd) > 0:
            down_up_ratio = len(self.bwd) / len(self.fwd)

        active_mean = flow_duration
        active_std = 0
        active_max = flow_duration
        active_min = flow_duration

        idle_mean = 0
        idle_std = 0
        idle_max = 0
        idle_min = 0

        protocol = 6

        first_packet = self.packets[0]

        if IP in first_packet:
            protocol = first_packet[IP].proto

        features = [

            protocol,
            flow_duration,

            len(self.fwd),
            len(self.bwd),

            fwd_stats["total"],
            bwd_stats["total"],

            fwd_stats["max"],
            fwd_stats["min"],
            fwd_stats["mean"],
            fwd_stats["std"],

            bwd_stats["max"],
            bwd_stats["min"],
            bwd_stats["mean"],
            bwd_stats["std"],

            flow_bytes_sec,
            flow_packets_sec,

            flow_iat_stats["mean"],
            flow_iat_stats["std"],
            flow_iat_stats["max"],
            flow_iat_stats["min"],

            fwd_iat_stats["total"],
            fwd_iat_stats["mean"],
            fwd_iat_stats["std"],
            fwd_iat_stats["max"],
            fwd_iat_stats["min"],

            bwd_iat_stats["total"],
            bwd_iat_stats["mean"],
            bwd_iat_stats["std"],
            bwd_iat_stats["max"],
            bwd_iat_stats["min"],

            fwd_psh,
            bwd_psh,

            fwd_urg,
            bwd_urg,

            fwd_header,
            bwd_header,

            fwd_packets_sec,
            bwd_packets_sec,

            all_stats["min"],
            all_stats["max"],
            all_stats["mean"],
            all_stats["std"],
            all_stats["var"],

            fin,
            syn,
            rst,
            psh,
            ack,
            urg,
            cwe,
            ece,

            down_up_ratio,

            avg_packet_size,

            fwd_stats["mean"],
            bwd_stats["mean"],

            0,
            0,
            0,
            0,
            0,
            0,

            len(self.fwd),
            fwd_stats["total"],
            len(self.bwd),
            bwd_stats["total"],

            init_fwd_win,
            init_bwd_win,

            fwd_data_packets,
            fwd_seg_size_min,

            active_mean,
            active_std,
            active_max,
            active_min,

            idle_mean,
            idle_std,
            idle_max,
            idle_min
        ]

        return features