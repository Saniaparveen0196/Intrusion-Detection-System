import statistics

from scapy.layers.inet import IP, TCP

from detection.preprocessing import prepare_features


class CICFeatureExtractor:

    def __init__(self, flow):

        self.flow = flow
        self.packets = flow["packets"]

        self.src = flow["src_ip"]
        self.dst = flow["dst_ip"]

        self.fwd = []
        self.bwd = []

        for packet in self.packets:

            if IP not in packet:
                continue

            if packet[IP].src == self.src:
                self.fwd.append(packet)
            else:
                self.bwd.append(packet)

    # ============================================================
    # Packet Lengths
    # ============================================================

    def packet_lengths(self, packets):

        if len(packets) == 0:
            return [0]

        return [
            len(packet)
            for packet in packets
        ]

    # ============================================================
    # Inter Arrival Time
    # ============================================================

    def inter_arrival(self, packets):

        if len(packets) <= 1:
            return [0]

        packets = sorted(
            packets,
            key=lambda packet: float(packet.time)
        )

        iats = []

        for i in range(1, len(packets)):

            iats.append(
                float(packets[i].time)
                - float(packets[i - 1].time)
            )

        return iats

    # ============================================================
    # Statistics
    # ============================================================

    def get_statistics(self, values):

        if len(values) == 0:
            values = [0]

        return {

            "min": min(values),

            "max": max(values),

            "mean": statistics.mean(values),

            "std": (
                statistics.stdev(values)
                if len(values) > 1
                else 0
            ),

            "var": (
                statistics.variance(values)
                if len(values) > 1
                else 0
            ),

            "total": sum(values)
        }

    # ============================================================
    # Active / Idle Statistics
    # ============================================================

    def calculate_active_idle(self, packets):

        if len(packets) <= 1:

            return {

                "active_mean": 0,
                "active_std": 0,
                "active_max": 0,
                "active_min": 0,

                "idle_mean": 0,
                "idle_std": 0,
                "idle_max": 0,
                "idle_min": 0
            }

        packets = sorted(
            packets,
            key=lambda packet: float(packet.time)
        )

        times = [
            float(packet.time)
            for packet in packets
        ]

        # Time gap above this threshold
        # is treated as an idle period.
        IDLE_THRESHOLD = 1.0

        active_periods = []
        idle_periods = []

        for i in range(1, len(times)):

            gap = (
                times[i]
                - times[i - 1]
            )

            if gap <= 0:
                continue

            if gap > IDLE_THRESHOLD:

                idle_periods.append(gap)

            else:

                active_periods.append(gap)

        # --------------------------------------------------------
        # Active statistics
        # --------------------------------------------------------

        if active_periods:

            active_mean = statistics.mean(
                active_periods
            )

            active_std = (
                statistics.stdev(active_periods)
                if len(active_periods) > 1
                else 0
            )

            active_max = max(
                active_periods
            )

            active_min = min(
                active_periods
            )

        else:

            active_mean = 0
            active_std = 0
            active_max = 0
            active_min = 0

        # --------------------------------------------------------
        # Idle statistics
        # --------------------------------------------------------

        if idle_periods:

            idle_mean = statistics.mean(
                idle_periods
            )

            idle_std = (
                statistics.stdev(idle_periods)
                if len(idle_periods) > 1
                else 0
            )

            idle_max = max(
                idle_periods
            )

            idle_min = min(
                idle_periods
            )

        else:

            idle_mean = 0
            idle_std = 0
            idle_max = 0
            idle_min = 0

        return {

            "active_mean": active_mean,
            "active_std": active_std,
            "active_max": active_max,
            "active_min": active_min,

            "idle_mean": idle_mean,
            "idle_std": idle_std,
            "idle_max": idle_max,
            "idle_min": idle_min
        }

    # ============================================================
    # Bulk Statistics
    # ============================================================

    def calculate_bulk_features(self, packets):

        if len(packets) < 2:

            return {

                "avg_bytes_bulk": 0,
                "avg_packets_bulk": 0,
                "avg_bulk_rate": 0
            }

        packets = sorted(
            packets,
            key=lambda packet: float(packet.time)
        )

        BULK_IAT_THRESHOLD = 1.0
        MIN_BULK_PACKETS = 4

        bulks = []

        current_bulk = [
            packets[0]
        ]

        for i in range(1, len(packets)):

            current_time = float(
                packets[i].time
            )

            previous_time = float(
                packets[i - 1].time
            )

            gap = (
                current_time
                - previous_time
            )

            if gap <= BULK_IAT_THRESHOLD:

                current_bulk.append(
                    packets[i]
                )

            else:

                if (
                    len(current_bulk)
                    >= MIN_BULK_PACKETS
                ):

                    bulks.append(
                        current_bulk
                    )

                current_bulk = [
                    packets[i]
                ]

        # Process final bulk

        if (
            len(current_bulk)
            >= MIN_BULK_PACKETS
        ):

            bulks.append(
                current_bulk
            )

        if not bulks:

            return {

                "avg_bytes_bulk": 0,
                "avg_packets_bulk": 0,
                "avg_bulk_rate": 0
            }

        bytes_per_bulk = []
        packets_per_bulk = []
        bulk_rates = []

        for bulk in bulks:

            total_bytes = sum(
                len(packet)
                for packet in bulk
            )

            packet_count = len(
                bulk
            )

            duration = (
                float(bulk[-1].time)
                - float(bulk[0].time)
            )

            bytes_per_bulk.append(
                total_bytes
            )

            packets_per_bulk.append(
                packet_count
            )

            if duration > 0:

                bulk_rates.append(
                    total_bytes / duration
                )

        return {

            "avg_bytes_bulk": (
                statistics.mean(
                    bytes_per_bulk
                )
                if bytes_per_bulk
                else 0
            ),

            "avg_packets_bulk": (
                statistics.mean(
                    packets_per_bulk
                )
                if packets_per_bulk
                else 0
            ),

            "avg_bulk_rate": (
                statistics.mean(
                    bulk_rates
                )
                if bulk_rates
                else 0
            )
        }

    # ============================================================
    # Main Feature Extraction
    # ============================================================

    def extract(self):

        if len(self.packets) == 0:

            raise ValueError(
                "Cannot extract features "
                "from an empty flow."
            )

        # --------------------------------------------------------
        # Flow Duration
        # --------------------------------------------------------

        packets = sorted(
            self.packets,
            key=lambda packet: float(packet.time)
        )

        flow_duration = (

            float(packets[-1].time)
            - float(packets[0].time)

        )

        if flow_duration <= 0:

            flow_duration = 0.000001

        # --------------------------------------------------------
        # Packet Length Statistics
        # --------------------------------------------------------

        fwd_lengths = self.packet_lengths(
            self.fwd
        )

        bwd_lengths = self.packet_lengths(
            self.bwd
        )

        all_lengths = self.packet_lengths(
            self.packets
        )

        fwd_stats = self.get_statistics(
            fwd_lengths
        )

        bwd_stats = self.get_statistics(
            bwd_lengths
        )

        all_stats = self.get_statistics(
            all_lengths
        )

        # --------------------------------------------------------
        # IAT Statistics
        # --------------------------------------------------------

        flow_iat = self.inter_arrival(
            self.packets
        )

        fwd_iat = self.inter_arrival(
            self.fwd
        )

        bwd_iat = self.inter_arrival(
            self.bwd
        )

        flow_iat_stats = self.get_statistics(
            flow_iat
        )

        fwd_iat_stats = self.get_statistics(
            fwd_iat
        )

        bwd_iat_stats = self.get_statistics(
            bwd_iat
        )

        # --------------------------------------------------------
        # Flow Rates
        # --------------------------------------------------------

        total_bytes = sum(
            all_lengths
        )

        flow_bytes_sec = (
            total_bytes
            / flow_duration
        )

        flow_packets_sec = (
            len(self.packets)
            / flow_duration
        )

        fwd_packets_sec = (
            len(self.fwd)
            / flow_duration
        )

        bwd_packets_sec = (
            len(self.bwd)
            / flow_duration
        )

        # --------------------------------------------------------
        # TCP Flags
        # --------------------------------------------------------

        syn = 0
        fin = 0
        rst = 0
        psh = 0
        ack = 0
        urg = 0
        ece = 0
        cwe = 0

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

        for packet in self.packets:

            if TCP not in packet:
                continue

            flags = packet[TCP].flags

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

            # ----------------------------------------------------
            # Forward Direction
            # ----------------------------------------------------

            if packet[IP].src == self.src:

                fwd_header += (
                    packet[IP].ihl * 4
                )

                if flags & 0x08:

                    fwd_psh += 1

                if flags & 0x20:

                    fwd_urg += 1

                if init_fwd_win == 0:

                    init_fwd_win = (
                        packet[TCP].window
                    )

                if len(
                    packet[TCP].payload
                ) > 0:

                    fwd_data_packets += 1

                if fwd_seg_size_min == 0:

                    fwd_seg_size_min = len(
                        packet
                    )

                else:

                    fwd_seg_size_min = min(
                        fwd_seg_size_min,
                        len(packet)
                    )

            # ----------------------------------------------------
            # Backward Direction
            # ----------------------------------------------------

            else:

                bwd_header += (
                    packet[IP].ihl * 4
                )

                if flags & 0x08:

                    bwd_psh += 1

                if flags & 0x20:

                    bwd_urg += 1

                if init_bwd_win == 0:

                    init_bwd_win = (
                        packet[TCP].window
                    )

        # --------------------------------------------------------
        # Additional Features
        # --------------------------------------------------------

        avg_packet_size = (
            all_stats["mean"]
        )

        down_up_ratio = 0

        if len(self.fwd) > 0:

            down_up_ratio = (
                len(self.bwd)
                / len(self.fwd)
            )

        # --------------------------------------------------------
        # Protocol
        # --------------------------------------------------------

        protocol = 6

        first_packet = packets[0]

        if IP in first_packet:

            protocol = first_packet[
                IP
            ].proto

        # --------------------------------------------------------
        # Bulk Statistics
        # --------------------------------------------------------

        fwd_bulk = (
            self.calculate_bulk_features(
                self.fwd
            )
        )

        bwd_bulk = (
            self.calculate_bulk_features(
                self.bwd
            )
        )

        # --------------------------------------------------------
        # Active / Idle Statistics
        # --------------------------------------------------------

        active_idle = (
            self.calculate_active_idle(
                self.packets
            )
        )

        # ========================================================
        # Build Named Feature Dictionary
        # ========================================================

        feature_dict = {

            "Protocol": protocol,

            "Flow Duration": flow_duration,

            "Total Fwd Packets": len(
                self.fwd
            ),

            "Total Backward Packets": len(
                self.bwd
            ),

            "Fwd Packets Length Total":
                fwd_stats["total"],

            "Bwd Packets Length Total":
                bwd_stats["total"],

            "Fwd Packet Length Max":
                fwd_stats["max"],

            "Fwd Packet Length Min":
                fwd_stats["min"],

            "Fwd Packet Length Mean":
                fwd_stats["mean"],

            "Fwd Packet Length Std":
                fwd_stats["std"],

            "Bwd Packet Length Max":
                bwd_stats["max"],

            "Bwd Packet Length Min":
                bwd_stats["min"],

            "Bwd Packet Length Mean":
                bwd_stats["mean"],

            "Bwd Packet Length Std":
                bwd_stats["std"],

            "Flow Bytes/s":
                flow_bytes_sec,

            "Flow Packets/s":
                flow_packets_sec,

            "Flow IAT Mean":
                flow_iat_stats["mean"],

            "Flow IAT Std":
                flow_iat_stats["std"],

            "Flow IAT Max":
                flow_iat_stats["max"],

            "Flow IAT Min":
                flow_iat_stats["min"],

            "Fwd IAT Total":
                fwd_iat_stats["total"],

            "Fwd IAT Mean":
                fwd_iat_stats["mean"],

            "Fwd IAT Std":
                fwd_iat_stats["std"],

            "Fwd IAT Max":
                fwd_iat_stats["max"],

            "Fwd IAT Min":
                fwd_iat_stats["min"],

            "Bwd IAT Total":
                bwd_iat_stats["total"],

            "Bwd IAT Mean":
                bwd_iat_stats["mean"],

            "Bwd IAT Std":
                bwd_iat_stats["std"],

            "Bwd IAT Max":
                bwd_iat_stats["max"],

            "Bwd IAT Min":
                bwd_iat_stats["min"],

            "Fwd PSH Flags":
                fwd_psh,

            "Bwd PSH Flags":
                bwd_psh,

            "Fwd URG Flags":
                fwd_urg,

            "Bwd URG Flags":
                bwd_urg,

            "Fwd Header Length":
                fwd_header,

            "Bwd Header Length":
                bwd_header,

            "Fwd Packets/s":
                fwd_packets_sec,

            "Bwd Packets/s":
                bwd_packets_sec,

            "Packet Length Min":
                all_stats["min"],

            "Packet Length Max":
                all_stats["max"],

            "Packet Length Mean":
                all_stats["mean"],

            "Packet Length Std":
                all_stats["std"],

            "Packet Length Variance":
                all_stats["var"],

            "FIN Flag Count":
                fin,

            "SYN Flag Count":
                syn,

            "RST Flag Count":
                rst,

            "PSH Flag Count":
                psh,

            "ACK Flag Count":
                ack,

            "URG Flag Count":
                urg,

            "CWE Flag Count":
                cwe,

            "ECE Flag Count":
                ece,

            "Down/Up Ratio":
                down_up_ratio,

            "Avg Packet Size":
                avg_packet_size,

            "Avg Fwd Segment Size":
                fwd_stats["mean"],

            "Avg Bwd Segment Size":
                bwd_stats["mean"],

            "Fwd Avg Bytes/Bulk":
                fwd_bulk[
                    "avg_bytes_bulk"
                ],

            "Fwd Avg Packets/Bulk":
                fwd_bulk[
                    "avg_packets_bulk"
                ],

            "Fwd Avg Bulk Rate":
                fwd_bulk[
                    "avg_bulk_rate"
                ],

            "Bwd Avg Bytes/Bulk":
                bwd_bulk[
                    "avg_bytes_bulk"
                ],

            "Bwd Avg Packets/Bulk":
                bwd_bulk[
                    "avg_packets_bulk"
                ],

            "Bwd Avg Bulk Rate":
                bwd_bulk[
                    "avg_bulk_rate"
                ],

            "Subflow Fwd Packets":
                len(self.fwd),

            "Subflow Fwd Bytes":
                fwd_stats["total"],

            "Subflow Bwd Packets":
                len(self.bwd),

            "Subflow Bwd Bytes":
                bwd_stats["total"],

            "Init Fwd Win Bytes":
                init_fwd_win,

            "Init Bwd Win Bytes":
                init_bwd_win,

            "Fwd Act Data Packets":
                fwd_data_packets,

            "Fwd Seg Size Min":
                fwd_seg_size_min,

            "Active Mean":
                active_idle[
                    "active_mean"
                ],

            "Active Std":
                active_idle[
                    "active_std"
                ],

            "Active Max":
                active_idle[
                    "active_max"
                ],

            "Active Min":
                active_idle[
                    "active_min"
                ],

            "Idle Mean":
                active_idle[
                    "idle_mean"
                ],

            "Idle Std":
                active_idle[
                    "idle_std"
                ],

            "Idle Max":
                active_idle[
                    "idle_max"
                ],

            "Idle Min":
                active_idle[
                    "idle_min"
                ]
        }

        # ========================================================
        # Enforce Canonical Feature Schema
        # ========================================================

        df = prepare_features(
            feature_dict
        )

        # Return a flat list because predictor.py
        # currently expects a 77-value vector.
        return df.iloc[0].tolist()