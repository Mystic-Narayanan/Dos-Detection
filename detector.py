import time
import threading
from collections import defaultdict, deque
from scapy.all import sniff, IP, TCP, UDP, ICMP


class DoSDetector:
    def __init__(self, config):
        self.interface = config.get("interface", "eth0")
        self.window = config.get("window_seconds", 5)

        self.max_pps = config.get("max_pkts_per_sec", 5000)
        self.max_syn = config.get("max_syn_per_sec", 200)
        self.max_icmp = config.get("max_icmp_per_sec", 300)
        self.max_udp = config.get("max_udp_per_sec", 400)
        self.max_unique_ips = config.get("max_unique_src_ips", 50)

        # Sliding window timestamps
        self.timestamps = deque()

        # Counters
        self.src_ips = defaultdict(int)
        self.syn_count = 0
        self.icmp_count = 0
        self.udp_count = 0
        self.byte_count = 0

        # State
        self.attack = False
        self.attack_type = "None"

        self.lock = threading.Lock()

    # ================= PACKET HANDLER =================
    def _handle_packet(self, pkt):
        if not pkt.haslayer(IP):
            return

        now = time.time()
        size = len(pkt)
        src = pkt[IP].src

        with self.lock:
            self.timestamps.append(now)
            self.src_ips[src] += 1
            self.byte_count += size

            if pkt.haslayer(TCP) and pkt[TCP].flags == "S":
                self.syn_count += 1

            elif pkt.haslayer(ICMP):
                self.icmp_count += 1

            elif pkt.haslayer(UDP):
                self.udp_count += 1

    # ================= ANALYSIS =================
    def _analyze(self):
        now = time.time()

        with self.lock:
            # Remove old packets
            while self.timestamps and self.timestamps[0] < now - self.window:
                self.timestamps.popleft()

            pps = len(self.timestamps) / self.window
            syn_rate = self.syn_count / self.window
            icmp_rate = self.icmp_count / self.window
            udp_rate = self.udp_count / self.window
            unique_ips = len(self.src_ips)

            # Reset state
            self.attack = False
            self.attack_type = "None"

            # Detection logic
            if syn_rate > self.max_syn:
                self.attack = True
                self.attack_type = "SYN Flood"

            elif icmp_rate > self.max_icmp:
                self.attack = True
                self.attack_type = "ICMP Flood"

            elif udp_rate > self.max_udp:
                self.attack = True
                self.attack_type = "UDP Flood"

            elif pps > self.max_pps:
                self.attack = True
                self.attack_type = "Packet Flood"

            elif unique_ips > self.max_unique_ips:
                self.attack = True
                self.attack_type = "Distributed Flood"

            # Reset counters AFTER decision
            self.syn_count = 0
            self.icmp_count = 0
            self.udp_count = 0
            self.byte_count = 0
            self.src_ips.clear()

    # ================= BACKGROUND LOOP =================
    def _loop(self):
        while True:
            time.sleep(self.window)
            self._analyze()

    # ================= START =================
    def start(self):
        threading.Thread(target=self._loop, daemon=True).start()
        sniff(iface=self.interface, prn=self._handle_packet, store=False)

    # ================= API =================
    def get_api_snapshot(self):
        with self.lock:
            pps = len(self.timestamps) / self.window if self.window else 0

            top_ips = sorted(
                self.src_ips.items(),
                key=lambda x: x[1],
                reverse=True
            )[:5]

            return {
                "status": "ATTACK" if self.attack else "NORMAL",
                "attack_type": self.attack_type,
                "interface": self.interface,
                "pps": round(pps, 2),
                "bytes_per_sec": round(self.byte_count / self.window, 2),
                "syn": self.syn_count,
                "icmp": self.icmp_count,
                "udp": self.udp_count,
                "unique_ips": len(self.src_ips),
                "top_ips": top_ips
            }
