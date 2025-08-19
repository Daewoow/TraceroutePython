import logging
import sys
import time

from scapy.layers.inet import IP, UDP, TCP, ICMP, sr1
from scapy.layers.inet6 import ICMPv6EchoRequest, IPv6
from utils import Utils

logging.getLogger("scapy.runtime").setLevel(logging.ERROR)


class Router:
    def __init__(self, args):
        self.ip = args.target
        self.protocol = args.protocol
        self.port = int(args.port) if args.port else args.port
        self.timeout = args.timeout
        self.nums_of_requests = args.nums_of_requests
        self.verbose = args.verbose
        if self.protocol == 'icmp' and self.port:
            print("Некорректные аргументы")
            sys.exit(1)

    def check_route(self):
        autonomic_system = "AS"
        print("ID" + "  " + "IP address" + " " * 33 + "Time" + "   " + f"{autonomic_system if self.verbose else ''}")
        proto_packet = self.check_protocol()
        response = None
        end, start = None, None
        for ttl in range(1, self.nums_of_requests + 1):
            if ':' in self.ip:
                packet = IPv6(dst=self.ip, hlim=ttl) / proto_packet
            else:
                packet = IP(dst=self.ip, ttl=ttl) / proto_packet
            for i in range(3):
                start = time.time()
                response = sr1(packet, timeout=self.timeout, verbose=False)
                end = time.time()
                if response:
                    break
            if not response:
                ip = "*"
                print(f"{ttl:<3} {ip:<42} {round(end - start, 3):<4}")
                continue
            auto_sys = ''
            if self.verbose:
                auto_sys = Utils.whois_lookup(response.src)

            print(f"{ttl:<3} {response.src:<42} {round(end - start, 3):<4}  {auto_sys}")
            if response.haslayer("TCP") or response.code == 3 \
                    or response.type == 0 or response.type == 3 \
                    or (response.code == 4 and response.type == 1) \
                    or (response.code == 0 and response.type == 129):
                print("Выполнение прошло успешно")
                return

    def check_protocol(self):
        if self.protocol == "tcp":
            protocol = TCP(dport=self.port)
        elif self.protocol == "udp":
            protocol = UDP(dport=self.port)
        elif self.protocol == "icmp":
            if ":" in self.ip:
                protocol = ICMPv6EchoRequest()
            else:
                protocol = ICMP()
        else:
            print("Неподдерживаемый протокол")
            sys.exit(1)
        return protocol
