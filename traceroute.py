import argparse
from router import Router


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        prog="traceroute",
        description="traceroute")
    parser.add_argument("-t", type=float, default=2,
                        help="Таймаут (по умолчанию: 2)", dest="timeout")
    parser.add_argument("-p", type=int, help="Порт для tcp/udp", dest="port")
    parser.add_argument("-n", type=int, default=25, help="Максимальное количество запросов",
                        dest="nums_of_requests")
    parser.add_argument("-v", action="store_true",
                        help="Вывод номера автономной системы для каждого ip-адреса", dest="verbose")
    parser.add_argument("target", help="IP адрес")
    parser.add_argument('protocol', choices=['tcp', 'udp', 'icmp'],
                        help='Тип протокола')

    args = parser.parse_args()
    router = Router(args)
    router.check_route()
