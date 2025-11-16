# tszp_sniffer/cli.py

import argparse

def build_parser():
    """
    Построение парсера аргументов командной строки.
    """
    parser = argparse.ArgumentParser(prog="tzsp_sniffer", description="TZSP sniffer")
    parser.add_argument("-i", "--interface", help="Capture interface", default=None)
    parser.add_argument("-r", "--read", help="Read pcap file", default=None)
    parser.add_argument("--mode", choices=["outgoing", "incoming"], default="outgoing",
                        help="Рабочий режим: outgoing (5.1) или incoming (5.2)")
    parser.add_argument("--list-interfaces", action="store_true", help="Показать доступные сетевые интерфейсы и выйти")
    parser.add_argument("--filter", "-f", help="BPF filter для libpcap", default=None)
    parser.add_argument("--dest", help="Целевой адрес для outgoing в формате ip:port", default=None)
    parser.add_argument("--listen-port", type=int, help="Порт для incoming режима (UDP)", default=37008)
    parser.add_argument("--timeout", type=int, help="Timeout streaming client (секунды)", default=60)
    return parser

def parse_args(argv=None):
    """
    Разбор аргументов командной строки.
    (С помощью build_parser)
    :param argv: список аргументов (или None для sys.argv)
    :return:
    """
    parser = build_parser()
    return parser.parse_args(argv)
