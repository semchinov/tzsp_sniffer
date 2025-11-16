# main.py

import sys
import socket
import threading
import time
from tzsp_sniffer.cli import parse_args
from tzsp_sniffer.utils import setup_logger
from tzsp_sniffer.pcap_capture import PcapCapture
from tzsp_sniffer.sender_outgoing import handle_outgoing

def _parse_dest(dest: str) -> tuple[str, int]:
    """
    Разбор строки dest в формате ip:port
    :param dest:
    :return:
    """
    if ":" not in dest:
        raise ValueError("dest должен быть в формате ip:port")
    host, port = dest.rsplit(":", 1)
    return host, int(port)

def main(argv=None):
    """
    Основная функция запуска tzsp_sniffer.
    :param argv:
    :return:
    """
    args = parse_args(argv)
    logger = setup_logger()
    logger.info("tzsp_sniffer started with args: %s", args)

    # Показать интерфейсы
    if args.list_interfaces:
        ifaces = PcapCapture.list_interfaces()
        for i in ifaces:
            print(i)
        return 0

    # Проверки
    if args.mode == "outgoing" and not args.dest:
        logger.error("Для режима outgoing необходимо указать --dest ip:port")
        return 2

    # Настроим pcap
    pcap = PcapCapture(iface=args.interface, pcap_file=args.read, bpf_filter=args.filter)

    stop_event = threading.Event()

    # режим outgoing: отправка на указанный адрес
    if args.mode == "outgoing":
        dest_host, dest_port = _parse_dest(args.dest)
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        def send_func(data: bytes):
            try:
                sock.sendto(data, (dest_host, dest_port))
            except Exception:
                logger.exception("Ошибка отправки UDP")

        def packet_handler(frame: bytes):
            # frame — сырые байты L2
            try:
                handle_outgoing(frame, send_func)
            except Exception:
                logger.exception("Ошибка обработки исходящего кадра")

        pcap.start(packet_handler)
        logger.info("Capturing on %s -> sending to %s:%d", args.interface, dest_host, dest_port)
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            logger.info("Stopping...")
            stop_event.set()
            pcap.stop()
            sock.close()
            return 0

    # режим incoming: слушаем UDP-порт и стримим захват в адрес отправителя
    elif args.mode == "incoming":
        listen_port = int(args.listen_port)
        server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        server.bind(("", listen_port))
        server.setblocking(False)
        clients = {}  # (ip,port) -> last_seen_ts
        clients_lock = threading.Lock()
        timeout = int(args.timeout)

        logger.info("Listening on UDP port %d for incoming start requests", listen_port)

        def udp_listener():
            while not stop_event.is_set():
                try:
                    data, addr = server.recvfrom(4096)
                    with clients_lock:
                        clients[addr] = time.time()
                    logger.info("Registered client %s (len=%d). Active clients: %d", addr, len(clients))
                except BlockingIOError:
                    time.sleep(0.1)
                except Exception:
                    logger.exception("Ошибка в udp_listener")
                    time.sleep(0.5)

        def client_cleaner():
            while not stop_event.is_set():
                now = time.time()
                with clients_lock:
                    to_delete = [c for c, ts in clients.items() if now - ts > timeout]
                    for c in to_delete:
                        logger.info("Removing client %s due timeout", c)
                        del clients[c]
                time.sleep(1)

        def packet_handler(frame: bytes):
            # инкапсулируем и отправляем каждому активному клиенту
            try:
                from tzsp_sniffer.tzsp import encapsulate
                payload = encapsulate(frame)
                with clients_lock:
                    targets = list(clients.keys())
                for addr in targets:
                    try:
                        server.sendto(payload, addr)
                    except Exception:
                        logger.exception("Ошибка отправки клиенту %s", addr)
            except Exception:
                logger.exception("Ошибка в packet_handler (incoming mode)")

        thr_udp = threading.Thread(target=udp_listener, name="udp-listener", daemon=True)
        thr_clean = threading.Thread(target=client_cleaner, name="client-cleaner", daemon=True)
        thr_udp.start()
        thr_clean.start()

        pcap.start(packet_handler)
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            logger.info("Stopping...")
            stop_event.set()
            pcap.stop()
            server.close()
            return 0

if __name__ == "__main__":
    sys.exit(main())
