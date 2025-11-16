# tzsp_sniffer/sender_incoming.py

from typing import Callable
from tzsp import decapsulate

def handle_incoming(tzsp_packet: bytes, deliver_func: Callable[[bytes], None]):
    """
    Обработать входящий TZSP-пакет и передать вложенный кадр в deliver_func.
    """
    try:
        payload, meta = decapsulate(tzsp_packet)
        deliver_func(payload)
    except Exception:
        # если не удалось декодировать — передаём как есть
        deliver_func(tzsp_packet)
