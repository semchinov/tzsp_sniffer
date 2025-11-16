# tzsp_sniffer/tzsp.py

from typing import Any

# TZSP заголовок: version(1), type(1), tag(1), length(2)
HEADER_LEN = 5


def encapsulate(frame: bytes, tag: int = 1) -> bytes:
    """
    Инкапсулировать L2-кадр в TZSP-пакет с заданным тегом.
    :param frame:
    :param tag:
    :return:
    """
    # version=1, type=0 (placeholder)
    header = bytes([1, 0, tag]) + len(frame).to_bytes(2, "big")
    return header + frame


def decapsulate(tzsp_packet: bytes) -> tuple[bytes, dict[str, Any]]:
    """
    Декапсулировать TZSP-пакет, вернуть вложенный payload и метаданные заголовка.
    :param tzsp_packet:
    :return:
    """
    if len(tzsp_packet) < HEADER_LEN:
        raise ValueError("TZSP packet too short")
    version = tzsp_packet[0]
    typ = tzsp_packet[1]
    tag = tzsp_packet[2]
    length = int.from_bytes(tzsp_packet[3:5], "big")
    # проверка на соответствие длины
    if len(tzsp_packet) - HEADER_LEN < length:
        # если указана длина больше реального payload — считать payload оставшимися байтами
        payload = tzsp_packet[HEADER_LEN:]
    else:
        payload = tzsp_packet[HEADER_LEN:HEADER_LEN + length]
    meta = {"version": version, "type": typ, "tag": tag, "length": length}
    return payload, meta
