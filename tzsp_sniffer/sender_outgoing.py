# tzsp_sniffer/sender_outgoing.py

import tzsp_sniffer.tzsp as tzsp
from typing import Callable


def handle_outgoing(frame: bytes, send_func: Callable[[bytes], None], tag: int = 1):
    """
    Обработать исходящий кадр и отправить через send_func (например, сокет).
    :param frame: Сырые байты L2 кадра для инкапсуляции в TZSP.
    :param send_func: Функция отправки, принимающая сырые байты.
    :param tag: Значение тега для TZSP-заголовка (по умолчанию 1).
    """
    tzsp_frame = tzsp.encapsulate(frame, tag=tag)
    send_func(tzsp_frame)
