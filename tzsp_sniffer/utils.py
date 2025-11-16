# tzsp_sniffer/utils.py

import logging

def setup_logger(name: str = "tzsp_sniffer", level: int = logging.INFO):
    """
    Настроить логгер с указанным именем и уровнем.
    :param name:
    :param level:
    :return:
    """
    logger = logging.getLogger(name)
    if not logger.handlers:
        handler = logging.StreamHandler()
        fmt = logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
        handler.setFormatter(fmt)
        logger.addHandler(handler)
    logger.setLevel(level)
    return logger
