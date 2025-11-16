# tzsp_sniffer/pcap_capture.py

from typing import Callable
import threading
import time
import logging

logger = logging.getLogger("tzsp_sniffer.pcap")

class PcapCapture:
    """
    Класс для захвата пакетов с помощью pcap (pcapy или scapy).
    Можно указать интерфейс, pcap-файл и BPF-фильтр.
    1) Если указан pcap_file — читаем из файла.
    2) Иначе — захватываем с интерфейса (по умолчанию первый доступный).
    3) BPF-фильтр применяется, если указан.
    4) Захват происходит в отдельном потоке.
    5) Метод start принимает packet_handler, вызываемый для каждого захваченного пакета.
    6) Метод stop останавливает захват.
    """

    def __init__(
            self,
            iface: str | None = None,
            pcap_file: str | None = None,
            bpf_filter: str | None = None):
        """
        Инициализация PcapCapture.

        :param iface: Имя сетевого интерфейса для захвата (например, "eth0").
                      Если None и pcap_file не задан, будет использован первый доступный интерфейс.
        :param pcap_file: Путь к pcap-файлу для чтения. Если указан, захват производится из файла,
                          чтение завершится по EOF и поток остановится.
        :param bpf_filter: Строка BPF-фильтра (например, "tcp and port 80"). Попытка установки фильтра
                           выполняется через pcapy.setfilter; при ошибке будет записано предупреждение.

        Атрибуты экземпляра, устанавливаемые в конструкторе:
        - self.iface (str|None): выбранный интерфейс.
        - self.pcap_file (str|None): путь к pcap-файлу или None.
        - self.bpf_filter (str|None): BPF-фильтр или None.
        - self._stop (threading.Event): флаг для остановки потока захвата.
        - self._thread (Optional[threading.Thread]): поток, выполняющий захват.

        Поведение:
        - Захват выполняется в отдельном демоническом потоке, запускаемом методом start().
        - Метод start(packet_handler) вызывает packet_handler(data: bytes) для каждого захваченного
          пакета (сырые байты L2). packet_handler должен быть потокобезопасным.
        - Метод stop() выставляет флаг остановки и ожидает завершения потока.
        - Для корректной работы ожидается наличие pcapy (libpcap). При отсутствии pcapy будет
          залогирована ошибка и захват не запустится.
        """
        self.iface = iface
        self.pcap_file = pcap_file
        self.bpf_filter = bpf_filter
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    @staticmethod
    def list_interfaces() -> list[str]:
        """
        Получить список доступных сетевых интерфейсов для захвата.
        1) Сначала пытаемся использовать pcapy.
        2) Если pcapy недоступен, пытаемся использовать scapy.
        3) Если оба недоступны, возвращаем пустой список.
        :return: Список имен интерфейсов.
        """
        try:
            import pcapy
            return pcapy.findalldevs()
        except Exception:
            try:
                from scapy.all import get_if_list
                return get_if_list()
            except Exception:
                return []

    def start(self, packet_handler: Callable[[bytes], None]):
        """
        Запустить захват пакетов в отдельном потоке.
        1) Захват выполняется в демоническом потоке.
        2) Если указан pcap_file, захват происходит из файла, иначе — с интерфейса.
        3) Если указан bpf_filter, пытаемся его установить.
        4) Поток завершится при вызове stop() или при достижении EOF в pcap_file.
        5) Ошибки в packet_handler логируются, но не прерывают захват.
        6) Требуется наличие pcapy (libpcap); при отсутствии будет залогирована ошибка и захват не запустится.
        7) packet_handler должен быть потокобезопасным.
        8) Захват выполняется с помощью pcapy.dispatch, обрабатывая по одному пакету за раз.
        :param packet_handler: Функция обратного вызова, вызываемая для каждого захваченного пакета.
                               Принимает один аргумент: сырые байты пакета (L2).
        """
        self._stop.clear()
        def _run_live():
            """
            Внутренняя функция для выполнения захвата в отдельном потоке.
            1) Открывает pcap-файл или интерфейс для захвата.
            2) Устанавливает BPF-фильтр, если указан.
            3) В цикле вызывает pcapy.dispatch для получения пакетов и передачи их в packet_handler.
            4) Проверяет флаг остановки для корректного завершения.
            5) Логирует ошибки при установке фильтра и в packet_handler.
            6) Закрывает захват при завершении.
            7) Требует наличие pcapy (libpcap); при отсутствии логирует ошибку и не запускается.
            8) Захват происходит с помощью pcapy.dispatch, обрабатывая по одному пакету за раз.
            9) При достижении EOF в pcap_file цикл завершается.
            """
            # требуем pcapy (libpcap)
            try:
                import pcapy
            except Exception as e:
                logger.error("pcapy (libpcap) is required but not available: %s", e)
                # Явно бросаем — чтобы не работать на fallback и соответствовать требованию
                return

            try:
                snaplen = 65536
                promisc = 1
                to_ms = 100
                if self.pcap_file:
                    cap = pcapy.open_offline(self.pcap_file)
                else:
                    cap = pcapy.open_live(self.iface or pcapy.findalldevs()[0], snaplen, promisc, to_ms)
                if self.bpf_filter:
                    try:
                        cap.setfilter(self.bpf_filter)
                    except Exception:
                        logger.warning("Не удалось установить BPF-фильтр: %s", self.bpf_filter)
                def _cb(hdr, data):
                    if self._stop.is_set():
                        return
                    try:
                        packet_handler(data)
                    except Exception:
                        logger.exception("Ошибка в packet_handler")
                while not self._stop.is_set():
                    try:
                        cap.dispatch(1, _cb)
                    except Exception:
                        time.sleep(0.01)
                        if self.pcap_file:
                            break
                try:
                    cap.close()
                except Exception:
                    pass
                return
            except Exception:
                logger.exception("Не удалось запустить pcapy-capture")

        self._thread = threading.Thread(target=_run_live, name="pcap-capture", daemon=True)
        self._thread.start()

    def stop(self):
        """
        Остановить захват пакетов.
        1) Выставляет флаг остановки для потока захвата.
        2) Ожидает завершения потока (таймаут 1 секунда).
        3) После остановки очищает ссылку на поток.
        4) Метод можно вызывать несколько раз безопасно.
        5) Захват завершается корректно при достижении EOF в pcap_file.
        6) Если поток не был запущен, метод просто возвращается.
        7) Требуется наличие pcapy (libpcap); при отсутствии поток не будет запущен.
        8) Захват выполняется с помощью pcapy.dispatch, обрабатывая по одному пакету за раз.
        """
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=1)
            self._thread = None
