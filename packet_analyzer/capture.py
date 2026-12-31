packet_analyzer/capture.py
from scapy.all import sniff, get_if_list
from packet_analyzer.packet_parser import parse_packet

def list_interfaces():
    try:
        return get_if_list()
    except Exception:
        return ["Loopback"]

def capture_packets(interface, stop_event, on_packet_callback, packet_limit=100):
    def _process(pkt):
        if stop_event.is_set():
            return
        parsed = parse_packet(pkt)
        on_packet_callback(parsed)

    sniff(
        iface=interface if interface else None,
        count=packet_limit,
        store=False,
        prn=_process,
        stop_filter=lambda _: stop_event.is_set()
    )
