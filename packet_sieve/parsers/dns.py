from typing import Dict, Any, Optional

# Ленивый импорт scapy и принудительное отключение IPv6 до загрузки любых слоёв
_IP = _UDP = _TCP = _DNS = None

def _ensure_scapy():
    global _IP, _UDP, _TCP, _DNS
    if _IP is None:
        from scapy.config import conf
        conf.ipv6_enabled = False
        conf.use_pcap = True
        # Импортируем только то, что нужно, и только IPv4-слои
        from scapy.layers.inet import IP as _IP_mod, UDP as _UDP_mod, TCP as _TCP_mod
        from scapy.layers.dns import DNS as _DNS_mod
        _IP, _UDP, _TCP, _DNS = _IP_mod, _UDP_mod, _TCP_mod, _DNS_mod

def parse_dns(pkt) -> Optional[Dict[str, Any]]:
    _ensure_scapy()
    IP, UDP, TCP, DNS = _IP, _UDP, _TCP, _DNS

    ctx: Dict[str, Any] = {"dns": {}}
    ip = pkt.getlayer(IP)
    if not ip:
        return None

    l3 = {"src": getattr(ip, "src", None), "dst": getattr(ip, "dst", None), "version": getattr(ip, "version", None)}
    ctx["l3"] = l3

    transport = pkt.getlayer(UDP) or pkt.getlayer(TCP)
    if not transport:
        return None
    l4 = {
        "sport": getattr(transport, "sport", None),
        "dport": getattr(transport, "dport", None),
        "proto": "udp" if pkt.getlayer(UDP) else "tcp",
    }
    ctx["l4"] = l4

    dns = pkt.getlayer(DNS)
    if not dns:
        return None

    qr = getattr(dns, "qr", 0)
    opcode = getattr(dns, "opcode", None)
    rd = getattr(dns, "rd", None)
    ra = getattr(dns, "ra", None)
    ad = getattr(dns, "ad", None)
    cd = getattr(dns, "cd", None)
    qdcount = getattr(dns, "qdcount", 0)
    ancount = getattr(dns, "ancount", 0)
    ns = getattr(dns, "nscount", 0)
    ar = getattr(dns, "arcount", 0)

    qname = None
    qtype = None
    qclass = None
    if qdcount and getattr(dns, "qd", None):
        q = dns.qd
        qname = getattr(q, "qname", None)
        if isinstance(qname, (bytes, bytearray)):
            qname = qname.decode(errors="ignore")
        qtype = getattr(q, "qtype", None)
        qclass = getattr(q, "qclass", None)

    ctx["proto"] = "dns"
    ctx["dns"] = {
        "is_response": bool(qr),
        "opcode": opcode,
        "rd": bool(rd),
        "ra": bool(ra),
        "ad": bool(ad),
        "cd": bool(cd),
        "qdcount": qdcount,
        "ancount": ancount,
        "nscount": ns,
        "arcount": ar,
        "qname": qname,
        "qtype": qtype,
        "qclass": qclass,
    }

    # Направление: только простая эвристика для IPv4 + dport/sport 53
    try:
        import ipaddress
        private_src = False
        if l3.get("src"):
            private_src = ipaddress.ip_address(l3["src"]).is_private
        if l4.get("dport") == 53 and private_src:
            ctx["direction"] = "outbound"
        elif l4.get("sport") == 53 and not private_src:
            ctx["direction"] = "inbound"
    except Exception:
        pass

    return ctx
