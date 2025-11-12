
import logging
from typing import Dict, Any, Optional
from .rules import Policy
from ..parsers.dns import parse_dns
class Engine:
    def __init__(self, policy: Policy, logger: Optional[logging.Logger]=None, dry_run: bool=False):
        self.policy = policy
        self.log = logger or logging.getLogger("packet-sieve")
        self.dry_run = dry_run
    def build_context(self, scapy_pkt) -> Optional[Dict[str, Any]]:
        return parse_dns(scapy_pkt)
    def handle(self, nfq_pkt):
        from scapy.all import IP
        data = nfq_pkt.get_payload()
        pkt = IP(data)
        ctx = self.build_context(pkt) or {}
        verdict = self.policy.decide(ctx) if ctx else "accept"
        if self.dry_run:
            self.log.info("[DRY] %s %s", verdict.upper(), _shorten(ctx))
            nfq_pkt.accept()
            return
        if verdict == "accept": nfq_pkt.accept()
        else: nfq_pkt.drop()
        self.log.info("%s %s", verdict.upper(), _shorten(ctx))
def _shorten(ctx: Dict[str, Any]) -> str:
    try:
        dns = ctx.get("dns", {}); l3 = ctx.get("l3", {}); l4 = ctx.get("l4", {})
        parts = []
        if l3 or l4: parts.append(f"{l3.get('src')}:{l4.get('sport')}->{l3.get('dst')}:{l4.get('dport')}")
        if dns:
            parts.append(f"dns[{('resp' if dns.get('is_response') else 'query')}, {dns.get('qtype')}, {dns.get('qname')}]")
        if ctx.get('direction'): parts.append(ctx['direction'])
        return " | ".join(p for p in parts if p)
    except Exception:
        return str(ctx)
