import os
os.environ.setdefault("SCAPY_PREFER_PCAP","1")
os.environ.setdefault("SCAPY_VERBOSE","0")


import argparse, json, logging
from .utils.logger import setup_logger
from .core.rules import Policy, RuleError
from .core.engine import Engine
from .core.nfq import NFQRunner
from scapy.config import conf
conf.ipv6_enabled=False
conf.use_pcap=True
from scapy.config import conf
conf.ipv6_enabled=False
conf.use_pcap=True
def load_rules(path:str):
    if path.endswith(".json"):
        with open(path, "r", encoding="utf-8") as f: return json.load(f)
    try:
        import yaml  # type: ignore
        with open(path, "r", encoding="utf-8") as f: return yaml.safe_load(f)
    except Exception as e:
        raise RuleError(f"Failed to parse {path}: {e}")
def main():
    ap = argparse.ArgumentParser(prog="packet-sieve", description="NFQUEUE DNS filter for Linux")
    ap.add_argument("--queue", type=int, default=5, help="NFQUEUE number (default: 5)")
    ap.add_argument("--rules", required=True, help="Path to rules file (.yaml or .json)")
    ap.add_argument("--dry-run", action="store_true", help="Don't DROP, only log decisions")
    ap.add_argument("-v", "--verbose", action="count", default=0, help="Increase verbosity (-v,-vv)")
    args = ap.parse_args()
    log = setup_logger(args.verbose)
    cfg = load_rules(args.rules)
    policy = Policy.from_dict(cfg)
    engine = Engine(policy=policy, logger=log, dry_run=args.dry_run)
    def _callback(nfq_pkt): engine.handle(nfq_pkt)
    runner = NFQRunner(queue_num=args.queue, cb=_callback, logger=log)
    log.info("Starting packet-sieve with queue=%d, rules=%s", args.queue, args.rules)
    runner.run()
if __name__ == "__main__":
    main()
