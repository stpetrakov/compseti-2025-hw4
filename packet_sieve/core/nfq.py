
import logging
try:
    from netfilterqueue import NetfilterQueue
except Exception:
    NetfilterQueue = None  # type: ignore

class NFQRunner:
    def __init__(self, queue_num:int, cb, logger: logging.Logger):
        self.queue_num = queue_num
        self.cb = cb
        self.log = logger
        self.nfq = None
    def run(self):
        if NetfilterQueue is None:
            raise RuntimeError("netfilterqueue module not available. Install with pip and run as root.")
        self.nfq = NetfilterQueue()
        self.nfq.bind(self.queue_num, self.cb)
        self.log.info("Bound to NFQUEUE %d", self.queue_num)
        try:
            self.nfq.run()
        except KeyboardInterrupt:
            self.log.info("Interrupted by user")
        finally:
            self.nfq.unbind()
