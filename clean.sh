
#!/usr/bin/env bash
set -euo pipefail
QUEUE="${1:-5}"
TABLE="mangle"
echo "[*] Removing NFQUEUE rules for queue ${QUEUE}..."
sudo iptables -t "${TABLE}" -D FORWARD -j NFQUEUE --queue-num "${QUEUE}" 2>/dev/null || true
sudo iptables -D OUTPUT -p udp --dport 53 -j NFQUEUE --queue-num "${QUEUE}" 2>/dev/null || true
sudo iptables -D INPUT  -p udp --sport 53 -j NFQUEUE --queue-num "${QUEUE}" 2>/dev/null || true
echo "[*] Clean complete."
