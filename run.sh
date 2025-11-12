
#!/usr/bin/env bash
set -euo pipefail
QUEUE="${1:-5}"
RULES_FILE="${2:-examples/rules.dns.yaml}"
TABLE="mangle"
echo "[+] Using NFQUEUE ${QUEUE} with rules ${RULES_FILE}"
if [[ ! -d ".venv" ]]; then
  echo "[-] .venv not found. Run ./install.sh first."
  exit 1
fi
sudo sysctl -w net.ipv4.ip_forward=1 >/dev/null
sudo modprobe nfnetlink_queue || true
add_rules() {
  sudo iptables -I OUTPUT -p udp --dport 53 -j NFQUEUE --queue-num "${QUEUE}" || true
  sudo iptables -I INPUT  -p udp --sport 53 -j NFQUEUE --queue-num "${QUEUE}" || true
  sudo iptables -t "${TABLE}" -A FORWARD -j NFQUEUE --queue-num "${QUEUE}" || true
  echo "[+] iptables rules added"
}
cleanup() {
  echo "[*] Cleaning iptables rules..."
  sudo iptables -t "${TABLE}" -D FORWARD -j NFQUEUE --queue-num "${QUEUE}" 2>/dev/null || true
  sudo iptables -D OUTPUT -p udp --dport 53 -j NFQUEUE --queue-num "${QUEUE}" 2>/dev/null || true
  sudo iptables -D INPUT  -p udp --sport 53 -j NFQUEUE --queue-num "${QUEUE}" 2>/dev/null || true
  echo "[*] Done."
}
trap cleanup EXIT INT TERM
add_rules
source .venv/bin/activate
echo "[+] Starting packet-sieve... (Ctrl+C to stop)"
sudo --preserve-env=PYTHONPATH -E .venv/bin/python -m packet_sieve.cli --queue "${QUEUE}" --rules "${RULES_FILE}" -v
