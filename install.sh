
#!/usr/bin/env bash
set -euo pipefail
echo "[+] Packet Sieve installer (Ubuntu/Debian, iptables)"
sudo apt-get update
sudo apt-get install -y python3-venv python3-pip libnfnetlink-dev libnetfilter-queue-dev libnetfilter-queue1 iptables
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
echo "[+] Done. Activate with: source .venv/bin/activate"
