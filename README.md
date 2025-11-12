# Packet Sieve — фильтр прикладных пакетов через NFQUEUE

## Описание

**Packet Sieve** — это учебное приложение, демонстрирующее работу Linux Netfilter (NFQUEUE)  
на уровне прикладных протоколов (DNS).  
Программа принимает пакеты из очереди NFQUEUE, анализирует содержимое (через `scapy`)  
и принимает решение — **пропустить** (`ACCEPT`) или **удалить** (`DROP`) — на основе YAML-правил.

Поддерживается чтение правил с регулярными выражениями, фильтрация по множеству полей,  
и режим демонстрации без реального вмешательства в сетевой стек (`--dry-run`).

---

## Требования

- **Ubuntu 22.04+** (желательно WSL 2 или нативная Linux-система)
- **Python 3.10+**
- **iptables** с поддержкой NFQUEUE
- Права **root**

> ⚠️ Если у вас WSL 1 (ядро `4.4.0-Microsoft`), подсистема Netfilter отсутствует.  
> Необходимо обновить ядро и перевести дистрибутив в WSL 2:
> ```powershell
> wsl --set-version Ubuntu-22.04 2
> ```

---

## Установка

```bash
git clone https://github.com/yourusername/packet-sieve-linux.git
cd packet-sieve-linux/packet-sieve-linux
./install.sh
```

Скрипт автоматически:
- установит системные зависимости (`iptables`, `libnetfilter-queue-dev` и т.п.),
- создаст виртуальное окружение `.venv`,
- установит Python-пакеты (`scapy`, `PyYAML`, `netfilterqueue`).

---

## Запуск

### Добавить правило iptables

```bash
sudo iptables -t mangle -A FORWARD -j NFQUEUE --queue-num 5
```

> Можно выбрать любую очередь (`--queue-num N`), главное — указать ту же при запуске программы.

### Запустить фильтр

```bash
sudo .venv/bin/python -m packet_sieve.cli   --queue 5   --rules examples/rules.dns.yaml   -vv
```

Пример вывода:
```
NFQUEUE 5, rules=4
ACCEPT #3 q=example.com/1 192.168.0.110:50854->8.8.8.8:53 len=52 edns=1
DROP   #0 q=test.zip/1    192.168.0.110:33677->8.8.8.8:53 len=49 edns=1
```

---

## Режим демонстрации (без NFQUEUE)

Если Netfilter отсутствует или вы хотите проверить логику без `iptables`:

```bash
sudo .venv/bin/python -m packet_sieve.cli   --rules examples/rules.dns.yaml   --dry-run -vv
```

---

## Формат правил

Файл YAML (пример `examples/rules.dns.yaml`):

```yaml
protocol: dns
rules:
  - id: 1
    action: drop
    match:
      qname: ".*\.zip$"
  - id: 2
    action: accept
    match:
      qtype: "A"
      qname: "example\.com"
  - id: 3
    action: drop
    match:
      src_ip: "192\.168\.1\..*"
  - id: 4
    action: accept
    match:
      dst_ip: "8\.8\.8\.8"
      udp_len_min: 40
```

---

## Очистка правил iptables

```bash
sudo iptables -t mangle -F
```

---

## Отладка

- Проверить подключённые модули:
  ```bash
  lsmod | grep nfnetlink
  ```
- Проверить очередь:
  ```bash
  sudo iptables -vL -t mangle
  ```
- Проверить логи:
  ```bash
  sudo dmesg | tail
  ```

