# 2IC80 Lab on Offensive Security - Final Project - OCS Groups 26

A single, automated man-in-the-middle pipeline on a switched LAN, implemented in [Scapy](https://scapy.net/):

## Team & responsibilities

| Component | Owner | Status |
|---|---|---|
| ARP poisoning (`src/mitm/arp_poison.py`) | **Mihai Ioan** |
| DNS spoofing (`src/mitm/dns_spoof.py`) | **Alexandru Toma** |
| SSL strip (`src/mitm/ssl_strip.py`) | **Raul Mociornita + Vladimir Zsehranszky** |
| Orchestrator (`src/mitm/main.py`) | **Shared** | Runs ARP; wires in the rest |

## Repository layout

```
.
├── README.md
├── requirements.txt
├── .gitignore
└── src/
    ├── __init__.py
    ├── main.py         # orchestrator for the full chain
    ├── arp_poison.py   # ARP poisoning
    ├── dns_spoof.py    # DNS spoofing
    ├── ssl_strip.py    # SSL strip
    └── utils/
        ├── __init__.py
        └── net.py      # MAC resolution, IP-forwarding control, root check
```

## Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```