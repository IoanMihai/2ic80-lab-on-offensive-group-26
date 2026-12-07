# 2IC80 Lab on Offensive Security - Final Project - OCS Groups 26

A single, automated man-in-the-middle pipeline on a switched LAN, implemented in [Scapy](https://scapy.net/):

## Team & responsibilities

| Component | Owner | Status |
|---|---|---|
| ARP poisoning (`src/arp_poison.py`) | **Mihai Ioan** | Not finished yet |
| DNS spoofing (`src/dns_spoof.py`) | **Alexandru Toma** | Not finished yet |
| SSL strip (`src/ssl_strip.py`) | **Raul Mociornita + Vladimir Zsehranszky** | Not finished yet |
| Orchestrator (`src/main.py`) | **Shared** | Not finished yet |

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
