# RFID/NFC Security Lab

RFID/NFC Security Lab is a Python-based simulation project for studying security risks in RFID and NFC access control systems. The lab simulates RFID tags, NFC tags, readers, an Access Control Server, attack tools, defense mechanisms, and a Flask-based monitoring dashboard.

This project is built for academic and educational purposes in a controlled lab environment. It does not require physical RFID/NFC hardware.

---

## Overview

The system simulates RFID/NFC communication using TCP sockets on localhost. It demonstrates how insecure RFID/NFC systems can be affected by common attacks such as eavesdropping, replay attack, RFID cloning, relay attack, NDEF injection, and UID brute-force.

The project also includes several defense mechanisms such as anti-replay token, AES challenge-response, NDEF HMAC signing, and NFC write protection.

---

## Main Features

- RFID Tag and Reader simulation
- NFC Tag and Reader simulation with NDEF data
- Access Control Server for UID-based authentication
- Flask Dashboard for real-time monitoring
- Attack simulation tools
- Defense simulation tools
- Educational lab environment for RFID/NFC security analysis

---

## Technologies Used

- Ubuntu 22.04 LTS
- Python 3
- Flask
- TCP Socket
- ndeflib
- pycryptodome
- colorama
- requests

---

## Project Structure

```text
rfid_nfc_lab/
├── rfid/
│   ├── rfid_tag.py
│   ├── rfid_reader.py
│   └── rfid_cloner.py
│
├── nfc/
│   ├── nfc_tag.py
│   ├── nfc_reader.py
│   └── nfc_injector.py
│
├── access_control/
│   ├── ac_server.py
│   └── card_db.json
│
├── attacks/
│   ├── eavesdropper.py
│   ├── replay_attack.py
│   ├── relay_attack.py
│   └── brute_force.py
│
├── defense/
│   ├── secure_ac_server.py
│   ├── secure_tag.py
│   ├── secure_reader.py
│   ├── signed_ndef.py
│   └── secure_nfc_tag.py
│
├── dashboard/
│   └── dashboard.py
│
├── requirements.txt
├── README.md
└── .gitignore
```

---

## Installation

```bash
git clone https://github.com/NgTThienNhi/rfid-nfc-security-lab.git
cd rfid-nfc-security-lab

python3 -m venv venv
source venv/bin/activate

pip install --upgrade pip
pip install -r requirements.txt
```

---

## Dashboard

The project includes a Flask dashboard for monitoring RFID/NFC events, access decisions, attack indicators, and security logs.

```bash
python3 dashboard/dashboard.py
```

Open in browser:

```text
http://127.0.0.1:8080
```

---

## Attack Simulations

The lab includes simulations for:

- Eavesdropping
- Replay Attack
- RFID Cloning
- Relay Attack
- NDEF Injection
- UID Brute-force

---

## Defense Simulations

The lab includes defense mechanisms for:

- Anti-replay token
- Time window validation
- AES challenge-response
- NDEF HMAC signing
- NFC write protection
- Downgrade attack rejection

---

## Security Notes

This project is for educational purposes only. The attack scripts are designed to run in a local simulated environment and must not be used against real RFID/NFC systems without permission.

Hard-coded keys such as `AES_KEY`, `HMAC_KEY`, and `SIGNING_KEY` are used only for lab demonstration. In real systems, secret keys must be stored and managed securely.

---

## Disclaimer

This project is developed for academic and educational use only. Any unauthorized use of the included techniques or scripts against real systems is prohibited. The author is not responsible for any misuse of this project.
