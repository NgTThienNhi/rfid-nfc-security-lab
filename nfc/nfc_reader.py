#!/usr/bin/env python3
"""NFC Reader Simulator — đọc NDEF, giao tiếp ISO 14443 và gửi log về dashboard"""

import socket
import json
import time
import requests
import ndef
from colorama import Fore, init

init(autoreset=True)

TAG_HOST = '127.0.0.1'
TAG_PORT = 6011

DASHBOARD_URL = 'http://127.0.0.1:8080/api/log'


def send_dashboard_log(event_type, level, message, uid=None, extra=None):
    """Gửi event về Security Dashboard"""
    try:
        payload = {
            'type': event_type,
            'level': level,
            'message': message,
            'uid': uid,
            'extra': extra or {},
            'timestamp': time.time()
        }

        requests.post(DASHBOARD_URL, json=payload, timeout=1)

    except Exception:
        # Không làm dừng NFC Reader nếu dashboard chưa chạy
        pass


def nfc_cmd(cmd_dict: dict) -> dict:
    s = socket.socket()
    s.settimeout(3)
    s.connect((TAG_HOST, TAG_PORT))
    s.send(json.dumps(cmd_dict).encode())
    resp = json.loads(s.recv(2048).decode())
    s.close()
    return resp


def read_tag_full():
    print(f"{Fore.CYAN}[NFC READER] === Scanning NFC tag ===")

    # Bước 1: REQA — phát hiện tag
    r1 = nfc_cmd({'cmd': 'REQA'})

    atqa = r1.get('atqa')
    sak = r1.get('sak')
    uid = r1.get('uid', '').upper()

    print(f"{Fore.YELLOW}[NFC READER] ATQA={atqa} SAK={sak}")
    print(f"{Fore.YELLOW}[NFC READER] UID={uid}")

    send_dashboard_log(
        event_type='nfc_read',
        level='info',
        message=f'NFC tag detected: UID={uid}',
        uid=uid,
        extra={
            'atqa': atqa,
            'sak': sak,
            'tag_host': TAG_HOST,
            'tag_port': TAG_PORT
        }
    )

    # Bước 2: Đọc NDEF content
    r2 = nfc_cmd({'cmd': 'READ_NDEF'})
    records = r2.get('records', [])

    if records:
        print(f"{Fore.GREEN}[NFC READER] NDEF Records ({len(records)} found):")

        send_dashboard_log(
            event_type='ndef_record_detected',
            level='info',
            message=f'NDEF records detected: {len(records)} record(s)',
            uid=uid,
            extra={
                'record_count': len(records),
                'records': records
            }
        )

        for i, rec in enumerate(records):
            rtype = rec.get('type', '?')
            val = rec.get('value') or rec.get('data', '')

            print(f"  [{i}] {rtype}: {val}")

            send_dashboard_log(
                event_type='ndef_record_detected',
                level='info',
                message=f'NDEF {rtype} record read: {val}',
                uid=uid,
                extra={
                    'record_index': i,
                    'record_type': rtype,
                    'record_value': val
                }
            )

    else:
        print(f"{Fore.RED}[NFC READER] No NDEF records found")

        send_dashboard_log(
            event_type='nfc_read',
            level='warning',
            message=f'NFC tag detected but no NDEF records found: UID={uid}',
            uid=uid,
            extra={
                'record_count': 0
            }
        )

    return r1, r2


if __name__ == '__main__':
    send_dashboard_log(
        event_type='nfc_reader_started',
        level='info',
        message='NFC Reader started and scanning NFC tag',
        extra={
            'tag_host': TAG_HOST,
            'tag_port': TAG_PORT
        }
    )

    while True:
        try:
            read_tag_full()

        except Exception as e:
            print(f"{Fore.RED}[NFC READER] No tag: {e}")

            send_dashboard_log(
                event_type='nfc_read_error',
                level='warning',
                message=f'NFC Reader cannot read tag: {e}',
                extra={
                    'tag_host': TAG_HOST,
                    'tag_port': TAG_PORT
                }
            )

        time.sleep(3)
