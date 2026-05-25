#!/usr/bin/env python3
"""RFID/NFC Passive Eavesdropper — thu thập UID từ xa và gửi log về dashboard"""

import socket
import json
import time
import requests
from datetime import datetime
from colorama import Fore, init

init(autoreset=True)

CAPTURE_FILE = 'uid_capture.json'
captured_uids = []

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
        # Không làm dừng attacker tool nếu dashboard chưa chạy
        pass


def sniff_rfid():
    """Kết nối tới tag như một reader bình thường — không bị phát hiện"""
    s = socket.socket()
    s.settimeout(2)
    s.connect(('127.0.0.1', 6001))

    # Gửi QUERY — thẻ phát UID mà không hỏi về danh tính requester
    s.send(json.dumps({'cmd': 'QUERY'}).encode())

    resp = json.loads(s.recv(512).decode())
    s.close()

    return resp


def sniff_nfc():
    """Đọc toàn bộ NDEF content từ tag NFC"""
    s = socket.socket()
    s.settimeout(2)
    s.connect(('127.0.0.1', 6011))

    # Bước 1: Lấy UID
    s.send(json.dumps({'cmd': 'GET_UID'}).encode())
    uid_resp = json.loads(s.recv(512).decode())

    # Bước 2: Đọc NDEF
    s.send(json.dumps({'cmd': 'READ_NDEF'}).encode())
    ndef_resp = json.loads(s.recv(2048).decode())

    s.close()

    return uid_resp, ndef_resp


print(f'{Fore.RED}[EAVESDROP] Starting passive scan...')
print(f'{Fore.RED}[EAVESDROP] Target: RFID :6001 + NFC :6011\n')

send_dashboard_log(
    event_type='eavesdrop_detected',
    level='warning',
    message='EAVESDROP passive scan started: target RFID :6001 and NFC :6011',
    extra={
        'rfid_target': '127.0.0.1:6001',
        'nfc_target': '127.0.0.1:6011',
        'capture_file': CAPTURE_FILE
    }
)


for i in range(5):
    ts = datetime.now().strftime('%H:%M:%S.%f')[:12]

    # Nghe lén RFID
    try:
        rfid = sniff_rfid()
        uid = rfid.get('uid', 'N/A')
        tag_type = rfid.get('type')

        print(f'{Fore.RED}[{ts}] RFID CAPTURED: UID={uid} type={tag_type}')

        captured_uids.append({
            'ts': ts,
            'proto': 'RFID',
            'uid': uid
        })

        send_dashboard_log(
            event_type='uid_captured',
            level='warning',
            message=f'EAVESDROP RFID CAPTURED: UID={uid}, type={tag_type}',
            uid=uid,
            extra={
                'proto': 'RFID',
                'tag_type': tag_type,
                'capture_time': ts,
                'attack': 'passive_eavesdropping'
            }
        )

    except Exception as e:
        send_dashboard_log(
            event_type='eavesdrop_detected',
            level='warning',
            message=f'EAVESDROP RFID failed: {e}',
            extra={
                'proto': 'RFID',
                'capture_time': ts,
                'error': str(e)
            }
        )

    # Nghe lén NFC
    try:
        uid_r, ndef_r = sniff_nfc()
        nfc_uid = uid_r.get('uid', 'N/A')
        records = ndef_r.get('records', [])

        print(f'{Fore.RED}[{ts}] NFC CAPTURED: UID={nfc_uid}')

        for rec in records:
            rec_type = rec.get('type', '?')
            rec_value = rec.get('value', rec.get('data', ''))

            print(f'  -> {rec_type}: {rec_value[:60]}')

        captured_uids.append({
            'ts': ts,
            'proto': 'NFC',
            'uid': nfc_uid,
            'ndef': records
        })

        send_dashboard_log(
            event_type='uid_captured',
            level='warning',
            message=f'EAVESDROP NFC CAPTURED: UID={nfc_uid}, NDEF records={len(records)}',
            uid=nfc_uid,
            extra={
                'proto': 'NFC',
                'record_count': len(records),
                'records': records,
                'capture_time': ts,
                'attack': 'passive_eavesdropping'
            }
        )

    except Exception as e:
        send_dashboard_log(
            event_type='eavesdrop_detected',
            level='warning',
            message=f'EAVESDROP NFC failed: {e}',
            extra={
                'proto': 'NFC',
                'capture_time': ts,
                'error': str(e)
            }
        )

    time.sleep(1)


import json as _json

with open(CAPTURE_FILE, 'w') as f:
    _json.dump(captured_uids, f, indent=2)

print(f'\n{Fore.RED}[EAVESDROP] Saved {len(captured_uids)} captures to {CAPTURE_FILE}')

send_dashboard_log(
    event_type='eavesdrop_detected',
    level='warning',
    message=f'EAVESDROP completed. Saved {len(captured_uids)} captures to {CAPTURE_FILE}',
    extra={
        'capture_file': CAPTURE_FILE,
        'capture_count': len(captured_uids)
    }
)
