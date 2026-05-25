#!/usr/bin/env python3
"""RFID Tag Simulator — mô phỏng thẻ EM4100 / HID Prox qua TCP"""

import socket
import json
import time
import struct
import hashlib
import requests
from colorama import Fore, Style, init

init(autoreset=True)

HOST = '127.0.0.1'
PORT = 6001

DASHBOARD_URL = 'http://127.0.0.1:8080/api/log'


def send_dashboard_log(event_type, level, message, uid=None, extra=None):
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
        pass


# ── Dữ liệu thẻ RFID mô phỏng ──────────────────────────────
CARDS = {
    'CARD_001': {
        'uid': 'A1B2C3D4E5',
        'type': 'EM4100',
        'facility': 12,
        'card_number': 3456,
        'owner': 'Nguyen Van A',
        'access_level': 'EMPLOYEE',
    },
    'CARD_002': {
        'uid': 'DEADBEEF01',
        'type': 'HID_PROX',
        'facility': 12,
        'card_number': 7890,
        'owner': 'Tran Thi B',
        'access_level': 'ADMIN',
    },
}


def encode_em4100(uid_hex: str) -> bytes:
    """Tạo frame EM4100 từ UID hex string (5 byte)"""
    uid_bytes = bytes.fromhex(uid_hex)

    # Header 9 bit (0xFF, 0x80), 40 bit data, 14 bit parity (simplified)
    frame = b'\xFF\x80' + uid_bytes + b'\x00\x00'

    return frame


class RFIDTagServer:
    def __init__(self, card_id='CARD_001'):
        self.card = CARDS[card_id]
        self.card_id = card_id

        self.server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server.bind((HOST, PORT))
        self.server.listen(5)

        print(f"{Fore.GREEN}[TAG] RFID Tag online @ {HOST}:{PORT}")
        print(f"{Fore.YELLOW}[TAG] UID={self.card['uid']} Owner={self.card['owner']}")

        send_dashboard_log(
            event_type='rfid_tag_started',
            level='info',
            message=f'RFID Tag started: {card_id}, UID={self.card["uid"]}',
            uid=self.card['uid'],
            extra={
                'host': HOST,
                'port': PORT,
                'card_id': self.card_id,
                'tag_type': self.card['type'],
                'owner': self.card['owner'],
                'access_level': self.card['access_level'],
                'facility': self.card['facility'],
                'card_number': self.card['card_number']
            }
        )

    def handle_client(self, conn, addr):
        print(f"{Fore.CYAN}[TAG] Reader connected from {addr}")

        send_dashboard_log(
            event_type='rfid_reader_connected',
            level='info',
            message=f'RFID reader connected to tag from {addr}',
            uid=self.card['uid'],
            extra={
                'client_addr': str(addr),
                'card_id': self.card_id,
                'tag_type': self.card['type']
            }
        )

        try:
            while True:
                data = conn.recv(256)

                if not data:
                    break

                req = json.loads(data.decode())
                cmd = req.get('cmd', '')

                if cmd == 'QUERY':
                    # Thẻ RFID 125kHz phát UID không cần hỏi — luôn phát
                    resp = {
                        'status': 'TAG_PRESENT',
                        'uid': self.card['uid'],
                        'type': self.card['type'],
                        'frame': encode_em4100(self.card['uid']).hex(),
                        'rssi': -42,
                    }

                    send_dashboard_log(
                        event_type='uid_exposed',
                        level='warning',
                        message=f'RFID UID exposed via QUERY: UID={self.card["uid"]}',
                        uid=self.card['uid'],
                        extra={
                            'cmd': cmd,
                            'client_addr': str(addr),
                            'tag_type': self.card['type'],
                            'frame': resp['frame'],
                            'rssi': resp['rssi'],
                            'risk': 'UID plaintext exposed; vulnerable to sniffing/replay/cloning'
                        }
                    )

                elif cmd == 'ANTI_COLLISION':
                    resp = {
                        'status': 'OK',
                        'uid': self.card['uid']
                    }

                    send_dashboard_log(
                        event_type='uid_exposed',
                        level='warning',
                        message=f'RFID UID exposed via ANTI_COLLISION: UID={self.card["uid"]}',
                        uid=self.card['uid'],
                        extra={
                            'cmd': cmd,
                            'client_addr': str(addr),
                            'tag_type': self.card['type']
                        }
                    )

                elif cmd == 'GET_INFO':
                    resp = {
                        'owner': self.card['owner'],
                        'access_level': self.card['access_level'],
                        'facility': self.card['facility'],
                        'card_number': self.card['card_number'],
                    }

                    send_dashboard_log(
                        event_type='uid_exposed',
                        level='warning',
                        message=f'RFID sensitive card info exposed: UID={self.card["uid"]}, owner={self.card["owner"]}',
                        uid=self.card['uid'],
                        extra={
                            'cmd': cmd,
                            'client_addr': str(addr),
                            'owner': self.card['owner'],
                            'access_level': self.card['access_level'],
                            'facility': self.card['facility'],
                            'card_number': self.card['card_number']
                        }
                    )

                else:
                    resp = {
                        'status': 'ERROR',
                        'msg': 'Unknown command'
                    }

                    send_dashboard_log(
                        event_type='rfid_tag_error',
                        level='warning',
                        message=f'RFID Tag received unknown command: {cmd}',
                        uid=self.card['uid'],
                        extra={
                            'cmd': cmd,
                            'client_addr': str(addr)
                        }
                    )

                conn.send(json.dumps(resp).encode() + b'\n')

        except Exception as e:
            print(f"{Fore.RED}[TAG] Error: {e}")

            send_dashboard_log(
                event_type='rfid_tag_error',
                level='error',
                message=f'RFID Tag error: {e}',
                uid=self.card['uid'],
                extra={
                    'client_addr': str(addr)
                }
            )

        finally:
            conn.close()

    def run(self):
        import threading

        print(f"{Fore.GREEN}[TAG] Waiting for readers...")

        while True:
            conn, addr = self.server.accept()
            threading.Thread(
                target=self.handle_client,
                args=(conn, addr),
                daemon=True
            ).start()


if __name__ == '__main__':
    import sys

    card_id = sys.argv[1] if len(sys.argv) > 1 else 'CARD_001'
    RFIDTagServer(card_id).run()
