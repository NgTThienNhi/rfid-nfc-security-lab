#!/usr/bin/env python3
"""Secure RFID Tag — mã hóa AES-128 payload trước khi phát"""

import socket
import json
import time
import threading
import os
import requests
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from colorama import Fore, init

init(autoreset=True)

HOST, PORT = '127.0.0.1', 6004

# Key chia sẻ giữa tag và reader (trong thực tế lưu trong secure element)
AES_KEY = b'RFIDLabKey123456'  # 16 bytes = AES-128

DASHBOARD_URL = 'http://127.0.0.1:8080/api/log'

CARD = {
    'uid': 'A1B2C3D4E5',
    'owner': 'Nguyen Van A',
    'access_level': 'EMPLOYEE',
    'facility': 12,
}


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


def encrypt_uid(uid: str, nonce: str) -> str:
    """Mã hóa UID + nonce bằng AES-128 CBC"""
    cipher = AES.new(AES_KEY, AES.MODE_CBC)
    plaintext = f'{uid}:{nonce}'.encode()
    ciphertext = cipher.encrypt(pad(plaintext, AES.block_size))
    return cipher.iv.hex() + ciphertext.hex()


class SecureTagServer:
    def __init__(self):
        self.srv = socket.socket()
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind((HOST, PORT))
        self.srv.listen(5)

        print(f'{Fore.GREEN}[SECURE TAG] AES-encrypted RFID tag @ {HOST}:{PORT}')

        send_dashboard_log(
            event_type='secure_tag_started',
            level='info',
            message=f'SECURE TAG started with AES-encrypted response on {HOST}:{PORT}',
            uid=CARD['uid'],
            extra={
                'host': HOST,
                'port': PORT,
                'encryption': 'AES-128-CBC',
                'tag_type': 'SECURE_EM4100',
                'owner': CARD['owner'],
                'access_level': CARD['access_level']
            }
        )

    def handle(self, conn, addr):
        try:
            while True:
                data = conn.recv(512)
                if not data:
                    break

                req = json.loads(data.decode())
                cmd = req.get('cmd', '')

                if cmd == 'CHALLENGE':
                    # Reader gửi challenge nonce
                    nonce = req.get('nonce', os.urandom(8).hex())
                    encrypted_uid = encrypt_uid(CARD['uid'], nonce)

                    resp = {
                        'status': 'TAG_PRESENT',
                        'encrypted_uid': encrypted_uid,
                        'type': 'SECURE_EM4100',
                    }

                    print(f'{Fore.CYAN}[SECURE TAG] Responded to challenge nonce={nonce[:8]}...')

                    send_dashboard_log(
                        event_type='secure_response_sent',
                        level='info',
                        message=f'SECURE TAG responded to challenge nonce={nonce[:8]}...',
                        uid=CARD['uid'],
                        extra={
                            'client_addr': str(addr),
                            'cmd': cmd,
                            'nonce_prefix': nonce[:8],
                            'encrypted_uid_length': len(encrypted_uid),
                            'tag_type': 'SECURE_EM4100'
                        }
                    )

                elif cmd == 'QUERY':
                    # Từ chối QUERY không có challenge (downgrade attack)
                    resp = {
                        'status': 'ERROR',
                        'msg': 'Challenge required. Upgrade reader firmware.'
                    }

                    send_dashboard_log(
                        event_type='mutual_auth_failed',
                        level='warning',
                        message='SECURE TAG rejected plaintext QUERY. Challenge required.',
                        uid=CARD['uid'],
                        extra={
                            'client_addr': str(addr),
                            'cmd': cmd,
                            'reason': 'challenge_required'
                        }
                    )

                else:
                    resp = {
                        'status': 'ERROR',
                        'msg': 'Unknown command'
                    }

                    send_dashboard_log(
                        event_type='mutual_auth_failed',
                        level='warning',
                        message=f'SECURE TAG received unknown command: {cmd}',
                        uid=CARD['uid'],
                        extra={
                            'client_addr': str(addr),
                            'cmd': cmd
                        }
                    )

                conn.send(json.dumps(resp).encode() + b'\n')

        except Exception as e:
            print(f'{Fore.RED}[SECURE TAG] Error: {e}')

            send_dashboard_log(
                event_type='mutual_auth_failed',
                level='error',
                message=f'SECURE TAG error: {e}',
                uid=CARD['uid'],
                extra={
                    'client_addr': str(addr)
                }
            )

        finally:
            conn.close()

    def run(self):
        while True:
            c, a = self.srv.accept()
            threading.Thread(target=self.handle, args=(c, a), daemon=True).start()


if __name__ == '__main__':
    SecureTagServer().run()
