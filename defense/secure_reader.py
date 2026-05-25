#!/usr/bin/env python3
"""Secure RFID Reader — challenge-response mutual authentication"""

import socket
import json
import time
import os
import hmac
import hashlib
import requests
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad
from colorama import Fore, init

init(autoreset=True)

SECURE_TAG_PORT = 6004
AC_PORT = 7002   # Secure AC Server
AES_KEY = b'RFIDLabKey123456'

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


def decrypt_uid(encrypted: str, nonce: str) -> str:
    """Giải mã UID từ response của secure tag"""
    iv = bytes.fromhex(encrypted[:32])
    ciphertext = bytes.fromhex(encrypted[32:])

    cipher = AES.new(AES_KEY, AES.MODE_CBC, iv)
    plaintext = unpad(cipher.decrypt(ciphertext), AES.block_size).decode()

    uid, rcv_nonce = plaintext.split(':', 1)

    if rcv_nonce != nonce:
        raise ValueError(f'Nonce mismatch! Expected {nonce}, got {rcv_nonce}')

    return uid


def secure_query():
    """Gửi challenge và giải mã UID từ secure tag"""
    nonce = os.urandom(8).hex()

    send_dashboard_log(
        event_type='mutual_auth_success',
        level='info',
        message=f'SECURE READER sending challenge nonce={nonce[:8]}...',
        extra={
            'secure_tag_host': '127.0.0.1',
            'secure_tag_port': SECURE_TAG_PORT,
            'nonce_prefix': nonce[:8]
        }
    )

    s = socket.socket()
    s.settimeout(3)
    s.connect(('127.0.0.1', SECURE_TAG_PORT))

    s.send(json.dumps({
        'cmd': 'CHALLENGE',
        'nonce': nonce
    }).encode())

    resp = json.loads(s.recv(512).decode())
    s.close()

    if resp.get('status') != 'TAG_PRESENT':
        send_dashboard_log(
            event_type='mutual_auth_failed',
            level='warning',
            message=f'SECURE READER failed to get secure tag response: {resp}',
            extra={
                'response': resp
            }
        )

        return None, None

    uid = decrypt_uid(resp['encrypted_uid'], nonce)

    print(f'{Fore.GREEN}[SECURE READER] Decrypted UID={uid} (nonce verified)')

    send_dashboard_log(
        event_type='mutual_auth_success',
        level='success',
        message=f'MUTUAL AUTH SUCCESS: UID={uid}, nonce verified',
        uid=uid,
        extra={
            'nonce_prefix': nonce[:8],
            'tag_type': resp.get('type'),
            'encrypted_uid_length': len(resp.get('encrypted_uid', ''))
        }
    )

    return uid, nonce


def authenticate(uid, nonce):
    s = socket.socket()
    s.settimeout(3)
    s.connect(('127.0.0.1', AC_PORT))

    s.send(json.dumps({
        'cmd': 'AUTH',
        'uid': uid,
        'timestamp': time.time()
    }).encode())

    resp = json.loads(s.recv(512).decode())
    s.close()

    return resp


print(f'{Fore.CYAN}[SECURE READER] Starting mutual-auth reader...')

send_dashboard_log(
    event_type='mutual_auth_success',
    level='info',
    message='SECURE READER started: challenge-response mutual authentication enabled',
    extra={
        'secure_tag_port': SECURE_TAG_PORT,
        'secure_ac_port': AC_PORT,
        'crypto': 'AES-128-CBC'
    }
)

while True:
    try:
        uid, nonce = secure_query()

        if uid:
            result = authenticate(uid, nonce)
            status = result.get('status', '?')
            color = Fore.GREEN if status == 'GRANTED' else Fore.RED

            print(f'{color}[SECURE READER] {status} — {result.get("owner", result.get("msg"))}')

            if status == 'GRANTED':
                send_dashboard_log(
                    event_type='access_granted',
                    level='success',
                    message=f'SECURE ACCESS GRANTED after mutual auth: UID={uid}',
                    uid=uid,
                    extra={
                        'owner': result.get('owner'),
                        'nonce_prefix': nonce[:8],
                        'response': result
                    }
                )
            else:
                send_dashboard_log(
                    event_type='access_denied',
                    level='warning',
                    message=f'SECURE ACCESS DENIED after mutual auth: UID={uid}',
                    uid=uid,
                    extra={
                        'reason': result.get('msg'),
                        'nonce_prefix': nonce[:8],
                        'response': result
                    }
                )

    except Exception as e:
        print(f'{Fore.RED}[SECURE READER] Error: {e}')

        send_dashboard_log(
            event_type='mutual_auth_failed',
            level='error',
            message=f'SECURE READER error: {e}',
            extra={
                'secure_tag_port': SECURE_TAG_PORT,
                'secure_ac_port': AC_PORT
            }
        )

    time.sleep(2)
