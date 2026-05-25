#!/usr/bin/env python3
"""RFID Reader Simulator — đầu đọc RFID gửi query định kỳ và gửi log về dashboard"""

import socket
import json
import time
import requests
from colorama import Fore, Style, init

init(autoreset=True)

TAG_HOST = '127.0.0.1'
TAG_PORT = 6001

AC_HOST = '127.0.0.1'
AC_PORT = 7001

DASHBOARD_URL = 'http://127.0.0.1:8080/api/log'


def send_dashboard_log(event_type, level, message, uid=None, extra=None):
    """
    Gửi event về Security Dashboard.
    Dashboard sẽ dùng các event này để cập nhật timeline và thống kê.
    """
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
        # Không làm dừng Reader nếu Dashboard chưa chạy
        pass


class RFIDReader:
    def __init__(self):
        self.scan_interval = 2.0
        self.log = []

    def query_tag(self):
        """Gửi QUERY tới RFID Tag và nhận UID"""
        try:
            s = socket.socket()
            s.settimeout(2)
            s.connect((TAG_HOST, TAG_PORT))

            s.send(json.dumps({'cmd': 'QUERY'}).encode())

            resp = json.loads(s.recv(512).decode())
            s.close()

            return resp

        except Exception as e:
            send_dashboard_log(
                event_type='rfid_scan_error',
                level='warning',
                message=f'RFID Reader cannot query tag: {e}',
                extra={
                    'target_host': TAG_HOST,
                    'target_port': TAG_PORT
                }
            )
            return None

    def authenticate_with_ac(self, uid: str) -> dict:
        """Gửi UID lên Access Control Server để xác thực"""
        try:
            s = socket.socket()
            s.settimeout(3)
            s.connect((AC_HOST, AC_PORT))

            payload = {
                'cmd': 'AUTH',
                'uid': uid,
                'timestamp': time.time()
            }

            s.send(json.dumps(payload).encode())

            resp = json.loads(s.recv(512).decode())
            s.close()

            return resp

        except Exception as e:
            send_dashboard_log(
                event_type='access_control_error',
                level='error',
                message=f'Cannot connect to Access Control Server: {e}',
                uid=uid,
                extra={
                    'target_host': AC_HOST,
                    'target_port': AC_PORT
                }
            )

            return {
                'status': 'ERROR',
                'msg': str(e)
            }

    def run(self):
        print(f"{Fore.CYAN}[READER] RFID Reader started, scanning every {self.scan_interval}s")

        send_dashboard_log(
            event_type='reader_started',
            level='info',
            message='RFID Reader started and scanning for tags',
            extra={
                'scan_interval': self.scan_interval,
                'tag_host': TAG_HOST,
                'tag_port': TAG_PORT,
                'ac_host': AC_HOST,
                'ac_port': AC_PORT
            }
        )

        while True:
            tag_resp = self.query_tag()

            if tag_resp and tag_resp.get('status') == 'TAG_PRESENT':
                uid = tag_resp['uid']
                rssi = tag_resp.get('rssi')
                tag_type = tag_resp.get('type')

                print(f"{Fore.YELLOW}[READER] Tag detected: UID={uid} RSSI={rssi}")

                send_dashboard_log(
                    event_type='rfid_scan',
                    level='info',
                    message=f'RFID tag detected: UID={uid}',
                    uid=uid,
                    extra={
                        'rssi': rssi,
                        'tag_type': tag_type,
                        'frame': tag_resp.get('frame')
                    }
                )

                # Xác thực với Access Control Server
                ac_resp = self.authenticate_with_ac(uid)

                if ac_resp.get('status') == 'GRANTED':
                    owner = ac_resp.get('owner')
                    level = ac_resp.get('level')

                    print(f"{Fore.GREEN}[READER] ACCESS GRANTED — {owner}")

                    send_dashboard_log(
                        event_type='access_granted',
                        level='success',
                        message=f'ACCESS GRANTED for UID={uid}, owner={owner}',
                        uid=uid,
                        extra={
                            'owner': owner,
                            'access_level': level,
                            'source': 'rfid_reader'
                        }
                    )

                else:
                    reason = ac_resp.get('msg', 'Unknown')

                    print(f"{Fore.RED}[READER] ACCESS DENIED — {reason}")

                    send_dashboard_log(
                        event_type='access_denied',
                        level='warning',
                        message=f'ACCESS DENIED for UID={uid}: {reason}',
                        uid=uid,
                        extra={
                            'reason': reason,
                            'source': 'rfid_reader'
                        }
                    )

            else:
                print(f"{Fore.WHITE}[READER] No tag in range")

                send_dashboard_log(
                    event_type='rfid_no_tag',
                    level='info',
                    message='No RFID tag detected in range',
                    extra={
                        'reader': 'rfid_reader'
                    }
                )

            time.sleep(self.scan_interval)


if __name__ == '__main__':
    RFIDReader().run()
