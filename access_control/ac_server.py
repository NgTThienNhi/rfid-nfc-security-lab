#!/usr/bin/env python3
"""Access Control Server — xác thực UID, kiểm soát truy cập và gửi log về dashboard"""

import socket
import json
import time
import threading
import requests
from datetime import datetime
from colorama import Fore, init

init(autoreset=True)

HOST = '127.0.0.1'
PORT = 7001

DASHBOARD_URL = 'http://127.0.0.1:8080/api/log'

# ── Database thẻ hợp lệ ─────────────────────────────────────
CARD_DB = {
    'A1B2C3D4E5': {
        'owner': 'Nguyen Van A',
        'level': 'EMPLOYEE',
        'active': True
    },
    'DEADBEEF01': {
        'owner': 'Tran Thi B',
        'level': 'ADMIN',
        'active': True
    },
    'CAFEBABE02': {
        'owner': 'Le Van C',
        'level': 'GUEST',
        'active': True
    },
}

# Danh sách UID đã sử dụng — phiên bản hiện tại chưa chặn replay thật sự
SEEN_UIDS = {}

access_log = []


def send_dashboard_log(event_type, level, message, uid=None, extra=None):
    """
    Gửi event về Security Dashboard.
    Nếu dashboard chưa chạy thì bỏ qua, không làm crash server.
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
        pass


class AccessControlServer:
    def __init__(self):
        self.server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server.bind((HOST, PORT))
        self.server.listen(10)

        print(f"{Fore.GREEN}[AC] Access Control Server @ {HOST}:{PORT}")
        print(f"{Fore.CYAN}[AC] Loaded {len(CARD_DB)} cards in database")

        send_dashboard_log(
            event_type='ac_server_started',
            level='info',
            message='Access Control Server started',
            extra={
                'host': HOST,
                'port': PORT,
                'cards_loaded': len(CARD_DB)
            }
        )

    def detect_possible_replay(self, uid: str):
        """
        Phiên bản này chỉ phát hiện khả nghi, chưa chặn.
        Nếu cùng UID xuất hiện quá nhanh, dashboard sẽ ghi nhận replay_suspected.
        """
        now = time.time()
        last_seen = SEEN_UIDS.get(uid)

        SEEN_UIDS[uid] = now

        if last_seen is None:
            return False, None

        delta = now - last_seen

        # Nếu cùng UID lặp lại trong vòng 3 giây, đánh dấu nghi ngờ replay
        if delta < 3:
            return True, delta

        return False, delta

    def handle(self, conn, addr):
        try:
            data = conn.recv(512)
            req = json.loads(data.decode())

            cmd = req.get('cmd', '')
            uid = req.get('uid', '')
            ts = req.get('timestamp', 0)

            now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

            send_dashboard_log(
                event_type='auth_request',
                level='info',
                message=f'AUTH request received for UID={uid}',
                uid=uid,
                extra={
                    'cmd': cmd,
                    'client_addr': str(addr),
                    'client_timestamp': ts
                }
            )

            replay_suspected, delta = self.detect_possible_replay(uid)

            if replay_suspected:
                send_dashboard_log(
                    event_type='replay_suspected',
                    level='warning',
                    message=f'Possible replay detected for UID={uid}',
                    uid=uid,
                    extra={
                        'delta_seconds': delta,
                        'client_addr': str(addr)
                    }
                )

            if uid in CARD_DB and CARD_DB[uid]['active']:
                card = CARD_DB[uid]

                # LỖ HỔNG: Phiên bản này vẫn cấp quyền nếu UID hợp lệ.
                # Replay chỉ được ghi nhận cảnh báo, chưa bị chặn.
                resp = {
                    'status': 'GRANTED',
                    'owner': card['owner'],
                    'level': card['level'],
                    'time': now,
                }

                entry = f"{now} GRANTED uid={uid} owner={card['owner']}"
                print(f"{Fore.GREEN}[AC] {entry}")

                send_dashboard_log(
                    event_type='access_granted',
                    level='success',
                    message=f'ACCESS GRANTED for UID={uid}, owner={card["owner"]}',
                    uid=uid,
                    extra={
                        'owner': card['owner'],
                        'access_level': card['level'],
                        'client_addr': str(addr),
                        'replay_suspected': replay_suspected
                    }
                )

            else:
                resp = {
                    'status': 'DENIED',
                    'msg': f'UID {uid} not authorized'
                }

                entry = f"{now} DENIED uid={uid}"
                print(f"{Fore.RED}[AC] {entry}")

                send_dashboard_log(
                    event_type='access_denied',
                    level='warning',
                    message=f'ACCESS DENIED for UID={uid}',
                    uid=uid,
                    extra={
                        'reason': 'UID not authorized or inactive',
                        'client_addr': str(addr)
                    }
                )

            access_log.append(entry)
            conn.send(json.dumps(resp).encode())

        except Exception as e:
            print(f"{Fore.RED}[AC] Error: {e}")

            send_dashboard_log(
                event_type='ac_server_error',
                level='error',
                message=f'Access Control Server error: {e}',
                extra={
                    'client_addr': str(addr)
                }
            )

        finally:
            conn.close()

    def run(self):
        while True:
            conn, addr = self.server.accept()
            threading.Thread(
                target=self.handle,
                args=(conn, addr),
                daemon=True
            ).start()


if __name__ == '__main__':
    AccessControlServer().run()
