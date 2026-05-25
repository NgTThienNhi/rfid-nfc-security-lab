#!/usr/bin/env python3
"""NFC Tag Simulator — NTAG213 / MIFARE Ultralight với NDEF và gửi log về dashboard"""

import socket
import json
import time
import struct
import requests
import ndef
from colorama import Fore, init

init(autoreset=True)

HOST = '127.0.0.1'
PORT = 6011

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
        pass


def make_uri_record(url: str) -> bytes:
    """Tạo NDEF URI record"""
    record = ndef.UriRecord(url)
    return b''.join(ndef.message_encoder([record]))


def make_text_record(text: str, lang='vi') -> bytes:
    """Tạo NDEF Text record"""
    record = ndef.TextRecord(text, language=lang)
    return b''.join(ndef.message_encoder([record]))


def make_vcard_record() -> bytes:
    vcard = (
        'BEGIN:VCARD\n'
        'VERSION:3.0\n'
        'FN:Nguyen Van A\n'
        'ORG:IoT Lab\n'
        'TEL:+84901234567\n'
        'EMAIL:a@iotlab.edu.vn\n'
        'END:VCARD'
    )

    record = ndef.Record('text/vcard', data=vcard.encode())
    return b''.join(ndef.message_encoder([record]))


def make_multi_ndef_records() -> bytes:
    """Tạo một NDEF message gồm 3 record: URI + TEXT + MIME/vCard"""

    vcard = (
        'BEGIN:VCARD\n'
        'VERSION:3.0\n'
        'FN:Nguyen Van A\n'
        'ORG:IoT Lab\n'
        'TEL:+84901234567\n'
        'EMAIL:a@iotlab.edu.vn\n'
        'END:VCARD'
    )

    records = [
        ndef.UriRecord('https://iotlab.edu.vn/checkin'),
        ndef.TextRecord('NFC Lab Text Record', language='en'),

        # MIME/vCard record
        # Không dùng ndef.MimeRecord vì phiên bản ndeflib hiện tại không hỗ trợ.
        ndef.Record('text/vcard', data=vcard.encode())
    ]

    return b''.join(ndef.message_encoder(records))


# ── Bộ nhớ tag NTAG213, 180 byte user memory, 45 pages x 4 byte ──
class NTAG213:
    def __init__(self):
        self.uid = bytes([0x04, 0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6])
        self.pages = bytearray(45 * 4)

        # Ghi một NDEF message gồm 3 records vào page 4 trở đi:
        # URI + TEXT + MIME/vCard
        ndef_data = make_multi_ndef_records()
        self.pages[16:16 + len(ndef_data)] = ndef_data

        # Chưa lock — ai cũng ghi được
        self.lock_bytes = bytearray(2)

        # Password auth tắt — lỗ hổng
        self.pw_auth = False

    def read_page(self, page_no: int) -> bytes:
        offset = page_no * 4
        return bytes(self.pages[offset:offset + 4])

    def write_page(self, page_no: int, data: bytes):
        if self.lock_bytes[0] & (1 << page_no):
            raise ValueError(f'Page {page_no} is locked')

        offset = page_no * 4
        self.pages[offset:offset + 4] = data[:4]

    def read_all_ndef(self) -> list:
        try:
            # Đọc vùng NDEF từ page 4, offset = 16.
            # rstrip(b'\x00') để loại bỏ padding 0x00 ở cuối vùng nhớ.
            raw = bytes(self.pages[16:]).rstrip(b'\x00')
            return list(ndef.message_decoder(raw))
        except Exception:
            return []


class NFCTagServer:
    def __init__(self):
        self.tag = NTAG213()

        self.server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server.bind((HOST, PORT))
        self.server.listen(5)

        tag_uid = self.tag.uid.hex().upper()

        print(f"{Fore.GREEN}[NFC TAG] NTAG213 simulator @ {HOST}:{PORT}")
        print(f"{Fore.YELLOW}[NFC TAG] UID={tag_uid}")

        send_dashboard_log(
            event_type='nfc_tag_started',
            level='info',
            message=f'NFC Tag Simulator started: UID={tag_uid}',
            uid=tag_uid,
            extra={
                'host': HOST,
                'port': PORT,
                'tag_type': 'NTAG213',
                'memory_bytes': len(self.tag.pages),
                'total_pages': 45,
                'page_size': 4,
                'user_data_start_page': 4,
                'lock_enabled': bool(self.tag.lock_bytes[0]),
                'password_auth': self.tag.pw_auth
            }
        )

    def parse_ndef_records_for_log(self):
        parsed = []

        records = self.tag.read_all_ndef()

        for r in records:
            if isinstance(r, ndef.UriRecord):
                parsed.append({
                    'type': 'URI',
                    'value': str(r.iri)
                })

            elif isinstance(r, ndef.TextRecord):
                parsed.append({
                    'type': 'TEXT',
                    'value': str(r.text)
                })

            else:
                record_type = getattr(r, 'type', 'unknown')
                record_data = getattr(r, 'data', b'')

                if isinstance(record_data, (bytes, bytearray)):
                    record_data = bytes(record_data).decode(errors='replace')
                else:
                    record_data = str(record_data)

                if isinstance(record_type, (bytes, bytearray)):
                    record_type = bytes(record_type).decode(errors='replace')
                else:
                    record_type = str(record_type)

                parsed.append({
                    'type': 'MIME',
                    'mime': record_type,
                    'data': record_data
                })

        return parsed

    def handle(self, conn, addr):
        tag_uid = self.tag.uid.hex().upper()

        print(f"{Fore.CYAN}[NFC TAG] Reader connected: {addr}")

        send_dashboard_log(
            event_type='nfc_reader_connected',
            level='info',
            message=f'NFC reader connected to tag: {addr}',
            uid=tag_uid,
            extra={
                'client_addr': str(addr)
            }
        )

        try:
            while True:
                data = conn.recv(512)

                if not data:
                    break

                req = json.loads(data.decode())
                cmd = req.get('cmd', '')
                resp = {}

                if cmd == 'REQA':
                    resp = {
                        'atqa': '0x4400',
                        'sak': '0x00',
                        'uid': self.tag.uid.hex()
                    }

                    send_dashboard_log(
                        event_type='nfc_read',
                        level='info',
                        message=f'NFC REQA received, tag UID={tag_uid}',
                        uid=tag_uid,
                        extra={
                            'cmd': cmd,
                            'client_addr': str(addr),
                            'atqa': '0x4400',
                            'sak': '0x00'
                        }
                    )

                elif cmd == 'GET_UID':
                    resp = {
                        'uid': tag_uid,
                        'uid_len': len(self.tag.uid)
                    }

                    send_dashboard_log(
                        event_type='nfc_read',
                        level='info',
                        message=f'NFC UID requested: {tag_uid}',
                        uid=tag_uid,
                        extra={
                            'cmd': cmd,
                            'uid_len': len(self.tag.uid),
                            'client_addr': str(addr)
                        }
                    )

                elif cmd == 'READ_PAGE':
                    pg = req.get('page', 4)
                    data_read = self.tag.read_page(pg)

                    resp = {
                        'page': pg,
                        'data': data_read.hex()
                    }

                    send_dashboard_log(
                        event_type='nfc_read',
                        level='info',
                        message=f'NFC page read: page={pg}',
                        uid=tag_uid,
                        extra={
                            'cmd': cmd,
                            'page': pg,
                            'data': data_read.hex(),
                            'client_addr': str(addr)
                        }
                    )

                elif cmd == 'READ_NDEF':
                    parsed = self.parse_ndef_records_for_log()

                    resp = {
                        'records': parsed
                    }

                    send_dashboard_log(
                        event_type='ndef_record_detected',
                        level='info',
                        message=f'NDEF records read from NFC tag: {len(parsed)} record(s)',
                        uid=tag_uid,
                        extra={
                            'cmd': cmd,
                            'record_count': len(parsed),
                            'records': parsed,
                            'client_addr': str(addr)
                        }
                    )

                elif cmd == 'WRITE_NDEF':
                    # Ghi NDEF mới — không kiểm tra quyền
                    new_ndef = bytes.fromhex(req.get('ndef_hex', ''))

                    page_start = 4

                    for i in range(0, len(new_ndef), 4):
                        chunk = new_ndef[i:i + 4].ljust(4, b'\x00')
                        self.tag.write_page(page_start + i // 4, chunk)

                    resp = {
                        'status': 'WRITTEN',
                        'bytes': len(new_ndef)
                    }

                    print(f"{Fore.RED}[NFC TAG] ⚠ NDEF OVERWRITTEN by {addr}")

                    send_dashboard_log(
                        event_type='ndef_injection',
                        level='warning',
                        message=f'NDEF OVERWRITTEN by {addr}',
                        uid=tag_uid,
                        extra={
                            'cmd': cmd,
                            'bytes_written': len(new_ndef),
                            'client_addr': str(addr)
                        }
                    )

                else:
                    resp = {
                        'status': 'ERROR',
                        'msg': 'Unknown NFC command'
                    }

                    send_dashboard_log(
                        event_type='nfc_command_error',
                        level='warning',
                        message=f'Unknown NFC command received: {cmd}',
                        uid=tag_uid,
                        extra={
                            'cmd': cmd,
                            'client_addr': str(addr)
                        }
                    )

                conn.send(json.dumps(resp).encode() + b'\n')

        except Exception as e:
            print(f"{Fore.RED}[NFC TAG] Error: {e}")

            send_dashboard_log(
                event_type='nfc_tag_error',
                level='error',
                message=f'NFC Tag error: {e}',
                uid=tag_uid,
                extra={
                    'client_addr': str(addr)
                }
            )

        finally:
            conn.close()

    def run(self):
        import threading

        while True:
            conn, addr = self.server.accept()

            threading.Thread(
                target=self.handle,
                args=(conn, addr),
                daemon=True
            ).start()


if __name__ == '__main__':
    NFCTagServer().run()
