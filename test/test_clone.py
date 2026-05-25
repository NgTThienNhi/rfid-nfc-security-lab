import socket, json, time

def auth_via_clone():
    # Bước 1: Lấy UID từ clone tag (port 6003)
    s = socket.socket(); s.settimeout(2)
    s.connect(('127.0.0.1', 6003))          # Clone tag, không phải thẻ gốc
    s.send(json.dumps({'cmd': 'QUERY'}).encode())
    tag_resp = json.loads(s.recv(512).decode())
    s.close()
    uid = tag_resp['uid']
    print(f'Clone tag UID: {uid} (type={tag_resp["type"]})')

    # Bước 2: Gửi UID lên AC Server
    s2 = socket.socket(); s2.settimeout(2)
    s2.connect(('127.0.0.1', 7001))
    s2.send(json.dumps({'cmd': 'AUTH', 'uid': uid, 'timestamp': time.time()}).encode())
    result = json.loads(s2.recv(512).decode())
    s2.close()
    print(f'AC Result: {result}')

auth_via_clone()
