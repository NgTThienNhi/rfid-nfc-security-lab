#!/usr/bin/env python3
"""RFID/NFC Security Dashboard — Flask web interface"""

from flask import Flask, jsonify, render_template_string, request
from datetime import datetime
import collections
import time

app = Flask(__name__)

events = collections.deque(maxlen=300)

stats = {
    'rfid_scans': 0,
    'nfc_reads': 0,
    'granted': 0,
    'denied': 0,
    'replay_suspected': 0,
    'replay_blocked': 0,
    'ndef_injected': 0,
    'eavesdrop': 0,
    'clone_detected': 0,
    'mutual_auth_success': 0,
    'mutual_auth_failed': 0,
}


HTML = '''
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>RFID/NFC Security Monitor</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">

<style>
  * {
    box-sizing: border-box;
  }

  body {
    margin: 0;
    min-height: 100vh;
    background:
      radial-gradient(circle at top left, rgba(56,189,248,0.18), transparent 30%),
      radial-gradient(circle at bottom right, rgba(168,85,247,0.18), transparent 30%),
      #020617;
    color: #e2e8f0;
    font-family: "Segoe UI", Arial, sans-serif;
  }

  .container {
    max-width: 1250px;
    margin: 0 auto;
    padding: 28px;
  }

  .header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: 28px;
    gap: 16px;
  }

  .title-block h1 {
    margin: 0;
    font-size: 30px;
    letter-spacing: -0.5px;
    color: #f8fafc;
  }

  .title-block p {
    margin: 8px 0 0;
    color: #94a3b8;
    font-size: 14px;
  }

  .status-pill {
    display: flex;
    align-items: center;
    gap: 10px;
    background: rgba(15,23,42,0.85);
    border: 1px solid rgba(34,211,238,0.25);
    color: #67e8f9;
    padding: 12px 16px;
    border-radius: 999px;
    box-shadow: 0 0 25px rgba(34,211,238,0.08);
    white-space: nowrap;
  }

  .dot {
    width: 10px;
    height: 10px;
    background: #22c55e;
    border-radius: 50%;
    box-shadow: 0 0 14px #22c55e;
  }

  .grid {
    display: grid;
    grid-template-columns: repeat(6, 1fr);
    gap: 16px;
    margin-bottom: 22px;
  }

  .card {
    background: rgba(15,23,42,0.78);
    border: 1px solid rgba(148,163,184,0.14);
    border-radius: 18px;
    padding: 18px;
    box-shadow: 0 15px 40px rgba(0,0,0,0.22);
    backdrop-filter: blur(12px);
    position: relative;
    overflow: hidden;
  }

  .card::before {
    content: "";
    position: absolute;
    inset: 0;
    background: linear-gradient(135deg, rgba(255,255,255,0.05), transparent);
    pointer-events: none;
  }

  .card .label {
    color: #94a3b8;
    font-size: 13px;
    margin-bottom: 10px;
  }

  .card .value {
    font-size: 30px;
    font-weight: 800;
    color: #f8fafc;
  }

  .card .hint {
    margin-top: 8px;
    font-size: 12px;
    color: #64748b;
  }

  .cyan .value { color: #22d3ee; }
  .green .value { color: #4ade80; }
  .red .value { color: #fb7185; }
  .pink .value { color: #e879f9; }
  .orange .value { color: #fb923c; }
  .purple .value { color: #c084fc; }

  .main {
    display: grid;
    grid-template-columns: 2fr 1fr;
    gap: 18px;
  }

  .panel {
    background: rgba(15,23,42,0.78);
    border: 1px solid rgba(148,163,184,0.14);
    border-radius: 20px;
    padding: 20px;
    box-shadow: 0 20px 45px rgba(0,0,0,0.26);
    backdrop-filter: blur(12px);
  }

  .panel-header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: 14px;
  }

  .panel-header h2 {
    margin: 0;
    font-size: 18px;
    color: #f8fafc;
  }

  .small {
    color: #64748b;
    font-size: 12px;
  }

  #log {
    height: 510px;
    overflow-y: auto;
    padding-right: 6px;
  }

  #log::-webkit-scrollbar {
    width: 8px;
  }

  #log::-webkit-scrollbar-thumb {
    background: #334155;
    border-radius: 999px;
  }

  .entry {
    display: grid;
    grid-template-columns: 90px 115px 1fr;
    gap: 12px;
    align-items: center;
    padding: 13px 12px;
    margin-bottom: 10px;
    background: rgba(2,6,23,0.65);
    border: 1px solid rgba(148,163,184,0.1);
    border-radius: 14px;
  }

  .time {
    color: #94a3b8;
    font-family: monospace;
    font-size: 13px;
  }

  .proto {
    color: #38bdf8;
    font-weight: 700;
    font-size: 13px;
  }

  .msg {
    font-size: 14px;
    line-height: 1.4;
  }

  .badge {
    display: inline-block;
    padding: 5px 9px;
    border-radius: 999px;
    font-size: 11px;
    font-weight: 800;
    margin-right: 8px;
    letter-spacing: 0.3px;
  }

  .badge.GRANTED {
    background: rgba(34,197,94,0.15);
    color: #4ade80;
    border: 1px solid rgba(74,222,128,0.25);
  }

  .badge.DENIED {
    background: rgba(239,68,68,0.15);
    color: #f87171;
    border: 1px solid rgba(248,113,113,0.25);
  }

  .badge.REPLAY {
    background: rgba(244,63,94,0.18);
    color: #fb7185;
    border: 1px solid rgba(251,113,133,0.35);
  }

  .badge.INJECT {
    background: rgba(232,121,249,0.16);
    color: #e879f9;
    border: 1px solid rgba(232,121,249,0.28);
  }

  .badge.EAVESDROP {
    background: rgba(251,146,60,0.16);
    color: #fb923c;
    border: 1px solid rgba(251,146,60,0.28);
  }

  .badge.CLONE {
    background: rgba(250,204,21,0.16);
    color: #facc15;
    border: 1px solid rgba(250,204,21,0.28);
  }

  .badge.AUTH {
    background: rgba(34,197,94,0.15);
    color: #4ade80;
    border: 1px solid rgba(74,222,128,0.25);
  }

  .badge.NORMAL {
    background: rgba(148,163,184,0.12);
    color: #cbd5e1;
    border: 1px solid rgba(148,163,184,0.18);
  }

  .risk-box {
    display: grid;
    gap: 12px;
  }

  .risk-item {
    padding: 14px;
    border-radius: 14px;
    background: rgba(2,6,23,0.62);
    border: 1px solid rgba(148,163,184,0.1);
  }

  .risk-top {
    display: flex;
    justify-content: space-between;
    margin-bottom: 8px;
    font-size: 13px;
  }

  .risk-label {
    color: #e2e8f0;
  }

  .risk-status {
    font-weight: 800;
  }

  .bar {
    height: 8px;
    background: #1e293b;
    border-radius: 999px;
    overflow: hidden;
  }

  .bar span {
    display: block;
    height: 100%;
    border-radius: 999px;
    width: 0%;
    transition: width 0.4s ease;
  }

  .bar.green span { background: #22c55e; }
  .bar.orange span { background: #fb923c; }
  .bar.red span { background: #ef4444; }
  .bar.pink span { background: #e879f9; }
  .bar.gray span { background: #64748b; }

  .footer-note {
    margin-top: 18px;
    color: #64748b;
    font-size: 12px;
    line-height: 1.5;
  }

  .empty {
    text-align: center;
    padding: 80px 20px;
    color: #64748b;
    border: 1px dashed rgba(148,163,184,0.18);
    border-radius: 16px;
  }

  @media (max-width: 1000px) {
    .grid {
      grid-template-columns: repeat(2, 1fr);
    }

    .main {
      grid-template-columns: 1fr;
    }

    .header {
      flex-direction: column;
      align-items: flex-start;
    }
  }
</style>
</head>

<body>
<div class="container">

  <div class="header">
    <div class="title-block">
      <h1>🔐 RFID/NFC Security Monitor</h1>
      <p>Real-time dashboard for RFID/NFC access control, attack detection, and security events.</p>
    </div>

    <div class="status-pill">
      <span class="dot"></span>
      <span>Dashboard Online</span>
    </div>
  </div>

  <div class="grid" id="stats"></div>

  <div class="main">
    <div class="panel">
      <div class="panel-header">
        <h2>Live Event Timeline</h2>
        <span class="small">Auto refresh every 1.5s</span>
      </div>
      <div id="log"></div>
    </div>

    <div class="panel">
      <div class="panel-header">
        <h2>Real-time Security Risk Overview</h2>
        <span class="small">Dynamic from logs</span>
      </div>

      <div class="risk-box" id="riskBox"></div>

      <div class="footer-note">
        Risk bars are calculated from real dashboard events.
        If no RFID/NFC event has been received, all bars remain at 0%.
      </div>
    </div>
  </div>

</div>

<script>
function getBadgeClass(msg, cls) {
  if (cls) return cls;

  const m = (msg || "").toUpperCase();

  if (m.includes("GRANTED")) return "GRANTED";
  if (m.includes("DENIED")) return "DENIED";
  if (m.includes("REPLAY")) return "REPLAY";
  if (m.includes("NDEF") || m.includes("INJECT")) return "INJECT";
  if (m.includes("EAVESDROP") || m.includes("SNIFF")) return "EAVESDROP";
  if (m.includes("CLONE")) return "CLONE";
  if (m.includes("AUTH")) return "AUTH";

  return "NORMAL";
}

function riskText(value, type) {
  if (type === "protection") {
    if (value === 0) return ["NO DATA", "#64748b"];
    if (value < 40) return ["WEAK", "#fb7185"];
    if (value < 70) return ["PARTIAL", "#fb923c"];
    return ["ACTIVE", "#22c55e"];
  }

  if (value === 0) return ["NO DATA", "#64748b"];
  if (value < 35) return ["LOW", "#22c55e"];
  if (value < 70) return ["MEDIUM", "#fb923c"];
  return ["HIGH", "#fb7185"];
}

function barClass(value, type) {
  if (value === 0) return "gray";

  if (type === "protection") {
    if (value < 40) return "red";
    if (value < 70) return "orange";
    return "green";
  }

  if (value < 35) return "green";
  if (value < 70) return "orange";
  if (type === "replay") return "pink";
  return "red";
}

function renderRiskBox(risk) {
  const items = [
    {
      title: "UID Cloning Risk",
      value: risk.uid_cloning_risk,
      type: "clone"
    },
    {
      title: "Replay Attack Risk",
      value: risk.replay_attack_risk,
      type: "replay"
    },
    {
      title: "NDEF Injection Risk",
      value: risk.ndef_injection_risk,
      type: "ndef"
    },
    {
      title: "Mutual Auth Protection",
      value: risk.mutual_auth_protection,
      type: "protection"
    }
  ];

  document.getElementById("riskBox").innerHTML = items.map(item => {
    const [label, color] = riskText(item.value, item.type);
    const cls = barClass(item.value, item.type);

    return `
      <div class="risk-item">
        <div class="risk-top">
          <span class="risk-label">${item.title}</span>
          <strong class="risk-status" style="color:${color}">
            ${label} · ${item.value}%
          </strong>
        </div>
        <div class="bar ${cls}">
          <span style="width:${item.value}%"></span>
        </div>
      </div>
    `;
  }).join("");
}

function update(){
  fetch('/api/events')
    .then(r => r.json())
    .then(d => {
      const log = document.getElementById('log');
      const latest = d.events.slice(-60).reverse();

      if (latest.length === 0) {
        log.innerHTML = '<div class="empty">No security events yet.<br>Send test logs to <b>/api/log</b> to start monitoring.</div>';
      } else {
        log.innerHTML = latest.map(e => {
          const cls = getBadgeClass(e.msg || "", e.cls || "");
          return `
            <div class="entry">
              <div class="time">${e.t || "--:--:--"}</div>
              <div class="proto">${e.proto || "SYSTEM"}</div>
              <div class="msg">
                <span class="badge ${cls}">${cls}</span>
                ${e.msg || ""}
              </div>
            </div>
          `;
        }).join('');
      }

      const s = d.stats;

      document.getElementById('stats').innerHTML = `
        <div class="card cyan">
          <div class="label">RFID Scans</div>
          <div class="value">${s.rfid_scans}</div>
          <div class="hint">Total RFID read events</div>
        </div>

        <div class="card purple">
          <div class="label">NFC Reads</div>
          <div class="value">${s.nfc_reads}</div>
          <div class="hint">Total NFC/NDEF events</div>
        </div>

        <div class="card green">
          <div class="label">Access Granted</div>
          <div class="value">${s.granted}</div>
          <div class="hint">Valid access decisions</div>
        </div>

        <div class="card red">
          <div class="label">Access Denied</div>
          <div class="value">${s.denied}</div>
          <div class="hint">Rejected access attempts</div>
        </div>

        <div class="card orange">
          <div class="label">Replay Alerts</div>
          <div class="value">${s.replay_suspected + s.replay_blocked}</div>
          <div class="hint">Replay suspected/blocked</div>
        </div>

        <div class="card pink">
          <div class="label">NDEF Injection</div>
          <div class="value">${s.ndef_injected}</div>
          <div class="hint">Tampered NFC payload</div>
        </div>
      `;

      renderRiskBox(d.risk);
    })
    .catch(() => {
      document.getElementById('log').innerHTML =
        '<div class="empty">Cannot connect to dashboard API.</div>';
    });
}

update();
setInterval(update, 1500);
</script>

</body>
</html>
'''


def clamp(value, min_value=0, max_value=100):
    return max(min_value, min(max_value, int(value)))


def calculate_risk():
    """
    Tính risk dựa trên dữ liệu thật từ stats.
    Nếu chưa có event thì tất cả risk/protection đều là 0.
    """

    total_events = len(events)

    if total_events == 0:
        return {
            'uid_cloning_risk': 0,
            'replay_attack_risk': 0,
            'ndef_injection_risk': 0,
            'mutual_auth_protection': 0,
        }

    # UID cloning risk tăng khi có RFID scan, eavesdrop hoặc clone event.
    uid_cloning_risk = (
        stats['rfid_scans'] * 8 +
        stats['eavesdrop'] * 20 +
        stats['clone_detected'] * 30
    )

    # Replay risk tăng khi có replay suspected/blocked.
    replay_attack_risk = (
        stats['replay_suspected'] * 25 +
        stats['replay_blocked'] * 20
    )

    # NDEF injection risk tăng khi có NFC read và injection.
    ndef_injection_risk = (
        stats['nfc_reads'] * 6 +
        stats['ndef_injected'] * 30
    )

    # Mutual auth protection chỉ tăng khi có event mutual auth success.
    # Nếu có mutual auth failed thì giảm.
    mutual_auth_protection = (
        stats['mutual_auth_success'] * 30 -
        stats['mutual_auth_failed'] * 20
    )

    return {
        'uid_cloning_risk': clamp(uid_cloning_risk),
        'replay_attack_risk': clamp(replay_attack_risk),
        'ndef_injection_risk': clamp(ndef_injection_risk),
        'mutual_auth_protection': clamp(mutual_auth_protection),
    }


def normalize_event(data):
    """
    Chuẩn hóa event để dashboard nhận được cả 2 kiểu:

    Kiểu cũ:
    {
        "proto": "RFID",
        "msg": "ACCESS GRANTED ..."
    }

    Kiểu mới:
    {
        "type": "rfid_scan",
        "level": "info",
        "message": "RFID tag detected ...",
        "uid": "A1B2C3D4E5",
        "extra": {}
    }
    """

    event = dict(data)

    event_type = event.get('type', '')
    message = event.get('message', '')

    if 't' not in event:
        event['t'] = datetime.now().strftime('%H:%M:%S')

    if 'msg' not in event:
        event['msg'] = message if message else 'Empty event'

    if 'proto' not in event:
        upper_type = event_type.upper()

        if 'RFID' in upper_type:
            event['proto'] = 'RFID'
        elif 'NFC' in upper_type or 'NDEF' in upper_type:
            event['proto'] = 'NFC'
        elif 'ACCESS' in upper_type or 'AUTH' in upper_type or 'AC_' in upper_type:
            event['proto'] = 'ACCESS'
        elif 'REPLAY' in upper_type:
            event['proto'] = 'ATTACK'
        elif 'EAVESDROP' in upper_type or 'SNIFF' in upper_type:
            event['proto'] = 'ATTACK'
        elif 'CLONE' in upper_type:
            event['proto'] = 'ATTACK'
        elif 'MUTUAL' in upper_type:
            event['proto'] = 'DEFENSE'
        else:
            event['proto'] = 'SYSTEM'

    return event


def update_stats(event):
    event_type = event.get('type', '').lower()
    msg = event.get('msg', '').upper()
    proto = event.get('proto', '').upper()

    if event_type == 'rfid_scan' or 'RFID TAG DETECTED' in msg:
        stats['rfid_scans'] += 1

    if event_type in ['nfc_read', 'ndef_record_detected'] or 'NFC' in proto:
        stats['nfc_reads'] += 1

    if event_type == 'access_granted' or 'GRANTED' in msg:
        stats['granted'] += 1
        event['cls'] = 'GRANTED'

    elif event_type == 'access_denied' or 'DENIED' in msg:
        stats['denied'] += 1
        event['cls'] = 'DENIED'

    elif event_type in ['replay_suspected', 'replay_attempt']:
        stats['replay_suspected'] += 1
        event['cls'] = 'REPLAY'

    elif event_type == 'replay_blocked' or 'REPLAY BLOCKED' in msg:
        stats['replay_blocked'] += 1
        event['cls'] = 'REPLAY'

    elif event_type in ['ndef_injection', 'ndef_written', 'ndef_overwritten'] or 'NDEF' in msg or 'INJECT' in msg:
        stats['ndef_injected'] += 1
        event['cls'] = 'INJECT'

    elif event_type in ['eavesdrop_detected', 'uid_captured'] or 'EAVESDROP' in msg or 'SNIFF' in msg:
        stats['eavesdrop'] += 1
        event['cls'] = 'EAVESDROP'

    elif event_type in ['clone_created', 'clone_used', 'clone_detected'] or 'CLONE' in msg:
        stats['clone_detected'] += 1
        event['cls'] = 'CLONE'

    elif event_type == 'mutual_auth_success':
        stats['mutual_auth_success'] += 1
        event['cls'] = 'AUTH'

    elif event_type == 'mutual_auth_failed':
        stats['mutual_auth_failed'] += 1
        event['cls'] = 'DENIED'

    else:
        event['cls'] = event.get('cls', 'NORMAL')


@app.route('/')
def index():
    return render_template_string(HTML)


@app.route('/api/events')
def api_events():
    return jsonify({
        'events': list(events),
        'stats': stats,
        'risk': calculate_risk()
    })


@app.route('/api/log', methods=['POST'])
def api_log():
    data = request.json or {}

    event = normalize_event(data)
    update_stats(event)

    events.append(event)

    return jsonify({
        'ok': True,
        'event': event,
        'stats': stats,
        'risk': calculate_risk()
    })


@app.route('/api/reset', methods=['POST'])
def api_reset():
    events.clear()

    for key in stats:
        stats[key] = 0

    return jsonify({
        'ok': True,
        'msg': 'Dashboard reset completed',
        'stats': stats,
        'risk': calculate_risk()
    })


if __name__ == '__main__':
    print('[Dashboard] Running @ http://localhost:8080')
    app.run(host='0.0.0.0', port=8080, debug=False)
