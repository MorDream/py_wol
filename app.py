import subprocess
import re
import socket
import os
import json
from flask import Flask, render_template, request, jsonify

app = Flask(__name__)
DB_PATH = "devices.json"

def load_devices():
    if os.path.exists(DB_PATH):
        with open(DB_PATH, 'r', encoding='utf-8') as f:
            return json.load(f)
    return {}

def save_devices(devices):
    with open(DB_PATH, 'w', encoding='utf-8') as f:
        json.dump(devices, f, ensure_ascii=False, indent=4)

@app.route('/')
def index():
    return render_template('index.html', devices=load_devices())

# 接口：手动添加设备
@app.route('/add', methods=['POST'])
def add_device():
    data = request.json
    name = data.get('name')
    mac = data.get('mac').upper().replace('-', ':')
    
    if not name or not mac:
        return jsonify({"status": "error", "message": "名称或MAC不能为空"}), 400
    
    devices = load_devices()
    devices[mac] = name
    save_devices(devices)
    return jsonify({"status": "success", "message": f"设备 {name} 已保存"})

# 接口：局域网扫描
# 修改 app.py 中的扫描逻辑，增加对 Linux 格式的支持
@app.route('/scan', methods=['GET'])
def scan_network():
    found_devices = []
    try:
        # 在容器中运行，通常是基于 Linux 的
        output = subprocess.check_output(['arp', '-n']).decode('utf-8')
        # Linux arp -n 的典型格式: 192.168.1.1  ether  00:11:22:33:44:55  C  eth0
        mac_re = re.compile(r'(([0-9a-fA-F]{2}[:-]){5}([0-9a-fA-F]{2}))')
        ip_re = re.compile(r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})')
        
        for line in output.splitlines():
            mac_match = mac_re.search(line)
            ip_match = ip_re.search(line)
            if mac_match and ip_match:
                found_devices.append({
                    "ip": ip_match.group(0),
                    "mac": mac_match.group(0).upper().replace('-', ':')
                })
    except:
        # 如果是 Windows 开发环境运行，保留之前的 gbk 逻辑
        output = subprocess.check_output(['arp', '-a']).decode('gbk')
        # ... (保留之前的正则匹配代码)
    return jsonify(found_devices)

# 接口：发送唤醒包
@app.route('/wake/<mac>', methods=['POST'])
def wake(mac):
    try:
        hw_addr = bytes.fromhex(mac.replace(":", ""))
        packet = b'\xff' * 6 + hw_addr * 16
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            s.sendto(packet, ('255.255.255.255', 9))
        return jsonify({"status": "success", "message": f"已向 {mac} 发送魔术包"})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)