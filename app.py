import ipaddress
import json
import math
import os
import re
import socket
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from flask import Flask, jsonify, render_template, request

app = Flask(__name__)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("DEVICES_FILE", os.path.join(BASE_DIR, "devices.json"))

MAC_RE = re.compile(r"^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$")
PROC_ARP_MAC_RE = re.compile(r"^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")
ANY_MAC_RE = re.compile(r"((?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2})")
ANY_IPV4_RE = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})")

MAX_SCAN_HOSTS = int(os.environ.get("SCAN_MAX_HOSTS", "1024"))
SCAN_WORKERS = max(1, int(os.environ.get("SCAN_WORKERS", "64")))
PING_TIMEOUT = float(os.environ.get("PING_TIMEOUT", "1"))

_devices_lock = threading.RLock()


# ---------- 配置校验 ----------

def normalize_mac(value):
    if not isinstance(value, str) or not value.strip():
        raise ValueError("MAC 地址不能为空")
    mac = value.strip().upper().replace("-", ":")
    if not MAC_RE.match(mac):
        raise ValueError("MAC 地址格式无效，应为 AA:BB:CC:DD:EE:FF")
    return mac


def normalize_ip(value):
    if value is None:
        return ""
    ip = str(value).strip()
    if not ip:
        return ""
    try:
        ipaddress.IPv4Address(ip)
    except ValueError:
        raise ValueError("IP 地址格式无效")
    return ip


def _parse_bool(value):
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() not in ("", "0", "false", "no", "off")


# ---------- 设备存储 ----------

def _normalize_record(value):
    """兼容旧格式 {mac: name} 与新格式 {mac: {name, ip}}。"""
    if isinstance(value, str):
        return {"name": value, "ip": ""}
    if isinstance(value, dict):
        return {"name": str(value.get("name") or ""), "ip": str(value.get("ip") or "")}
    return {"name": "", "ip": ""}


def load_devices():
    with _devices_lock:
        if not os.path.exists(DB_PATH):
            return {}
        try:
            with open(DB_PATH, "r", encoding="utf-8") as f:
                raw = json.load(f)
        except (OSError, json.JSONDecodeError):
            app.logger.warning("无法读取设备文件 %s，视为空列表", DB_PATH)
            return {}
        if not isinstance(raw, dict):
            return {}
        devices = {}
        for mac, value in raw.items():
            try:
                key = normalize_mac(mac)
            except ValueError:
                continue
            record = _normalize_record(value)
            if record["name"]:
                devices[key] = record
        return devices


def save_devices(devices):
    with _devices_lock:
        payload = json.dumps(devices, ensure_ascii=False, indent=4)
        directory = os.path.dirname(DB_PATH) or "."
        os.makedirs(directory, exist_ok=True)
        tmp_path = None
        try:
            fd, tmp_path = tempfile.mkstemp(prefix=".devices-", suffix=".json", dir=directory)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(payload)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_path, DB_PATH)
            tmp_path = None
        except OSError:
            # 单文件 bind mount 无法 rename，退回原地写入
            if tmp_path and os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass
            with open(DB_PATH, "w", encoding="utf-8") as f:
                f.write(payload)


# ---------- 扫描辅助 ----------

def detect_local_cidr():
    """自动识别本机所在的一个 IPv4 网段（容器内建议配合 --network host）。"""
    if os.name != "nt":
        try:
            out = subprocess.check_output(
                ["ip", "-4", "-o", "addr", "show", "scope", "global"],
                stderr=subprocess.DEVNULL,
                timeout=3,
            ).decode("utf-8", errors="ignore")
            for line in out.splitlines():
                match = re.search(r"\binet\s+(\d+(?:\.\d+){3})/(\d+)", line)
                if not match:
                    continue
                iface = ipaddress.ip_interface(f"{match.group(1)}/{match.group(2)}")
                if iface.ip.is_loopback or iface.ip.is_link_local:
                    continue
                return str(iface.network)
        except Exception:
            pass
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            local_ip = s.getsockname()[0]
        if local_ip and not local_ip.startswith("127."):
            return str(ipaddress.ip_network(local_ip + "/24", strict=False))
    except OSError:
        pass
    return ""


def _ping_command(ip):
    if os.name == "nt":
        timeout_ms = max(100, int(PING_TIMEOUT * 1000))
        return ["ping", "-n", "1", "-w", str(timeout_ms), ip]
    timeout_s = max(1, int(math.ceil(PING_TIMEOUT)))
    return ["ping", "-c", "1", "-W", str(timeout_s), ip]


def _ping_once(ip):
    kwargs = {
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
        "timeout": PING_TIMEOUT + 1.5,
        "check": False,
    }
    if os.name == "nt":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        subprocess.run(_ping_command(ip), **kwargs)
    except (OSError, subprocess.SubprocessError):
        pass


def ping_sweep(hosts):
    if not hosts:
        return
    workers = min(SCAN_WORKERS, len(hosts))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        list(pool.map(_ping_once, hosts))


def parse_proc_arp(text):
    """解析 /proc/net/arp 内容，仅保留完整（flags 含 0x2）的 IPv4 表项。"""
    table = {}
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 4:
            continue
        ip, flags, mac = parts[0], parts[2], parts[3]
        try:
            ipaddress.IPv4Address(ip)
            if not (int(flags, 16) & 0x2):
                continue
        except ValueError:
            continue
        if mac != "00:00:00:00:00:00" and PROC_ARP_MAC_RE.match(mac):
            table[ip] = mac.upper()
    return table


def parse_arp_output(text):
    """解析 Linux `arp -a` / Windows `arp -a` 的文本输出。"""
    table = {}
    for line in text.splitlines():
        mac_match = ANY_MAC_RE.search(line)
        ip_match = ANY_IPV4_RE.search(line)
        if not mac_match or not ip_match:
            continue
        mac = mac_match.group(1).upper().replace("-", ":")
        if mac in ("00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF"):
            continue
        try:
            ipaddress.IPv4Address(ip_match.group(1))
        except ValueError:
            continue
        table[ip_match.group(1)] = mac
    return table


def read_arp_table():
    try:
        with open("/proc/net/arp", "r", encoding="utf-8", errors="ignore") as f:
            table = parse_proc_arp(f.read())
        if table:
            return table
    except OSError:
        pass
    cmd = ["arp", "-a"] if os.name == "nt" else ["arp", "-a", "-n"]
    try:
        raw = subprocess.check_output(cmd, stderr=subprocess.DEVNULL, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return {}
    encoding = "gbk" if os.name == "nt" else "utf-8"
    return parse_arp_output(raw.decode(encoding, errors="ignore"))


def find_ip_by_mac(mac):
    for ip, table_mac in read_arp_table().items():
        if table_mac == mac:
            return ip
    return ""


# ---------- 魔术包发送 ----------

def build_magic_packet(mac):
    hardware = bytes.fromhex(mac.replace(":", ""))
    return b"\xff" * 6 + hardware * 16


def validate_interface(interface):
    if not interface:
        return ""
    interface = interface.strip()
    if os.name == "nt":
        raise ValueError("指定网卡仅在 Linux 下受支持")
    if not re.match(r"^[A-Za-z0-9_.:@-]+$", interface) or interface in (".", ".."):
        raise ValueError("网卡名称无效")
    if os.path.isdir("/sys/class/net") and not os.path.exists(os.path.join("/sys/class/net", interface)):
        raise ValueError(f"网卡不存在：{interface}")
    return interface


def get_wake_options(payload):
    raw_port = payload.get("port", os.environ.get("WOL_PORT", "9"))
    try:
        port = int(raw_port)
    except (TypeError, ValueError):
        raise ValueError("端口必须是整数")
    if not 1 <= port <= 65535:
        raise ValueError("端口范围应为 1-65535")

    broadcast = str(
        payload.get("broadcast") or os.environ.get("WOL_BROADCAST") or "255.255.255.255"
    ).strip()
    try:
        ipaddress.IPv4Address(broadcast)
    except ValueError:
        raise ValueError("广播地址格式无效")

    interface = payload.get("interface")
    if interface is None:
        interface = os.environ.get("WOL_INTERFACE", "")
    interface = validate_interface(str(interface))

    if "unicast_fallback" in payload:
        unicast_fallback = _parse_bool(payload["unicast_fallback"])
    else:
        unicast_fallback = _parse_bool(os.environ.get("WOL_UNICAST_FALLBACK", "true"))

    return broadcast, port, interface, unicast_fallback


def send_magic_packet(packet, targets, port, interface=""):
    results = []
    sock = None
    setup_error = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        if interface:
            if not hasattr(socket, "SO_BINDTODEVICE"):
                raise OSError("当前系统不支持绑定网卡")
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, interface.encode())
    except OSError as exc:
        setup_error = exc
    try:
        for target in targets:
            if setup_error is not None:
                results.append({"target": target, "port": port, "ok": False, "error": str(setup_error)})
                continue
            try:
                sock.sendto(packet, (target, port))
                results.append({"target": target, "port": port, "ok": True})
            except OSError as exc:
                results.append({"target": target, "port": port, "ok": False, "error": str(exc)})
    finally:
        if sock is not None:
            sock.close()
    return results


# ---------- 页面与接口 ----------

@app.route("/")
def index():
    devices = [
        {"mac": mac, "name": record["name"], "ip": record["ip"]}
        for mac, record in sorted(load_devices().items(), key=lambda item: item[1]["name"].lower())
    ]
    return render_template("index.html", devices=devices, default_cidr=detect_local_cidr() or "")


@app.route("/add", methods=["POST"])
def add_device():
    data = request.get_json(silent=True) or {}
    try:
        name = (data.get("name") or "").strip()
        mac = normalize_mac(data.get("mac"))
        ip = normalize_ip(data.get("ip"))
    except ValueError as exc:
        return jsonify(status="error", message=str(exc)), 400
    if not name:
        return jsonify(status="error", message="设备名称不能为空"), 400

    with _devices_lock:
        devices = load_devices()
        devices[mac] = {"name": name, "ip": ip}
        save_devices(devices)
    return jsonify(status="success", message=f"设备 {name} 已保存", mac=mac, device=devices[mac])


@app.route("/device/<mac>", methods=["PUT", "PATCH"])
def update_device(mac):
    try:
        key = normalize_mac(mac)
    except ValueError as exc:
        return jsonify(status="error", message=str(exc)), 400
    data = request.get_json(silent=True) or {}

    with _devices_lock:
        devices = load_devices()
        record = devices.get(key)
        if record is None:
            return jsonify(status="error", message="设备不存在"), 404
        try:
            if "name" in data:
                name = (data.get("name") or "").strip()
                if not name:
                    raise ValueError("设备名称不能为空")
                record["name"] = name
            if "ip" in data:
                record["ip"] = normalize_ip(data.get("ip"))
        except ValueError as exc:
            return jsonify(status="error", message=str(exc)), 400
        devices[key] = record
        save_devices(devices)
    return jsonify(status="success", message=f"设备 {record['name']} 已更新", mac=key, device=record)


@app.route("/device/<mac>", methods=["DELETE"])
def delete_device(mac):
    try:
        key = normalize_mac(mac)
    except ValueError as exc:
        return jsonify(status="error", message=str(exc)), 400
    with _devices_lock:
        devices = load_devices()
        record = devices.pop(key, None)
        if record is None:
            return jsonify(status="error", message="设备不存在"), 404
        save_devices(devices)
    return jsonify(status="success", message=f"设备 {record['name'] or key} 已删除", mac=key)


@app.route("/scan", methods=["GET"])
def scan_network():
    cidr = (request.args.get("cidr") or "").strip()
    if not cidr:
        cidr = detect_local_cidr()
    if not cidr:
        return jsonify(status="error", message="无法自动识别网段，请填写 CIDR（例如 192.168.1.0/24）"), 400
    try:
        network = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return jsonify(status="error", message=f"无效的 CIDR 网段：{cidr}"), 400
    if network.version != 4:
        return jsonify(status="error", message="仅支持 IPv4 网段"), 400
    if network.num_addresses > MAX_SCAN_HOSTS:
        return jsonify(
            status="error",
            message=f"网段过大，最多扫描 {MAX_SCAN_HOSTS} 个地址，请改用更小的 CIDR",
        ), 400

    hosts = [str(ip) for ip in network.hosts()]
    ping_sweep(hosts)
    time.sleep(0.3)
    arp_table = read_arp_table()
    devices = load_devices()
    name_by_mac = {mac: record["name"] for mac, record in devices.items()}

    found = []
    for ip in hosts:
        mac = arp_table.get(ip)
        if not mac:
            continue
        item = {"ip": ip, "mac": mac}
        if mac in name_by_mac:
            item["name"] = name_by_mac[mac]
        found.append(item)
    return jsonify(found)


@app.route("/wake/<mac>", methods=["POST"])
def wake(mac):
    try:
        key = normalize_mac(mac)
    except ValueError as exc:
        return jsonify(status="error", message=str(exc)), 400
    payload = request.get_json(silent=True) or {}
    try:
        broadcast, port, interface, unicast_fallback = get_wake_options(payload)
        unicast_ip = normalize_ip(payload.get("ip"))
    except ValueError as exc:
        return jsonify(status="error", message=str(exc)), 400

    device = load_devices().get(key) or {}
    if not unicast_ip:
        unicast_ip = device.get("ip") or ""
    if not unicast_ip and unicast_fallback:
        unicast_ip = find_ip_by_mac(key)

    targets = [broadcast]
    if unicast_fallback and unicast_ip and unicast_ip not in targets:
        targets.append(unicast_ip)

    packet = build_magic_packet(key)
    results = send_magic_packet(packet, targets, port, interface)
    succeeded = [item for item in results if item["ok"]]
    if not succeeded:
        first_error = results[0]["error"] if results else "未知错误"
        return jsonify(status="error", message=f"魔术包发送失败：{first_error}", results=results), 500

    label = device.get("name") or key
    target_text = "、".join(f"{item['target']}:{port}" for item in succeeded)
    message = f"已向 {label} 发送魔术包（{target_text}）"
    failed = [item for item in results if not item["ok"]]
    if failed:
        message += f"；{len(failed)} 个目标发送失败"
    return jsonify(status="success", message=message, mac=key, results=results)


if __name__ == "__main__":
    debug = _parse_bool(os.environ.get("FLASK_DEBUG", "false"))
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "5000")), debug=debug)
