<div align="center">
 <p align="center">
    <img src="https://img.shields.io/badge/Python-3.8%2B-blue?style=for-the-badge&logo=python" />
    <img src="https://img.shields.io/badge/Flask-Web%20UI-000000?style=for-the-badge&logo=flask" />
    <img src="https://img.shields.io/badge/Docker-Supported-2496ED?style=for-the-badge&logo=docker" />
  </p>

  <p><b>轻量级局域网远程唤醒工具</b></p>
  <i>通过 Web 界面一键扫描、保存并唤醒你的 ITX 主机、NAS 或服务器。</i>
</div>

<hr />

## ✨ 核心特性 (Key Features)

* **🔍 并发局域网扫描**：对网段内地址并发 ping 探测后读取 ARP 表（Linux `/proc/net/arp`、Windows/macOS `arp -a`），支持**自定义 CIDR 网段**，留空自动识别本机网段。
* **🪄 可配置魔术包**：支持配置广播地址（含定向广播）、端口、网卡；设备保存了 IP 或 ARP 表中可查时，自动追加**单播回退**。
* **💾 完整设备管理**：支持添加、**编辑重命名**、**删除**设备，可填写可选 IP，持久化到 `devices.json`（兼容旧版 `{mac: name}` 格式）。
* **🐳 容器化友好**：深度适配 Docker 部署，支持环境变量配置。

---

## 🛠 技术实现 (Technical Details)

### 1. 魔术包构造与发送 (Magic Packet)

构造标准 **Magic Packet**：6 字节 `FF` + 16 次目标 MAC，通过 UDP 发送。每次唤醒的目标和参数按以下优先级解析：

| 参数 | 请求体字段 | 环境变量 | 默认值 |
| --- | --- | --- | --- |
| 广播地址 | `broadcast` | `WOL_BROADCAST` | `255.255.255.255` |
| 端口 | `port` | `WOL_PORT` | `9` |
| 网卡（仅 Linux） | `interface` | `WOL_INTERFACE` | 不绑定 |
| 单播回退 | `unicast_fallback` | `WOL_UNICAST_FALLBACK` | 开启 |

* **定向广播**：将 `WOL_BROADCAST` 设为子网广播地址（如 `192.168.1.255`），跨网卡 / VLAN 时比 `255.255.255.255` 更可靠。
* **单播回退**：若设备 IP 已知（请求体 `ip` > 设备保存的 IP > ARP 表中该 MAC 对应 IP），会额外向该 IP 发送一份魔术包。适合广播被网络设备丢弃的场景。

### 2. 网络扫描逻辑

`GET /scan?cidr=192.168.1.0/24`

1. 使用线程池并发 ping 网段内所有地址（默认 64 并发、单次超时 1 秒，自动适配 Linux/Windows 参数）。
2. 等待 ARP 缓存更新后读取 ARP 表（Linux 优先 `/proc/net/arp`，其他平台解析 `arp -a`）。
3. 返回该网段内在线且 ARP 可解析的 `{ip, mac, name?}` 列表。

不传 `cidr` 时自动识别本机全局 IPv4 网段（Linux 解析 `ip -4 addr`，其他平台按默认路由出口 IP 取 `/24`）。为避免误扫，单次最多扫描 **1024** 个地址。

---

## 🚀 部署教程 (Deployment Guide)

### 方法一：使用 Docker 部署 (推荐)

本项目已适配 `mnetflex/py-wol` 镜像，建议使用 `docker-compose` 进行快速部署。

> ⚠️ **注意**：必须使用 `host` 网络模式，否则容器无法向宿主机所在的物理局域网发送 UDP 广播，ARP 扫描也只能看到容器自身网络。

#### 1. 创建 `docker-compose.yml`
```yaml
services:
  wol-controller:
    image: mnetflex/py-wol:latest
    container_name: py-wol
    network_mode: host
    environment:
      # 以下均为可选配置
      WOL_BROADCAST: 192.168.1.255      # 定向广播地址，默认 255.255.255.255
      WOL_PORT: "9"                     # 魔术包端口，默认 9
      # WOL_INTERFACE: eth0             # 指定发送网卡（仅 Linux）
      WOL_UNICAST_FALLBACK: "true"      # 单播回退，默认开启
    volumes:
      - ./devices.json:/app/devices.json  # 持久化设备列表
    restart: always
```

#### 2. 启动
```bash
docker compose up -d
```

### 方法二：手动本地运行
```bash
pip install flask
python app.py
```

---

## ⚙️ 环境变量

| 变量 | 说明 | 默认值 |
| --- | --- | --- |
| `WOL_BROADCAST` | 默认广播地址（可填定向广播） | `255.255.255.255` |
| `WOL_PORT` | 默认 UDP 端口 | `9` |
| `WOL_INTERFACE` | 发送魔术包使用的网卡（仅 Linux） | 空 |
| `WOL_UNICAST_FALLBACK` | 是否追加单播回退 | `true` |
| `DEVICES_FILE` | 设备文件路径 | `/app/devices.json`（脚本同目录） |
| `SCAN_WORKERS` | 扫描并发数 | `64` |
| `PING_TIMEOUT` | 单次 ping 超时（秒） | `1` |
| `SCAN_MAX_HOSTS` | 单次扫描最大地址数 | `1024` |
| `FLASK_DEBUG` | 是否开启调试模式（不建议生产开启） | `false` |
| `PORT` | Web 服务端口 | `5000` |

---

## 🔌 API 说明

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| `GET` | `/` | Web 控制面板 |
| `GET` | `/scan?cidr=192.168.1.0/24` | 扫描网段，返回 `[{ip, mac, name?}]` |
| `POST` | `/add` | 添加 / 覆盖设备：`{name, mac, ip?}` |
| `PUT` | `/device/<mac>` | 编辑设备（重命名 / 改 IP）：`{name?, ip?}` |
| `DELETE` | `/device/<mac>` | 删除设备 |
| `POST` | `/wake/<mac>` | 发送唤醒包，可选请求体：`{broadcast?, port?, interface?, ip?, unicast_fallback?}` |

示例：

```bash
# 添加设备（IP 可省略）
curl -X POST http://127.0.0.1:5000/add \
  -H "Content-Type: application/json" \
  -d '{"name": "主力机", "mac": "AA:BB:CC:DD:EE:FF", "ip": "192.168.1.100"}'

# 重命名
curl -X PUT http://127.0.0.1:5000/device/AA:BB:CC:DD:EE:FF \
  -H "Content-Type: application/json" \
  -d '{"name": "书房主机"}'

# 删除
curl -X DELETE http://127.0.0.1:5000/device/AA:BB:CC:DD:EE:FF

# 指定定向广播地址和端口唤醒
curl -X POST http://127.0.0.1:5000/wake/AA:BB:CC:DD:EE:FF \
  -H "Content-Type: application/json" \
  -d '{"broadcast": "192.168.1.255", "port": 9}'

# 扫描指定网段
curl "http://127.0.0.1:5000/scan?cidr=192.168.1.0/24"
```
