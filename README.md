<div align="center">
  <img src="https://capsule-render.vercel.app/render?type=glass&color=auto&height=200&section=header&text=WoL%20Web%20Controller&fontSize=60&animation=twinkling&fontColor=ffffff" width="100%" />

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

* **🔍 跨平台局域网扫描**：支持 Windows (`arp -a`) 与 Linux/Docker (`arp -n`) 格式解析。
* **🪄 魔术包发送**：基于 UDP 广播协议，一键向指定 MAC 唤醒设备。
* **💾 设备管理**：支持手动命名与持久化存储 `devices.json`。
* **🐳 容器化友好**：深度适配 Docker 部署，极简配置即可运行。

---

## 🛠 技术实现 (Technical Details)



### 1. 魔术包构造 (Magic Packet)
构造标准的 **Magic Packet**，通过端口 **9** 向局域网 `255.255.255.255` 广播发送。

### 2. 网络扫描逻辑
后端自动识别环境，Linux 下解析 `arp -n`（支持容器环境），Windows 下兼容 `GBK` 编码。

---

## 🚀 部署教程 (Deployment Guide)

### 方法一：使用 Docker 部署 (推荐)
本项目已适配 `mnetflex/py-wol` 镜像，建议使用 `docker-compose` 进行快速部署。

> ⚠️ **注意**：必须使用 `host` 网络模式，否则容器无法向宿主机所在的物理局域网发送 UDP 广播。

#### 1. 创建 `docker-compose.yml`
```yaml
version: '3'
services:
  wol-controller:
    image: mnetflex/py-wol:latest
    container_name: py-wol
    network_mode: host
    volumes:
      - ./devices.json:/app/devices.json  # 持久化设备列表
    restart: always
```
### 方法二：手动本地运行
```python
pip install flask
python app.py
```