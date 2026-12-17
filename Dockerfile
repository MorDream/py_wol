FROM python:3.9-slim

# 国内镜像源：默认使用阿里云，海外构建可 --build-arg 覆盖为官方源
ARG APT_MIRROR=mirrors.aliyun.com
ARG PIP_INDEX_URL=https://mirrors.aliyun.com/pypi/simple/

# 安装网络工具：arp（net-tools）、ping（iputils-ping）、ip（iproute2）
RUN sed -i "s|deb.debian.org|${APT_MIRROR}|g; s|security.debian.org|${APT_MIRROR}|g" /etc/apt/sources.list.d/debian.sources \
    && apt-get update \
    && apt-get install -y --no-install-recommends net-tools iputils-ping iproute2 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

RUN pip install --no-cache-dir -i "${PIP_INDEX_URL}" flask

COPY . .

EXPOSE 5000

CMD ["python", "app.py"]
