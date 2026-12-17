FROM python:3.9-slim

# 安装网络工具：arp（net-tools）、ping（iputils-ping）、ip（iproute2）
RUN apt-get update && apt-get install -y --no-install-recommends net-tools iputils-ping iproute2 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

RUN pip install --no-cache-dir flask

COPY . .

EXPOSE 5000

CMD ["python", "app.py"]
