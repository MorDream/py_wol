# 1. 使用官方轻量级 Python 镜像
FROM python:3.9-slim

# 2. 安装系统基础工具（arp 指令需要 net-tools）
RUN apt-get update && apt-get install -y net-tools iputils-ping && rm -rf /var/lib/apt/lists/*

# 3. 设置工作目录
WORKDIR /app

# 4. 安装 Python 依赖
RUN pip install --no-cache-dir flask

# 5. 复制项目代码
COPY . .

# 6. 暴露端口
EXPOSE 5000

# 7. 启动命令
CMD ["python", "app.py"]