# Backend Docker - FastAPI API服务
FROM python:3.11-slim

# 安装系统依赖
RUN apt-get update && apt-get install -y \
    curl \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# 设置工作目录
WORKDIR /app

# 复制 Backend 依赖文件
COPY Backend/requirements.txt ./backend/

# 升级pip并安装Python依赖
RUN pip install --upgrade pip && \
    pip install --no-cache-dir -r ./backend/requirements.txt

# 复制 Backend 应用代码
COPY Backend/ ./backend/

# 暴露端口
EXPOSE 8000

# 设置环境变量
ENV MONGODB_URL=mongodb://mongodb:27017
ENV DATABASE_NAME=intelliradar
ENV USER_DATABASE_NAME=intelliradar
ENV PYTHONPATH=/app

# 健康检查
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD curl -f http://localhost:8000/api/health || exit 1

# 启动FastAPI应用（从 backend 目录启动）
CMD ["uvicorn", "backend.api.main:app", "--host", "0.0.0.0", "--port", "8000"]

