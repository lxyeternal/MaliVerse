#!/bin/bash

# MaliVerse 一键部署脚本
# 清理旧容器/镜像 → 重新构建 → 启动全部服务。
# 配置说明见 README.md 的 Deployment 章节。

set -e  # 遇到错误立即退出

echo "🚀 MaliVerse 一键部署启动..."
echo "====================================="

# 检查 Docker
if ! command -v docker &> /dev/null; then
    echo "❌ Docker 未安装，请先安装 Docker"
    exit 1
fi

# 检查 Docker Compose (优先 V2)
if docker compose version &> /dev/null; then
    DOCKER_COMPOSE_CMD="docker compose"
elif command -v docker-compose &> /dev/null; then
    DOCKER_COMPOSE_CMD="docker-compose"
else
    echo "❌ Docker Compose 未安装，请先安装 Docker Compose"
    exit 1
fi

# 必须在包含 docker-compose.yml 的目录运行
if [ ! -f "docker-compose.yml" ]; then
    echo "❌ 请在包含 docker-compose.yml 的目录中运行此脚本"
    exit 1
fi

echo "✅ Docker 环境检查完成"

# 提醒配置 .env（compose 会自动加载）
if [ ! -f ".env" ]; then
    echo "⚠️  未找到 .env 文件。"
    echo "   请先执行: cp .env.example .env  并设置 SECRET_KEY / ADMIN_EMAILS"
    echo "   （现在继续将使用 docker-compose.yml 里的默认值，仅适合本地测试）"
fi

# 停止并删除项目容器（含带 hash 前缀的残留，如 5aa4..._MaliVerse-xxx）
echo "🧹 停止并清理项目容器..."
$DOCKER_COMPOSE_CMD down --remove-orphans 2>/dev/null || true
docker ps -a --format "{{.Names}}" | grep -E "MaliVerse-" | while read -r container; do
    [ -n "$container" ] && docker rm -f "$container" 2>/dev/null || true
done

# 清理悬空镜像（不删业务镜像，交给 --build 覆盖）
echo "🧹 清理悬空镜像..."
docker image prune -f 2>/dev/null || true

# 重新构建并启动全部服务（db-init 会自动 mongorestore 内置备份）
echo "🔄 构建并启动所有服务（首次构建较慢，含 .NET/Chrome/YARA）..."
$DOCKER_COMPOSE_CMD up -d --build

# 等待核心服务
echo "⏳ 等待服务启动..."
sleep 20

echo "📊 检查服务状态..."
echo "====================================="

# MongoDB
if $DOCKER_COMPOSE_CMD exec -T mongodb mongosh --quiet --eval "db.adminCommand('ping')" &> /dev/null; then
    echo "✅ MongoDB 运行正常"
else
    echo "⚠️  MongoDB 可能还在启动中"
fi

# Backend
if curl -fsS http://localhost:20001/api/health &> /dev/null; then
    echo "✅ Backend 运行正常"
else
    echo "⚠️  Backend 可能还在启动中，请稍后 curl http://localhost:20001/api/health"
fi

# Frontend
if curl -fsS http://localhost:443/health &> /dev/null; then
    echo "✅ Frontend 运行正常"
else
    echo "⚠️  Frontend 可能还在启动中"
fi

# 检测服务（PkgGuard / SkillGuard 健康检查）
for svc in "PkgGuard:8001" "SkillGuard:8004"; do
    name="${svc%%:*}"; port="${svc##*:}"
    if curl -fsS "http://localhost:${port}/health" &> /dev/null; then
        echo "✅ ${name} 运行正常"
    else
        echo "⚠️  ${name} 可能还在启动中"
    fi
done

echo "====================================="
echo "🎉 部署完成！"
echo ""
echo "📍 访问地址（把 localhost 换成你的服务器 IP/域名）："
echo "   前端界面: https://localhost        (端口 443)"
echo "   后端 API: http://localhost:20001"
echo "   API 文档: http://localhost:20001/api/docs"
echo ""
echo "🔑 下一步（必做，否则检测不可用）："
echo "   1) 用 .env 里 ADMIN_EMAILS 指定的邮箱在前端注册账号"
echo "   2) docker compose restart backend   # 让该账号获得 admin 角色"
echo "   3) 登录后进入 /admin/config，在 Providers/Models 里配置 LLM 密钥和模型"
echo ""
echo "🔧 常用命令："
echo "   查看日志:   $DOCKER_COMPOSE_CMD logs -f [service]"
echo "   停止服务:   $DOCKER_COMPOSE_CMD down"
echo "   重启服务:   $DOCKER_COMPOSE_CMD restart [service]"
echo ""
echo "📝 采集/检测服务（intelliradar / pkgmonitor / skillmonitor）随容器自动按计划运行，"
echo "   无需手动启动；采集间隔在 /admin/config 的 Pipelines 页调整。"
echo ""
echo "✨ 开始使用 MaliVerse 吧！"
