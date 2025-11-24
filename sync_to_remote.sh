#!/bin/bash

# MaliVerse项目增量备份脚本
# 每36小时自动备份一次：先备份MongoDB数据，然后同步到远程服务器

# 获取脚本所在目录
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# 加载配置文件
if [ -f "$SCRIPT_DIR/project.env" ]; then
    # 导出环境变量供后续使用
    set -a
    source "$SCRIPT_DIR/project.env"
    set +a
else
    echo "错误: 找不到配置文件 project.env"
    exit 1
fi

# 使用配置文件中的变量
PROJECT_DIR="${PROJECT_DIR:-/home/dev/MaliVerse}"
REMOTE_USER="${REMOTE_USER:-wenbo}"
REMOTE_HOST="${REMOTE_HOST:-100.106.19.87}"
REMOTE_PATH="${REMOTE_PATH:-/home2/wenbo/Documents/MaliVerse}"
SSH_PASSWORD="${SSH_PASSWORD}"
# BACKUP_INTERVAL="${BACKUP_INTERVAL:-129600}"
BACKUP_INTERVAL="${BACKUP_INTERVAL:-129600}"

# 日志配置
LOG_FILE="$PROJECT_DIR/Logs/Backup/backup.log"
LAST_BACKUP_FILE="$PROJECT_DIR/Logs/Backup/.last_backup_time"

# 创建日志目录
mkdir -p "$PROJECT_DIR/Logs/Backup"

# 日志函数
log() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] $1" | tee -a "$LOG_FILE"
}

# 检查是否需要备份（36小时间隔）
check_backup_needed() {
    if [ ! -f "$LAST_BACKUP_FILE" ]; then
        log "首次运行，需要备份"
        return 0
    fi
    
    local last_backup=$(cat "$LAST_BACKUP_FILE")
    local current_time=$(date +%s)
    local time_diff=$((current_time - last_backup))
    
    if [ $time_diff -ge $BACKUP_INTERVAL ]; then
        local hours=$((time_diff / 3600))
        log "距上次备份已过 ${hours} 小时，需要备份"
        return 0
    else
        local hours_left=$(((BACKUP_INTERVAL - time_diff) / 3600))
        log "距上次备份不足36小时，还需等待 ${hours_left} 小时"
        return 1
    fi
}

# 记录备份时间
record_backup_time() {
    date +%s > "$LAST_BACKUP_FILE"
}

# 执行备份
do_backup() {
    log "========== ${PROJECT_NAME:-MaliVerse}备份开始 =========="
    
    # 1. 备份数据库
    log "1. 备份MongoDB数据库..."
    if bash "$PROJECT_DIR/Database/backups/backup_database.sh" >> "$LOG_FILE" 2>&1; then
        log "数据库备份成功"
    else
        log "错误: 数据库备份失败"
        return 1
    fi
    
    # 2. 同步到远程服务器
    log "2. 同步到远程服务器 ${REMOTE_USER}@${REMOTE_HOST}..."
    
    # 构建rsync命令
    local rsync_cmd="rsync -avz --delete \
        --exclude='node_modules/' \
        --exclude='.git/' \
        --exclude='__pycache__/' \
        --exclude='*.pyc' \
        $PROJECT_DIR/ ${REMOTE_USER}@${REMOTE_HOST}:${REMOTE_PATH}/"
    
    # 如果设置了SSH密码，使用sshpass
    if [ -n "$SSH_PASSWORD" ]; then
        # 检查是否安装了sshpass
        if ! command -v sshpass &> /dev/null; then
            log "错误: 需要安装sshpass工具来使用密码认证"
            log "请运行: sudo apt-get install sshpass"
            log "或者配置SSH密钥免密登录（推荐）"
            return 1
        fi
        rsync_cmd="sshpass -p '$SSH_PASSWORD' $rsync_cmd"
    fi
    
    # 执行同步
    if eval $rsync_cmd >> "$LOG_FILE" 2>&1; then
        log "同步成功"
        
        # 统计信息
        local project_size=$(du -sh "$PROJECT_DIR" 2>/dev/null | cut -f1)
        log "本地项目大小: $project_size"
        
        log "========== 备份完成 =========="
        record_backup_time
        return 0
    else
        log "错误: 同步失败"
        return 1
    fi
}

# 主程序（守护进程模式）
main() {
    log "========== ${PROJECT_NAME:-MaliVerse}备份守护进程启动 =========="
    log "备份间隔: 36小时"
    log "检查间隔: 1小时"
    log "按 Ctrl+C 停止守护进程"
    
    # 无限循环
    while true; do
        # 检查是否需要备份
        if check_backup_needed; then
            do_backup
        fi
        
        # 等待1小时后再次检查
        log "等待下次检查（1小时后）..."
        sleep 3600  # 3600秒 = 1小时
    done
}

main

