#!/bin/bash

# MongoDB备份脚本
# 备份intelliradar数据库到本地指定目录

# 获取脚本所在目录
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

# 加载配置文件
if [ -f "$PROJECT_ROOT/project.env" ]; then
    # 导出环境变量供后续使用
    set -a
    source "$PROJECT_ROOT/project.env"
    set +a
fi

# 配置变量（优先使用环境变量，否则使用默认值）
CONTAINER_NAME="${MONGODB_CONTAINER_NAME:-MaliVerse-Database}"
DATABASE_NAME="${MONGODB_DATABASE:-intelliradar}"
BACKUP_DIR="${PROJECT_DIR:-/home/dev/MaliVerse}/Database/backups"
BACKUP_NAME="intelliradar"

# 颜色输出
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# 日志函数
log_info() {
    echo -e "${GREEN}[INFO]${NC} $1"
}

log_warn() {
    echo -e "${YELLOW}[WARN]${NC} $1"
}

log_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

# 检查Docker容器是否运行
check_container() {
    log_info "检查MongoDB容器状态..."
    if ! docker ps | grep -q "$CONTAINER_NAME"; then
        log_error "MongoDB容器 '$CONTAINER_NAME' 未运行"
        exit 1
    fi
    log_info "MongoDB容器运行正常"
}

# 创建备份目录
create_backup_dir() {
    log_info "创建备份目录: $BACKUP_DIR"
    mkdir -p "$BACKUP_DIR"
    if [ $? -ne 0 ]; then
        log_error "无法创建备份目录: $BACKUP_DIR"
        exit 1
    fi
}

# 清理旧备份（如果存在）
cleanup_old_backup() {
    if [ -d "$BACKUP_DIR/$BACKUP_NAME" ]; then
        log_warn "发现旧备份，正在清理..."
        # 如果备份文件属于root，需要sudo删除
        sudo rm -rf "$BACKUP_DIR/$BACKUP_NAME"
        log_info "旧备份已清理"
    fi
}

# 执行备份
perform_backup() {
    log_info "开始备份数据库 '$DATABASE_NAME'..."
    

    # 直接备份到指定的目标路径，避免多层目录问题
    # 方法1: 使用mongodump直接指定输出路径
    docker exec "$CONTAINER_NAME" mongodump --db "$DATABASE_NAME" --out "/tmp/backup"
    
    if [ $? -ne 0 ]; then
        log_error "数据库备份失败"
        exit 1
    fi
    
    log_info "数据库备份完成，正在复制到本地..."
    
    # 创建目标目录
    mkdir -p "$BACKUP_DIR/$BACKUP_NAME"
    
    # 方法2: 复制目录内容而不是目录本身
    # 使用 /. 语法复制目录内容到目标位置
    docker cp "$CONTAINER_NAME:/tmp/backup/$DATABASE_NAME/." "$BACKUP_DIR/$BACKUP_NAME/"
    
    if [ $? -ne 0 ]; then
        log_error "复制备份文件失败"
        exit 1
    fi
    
    # 修改备份文件所有权为当前用户（docker cp 复制的文件属于root）
    log_info "修改文件所有权..."
    sudo chown -R $(whoami):$(whoami) "$BACKUP_DIR/$BACKUP_NAME"
    
    # 清理容器内的临时备份文件
    docker exec "$CONTAINER_NAME" rm -rf /tmp/backup
    
    log_info "备份文件已复制到: $BACKUP_DIR/$BACKUP_NAME"
}

# 验证备份
verify_backup() {
    log_info "验证备份文件..."
    
    if [ ! -d "$BACKUP_DIR/$BACKUP_NAME" ]; then
        log_error "备份目录不存在"
        exit 1
    fi
    
    # 检查备份文件数量
    file_count=$(find "$BACKUP_DIR/$BACKUP_NAME" -name "*.bson" | wc -l)
    log_info "备份包含 $file_count 个BSON文件"
    
    # 显示备份目录大小
    backup_size=$(du -sh "$BACKUP_DIR/$BACKUP_NAME" | cut -f1)
    log_info "备份大小: $backup_size"
    
    # 列出备份的集合
    log_info "备份的集合:"
    ls -la "$BACKUP_DIR/$BACKUP_NAME"/*.bson 2>/dev/null | awk '{print $9}' | sed 's/.*\///' | sed 's/\.bson$//' || log_warn "未找到BSON文件"
}

# 主函数
main() {
    log_info "=== MongoDB数据库备份脚本 ==="
    log_info "容器名称: $CONTAINER_NAME"
    log_info "数据库名称: $DATABASE_NAME"
    log_info "备份目录: $BACKUP_DIR"
    log_info "备份名称: $BACKUP_NAME"
    echo
    
    check_container
    create_backup_dir
    cleanup_old_backup
    perform_backup
    verify_backup
    
    echo
    log_info "=== 备份完成 ==="
    log_info "备份位置: $BACKUP_DIR/$BACKUP_NAME"
    log_info "您可以使用以下命令恢复数据库:"
    log_info "1. 将备份复制到容器: docker cp $BACKUP_DIR/$BACKUP_NAME $CONTAINER_NAME:/tmp/restore/"
    log_info "2. 恢复数据库: docker exec $CONTAINER_NAME mongorestore --db $DATABASE_NAME --drop /tmp/restore/"
}

# 执行主函数
main "$@"

