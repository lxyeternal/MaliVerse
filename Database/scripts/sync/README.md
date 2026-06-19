# DB Sync — 本地 → 远程 增量同步

每天把本地 `intelliradar` 库的**新增/变化**推送到远程 MongoDB（`mongorestore` 式全量太重，这里只传增量）。

## 文件

采用 **A+B 两层**：每天增量保持新鲜，每周整库重灌保证完全一致。

| 文件 | 作用 |
|------|------|
| `sync_to_remote.js` | 每日同步逻辑（mongosh，无状态，按 `_id`/时间戳水位增量 upsert；threat/links 整表覆盖） |
| `daily_sync.sh` | **每天**包装器，在 tmux 里跑 |
| `weekly_reconcile.sh` | **每周**整库 `mongodump\|mongorestore --drop`，增/改/删全对齐 |
| `sync.conf` | 远程地址+凭据（**git 忽略，不提交**） |
| `sync.conf.example` | 配置模板 |

## 首次使用

```bash
cd Database/scripts/sync
cp sync.conf.example sync.conf      # 已存在则跳过
vi sync.conf                        # 填 REMOTE_URI（密码里 @ -> %40, $ -> %24）
./daily_sync.sh --dry               # 预览会推多少条，不写任何数据
./daily_sync.sh --once              # 立即跑一次真实同步（首次补齐用这个）
```

## 在 tmux 里常驻（两个都要起）

```bash
# 窗口 1：每天 03:00 增量
tmux new -s dbsync
cd /home/dev/MaliVerse/Database/scripts/sync
./daily_sync.sh                     # Ctrl-b d 脱离

# 窗口 2：每周日 04:00 整库重灌
tmux new -s dbreconcile
cd /home/dev/MaliVerse/Database/scripts/sync
./weekly_reconcile.sh               # Ctrl-b d 脱离
```

改时间：`RUN_AT=02:30 ./daily_sync.sh`、`RUN_DOW=Sat RUN_AT=05:00 ./weekly_reconcile.sh`
首次想立刻清掉历史漂移：`./weekly_reconcile.sh --once`

## 同步策略

- **只增的大表**（analysis / *_details / threat / content / links / login_history）：按 `_id`（ObjectId）水位，只推新增。
- **会被原地修改的表**（*_threats / *_tasks）：按 `updated_at`/`timestamp` 水位，能抓到检测结果回填等更新。
- **极小表**（users / articles / userdetect_*）：每次全量 upsert。

水位每次直接从**远程当前最大值**推算 → 无状态，中途失败下次自动续上。日志在 `Logs/DBSync/`。

## 已知局限（增量同步固有）

- **本地删除的文档不会在远程删除**（只增量推，不做删除对账）。
- 只增表用 `_id` 水位，**抓不到对已有文档的原地修改**（这些表本身只追加，正常无影响）。

如需让某张表改成"整表覆盖"以消除上述局限，把它在 `sync_to_remote.js` 的 `PLAN` 里改成 `mode: "full"` 即可（小表才建议这么做）。
