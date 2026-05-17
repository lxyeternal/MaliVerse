# Changelogs

记录 MaliVerse 平台每一次迭代和改动。所有版本相关的文件都放在这个目录下，不散落到项目其他地方。

**Current platform version: V2.0.0** (见 `CHANGELOG.md` 顶部)

## 文件

- `CHANGELOG.md` —— 所有迭代的变更记录，按日期倒序，顶部标当前全局版本号

## 版本号约定

整个 MaliVerse 平台共用一个全局版本号，格式 `VX.Y.Z`：

- **X (Major)** —— 架构级变更：服务拆分/合并、核心检测引擎切换（如 Claude SDK → OpenAI）、不向后兼容的 API 改动
- **Y (Minor)** —— 新功能、新检测维度、新数据源、新前端页面
- **Z (Patch)** —— bug 修复、prompt 微调、配置调整、不影响外部行为的优化

每次发布同时更新两处：

1. `CHANGELOG.md` 顶部的 `Current version: VX.Y.Z`
2. 新加的条目标题 `## [VX.Y.Z] - YYYY-MM-DD`

## 写新条目的格式

每次改完代码，在 `CHANGELOG.md` 顶部加一段：

```markdown
## [VX.Y.Z] - YYYY-MM-DD

### 服务名 (Backend / Frontend / PkgGuard / IntelliRadar / ...)
- 改动一句话描述 (相对路径文件名)
- 另一条改动 (file/path.py)
```

约定：

- **按版本+日期分组**，新的在最上面
- **按服务分组**，每个服务一个 `###` 三级标题
- **每条改动一行**，描述 + 涉及文件路径
- 同一版本里多次改动合并到同一段下面
- 不影响平台行为的小修补可以累积到下一个 patch 版本

## 不写什么

- git log 里有的（commit hash、作者、时间） — 不重复
- 临时调试 / 文档错别字 — 不必记
- 凡是 git diff 看一眼就知道的"什么"细节 — 重点写"为什么"
