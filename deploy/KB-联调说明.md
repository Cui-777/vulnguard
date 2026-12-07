# VulnGuard 漏洞知识库只读接入与联调说明

## 一、设计原则与隔离边界

- 漏洞知识库使用独立 PostgreSQL 连接（直接复用现有 `psycopg2` 依赖），与 VulnGuard/Faraday 业务库完全隔离，**不为源库编写或执行任何 Alembic 迁移，也不修改源库角色或 `pg_hba.conf`**。
- **仅 `server` 容器接收知识库环境变量/密码文件**，`worker` 与 `beat` 不持有任何知识库凭据。
- 所有知识库连接默认只读（会话级 `default_transaction_read_only=on` + `ISOLATION_LEVEL_REPEATABLE_READ` + `readonly=True`），且每次查询均在 `SET TRANSACTION READ ONLY` 与 `SET LOCAL statement_timeout` 保护下执行，强制参数化查询与页大小上限（`1..50`），结束时强制 `rollback` 并关闭连接。
- 缺省不配置环境变量时，仅影响「漏洞知识库」接口与页面（返回 HTTP `503` + `code: "kb_not_configured"` 友好提示），不影响登录、工单、资产、漏洞、模板等任何既有模块。

## 二、管理员账号兼容模式与运行边界

- 本次部署支持直接使用已有 Windows PostgreSQL 管理员账号连接 `vulnerability_agent` 数据库，无需新建专用数据库角色、无需改动 `pg_hba.conf` 或源库配置。
- **运行边界说明**：在管理员账号兼容模式下，数据库账号本身在 PostgreSQL 层仍具备写权限；只读约束由应用层保障：
  1. 应用不暴露任何知识库写接口（仅提供 `GET /v3/ws/<ws>/knowledge_base` 与 `GET /v3/ws/<ws>/knowledge_base/detail`）。
  2. 连接默认设置 `default_transaction_read_only=on`、`readonly=True`，并在每次事务开始显式执行 `SET TRANSACTION READ ONLY`，即使使用管理员账号，任何意外写语句也会被 PostgreSQL 在当前事务内拒绝。
  3. 日志与错误响应绝不输出 DSN、密码、密码文件路径或原始载荷。
  4. **验收必查项**：隔离验收时需确认应用连接默认处于只读事务、不发出任何写入 SQL，且 `worker` / `beat` 容器环境中不含 `VULNGUARD_KB_*` 凭据。

## 三、环境变量与密码文件配置（仅注入 `server`，禁止提交真实凭据）

提供两种配置方式（二选一，优先使用 `VULNGUARD_KB_DSN`）；使用离散参数时推荐优先通过 **`VULNGUARD_KB_PASSWORD_FILE`** 挂载只读密码文件或 Docker secret，避免明文密码直接出现在环境变量中：

| 变量名 | 是否必填 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `VULNGUARD_KB_DSN` | 可选 | 空 | PostgreSQL 连接串（设置后忽略下方离散字段；仍会强制会话与事务只读） |
| `VULNGUARD_KB_HOST` | 离散方式必填 | 空 | 本机 PostgreSQL 地址；Windows Docker Desktop 容器访问宿主机填 `host.docker.internal` |
| `VULNGUARD_KB_PORT` | 可选 | `5432` | PostgreSQL 端口 |
| `VULNGUARD_KB_DBNAME` | 可选 | `vulnerability_agent` | 源数据库名 |
| `VULNGUARD_KB_USER` | 离散方式必填 | 空 | 数据库账号（兼容已有管理员账号或后续专用只读账号） |
| `VULNGUARD_KB_PASSWORD_FILE` | 可选（推荐） | 空 | 容器内只读密码文件路径（如 `/run/secrets/vulnguard_kb_password`），设置后优先于 `VULNGUARD_KB_PASSWORD`，自动去除末尾换行 |
| `VULNGUARD_KB_PASSWORD` | 可选 | 空 | 兼容直接环境变量传密（切勿写入仓库或日志） |
| `VULNGUARD_KB_SCHEMA` | 可选 | `vuln` | 源 Schema 名（仅允许字母/数字/下划线标识符） |
| `VULNGUARD_KB_SSLMODE` | 可选 | 空 | 可选 SSL 模式（如 `prefer` / `require`） |
| `VULNGUARD_KB_CONNECT_TIMEOUT` | 可选 | `5` | 连接超时秒数（`1..30`） |
| `VULNGUARD_KB_STATEMENT_TIMEOUT_MS` | 可选 | `15000` | 单语句超时毫秒（`1000..60000`） |

### 使用密码文件（Docker secret / 只读挂载）示例

部署时可通过独立的 override 文件（不提交真实密码）为 `server` 挂载只读密码文件，例如：

```yaml
services:
  server:
    environment:
      VULNGUARD_KB_HOST: host.docker.internal
      VULNGUARD_KB_PORT: "5432"
      VULNGUARD_KB_DBNAME: vulnerability_agent
      VULNGUARD_KB_USER: <existing_pg_user>
      VULNGUARD_KB_PASSWORD_FILE: /run/secrets/vulnguard_kb_password
    volumes:
      - "./.kb_password:/run/secrets/vulnguard_kb_password:ro"
```

## 四、宿主机网络解析说明

- **Windows Docker Desktop**：默认自带 `host.docker.internal` 解析（已实测容器内 `host.docker.internal:5432` 可到达），`deploy/docker-compose.yaml` **不额外覆盖**该解析。
- **Linux Docker Engine（可选）**：若后续迁移至无内置 `host.docker.internal` 的 Linux 宿主机，可在外部 override 文件中为 `server` 显式追加：
  ```yaml
  services:
    server:
      extra_hosts:
        - "host.docker.internal:host-gateway"
  ```

## 五、联调与验收要点

1. **凭据作用域隔离**：检查运行中的 `vulnguard_worker`、`vulnguard_beat` 容器环境变量，确认不包含 `VULNGUARD_KB_*` 或密码文件挂载；仅 `vulnguard_server` 持有知识库连接配置。
2. **缺配置降级**：不设置 `VULNGUARD_KB_*` 启动容器，确认登录、资产、漏洞、工单、模板均正常；访问知识库接口返回 `503` + `code: "kb_not_configured"`，页面展示友好提示。
3. **只读事务验证（管理员兼容模式重点）**：使用独立验证库连接后，确认 `SHOW transaction_read_only` / `SHOW default_transaction_read_only` 为 `on`，且应用接口仅发出只读 `SELECT` 查询、无任何写 SQL 或写接口。
4. **最小权限可选加固（非本次必选）**：若后续希望在数据库层叠加最小权限限制，可按需创建仅具 `CONNECT`、`USAGE ON SCHEMA vuln`、`SELECT` 权限的只读角色并替换 `VULNGUARD_KB_USER`。

## 六、NVD 增量自动更新配置与凭据隔离（仅 `worker` 持有写凭据）

- **读写严格分离**：
  - `server` 仅持有只读检索配置（`VULNGUARD_KB_*`），**绝不接触任何知识库写入凭据或 NVD API Key**；知识库同步状态与配置表 `nvd_sync_state` 存于 VulnGuard 业务库（Alembic 迁移 `e5f6a7b8c9d0`），默认关闭（`enabled = false`）。
  - `worker` 单独接收知识库写入凭据（`VULNGUARD_KB_WRITE_*`）与可选的 NVD 官方 API Key（`VULNGUARD_NVD_API_KEY_FILE` 优先，或 `VULNGUARD_NVD_API_KEY`）。
  - `beat` 仅每 5 分钟向队列投递 `check_nvd_sync_schedule_task`，不持有任何知识库读/写凭据或 API Key；关闭状态下 worker 检查后立即退出，不请求 NVD、不写库。
- **Worker 环境变量清单（仅注入 `services.worker.environment`，禁止入库或打印）**：

| 变量名 | 默认值 | 说明 |
| --- | --- | --- |
| `VULNGUARD_KB_WRITE_DSN` | 空 | 知识库写入连接串（可选，优先于下方离散参数） |
| `VULNGUARD_KB_WRITE_HOST` | 空 | 知识库 PostgreSQL 地址（Docker Desktop 通常为 `host.docker.internal`） |
| `VULNGUARD_KB_WRITE_PORT` | `5432` | 端口 |
| `VULNGUARD_KB_WRITE_DBNAME` | `vulnerability_agent` | 源数据库名 |
| `VULNGUARD_KB_WRITE_USER` | 空 | 写入账号（推荐最小权限限定到 `vuln` schema 下必要表） |
| `VULNGUARD_KB_WRITE_PASSWORD_FILE` | 空 | 写入密码只读挂载文件路径（推荐，优先于明文环境变量） |
| `VULNGUARD_KB_WRITE_PASSWORD` | 空 | 兼容明文环境变量传密 |
| `VULNGUARD_KB_WRITE_SCHEMA` | `vuln` | 目标 Schema（默认 `vuln`） |
| `VULNGUARD_KB_WRITE_SSLMODE` | 空 | 可选 SSL 模式 |
| `VULNGUARD_KB_WRITE_CONNECT_TIMEOUT` | `10` | 连接超时秒数（`1..60`） |
| `VULNGUARD_KB_WRITE_STATEMENT_TIMEOUT_MS` | `60000` | 语句超时毫秒（`1000..300000`） |
| `VULNGUARD_NVD_API_KEY_FILE` | 空 | 可选 NVD 官方 API Key 文件路径（推荐；有 Key 限速约 50 次/30s，无 Key 约 5 次/30s） |
| `VULNGUARD_NVD_API_KEY` | 空 | 兼容明文环境变量传 Key（页面仅展示「已配置/未配置」，禁止回显与日志记录） |

- **最小权限写入对象范围（在 `vuln` schema 下）**：
  - 仅操作：`import_jobs`、`import_files`、`vulnerabilities`、`vulnerability_records`（仅 `source='NVD'`）、`nvd_record_revisions`（若存在则归档旧版）、`vulnerability_names`、`vulnerability_ratings` 及对应序列。
  - **绝不修改** `CNVD`/`CNNVD` 来源记录或 VulnGuard 工作区业务表。
- **回滚方案**：
  1. 业务停用：管理员在「漏洞知识库 → NVD 自动更新」关闭定时开关即可立即停止后续定时同步，不影响已有只读检索与历史数据。
  2. 凭据撤除：清空 `worker` 的 `VULNGUARD_KB_WRITE_*` 与 `VULNGUARD_NVD_API_KEY*` 并重启 `worker`。
  3. 数据库结构回滚（如确需撤回状态表）：在 VulnGuard 业务库执行 `alembic downgrade d4e5f6a7b8c9`（仅删除 `nvd_sync_state` 表，不影响 P0/P1 及知识库数据）。
