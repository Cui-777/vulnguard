# VulnGuard

基于 [Faraday 5.25.4](https://github.com/infobyte/faraday) 社区版的漏洞管理平台，配套简体中文 React 前端。后端通过 nginx 同源反代暴露，浏览器只需访问一个入口，Cookie 会话与 CSRF 保持同源。

---

## 快速启动

```bash
# 1. 复制环境变量文件（可按需修改密码与端口）
cp deploy/.env.example deploy/.env

# 2. 构建并启动所有服务
#    注意：BuildKit 在部分网络环境下存在证书问题，使用 DOCKER_BUILDKIT=0
cd deploy
DOCKER_BUILDKIT=0 docker compose up -d --build

# 3. 等待后端就绪（约 60–90 秒）后打开浏览器
#    http://127.0.0.1:8080
#    默认账号：faraday / vulnguard-admin
```

> **Windows PowerShell**：将 `DOCKER_BUILDKIT=0` 替换为 `$env:DOCKER_BUILDKIT=0`，然后单独运行 `docker compose up ...`。

---

## 目录结构

```
vulnguard/
├── deploy/
│   ├── docker-compose.yaml   # 编排：db / redis / server / worker / beat / web
│   ├── .env.example          # 环境变量模板
│   ├── .env                  # 本地配置（不提交）
│   ├── acceptance.py         # 端到端验收脚本（47 项检查，0 FAIL）
│   └── patch/Dockerfile      # 后端镜像
├── frontend/                 # React + TypeScript + Vite 前端
│   ├── src/
│   ├── nginx.conf            # 静态托管 + /_api 反代
│   └── Dockerfile
├── faraday/                  # Faraday 源码（后端）
├── faraday-demo-report.xml   # 示例扫描报告（Nessus 格式）
└── faraday-runner-demo/      # Runner 配置示例
```

---

## 服务说明

| 服务 | 镜像 | 说明 |
|------|------|------|
| `db` | postgres:12.7-alpine | 数据库 |
| `redis` | redis:8.4-alpine | 缓存 / Celery Broker |
| `server` | vulnguard/faraday:5.25.4 | Flask API 后端 |
| `worker` | vulnguard/faraday:5.25.4 | Celery 异步任务 |
| `beat` | vulnguard/faraday:5.25.4 | Celery Beat 定时调度（单实例） |
| `web` | vulnguard/web:1.0.0 | nginx：前端静态资源 + /_api 反代 |

前端入口：`http://127.0.0.1:${VULNGUARD_WEB_PORT}`（默认 8080）  
后端直连（调试用）：`http://127.0.0.1:${FARADAY_SERVER_PORT}`（默认 5986）

---

## 验收测试

```bash
# 需要栈已运行
cd vulnguard
python deploy/acceptance.py

# 复用已有工作区
python deploy/acceptance.py --ws my_workspace

# 自定义地址与凭据
python deploy/acceptance.py --base http://127.0.0.1:8080 --user faraday --password vulnguard-admin
```

脚本仅依赖 Python 标准库，退出码 0 表示全部通过。

---

## 功能矩阵

| 模块 | 功能 | 状态 |
|------|------|------|
| **登录 / 会话** | 用户名密码登录、会话 Cookie、CSRF 保护、退出 | ✅ 已验证 |
| **工作区** | 创建、列表、详情、只读切换、停用 / 启用 | ✅ 已验证 |
| **数据导入** | 上传 XML 报告、CSRF 校验、后台解析、错误任务记录 | ✅ 已验证 |
| **仪表盘** | 漏洞按等级统计、主机/服务/凭据计数、最近漏洞、活动日志 | ✅ 页面可打开 |
| **主机** | 列表、详情（服务 / 漏洞子表）、搜索 | ✅ 页面可打开 |
| **服务** | 列表、按端口/协议搜索 | ✅ 页面可打开 |
| **漏洞** | 列表、筛选（等级/状态/目标/CVE）、排序、分页 | ✅ 已验证 |
| **漏洞** | 详情页、更新状态与修复建议（PATCH） | ✅ 已验证 |
| **漏洞** | CSV 完整导出、限定列导出 | ✅ 已验证 |
| **凭据** | 列表 | ✅ 已验证 |
| **知识库** | 漏洞模板列表 | ✅ 页面可打开 |
| **模板** | 创建、更新、删除漏洞模板 | ✅ 已验证 |
| **导入历史** | 活动/操作历史列表 | ✅ 已验证 |
| **处理队列** | 后台任务列表与状态 | ✅ 已验证 |
| **Runner** | 列表、在线状态、执行记录 | ✅ 已验证 |
| **评论** | 漏洞评论新增 | ✅ 已验证 |
| **筛选条件保存** | 保存的筛选条件列表 | ✅ 已验证 |
| **设置** | 页面入口 | ✅ 页面可打开 |
| **分析看板** | 高级统计（企业版） | 🔒 显示升级提示 |
| **用户管理** | 多用户管理（企业版） | 🔒 显示升级提示 |
| **Planner** | 自动化修复规划（企业版） | 🔒 显示升级提示 |

图例：✅ 已验证 = 经端到端脚本或截图确认可用；🔒 显示升级提示 = 社区版不可用，API 返回 403/404。

---

## 环境变量

详见 `deploy/.env.example`。关键变量：

| 变量 | 默认值 | 说明 |
|------|--------|------|
| `FARADAY_PASSWORD` | `vulnguard-admin` | 超级管理员密码（用户名固定为 `faraday`） |
| `VULNGUARD_WEB_PORT` | `8080` | 前端入口端口 |
| `FARADAY_SERVER_PORT` | `5986` | 后端 API 直连端口（调试用） |
| `PGSQL_PASSWD` | `postgres` | PostgreSQL 密码 |

---

## 技术栈

- **后端**：Faraday 5.25.4 · Flask · SQLAlchemy · Celery · PostgreSQL 12.7 · Redis
- **前端**：React 18 · TypeScript · Vite · Ant Design 5 · TanStack Query · React Router 6
- **代理**：nginx（同源：静态资源 + `/_api` 反代）
- **容器**：Docker Compose（6 服务，3 命名卷）
