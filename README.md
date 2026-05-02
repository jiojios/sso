# 🛡️ 极光统一认证中枢 (Aurora SSO Auth Center)

基于 **Python FastAPI** 构建的企业级、多租户单点登录 (SSO) 系统。本项目旨在为复杂的多应用生态提供统一的身份管控、动态授权审批与高安全性的边界防御方案。

## ✨ 核心工业级特性

- **多租户权限金字塔**: 
  - 完美支持 `超级管理员 -> 主账号 (Tenant) -> 子账号 (Sub-User)` 三级管控体系。
  - 主账号拥有租户级最高权限，可自助创建、冻结和分配子账号。
  - 子账号权限完全继承自所属主账号，实现物理与逻辑双重隔离。
- **全链路动态审批流**: 
  - 支持新业务系统的自助接入申请。
  - 支持主账号自主申请访问已有系统的权限，并由管理员后台一键审批、自动授权。
- **高敏感实时防御体系**: 
  - **双擎黑名单拦截**: 内存级 (Redis) + 持久化 (DB) 双重 Token 作废机制，支持密码修改、登出后的秒级强制下线。
  - **状态机穿透核查**: 即使 Token 未过期，也会在 `verify` 核验层强校验账号状态，实现封禁指令的瞬时阻断。
  - **业务层抗并发防护**: 核心审批与申请流程内置幂等性设计与查重机制。
- **现代化无缝交互体验**: 
  - UI 采用深色模式与高级毛玻璃 (Glassmorphism) 效果。
  - 动态组件：日历选择器、状态微交互与身份感知表单。

## 🛠️ 技术栈

- **核心框架**: FastAPI (Python 3.9+)
- **持久层**: SQLAlchemy ORM + SQLite (支持平滑迁移至 MySQL/PostgreSQL)
- **高速缓存**: Redis (用于高速 Session 黑名单拦截)
- **认证机制**: JWT (JSON Web Tokens) + 增强型 Bcrypt 盐化哈希
- **前端表现**: Jinja2 + Vanilla CSS + 原生 ES6

## 🚀 快速开始

### 1. 环境准备与依赖安装
确保您的环境已安装 Python 3.9+ 与 Redis。
```bash
# 启动本地 Redis (推荐，若未启动系统将自动降级至数据库黑名单模式)
redis-server

# 安装 Python 依赖
pip install -r requirements.txt
```

### 2. 环境配置
在根目录创建 `.env` 文件（或复用已有配置），至少确保以下内容：
```env
SECRET_KEY=your_super_secret_key_here
ALGORITHM=HS256
ACCESS_TOKEN_EXPIRE_MINUTES=1440
REDIS_URL=redis://localhost:6379/0
```

### 3. 启动服务
```bash
python main.py
```
服务默认运行在: `http://127.0.0.1:8001`

### 4. 初始体验
系统启动时会自动初始化超级管理员账号：
- **账号**: `admin`
- **密码**: `admin123`

## 📂 核心文档导读

为了帮助外部业务系统快速接入或进行二次开发，请详细阅读以下文档：

- 📖 **[API 对接指南 (API Documentation)](./docs/api_documentation.md)**：包含业务子系统如何重定向登录、如何验证 Token 及鉴权的详细说明。
- 🏗️ **[系统架构与权限模型说明](./docs/architecture.md)**：包含主子账号隔离机制、审批流转状态机的技术原理解析。

---
*Built with ❤️ by jiojios*
