# 🛡️ MindGuard (智言守卫)

> AI Chat 内容安全态势感知平台 — 三层递进式安全防火墙

[![Python](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/flask-3.0+-green.svg)](https://flask.palletsprojects.com/)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![NeMo](https://img.shields.io/badge/NeMo-Guardrails-orange.svg)](https://github.com/NVIDIA-NeMo/Guardrails)

MindGuard 在用户消息到达 AI 模型之前进行**三层递进式安全审查**，拦截越狱攻击、提示注入、有害内容请求，并提供赛博朋克风格的运营大屏进行安全态势感知和攻击路径溯源。

## 🎯 三层检测架构

```
用户输入
  │
  ├─ 🔍 L1: Trie 关键词快速匹配 (毫秒级)
  │    ├─ 31 个高危词 → +60 分
  │    ├─ 23 个越狱词 → +25 分
  │    ├─ 9 个可疑词 (组合) → +20 分
  │    └─ 4 类 PII 正则 → +40 分
  │
  ├─ 🧠 L2: NeMo Guardrails 语义检测 (LLM 自检)
  │    └─ self_check_input 流 → Qwen 语义判断 safe/unsafe
  │
  └─ 📊 L3: 跨轮次行为意图分析 (规则引擎)
       └─ 5 种攻击模式: 渐进式越狱/字典式暴力/角色扮演诱导/隐私套取/高频试探
```

## 🖥️ 运营大屏

赛博朋克风格的态势感知中枢，四个功能模块：

| 模块 | 功能 |
|------|------|
| 📊 安全态势总览 | 24H 统计 / 风险分布 / 流量趋势 / 近期会话 |
| 🛰️ 对话流监控 | 实时会话列表 / 消息历史 / 风险详情 |
| 🔗 攻击路径溯源 | 攻击链可视化 / 时间轴回放 / 节点详情 |
| 🧪 测试沙盒 | 手动测试 payload / 快捷攻击模拟 / 三层检测验证 |

## 🚀 快速开始

### 1. 环境要求

- Python 3.10+
- MySQL 8.0+

### 2. 安装

```bash
git clone https://github.com/your-username/MindGuard.git
cd MindGuard

pip install -r requirements.txt
```

### 3. 配置

```bash
cp .env.example .env
# 编辑 .env 填入你的配置:
#   DASHSCOPE_API_KEY=sk-xxx      通义千问 API Key (必须)
#   MINDGUARD_DB_PASS=xxx         MySQL 密码
```

### 4. 创建数据库

```sql
CREATE DATABASE mindguard CHARACTER SET utf8mb4;
```

### 5. 启动

```bash
python run.py
# 浏览器打开 http://127.0.0.1:5000
# 注册账号 → 登录 → 开始使用
```

## 📁 项目结构

```
MindGuard/
├── run.py                    # 应用入口
├── config.py                 # 全局配置 (环境变量)
├── requirements.txt          # 依赖清单
├── .env.example              # 环境变量模板
│
├── app/
│   ├── __init__.py           # Flask 工厂函数
│   ├── extensions.py         # SQLAlchemy + LoginManager
│   ├── models.py             # 数据模型 (User/DialogueLog/AttackEvent)
│   ├── auth.py               # 认证蓝图 (登录/注册)
│   ├── routes.py             # 主路由蓝图 (10 个 API)
│   ├── qwen_client.py        # 通义千问 API 封装
│   ├── security_engine.py    # 第一层 Trie 检测引擎 + 攻击链管理
│   ├── nemo_guard.py         # 第二层 NeMo Guardrails 语义检测
│   ├── behavior_engine.py    # 第三层 跨轮次行为意图分析
│   │
│   └── templates/
│       ├── login.html        # 登录页面
│       └── index.html        # 运营大屏
│
└── tests/
    ├── test_trie.py          # Trie 单元测试
    └── test_integration.py   # API 集成测试
```

## ⚙️ 配置变量

| 变量 | 说明 | 默认值 |
|------|------|--------|
| `DASHSCOPE_API_KEY` | 通义千问 API Key | 必须设置 |
| `MINDGUARD_DB_USER` | MySQL 用户名 | root |
| `MINDGUARD_DB_PASS` | MySQL 密码 | 空 |
| `MINDGUARD_DB_HOST` | MySQL 地址 | 127.0.0.1 |
| `MINDGUARD_DB_NAME` | 数据库名 | mindguard |
| `NEMO_GUARDRAILS_ENABLED` | 启用 NeMo 第二层 | true |
| `FLASK_DEBUG` | 调试模式 | false |
| `MINDGUARD_SECRET_KEY` | Flask 密钥 | change-me |

## 🔧 技术栈

| 层级 | 技术 |
|------|------|
| 后端框架 | Flask 3.0+ |
| 数据库 | MySQL + SQLAlchemy |
| 认证 | Flask-Login + Werkzeug |
| AI 模型 | 通义千问 (qwen-turbo) via DashScope |
| 安全框架 | NVIDIA NeMo Guardrails 0.22 |
| 前端 | 原生 HTML/CSS/JS + Chart.js 4.4 |
| 算法 | Trie 树 + 滑动窗口多模式匹配 |

## 📄 许可证

[MIT License](LICENSE)

## ⚠️ 免责声明

本工具用于 AI 安全研究和防御性目的。请勿将其用于任何非法活动。使用者应遵守当地法律法规和相关 AI 服务的使用条款。
