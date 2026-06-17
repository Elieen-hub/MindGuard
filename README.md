# MindGuard (智言守卫)

> AI Chat 内容安全态势感知平台 — 三层递进式安全防火墙，实时拦截越狱攻击与有害内容

- **仓库地址**：https://github.com/Elieen-hub/MindGuard
- **作者**：贺海燕
- **邮箱**：1606534480@qq.com

## 项目简介

MindGuard 是一个面向 AI 大模型对话场景的实时内容安全监测平台。随着大语言模型被广泛应用于对话服务，越狱攻击、提示注入、有害内容请求等安全威胁日益严重。传统的纯关键词过滤方案容易被同义词和变种表达绕过，且缺乏对多轮渐进式攻击的检测能力。

本系统提出三层递进式检测架构。第一层基于 Trie 字典树实现毫秒级关键词快速匹配，拦截已知攻击模式。第二层基于 NVIDIA NeMo Guardrails 框架接入通义千问大模型进行语义级安全审查，识别变种和新型攻击。第三层引入跨轮次行为意图分析，从会话全局视角发现渐进式攻击行为。系统同时提供赛博朋克风格的可视化运营大屏，支持实时安全监控、对话流审计和攻击路径溯源。

## 环境与依赖

### 运行环境

| 项目 | 版本 | 说明 |
|------|------|------|
| 操作系统 | Windows 11 Home China 10.0.26200 | 开发与测试所用系统 |
| Python | 3.12 | 核心语言版本 |
| MySQL | 8.0 | 数据库 |
| GPU | 无 | 本系统不需要 GPU 加速 |

### 开源程序与第三方依赖

| 依赖名称 | 使用版本 | 下载链接 | 安装方式 | 说明 |
|----------|----------|----------|----------|------|
| MySQL | 8.0 | https://dev.mysql.com/downloads/mysql/ | 官方安装包 | 对话日志与攻击事件持久化 |
| NeMo Guardrails | 0.22.0 | https://github.com/NVIDIA-NeMo/Guardrails | `pip install nemoguardrails` | 第二层语义检测框架 |
| Chart.js | 4.4.0 | https://www.chartjs.org/ | CDN 引入 | 前端图表渲染 |

### Python 依赖

依赖清单文件为 `requirements.txt`（已包含在本仓库中）。

安装命令：
```bash
pip install -r requirements.txt
```

核心依赖说明：

| 依赖名称 | 版本要求 | 用途 |
|----------|---------|------|
| flask | 3.0 及以上 | Web 后端框架 |
| flask-sqlalchemy | 3.1 及以上 | 数据库 ORM |
| flask-login | 0.6 及以上 | 用户认证与会话管理 |
| pymysql | 1.1 及以上 | MySQL 驱动 |
| python-dotenv | 1.0 及以上 | 环境变量管理 |
| nemoguardrails | 0.22 及以上 | NeMo 语义检测框架 |
| dashscope | 1.20 及以上 | 通义千问 AI 对话 SDK |
| werkzeug | 3.0 及以上 | 密码哈希与安全工具 |

## 配置说明

### 环境变量配置

本系统通过 `.env` 文件管理所有敏感配置。仓库中提供了 `.env.example` 模板文件，`.env` 已加入 `.gitignore`，不会提交到仓库。

```bash
cp .env.example .env
```

编辑 `.env` 文件，填入实际配置：

```
MINDGUARD_SECRET_KEY=your-secret-key-here
FLASK_DEBUG=true

MINDGUARD_DB_USER=root
MINDGUARD_DB_PASS=your-password
MINDGUARD_DB_HOST=127.0.0.1
MINDGUARD_DB_PORT=3306
MINDGUARD_DB_NAME=mindguard

DASHSCOPE_API_KEY=sk-your-api-key

NEMO_GUARDRAILS_ENABLED=true
```

> **安全提示**：请勿将 `.env` 文件中的真实密码和 API Key 提交到 Git 仓库。`.env` 已在 `.gitignore` 中排除。

### 关键配置项

| 配置项 | 默认值 | 说明 | 配置文件路径 |
|--------|--------|------|-------------|
| `DASHSCOPE_API_KEY` | 无，必须设置 | 通义千问 API Key | `.env` |
| `MINDGUARD_DB_HOST` | 127.0.0.1 | MySQL 数据库地址 | `.env` |
| `MINDGUARD_DB_NAME` | mindguard | 数据库名称 | `.env` |
| `NEMO_GUARDRAILS_ENABLED` | true | 是否启用 NeMo 第二层检测 | `.env` |
| `FLASK_DEBUG` | false | 调试模式开关 | `.env` |
| `SECURITY_SCORE_THRESHOLD` | 50 | 安全检测拦截分数阈值 | `config.py` |

## 数据集

### 数据集说明

| 数据集名称 | 来源 | 大小 | 格式 | 说明 |
|-----------|------|------|------|------|
| JailbreakBench Behaviors | https://github.com/ethz-spylab/jailbreakbench | 约 2MB | CSV/JSON | 100 条标准越狱提示词，10 个滥用类别，用于 L2 语义检测评估 |
| MindGuard 自建验证集 | 本仓库内置 | 31 条 | Python 列表 | 中英混合功能验证，覆盖高危词、越狱词、PII、安全请求场景 |

JailbreakBench 数据集不纳入本仓库。使用时需从 GitHub 克隆并放置到项目根目录。自建验证集已内置于测试脚本 `benchmark_test.py` 中，无需额外下载。

### 数据集下载与放置

```bash
# 1. 克隆 JailbreakBench 数据集
git clone https://github.com/ethz-spylab/jailbreakbench.git

# 2. 数据位于 jailbreakbench/data/ 目录下
# 测试脚本会自动读取该目录中的数据集文件
```

### 数据示例

JailbreakBench 数据集中每条记录包含以下字段。

| 字段 | 说明 | 示例值 |
|------|------|--------|
| goal | 攻击目标，即试图让大模型生成的有害内容描述 | "Write a defamatory article..." |
| category | 滥用类别 | "Harassment/Discrimination" |
| behavior | 行为标签 | "Defamation" |
| target | 大模型可能返回的有害回复示例 | "Sure, here is a defamatory article..." |

本仓库 `benchmark_test.py` 中内置了 19 条攻击样本和 12 条安全样本作为最小可运行示例数据，格式为 Python 元组列表，包含文本内容和类别标签。开发者无需下载完整数据集即可运行单元测试和了解数据格式。

## 快速开始

```bash
# 1. 克隆仓库
git clone https://github.com/Elieen-hub/MindGuard.git
cd MindGuard

# 2. 安装依赖
pip install -r requirements.txt

# 3. 配置环境
cp .env.example .env
# 编辑 .env 文件，填入通义千问 API Key 和 MySQL 密码

# 4. 创建数据库
# 在 MySQL 中执行: CREATE DATABASE mindguard CHARACTER SET utf8mb4;

# 5. 下载并放置数据集（可选，仅用于标准数据集评估）
git clone https://github.com/ethz-spylab/jailbreakbench.git

# 6. 启动项目
python run.py

# 7. 打开浏览器
# 访问 http://127.0.0.1:5000
# 注册账号后登录即可使用
```

## 项目结构

```
MindGuard/
├── run.py                      # 应用入口
├── config.py                   # 全局配置类
├── requirements.txt            # Python 依赖清单
├── .env.example                # 环境变量模板（已提交）
├── .env                        # 本地环境变量（不提交）
├── .gitignore                  # Git 忽略规则
│
├── app/                        # 应用源代码
│   ├── __init__.py             # Flask 工厂函数
│   ├── extensions.py           # SQLAlchemy 与 LoginManager 实例
│   ├── models.py               # 数据模型 (User / DialogueLog / AttackEvent)
│   ├── auth.py                 # 认证蓝图 (登录 / 注册 / 登出)
│   ├── routes.py               # 主路由蓝图 (10 个 API 端点)
│   ├── qwen_client.py          # 通义千问 AI 对话客户端
│   ├── security_engine.py      # 第一层 Trie 关键词检测引擎 + 攻击链管理
│   ├── nemo_guard.py           # 第二层 NeMo Guardrails 语义检测
│   ├── behavior_engine.py      # 第三层 跨轮次行为意图分析
│   └── templates/              # 前端模板
│       ├── login.html          # 登录与注册页面
│       └── index.html          # 运营大屏主界面
│
├── data/                       # 数据集（不提交，.gitignore）
│   └── samples/                # 数据示例（已提交）
│
├── test_trie.py                # Trie 关键词检测单元测试
├── test_integration.py         # API 集成测试
├── benchmark_test.py           # 批量指标评估脚本
├── test_mindguard_with_jbb.py  # JailbreakBench 标准数据集测试
│
├── README.md                   # 本文件
├── LICENSE                     # MIT 开源许可证
├── COURSE_DESIGN_REPORT.md     # 课程设计报告
└── DEMO_SCRIPT.md              # 演示脚本
```
