# classweb

一个班级网站项目——面向教学场景的 Flask 单体 Web 平台，包含题目/试卷、错题本、主题库、学币、排行榜、比赛与团队等功能。

## 快速开始

Windows 用户最简单的方式：

1. 把本项目下载/克隆到一个**不含中文的路径**
2. 双击 `setup.bat`：自动检测 Python（≥3.8），没有则静默安装官方 Python 3.11.9，并自动安装全部依赖
3. 双击 `start.bat` 启动服务，浏览器打开 `http://localhost:5000`

首次启动会自动创建空的 `database.db`，并生成随机管理员初始密码到 `.admin_initial_pwd`。

也可以手动安装：

```bash
pip install -r requirements.txt
python app.py
```

## 依赖

- Python ≥ 3.8
- flask==3.0.0 / flask-login==0.6.3 / waitress / psutil / pypdf

详见 `requirements.txt`。

## 目录结构

| 路径 | 说明 |
|---|---|
| `app.py` | Flask 单体应用主程序（含全部路由与业务逻辑） |
| `templates/` | Jinja2 页面模板 |
| `static/` | CSS/JS/SVG 及 PDF 预览所需字体资源 |
| `start.bat` / `start_prod.py` | 服务启动脚本 |
| `setup.bat` | 环境部署器（Windows） |
| `DEPLOY.zh-CN.txt` | 中文部署说明 |

## 安全说明

本仓库**不包含**任何真实数据：数据库、密钥、上传文件、备份、日志均已排除。
请勿将 `.secret_key`、`.admin_initial_pwd`、`database.db`、`uploads/`、`backups/` 提交到仓库。

## 协议

本项目采用 **AGPL-3.0** 协议开源，详见 [LICENSE](LICENSE)。
