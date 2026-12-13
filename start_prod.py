# -*- coding: utf-8 -*-
"""
多线程生产模式启动脚本（Windows 可用）
用法：python start_prod.py
需要先安装：pip install waitress

相比 app.py 自带的开发服务器：
  - 多线程，多人同时访问/下载不排队
  - 更稳定，长时间运行不易断连接
  - 大文件上传下载时不影响其他人
"""
import os
import sys
import subprocess

try:
    from waitress import serve
except ImportError:
    print('正在安装 waitress ...')
    # 用参数列表调用，避免 Python 路径含空格导致命令被拆开 / 注入
    subprocess.run([sys.executable, '-m', 'pip', 'install', 'waitress'], check=False)
    from waitress import serve

import app

HOST = '0.0.0.0'
PORT = 5000
THREADS = 48   # SSE 实时流每个连接常驻一个线程，需调大

print('=' * 46)
print('  班级刷题平台 - 多线程模式')
print('=' * 46)
print()
print('  访问地址：')
print('      http://localhost:%d' % PORT)
print('      http://127.0.0.1:%d' % PORT)
print()
print('  同 WiFi 的同学可用局域网 IP 访问')
print('  管理员：admin（使用你设置的口令；勿再用 admin123）')
print('  公网部署配置见 README.txt 的「公网部署」章节')
print()
print('  关闭本窗口 = 停止网站')
print('=' * 46)
print()

serve(app.app, host=HOST, port=PORT, threads=THREADS,
      channel_timeout=300, cleanup_interval=30,
      connection_limit=200,
      max_request_body_size=app.app.config['MAX_CONTENT_LENGTH'])
