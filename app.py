import os
import re
import sys
import logging
import uuid
import zipfile
from xml.etree import ElementTree as ET
import subprocess
import shutil
import threading
import queue as _queue
import time
import random
import sqlite3
import json
import mimetypes
from datetime import datetime, timedelta
from flask import Flask, render_template, request, redirect, url_for, flash, send_from_directory, abort, session, jsonify, make_response, Response, stream_with_context, g
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash, check_password_hash
from markupsafe import Markup
from urllib.parse import quote

app = Flask(__name__)

# ==================== 公网安全加固 CLASS_WEB_HARDENING_V1 ====================
# cpolar 单跳隧道：TCP 对端是本地代理，真实客户端 IP 由代理追加到 X-Forwarded-For 末尾。
import ipaddress as _ipaddress
import math as _math
import secrets as _secrets
from urllib.parse import urlparse as _urlparse

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


def _env_int(name, default, lo, hi):
    try:
        v = int(os.environ.get(name, default))
    except Exception:
        v = default
    return max(lo, min(hi, v))


def _load_secret_key():
    """会话密钥：环境变量 > 同目录 .secret_key > 首次启动随机生成。绝不硬编码。"""
    v = os.environ.get('CLASS_WEB_SECRET_KEY')
    if v:
        return v.encode('utf-8') if isinstance(v, str) else v
    p = os.path.join(BASE_DIR, '.secret_key')
    try:
        with open(p, 'rb') as f:
            k = f.read()
        if len(k) >= 32:
            return k
    except Exception:
        pass
    k = _secrets.token_bytes(48)
    try:
        with open(p, 'wb') as f:
            f.write(k)
        try:
            os.chmod(p, 0o600)
        except Exception:
            pass
    except Exception:
        pass
    return k


app.secret_key = _load_secret_key()
_COOKIE_SECURE = os.environ.get('CLASS_WEB_COOKIE_SECURE', '0') == '1'
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    SESSION_COOKIE_SECURE=_COOKIE_SECURE,
    REMEMBER_COOKIE_HTTPONLY=True,
    REMEMBER_COOKIE_SAMESITE='Lax',
    REMEMBER_COOKIE_SECURE=_COOKIE_SECURE,
)
app.config['UPLOAD_FOLDER'] = os.path.join(BASE_DIR, 'uploads')
# 分片单片默认 8MB；限制单请求体积，避免 48 线程下 GB 级请求打满磁盘/内存
app.config['MAX_CONTENT_LENGTH'] = _env_int('CLASS_WEB_MAX_BODY_MB', 128, 8, 1024) * 1024 * 1024
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

# ---- 可信代理（cpolar / frp 单跳）----
TRUST_PROXY_HOPS = _env_int('CLASS_WEB_TRUST_PROXY_HOPS', 1, 0, 8)
TRUSTED_PROXIES = set(
    x.strip().lower() for x in os.environ.get(
        'CLASS_WEB_TRUSTED_PROXIES', '127.0.0.1,::1,localhost').split(',') if x.strip())
IP_HEADER = os.environ.get('CLASS_WEB_IP_HEADER', 'X-Forwarded-For')
ALLOWED_HOSTS = set(
    x.strip().lower() for x in os.environ.get('CLASS_WEB_ALLOWED_HOSTS', '').split(',') if x.strip())
CSRF_STRICT = os.environ.get('CLASS_WEB_CSRF_STRICT', '1') != '0'
HTML_SANDBOX_CSP = ('sandbox allow-scripts allow-modals allow-forms '
                    'allow-popups allow-downloads')
DANGEROUS_EXTS = {
    'html', 'htm', 'xhtml', 'shtml', 'svg', 'svgz', 'xml', 'js', 'mjs',
    'jsp', 'php', 'phtml', 'asp', 'aspx', 'hta', 'swf', 'exe', 'dll',
    'bat', 'cmd', 'ps1', 'vbs', 'scr',
}
MAX_CHUNKS = _env_int('CLASS_WEB_MAX_CHUNKS', 10000, 1, 50000)

# ==================== 错题本真 PDF 导出（WB_EXPORT_V2） ====================
# 服务端用本机无头浏览器渲染 /wrong/print，让导出的 PDF 与站内版式、公式、配图
# 完全一致；令牌一次性、180 秒有效，只允许本机回环使用，不引入任何新依赖。
import tempfile as _wb_tempfile

_WB_EXPORT_TOKENS = {}
_WB_EXPORT_LOCK = threading.Lock()
_WB_PDF_SEM = threading.BoundedSemaphore(2)


def _wb_export_token(uid):
    t = _secrets.token_urlsafe(24)
    with _WB_EXPORT_LOCK:
        now = time.time()
        for k in [k for k, v in _WB_EXPORT_TOKENS.items() if v[1] < now]:
            del _WB_EXPORT_TOKENS[k]
        _WB_EXPORT_TOKENS[t] = (int(uid), now + 180)
    return t


def _wb_export_consume(tok):
    """一次性消费令牌，返回 uid；伪造 / 过期 / 重放均返回 None。"""
    with _WB_EXPORT_LOCK:
        v = _WB_EXPORT_TOKENS.pop(tok or '', None)
        if not v or v[1] < time.time():
            return None
        return v[0]


def _wb_edge_path():
    cands = [
        os.environ.get('CLASS_WEB_EDGE', ''),
        r'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe',
        r'C:\Program Files\Microsoft\Edge\Application\msedge.exe',
        r'C:\Program Files\Google\Chrome\Application\chrome.exe',
        r'C:\Program Files (x86)\Google\Chrome\Application\chrome.exe',
    ]
    for p in cands:
        if p and os.path.isfile(p):
            return p
    return shutil.which('msedge') or shutil.which('chrome')


def _wb_render_pdf(url, timeout=70):
    """用无头浏览器把打印页渲染成 PDF；失败返回 None，由调用方回退手写 PDF。"""
    edge = _wb_edge_path()
    if not edge:
        return None
    if not _WB_PDF_SEM.acquire(timeout=25):
        return None
    tmp = None
    try:
        tmp = _wb_tempfile.mkdtemp(prefix='wbpdf_')
        out = os.path.join(tmp, 'out.pdf')
        prof = os.path.join(tmp, 'profile')
        # 若配置了域名白名单：把回环 URL 的 Host 换成白名单域名，并强制 DNS
        # 解析回本机，保证 CSS / 配图等子请求不会被 Host 校验 400 拦下。
        if ALLOWED_HOSTS:
            from urllib.parse import urlsplit, urlunsplit
            _u = urlsplit(url)
            _host = sorted(ALLOWED_HOSTS)[0]
            url = urlunsplit((_u.scheme, '%s:%d' % (_host, _u.port or 5000),
                              _u.path, _u.query, _u.fragment))
        cmd = [edge, '--headless=new', '--disable-gpu', '--no-sandbox',
               '--no-first-run', '--no-default-browser-check', '--disable-extensions',
               '--no-pdf-header-footer', '--virtual-time-budget=10000',
               '--user-data-dir=' + prof, '--print-to-pdf=' + out, url]
        if ALLOWED_HOSTS:
            cmd.append('--host-resolver-rules=MAP %s 127.0.0.1' % _host)
        kw = dict(stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                  timeout=timeout)
        if os.name == 'nt':
            kw['creationflags'] = getattr(subprocess, 'CREATE_NO_WINDOW', 0)
        subprocess.run(cmd, **kw)
        if os.path.isfile(out) and os.path.getsize(out) > 2000:
            with open(out, 'rb') as f:
                return f.read()
    except Exception as e:
        print('[wb-export] headless render failed:', e)
    finally:
        _WB_PDF_SEM.release()
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)
    return None
# ==================== 错题本真 PDF 导出结束 ====================


def _valid_ip(s):
    try:
        s = (s or '').strip().strip('[]')
        if s.lower().startswith('::ffff:'):
            s = s[7:]
        _ipaddress.ip_address(s.split('%')[0])
        return s
    except Exception:
        return ''


def _is_private_client():
    """客户端 IP 是否为私网/本机（用于限制远程更新等敏感操作）。"""
    ip = normalize_ip(client_ip()).replace('（本机）', '').strip()
    try:
        return _ipaddress.ip_address(_valid_ip(ip) or '').is_private
    except Exception:
        return ip in ('127.0.0.1', '::1', '')


def _req_host_ok(value, host=None):
    if not value:
        return False
    try:
        return (_urlparse(value).netloc or '').lower() == (host or (request.host or '')).lower()
    except Exception:
        return False


def _same_origin_request(require_referer=False):
    """同源校验：非 GET 请求查 Origin/Referer，历史 GET 写操作只认 Referer。"""
    host = (request.host or '').lower()
    origin = request.headers.get('Origin', '')
    if origin and not require_referer:
        return _req_host_ok(origin, host)
    ref = request.headers.get('Referer', '')
    if ref:
        return _req_host_ok(ref, host)
    return not CSRF_STRICT


# 历史遗留的 GET 写操作：要求同源 Referer，挡住跨站 <img>/<a> 触发
_DANGEROUS_GET_RE = re.compile(
    r'^/(?:'
    r'admin/\d+/[A-Za-z_]+'
    r'|admin/bank/\d+/[A-Za-z_]+'
    r'|admin/report/\d+/[A-Za-z_]+'
    r'|admin/post/\d+/[A-Za-z_]+'
    r'|admin/post_report/\d+/[A-Za-z_]+'
    r'|admin_users/\d+/[A-Za-z_]+'
    r'|post/\d+/delete'
    r'|comment/\d+/delete'
    r'|pin_post/\d+'
    r'|material/\d+/delete'
    r'|set/\d+/(?:delete|remove/\d+)'
    r'|html/\d+/verify/[A-Za-z_]+'
    r')/?$')


@app.before_request
def _hardening_guard():
    if ALLOWED_HOSTS:
        h = (request.host or '').split(':')[0].lower()
        if h not in ALLOWED_HOSTS:
            # 服务端无头浏览器渲染错题本打印页：仅本机回环 + headless 标记放行
            _inner = (request.path == '/wrong/print'
                      and request.args.get('headless') == '1'
                      and request.remote_addr in ('127.0.0.1', '::1'))
            if not _inner:
                return Response('Bad Host', 400)
    if request.method in ('GET', 'HEAD', 'OPTIONS'):
        if request.method == 'GET' and _DANGEROUS_GET_RE.match(request.path):
            if not _same_origin_request(require_referer=True):
                return Response('Forbidden (CSRF)', 403)
        return
    if request.path.startswith('/static/'):
        return
    if not _same_origin_request():
        return Response('Forbidden (CSRF)', 403)


@app.after_request
def _hardening_headers(resp):
    resp.headers.setdefault('X-Content-Type-Options', 'nosniff')
    resp.headers.setdefault('X-Frame-Options', 'SAMEORIGIN')
    resp.headers.setdefault('Referrer-Policy', 'same-origin')
    resp.headers.setdefault('Permissions-Policy',
                            'geolocation=(), microphone=(), camera=(), payment=()')
    # 用户上传文件的兜底隔离（按 URL 末段扩展名）
    if request.path.startswith(('/uploads/', '/qimg/', '/preview/raw/', '/download/')):
        tail = request.path.rsplit('/', 1)[-1]
        if '.' in tail and tail.rsplit('.', 1)[-1].lower() in DANGEROUS_EXTS:
            resp.headers['Content-Type'] = 'application/octet-stream'
            resp.headers['Content-Disposition'] = "attachment; filename*=UTF-8''" + quote(tail)
            resp.headers['Content-Security-Policy'] = "default-src 'none'; sandbox"
            resp.headers['X-Content-Type-Options'] = 'nosniff'
    return resp


def _neutralize_user_content(resp, name):
    """用户上传的活跃内容强制下载 + CSP 隔离，杜绝同源存储型 XSS。"""
    n = name or ''
    ext = n.rsplit('.', 1)[-1].lower() if '.' in n else ''
    if ext in DANGEROUS_EXTS:
        resp.headers['Content-Type'] = 'application/octet-stream'
        resp.headers['Content-Disposition'] = "attachment; filename*=UTF-8''" + quote(n or 'file')
        resp.headers['Content-Security-Policy'] = "default-src 'none'; sandbox"
        resp.headers['X-Content-Type-Options'] = 'nosniff'
    return resp
# ==================== 加固配置结束 ====================

DB = os.path.join(BASE_DIR, 'database.db')

# ---------- 远程更新（仅主管理员，需二级密码） ----------
APP_VERSION = 'v176'
UPDATE_MAX_MB = int(os.environ.get('UPDATE_MAX_MB', '300') or 300)

# ==========================================================
# UPDATE_NOTICE_V1  更新公告（本地文件驱动）
#  - 内容源：BASE_DIR/update_notes.md（纯文本，可用记事本编辑）
#  - 文件内容变化 -> 自动生成/更新一条公告，并清空该公告的已读记录
#  - 复用原有 announcements / announcement_reads 与 _announcement.html 弹窗
#  - 每人只在更新后的首次进入网站时看到一次，点「我知道了」后不再弹
#  - 应用更新包成功时自动往文件追加一条更新日志
# ==========================================================
import hashlib as _un_hashlib

_UN_FILE = os.path.join(BASE_DIR, 'update_notes.md')
_UN_KEY = 'update_notice_hash'
_UN_MAX = 65536
_UN_lock = threading.Lock()
_UN_stat = None
_UN_DEFAULT = (
    '# 更新公告\n\n'
    '> 本文件由平台自动维护，也可以用记事本直接编辑。\n'
    '> 每次应用更新包会自动追加一条日志；内容变化后，\n'
    '> 所有用户下次进入网站会看到一次，确认后不再重复。\n\n'
    '## v1 - 初始化\n- 更新公告功能已启用。\n'
)


def _un_read():
    try:
        if not os.path.isfile(_UN_FILE):
            with open(_UN_FILE, 'w', encoding='utf-8') as f:
                f.write(_UN_DEFAULT)
        with open(_UN_FILE, 'r', encoding='utf-8', errors='replace') as f:
            return f.read(_UN_MAX)
    except Exception as e:
        print('[update-notice] read skip:', e)
        return ''


def _un_hash(s):
    return _un_hashlib.sha256(s.encode('utf-8', 'replace')).hexdigest()


def _un_latest(text):
    # 返回最新一条 ## 分节的 (标题, 正文)
    head, body, started = '', [], False
    for ln in text.splitlines():
        if ln.startswith('## '):
            if started:
                break
            started = True
            head = ln[3:].strip()
            continue
        if started:
            body.append(ln)
    return head or '平台更新', '\n'.join(body).strip()


def _un_summary():
    try:
        head, _ = _un_latest(_un_read())
        return head
    except Exception:
        return ''


def _un_ensure(conn):
    conn.execute('''CREATE TABLE IF NOT EXISTS announcements (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        title TEXT, content TEXT, enabled INTEGER DEFAULT 0,
        updated_at TEXT, updated_by INTEGER)''')
    conn.execute('''CREATE TABLE IF NOT EXISTS announcement_reads (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER, ann_id INTEGER, read_at TEXT)''')
    cols = [r[1] for r in conn.execute('PRAGMA table_info(announcements)')]
    if 'source' not in cols:
        conn.execute("ALTER TABLE announcements ADD COLUMN source TEXT DEFAULT ''")


def _un_sync(conn):
    text = _un_read()
    if not text.strip():
        return
    h = _un_hash(text)
    sr = conn.execute('SELECT value FROM settings WHERE key=?', (_UN_KEY,)).fetchone()
    if sr and sr['value'] == h:
        return
    _un_ensure(conn)
    head, body = _un_latest(text)
    row = conn.execute(
        "SELECT id FROM announcements WHERE source='update_note' ORDER BY id DESC LIMIT 1"
    ).fetchone()
    title = '\U0001F4E2 ' + head
    content = body or head
    if row:
        aid = row['id']
        conn.execute(
            'UPDATE announcements SET title=?,content=?,enabled=1,updated_at=?,updated_by=0 WHERE id=?',
            (title, content, now_str(), aid))
    else:
        cur = conn.execute(
            "INSERT INTO announcements (title,content,enabled,updated_at,updated_by,source) "
            "VALUES (?,?,1,?,0,'update_note')",
            (title, content, now_str()))
        aid = cur.lastrowid
    conn.execute('DELETE FROM announcement_reads WHERE ann_id=?', (aid,))
    conn.execute('INSERT OR REPLACE INTO settings (key,value) VALUES (?,?)', (_UN_KEY, h))
    conn.commit()


def _un_sync_if_changed():
    global _UN_stat
    try:
        st = os.stat(_UN_FILE)
        key = (st.st_mtime_ns, st.st_size)
    except Exception:
        _un_read()                      # 文件不存在时创建默认内容
        try:
            st = os.stat(_UN_FILE)
            key = (st.st_mtime_ns, st.st_size)
        except Exception:
            return
    with _UN_lock:
        if _UN_stat == key:
            return
        conn = None
        try:
            conn = get_db()
            _un_sync(conn)
            _UN_stat = key
        except Exception as e:
            print('[update-notice] sync skip:', e)
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass


def _un_current_ann(conn, uid):
    return conn.execute(
        'SELECT a.* FROM announcements a '
        'LEFT JOIN announcement_reads r ON r.ann_id=a.id AND r.user_id=? '
        'WHERE a.enabled=1 AND r.id IS NULL ORDER BY a.id DESC LIMIT 1',
        (uid,)).fetchone()


@app.before_request
def _update_notice_gate():
    try:
        if request.path.startswith(('/static/', '/uploads/', '/qimg/')):
            return
        if not current_user.is_authenticated:
            return
        _un_sync_if_changed()
        conn = get_db()
        try:
            g.update_ann = _un_current_ann(conn, current_user.id)
        finally:
            conn.close()
    except Exception:
        g.update_ann = None


@app.context_processor
def inject_update_notice():
    return dict(ann=getattr(g, 'update_ann', None), notice_summary=_un_summary())


def _un_prepend_block(head, body):
    global _UN_stat
    text = _un_read()
    lines = text.splitlines()
    idx = next((i for i, l in enumerate(lines) if l.startswith('## ')), len(lines))
    prefix = '\n'.join(lines[:idx]).rstrip() or '# 更新公告'
    rest = '\n'.join(lines[idx:]).strip()
    block = '## ' + head.strip() + '\n' + (body or '').strip() + '\n'
    new = prefix + '\n\n' + block + '\n' + (rest + '\n' if rest else '')
    with open(_UN_FILE, 'w', encoding='utf-8') as f:
        f.write(new)
    _UN_stat = None                 # 强制下次请求重新同步
    return True


def _un_append_update_log(filename, size, files, who, version, restarted, note=''):
    try:
        ts = datetime.now().strftime('%Y-%m-%d %H:%M')
        head = '%s · %s · 应用更新包' % (version or 'v?', ts)
        body = '\n'.join([
            '- 更新包：%s' % (filename or '?'),
            '- 写入 %d 个文件（%.1f KB）' % (files or 0, (size or 0) / 1024.0),
            '- 操作人：%s' % (who or 'admin'),
            '- 自动重启：%s' % ('是' if restarted else '否'),
        ] + (['- 备注：%s' % note] if note else []))
        return _un_prepend_block(head, body)
    except Exception as e:
        print('[update-notice] append skip:', e)
        return False


def _un_append_manual(title, content, who):
    ts = datetime.now().strftime('%Y-%m-%d %H:%M')
    head = '%s · %s' % ((title or '平台更新').strip(), ts)
    body = (content or '').strip() + '\n- 发布人：%s' % (who or 'admin')
    return _un_prepend_block(head, body)


@app.route('/admin/update_notice/append', methods=['POST'])
@login_required
def admin_update_notice_append():
    if not current_user.is_admin:
        flash('仅主管理员可发布更新公告')
        return redirect(url_for('admin_update') + '#notice')
    title = (request.form.get('title') or '').strip()[:120]
    content = (request.form.get('content') or '').strip()[:8000]
    if not content:
        flash('公告内容不能为空')
        return redirect(url_for('admin_update') + '#notice')
    ok = _un_append_manual(title, content,
                           current_user.name or current_user.student_id)
    flash('已追加更新日志，所有用户下次进入网站会看到一次' if ok
          else '写入失败：请检查 update_notes.md 的文件权限')
    return redirect(url_for('admin_update') + '#notice')

# ---------- 限定主题 ----------
# key: 主题标识；how: 未获得时展示的获取途径说明
THEME_DEFS = [
    {'key': 'default', 'name': '默认主题', 'desc': '清爽的蓝灰配色，平台原始外观。',
     'how': '初始拥有', 'free': True, 'price': 0, 'fx': ''},
    {'key': 'autumn', 'name': '🍂 秋日限定', 'desc': '秋日树林背景，落叶纷飞，左下角有小松鼠；光线随早晚变化，雨天落雨、气温低于0℃飘雪。',
     'how': '彩蛋：2026-11-15 前登录收到的秋日来信', 'free': False, 'price': 0,
     'fx': '落叶 / 松鼠 / 时段光线 / 雨雪'},
    {'key': 'winter', 'name': '❄️ 冬日限定', 'desc': '雪原松林与暖灯小屋，雪花终日纷飞，左下角有堆雪人；冰蓝配色，文字与导航选中框一并换成冬日色调，光线随早晚变化，雪天雪更大。',
     'how': '彩蛋：2026-12-15 前登录收到的冬日来信', 'free': False, 'price': 0,
     'fx': '飘雪 / 雪人 / 时段光线 / 冰蓝文字与导航 / 雨雪'},
    {'key': 'xmas', 'name': '🎄 圣诞', 'desc': '深蓝夜空下雪松成排，彩灯一盏盏亮着，小雪缓缓落下，树顶的星一直不肯熄。',
     'how': '活动：写一句圣诞寄语即可领取（装扮页可切换）', 'free': False, 'price': 0,
     'fx': '飘雪 / 彩灯 / 雪松剪影 / 星空'},
    {'key': 'starry', 'name': '🌌 星夜', 'desc': '深蓝夜空与银河，星星缓缓明灭，偶尔有流星划过，远山静卧。',
     'how': '学币购买', 'free': False, 'price': 120,
     'fx': '星星明灭 / 流星 / 极光微光'},
    {'key': 'town', 'name': '🏘 城镇', 'desc': '黄昏小镇剪影，家家窗户透出暖光，云影缓缓飘过天际。',
     'how': '学币购买', 'free': False, 'price': 150,
     'fx': '窗户灯光闪烁 / 流云'},
    {'key': 'shanhe', 'name': '🏞 山河', 'desc': '水墨山河，云海在山谷间流动，江面波光粼粼，偶有飞鸟掠过。',
     'how': '学币购买', 'free': False, 'price': 180,
     'fx': '流动云海 / 波光 / 飞鸟'},
    {'key': 'snowpeak', 'name': '🏔 雪山', 'desc': '雪峰耸立，细雪终年飘落，山顶泛着清冷寒光。',
     'how': '学币购买', 'free': False, 'price': 220,
     'fx': '飘雪 / 寒光 / 极光'},
    {'key': 'forest', 'name': '🌲 森林', 'desc': '晨光穿过树冠洒下光斑，萤火虫在林间游荡，绿叶偶尔飘落。',
     'how': '学币购买', 'free': False, 'price': 160,
     'fx': '林间光斑 / 萤火虫 / 落叶'},
    {'key': 'sakura', 'name': '🌸 樱粉', 'desc': '柔粉渐变与飘落花瓣般的柔光，清透不刺眼。',
     'how': '初始拥有', 'free': True, 'price': 0, 'fx': '樱色柔光 / 渐层呼吸'},
    {'key': 'ocean', 'name': '🌊 海盐', 'desc': '蓝绿渐层与缓缓流动的水波光，适合长时间刷题。',
     'how': '初始拥有', 'free': True, 'price': 0, 'fx': '波光流转 / 渐层呼吸'},
    {'key': 'dawn', 'name': '🌅 晨曦', 'desc': '暖橙过渡到淡紫的晨光渐层，明亮又柔和。',
     'how': '初始拥有', 'free': True, 'price': 0, 'fx': '晨光晕染 / 渐层呼吸'},
    {'key': 'aurora', 'name': '🪐 极光', 'desc': '深紫青夜色与流动光带，深色护眼、文字自动反色。',
     'how': '初始拥有', 'free': True, 'price': 0, 'fx': '极光流带 / 深色模式'},
    {'key': 'paper', 'name': '📜 宣纸', 'desc': '米白暖灰纸纹，低对比度，长时间看题更护眼。',
     'how': '初始拥有', 'free': True, 'price': 0, 'fx': '静谧纸纹'},
    {'key': 'mint', 'name': '🍃 薄荷', 'desc': '青绿渐层与叶影轻摆，清爽安静。',
     'how': '初始拥有', 'free': True, 'price': 0, 'fx': '叶影轻摆 / 渐层呼吸'},
]
THEME_DEFS_BY_KEY = {t['key']: t for t in THEME_DEFS}
THEME_KEYS = set(t['key'] for t in THEME_DEFS)


# ---------- 自定义导航栏（装扮里按账号隐藏功能模块图标） ----------
# 每项：key / 名称 / 图标 / 分组 / 导航栏 href 前缀（用于生成隐藏样式）
# 只隐藏导航栏里的图标，不影响直接输入网址访问，也不改变任何权限。
# NAV_V2：主导航已精简，这里只保留主导航上可隐藏的 9 项 +「更多功能」入口；
# 原先的 HTML/专栏/排行/出题/导入/管理类入口已收进 /more，装扮页不再列出。
NAV_ITEMS = [
    {'key': 'home',         'name': '主页',       'icon': '🏠',  'group': '导航', 'prefixes': ['/index'],                          'slash': True},
    {'key': 'questions',    'name': '题库',       'icon': '📖',  'group': '导航', 'prefixes': ['/questions', '/question'],        'slash': True},
    {'key': 'sets',         'name': '题单',       'icon': '📋',  'group': '导航', 'prefixes': ['/sets', '/set'],                 'slash': True},
    {'key': 'contests',     'name': '比赛',       'icon': '🏆',  'group': '导航', 'prefixes': ['/contests', '/contest'],         'slash': True},
    {'key': 'papers',       'name': '试卷',       'icon': '📝',  'group': '导航', 'prefixes': ['/papers', '/paper'],             'slash': True},
    {'key': 'res',          'name': '校本资源',   'icon': '📚',  'group': '导航', 'prefixes': ['/res'],                          'slash': True},
    {'key': 'wrong',        'name': '错题本',     'icon': '❌',  'group': '导航', 'prefixes': ['/wrong_book', '/wrong'],         'slash': True},
    {'key': 'teams',        'name': '团队',       'icon': '👥',  'group': '导航', 'prefixes': ['/teams', '/team'],               'slash': True},
    {'key': 'forum',        'name': '讨论区',     'icon': '💬',  'group': '导航', 'prefixes': ['/forum', '/post'],               'slash': True},
    {'key': 'inbox',        'name': '消息',       'icon': '✉️',  'group': '导航', 'prefixes': ['/inbox', '/messages'],           'slash': True},
    {'key': 'xmas',         'name': '圣诞活动',   'icon': '🎄',  'group': '导航', 'prefixes': ['/xmas', '/event/'],              'slash': True},
]
NAV_BY_KEY = {x['key']: x for x in NAV_ITEMS}
NAV_HIDE_KEYS = set(NAV_BY_KEY)
NAV_GROUPS = ['导航']
# 装扮 / 更多功能 / 我的主页 / 退出 / 站点标志 / 归属切换器 / 个人资料 / 系统设置始终保留，
# 避免把自己锁在设置外面（更多功能是其余入口的唯一导航，不能让它被隐藏）。
NAV_KEEP = {'theme', 'more', 'me', 'logout', 'logo', 'ctx', 'profile', 'settings'}

# NAV_V2：更多功能页的入口定义。分「普通功能」「管理功能」两组。
# 管理功能仅按权限显示：need='review' 需 can_review（管理员/副管理员），
# need='admin' 仅 is_admin 可见；普通功能对所有登录用户可见。
MORE_ITEMS = [
    {'name': '🎄 圣诞活动', 'icon': '🎄', 'href': '/xmas',              'desc': '写一句圣诞寄语，领取圣诞主题 + 66 学币', 'group': '普通功能', 'need': ''},
    {'name': 'HTML 作品',   'icon': '🧩', 'href': '/htmls',              'desc': '发布并在线预览 HTML 作品',        'group': '普通功能', 'need': ''},
    {'name': '专栏',        'icon': '📰', 'href': '/columns',            'desc': '阅读与创作专题专栏',              'group': '普通功能', 'need': ''},
    {'name': '估值排行',    'icon': '📈', 'href': '/rank',               'desc': '查看积分/估值排行榜',             'group': '普通功能', 'need': ''},
    {'name': '出题',        'icon': '✍️', 'href': '/upload_question',    'desc': '上传新题（副管理员免审核）',       'group': '普通功能', 'need': ''},
    {'name': '我的提交',    'icon': '💻', 'href': '/my_submissions',     'desc': '编程题提交记录与各测试点结果（临时成员不可用）', 'group': '普通功能', 'need': ''},
    {'name': '批量导入',    'icon': '📥', 'href': '/batch_import',       'desc': '按统一格式批量导入题目',          'group': '普通功能', 'need': ''},
    {'name': '服务协议',    'icon': '📄', 'href': '/terms',              'desc': '查看站点服务协议',                'group': '普通功能', 'need': ''},
    {'name': '问题反馈',    'icon': '💬', 'href': '/feedback',           'desc': '提交问题并附带截图',              'group': '普通功能', 'need': ''},
    {'name': '消息栏',      'icon': '✉️', 'href': '/inbox',              'desc': '私信/系统通知/公共区群聊/团队群聊（类微信消息栏）', 'group': '普通功能', 'need': ''},
    {'name': '上传队列',    'icon': '📦', 'href': '/upload_queue',       'desc': '多文件排队上传（限速防占带宽）',   'group': '普通功能', 'need': ''},
    {'name': '审核',        'icon': '✅', 'href': '/admin',              'desc': '审核待处理内容',                  'group': '管理功能', 'need': 'review'},
    {'name': '题目管理',    'icon': '🗂', 'href': '/admin/qdel_page',    'desc': '批量管理/删除题目',               'group': '管理功能', 'need': 'review'},
    {'name': '公告',        'icon': '📢', 'href': '/admin/announcement', 'desc': '发布站点公告',                    'group': '管理功能', 'need': 'admin'},
    {'name': '用户管理',    'icon': '👤', 'href': '/admin_users',        'desc': '管理账号与权限',                  'group': '管理功能', 'need': 'admin'},
    {'name': '登录记录',    'icon': '📜', 'href': '/admin/logs',         'desc': '查看登录日志',                    'group': '管理功能', 'need': 'admin'},
    {'name': '安全中心',    'icon': '🛡', 'href': '/admin/security',     'desc': '安全配置与风控',                  'group': '管理功能', 'need': 'admin'},
    {'name': '远程更新',    'icon': '⬆️', 'href': '/admin/update',       'desc': '上传更新包并重启服务端',          'group': '管理功能', 'need': 'admin'},
    {'name': '举报',        'icon': '🚩', 'href': '/admin/reports',      'desc': '处理资料/帖子举报',              'group': '管理功能', 'need': 'admin'},
    {'name': '消息举报',    'icon': '✉️', 'href': '/admin/message_reports', 'desc': '处理私信与团队群聊举报',       'group': '管理功能', 'need': 'admin'},
    {'name': '反馈管理',    'icon': '📮', 'href': '/feedback/list',      'desc': '查看并处理用户问题反馈',          'group': '管理功能', 'need': 'admin'},
    {'name': '功能与限速',  'icon': '⚙️', 'href': '/admin/user_policy',  'desc': '按人禁用功能、配置上传限速',       'group': '管理功能', 'need': 'admin'},
    {'name': '系统通知',    'icon': '📢', 'href': '/admin/sys_notify',   'desc': '向指定用户发布系统通知',            'group': '管理功能', 'need': 'admin'},
    {'name': '活动页',      'icon': '🎪', 'href': '/admin/event',        'desc': '上传活动页 HTML、开关活动、管理寄语', 'group': '管理功能', 'need': 'admin'},
]
MORE_GROUPS = ['普通功能', '管理功能']


def more_items_for(user):
    """按当前用户权限过滤更多功能页入口。"""
    out = []
    for it in MORE_ITEMS:
        need = it['need']
        if need == 'admin' and not getattr(user, 'is_admin', False):
            continue
        if need == 'review' and not getattr(user, 'can_review', False):
            continue
        # CODE_V1：编程题提交对临时成员隐藏
        if it.get('href') == '/my_submissions' and getattr(user, 'is_guest', False):
            continue
        # EVENT_V1：活动没开放时，「更多功能」里也不摆入口（免得点进去只有一句"还没开放"）
        if it.get('href') == '/xmas' and not event_enabled('xmas'):
            continue
        out.append(it)
    return out


def nav_hidden_of(uid):
    """读取某账号隐藏的导航模块 key 列表（白名单过滤，坏数据自动忽略）。"""
    try:
        conn = get_db()
        r = conn.execute("SELECT nav_hidden FROM users WHERE id=?", (uid,)).fetchone()
        conn.close()
        raw = (r['nav_hidden'] or '') if r else ''
    except Exception:
        return []
    try:
        if raw.strip().startswith('['):
            v = json.loads(raw)
        else:
            v = [x.strip() for x in raw.split(',') if x.strip()]
        if not isinstance(v, list):
            return []
        return [str(k) for k in v if str(k) in NAV_HIDE_KEYS]
    except Exception:
        return []


def _nav_selectors(prefix, slash):
    """只作用于 .navbar 内的链接，避免误伤正文里的同名链接。"""
    out = ['.navbar a[href="%s"]:not(.logo)' % prefix,
           '.navbar a[href^="%s?"]:not(.logo)' % prefix]
    if slash:
        out.append('.navbar a[href^="%s/"]:not(.logo)' % prefix)
    return out


def nav_hidden_css(keys):
    """服务端生成隐藏样式：所有页面（含手写 navbar 的老模板）统一生效，零闪烁。"""
    buf = []
    for k in keys:
        it = NAV_BY_KEY.get(k)
        if not it:
            continue
        sels = []
        for p in it['prefixes']:
            sels.extend(_nav_selectors(p, it['slash']))
        buf.append(','.join(sels) + '{display:none!important}')
    return ''.join(buf)


def set_nav_hidden(uid, keys):
    """写回某账号的隐藏列表（仅白名单 key，去重）。"""
    keys = [str(k) for k in keys if str(k) in NAV_HIDE_KEYS]
    seen, out = set(), []
    for k in keys:
        if k not in seen:
            seen.add(k); out.append(k)
    conn = get_db()
    conn.execute("UPDATE users SET nav_hidden=? WHERE id=?",
                 (json.dumps(out, ensure_ascii=False), uid))
    conn.commit(); conn.close()
    return out

# 冬日来信彩蛋有效期（含当天）
THEME_EGG_DEADLINE = '2026-12-15'


def theme_egg_active():
    """当前是否仍在冬日来信彩蛋期内（含截止日当天）"""
    try:
        return time.strftime('%Y-%m-%d') <= THEME_EGG_DEADLINE
    except Exception:
        return False


def is_main_admin_uid(uid):
    """按 uid 判断是否主管理员（不依赖请求上下文，供非路由函数使用）"""
    if not uid:
        return False
    conn = None
    try:
        conn = get_db()
        row = conn.execute("SELECT student_id FROM users WHERE id=?", (uid,)).fetchone()
        return bool(row and row['student_id'] == 'admin')
    except Exception:
        return False
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def owned_themes(uid):
    """用户已获得的主题 key 列表（默认主题永远拥有）
    主管理员（student_id='admin'）自动拥有全部主题，无需购买或触发彩蛋。
    """
    out = ['default']
    # 免费主题人人可用：与装扮页 got 判定一致，避免「显示已获得却无法启用」
    for _t in THEME_DEFS:
        if _t.get('free') and _t['key'] not in out:
            out.append(_t['key'])
    conn = None
    try:
        conn = get_db()
        row = conn.execute("SELECT student_id FROM users WHERE id=?", (uid,)).fetchone()
        if row and row['student_id'] == 'admin':
            return [t['key'] for t in THEME_DEFS]
        for r in conn.execute("SELECT theme_key FROM user_themes WHERE user_id=?", (uid,)).fetchall():
            if r['theme_key'] in THEME_KEYS and r['theme_key'] not in out:
                out.append(r['theme_key'])
    except Exception:
        pass
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
    return out


def grant_theme(uid, key):
    """授予主题，返回 True 表示这次是新获得"""
    if key not in THEME_KEYS or not uid:
        return False
    conn = get_db()
    try:
        row = conn.execute("SELECT 1 FROM user_themes WHERE user_id=? AND theme_key=?",
                           (uid, key)).fetchone()
        if row:
            return False          # 已有，不重复送
        conn.execute("INSERT INTO user_themes(user_id, theme_key, got_time) VALUES(?,?,?)",
                     (uid, key, time.strftime('%Y-%m-%d %H:%M:%S')))
        conn.commit()
        return True
    except Exception:
        return False
    finally:
        conn.close()


# ---------- 活动页（EVENT_V1） ----------
# 活动页 = 只有主管理员能上传的 HTML（铺满导航栏以下整屏）+ 平台侧互动层。
# 本次上线：🎄 圣诞寄语活动 —— 每人写 1 句寄语，写完即送圣诞主题 + 66 学币；
# 到圣诞夜（默认 2026-12-24 18:00）全站寄语公开互看。
EVENT_SLUGS = {'xmas': '🎄 圣诞寄语活动'}
EVENT_XMAS_REWARD_COINS = 66
EVENT_XMAS_REWARD_THEME = 'xmas'
EVENT_XMAS_REVEAL_DEFAULT = '2026-12-24 18:00'
EVENT_MSG_MAXLEN = 80


def event_get(slug):
    """取活动页记录（不存在返回 None）"""
    try:
        conn = get_db()
        row = conn.execute("SELECT * FROM event_pages WHERE slug=?", (slug,)).fetchone()
        conn.close()
        return row
    except Exception:
        return None


def event_enabled(slug):
    """活动是否开放。导航栏每页都会问一次，按请求缓存，避免重复查库。"""
    ck = '_ev_en_' + str(slug)
    try:
        if ck in g:
            return g.get(ck)
    except Exception:
        ck = ''
    ok = False
    try:
        r = event_get(slug)
        ok = bool(r and int(r['enabled'] or 0))
    except Exception:
        ok = False
    try:
        if ck:
            setattr(g, ck, ok)
    except Exception:
        pass
    return ok


def event_reveal_at(slug):
    """寄语全站公开的时间点（settings 可改，默认圣诞夜 18:00）"""
    d = EVENT_XMAS_REVEAL_DEFAULT
    try:
        conn = get_db()
        r = conn.execute("SELECT value FROM settings WHERE key=?",
                         ('event_%s_reveal' % slug,)).fetchone()
        conn.close()
        if r and (r['value'] or '').strip():
            d = (r['value'] or '').strip()
    except Exception:
        pass
    return d


def event_revealed(slug):
    """是否已到公开时间（now_str 与默认值同为 '%Y-%m-%d %H:%M'，可直接比较）"""
    try:
        return now_str() >= event_reveal_at(slug)
    except Exception:
        return False


def event_my_message(slug, uid):
    try:
        conn = get_db()
        r = conn.execute("SELECT * FROM event_messages WHERE slug=? AND user_id=? "
                         "ORDER BY id DESC LIMIT 1", (slug, uid)).fetchone()
        conn.close()
        return r
    except Exception:
        return None


def event_message_count(slug):
    try:
        conn = get_db()
        r = conn.execute("SELECT COUNT(*) c FROM event_messages WHERE slug=?", (slug,)).fetchone()
        conn.close()
        return int((r['c'] if r else 0) or 0)
    except Exception:
        return 0


def event_wall(slug, limit=400):
    """寄语墙（按时间正序，最多 limit 条）"""
    try:
        conn = get_db()
        rows = conn.execute("SELECT user_id,user_name,content,created_at FROM event_messages "
                            "WHERE slug=? ORDER BY id ASC LIMIT ?",
                            (slug, int(limit))).fetchall()
        conn.close()
        return [dict(r) for r in rows]
    except Exception:
        return []


def event_claimed(slug, uid):
    try:
        conn = get_db()
        r = conn.execute("SELECT id FROM event_claims WHERE slug=? AND user_id=?",
                         (slug, uid)).fetchone()
        conn.close()
        return bool(r)
    except Exception:
        return False


def event_claim_reward(slug, uid):
    """写寄语后的奖励：圣诞主题 + 66 学币。

    双重防重复：event_claims(slug,user_id) 唯一约束管「本次领取」，
    add_coins 的 ref 去重管「学币只发一次」。重复调用安全，返回现状。
    """
    first = False
    try:
        conn = get_db()
        try:
            conn.execute("INSERT INTO event_claims(slug,user_id,theme_key,coins,created_at) "
                         "VALUES (?,?,?,?,?)",
                         (slug, uid, EVENT_XMAS_REWARD_THEME,
                          EVENT_XMAS_REWARD_COINS, now_str_sec()))
            conn.commit()
            first = True
        except Exception:
            try:
                conn.rollback()
            except Exception:
                pass
        conn.close()
    except Exception:
        first = False
    theme_new = False
    if first:
        try:
            theme_new = grant_theme(uid, EVENT_XMAS_REWARD_THEME)
        except Exception:
            theme_new = False
        try:
            add_coins(uid, EVENT_XMAS_REWARD_COINS, '🎄 圣诞寄语活动奖励',
                      'event_%s_reward' % slug)
        except Exception:
            pass
        # 原本用默认主题的同学，领到就当场上身（已经挑了别的主题就不打扰）
        try:
            conn = get_db()
            r = conn.execute("SELECT theme FROM users WHERE id=?", (uid,)).fetchone()
            cur_theme = ((r['theme'] if r else '') or 'default')
            if cur_theme in ('', 'default'):
                conn.execute("UPDATE users SET theme=? WHERE id=?",
                             (EVENT_XMAS_REWARD_THEME, uid))
                conn.commit()
            conn.close()
        except Exception:
            pass
    return {'first': first, 'theme_new': theme_new, 'coins': coins_of(uid)}


# ---------- 学币规则 ----------
COIN_CONTEST = {1: 60, 2: 40, 3: 25}   # 冠军 / 亚军 / 季军
COIN_CONTEST_TOP = 12                   # 前 30% 名次（至少前 3）
COIN_CONTEST_JOIN = 5                   # 完赛参与奖
COIN_OFFICIAL_Q = 2                     # 官方题单里的题答对一题（每题每天一次）
COIN_PAPER_TIERS = [(90, 25), (80, 18), (70, 12), (60, 8), (0, 3)]  # 按得分率(%)给学币


def coin_paper_amount(ratio):
    """试卷得分率(%) → 学币"""
    for line, amt in COIN_PAPER_TIERS:
        if ratio >= line:
            return amt
    return COIN_PAPER_TIERS[-1][1]


def _award_paper_coins(pid, got, full, sess=None):
    """试卷按得分发学币（同一卷同一轮只发一次）"""
    try:
        uid = current_user.id
    except Exception:
        return 0
    try:
        full = float(full or 0)
        ratio = (float(got) / full * 100) if full > 0 else 0
    except Exception:
        ratio = 0
    ratio = max(0.0, min(100.0, ratio))
    amt = coin_paper_amount(ratio)
    attempt = 1
    try:
        if sess is not None and 'attempt' in sess.keys():
            attempt = int(sess['attempt'] or 1)
    except Exception:
        attempt = 1
    return add_coins(uid, amt, '完成试卷 #%d（得分率 %.0f%%）' % (pid, ratio),
                     'paper:%d:%d' % (pid, attempt))


def is_official_question(conn, qid):
    """该题目是否被收录进任一官方题单"""
    if not qid:
        return False
    try:
        r = conn.execute("""SELECT 1 FROM problem_set_items i
            JOIN problem_sets s ON s.id=i.set_id
            WHERE s.is_official=1 AND i.question_id=? LIMIT 1""", (qid,)).fetchone()
        return bool(r)
    except Exception:
        return False


def _today():
    return time.strftime('%Y-%m-%d')


def compute_contest_awards(conn, cid):
    """定时赛结束后按名次计算学币（只算不发）；返回 [(uid, amount, reason, ref)]"""
    c = conn.execute("SELECT * FROM contests WHERE id=?", (cid,)).fetchone()
    if not c:
        return []
    try:
        if contest_state(c) != 'ended':
            return []        # 未结束不结算
    except Exception:
        return []
    rows = conn.execute("""SELECT p.user_id AS uid,
        COALESCE(SUM(COALESCE(a.judge_score, a.auto_score, 0)), 0) AS total,
        MAX(p.cheated) AS cheated
        FROM contest_participants p
        LEFT JOIN contest_answers a ON a.contest_id=p.contest_id AND a.user_id=p.user_id
        WHERE p.contest_id=? GROUP BY p.user_id""", (cid,)).fetchall()
    lst = [dict(r) for r in rows if not dict(r).get('cheated')]
    if not lst:
        return []
    lst.sort(key=lambda x: (-(x['total'] or 0), x['uid']))
    n = len(lst)
    top_n = max(3, int(n * 0.3))
    out = []
    for i, d in enumerate(lst):
        rank = i + 1
        if rank in COIN_CONTEST:
            amt = COIN_CONTEST[rank]
        elif rank <= top_n:
            amt = COIN_CONTEST_TOP
        else:
            amt = COIN_CONTEST_JOIN
        name = '比赛'
        try:
            if 'title' in c.keys() and c['title']:
                name = c['title']
            elif 'name' in c.keys() and c['name']:
                name = c['name']
        except Exception:
            pass
        out.append((d['uid'], amt, '比赛「%s」第 %d 名' % (name, rank),
                    'ct:%d:%d' % (cid, d['uid'])))
    return out


def settle_contest_coins(cid):
    """发放比赛学币（幂等：每人每场只发一次）。

    注意先关掉读连接再写：sqlite 两个连接同时一读一写容易撞锁。
    """
    try:
        conn = get_db()
        auto_submit_ended(conn, cid)      # 截止时先自动交卷，再结算
        awards = compute_contest_awards(conn, cid)
        conn.close()
    except Exception:
        return 0
    got = 0
    for uid, amt, reason, ref in awards:
        try:
            if add_coins(uid, amt, reason, ref):
                got += 1
        except Exception:
            pass
    return got


def theme_motion_of(uid):
    """是否开启动态特效（对所有主题生效）；默认开"""
    if not uid:
        return True
    try:
        conn = get_db()
        r = conn.execute("SELECT theme_motion FROM users WHERE id=?", (uid,)).fetchone()
        conn.close()
        if r and r['theme_motion'] is not None:
            return int(r['theme_motion']) == 1
    except Exception:
        pass
    return True


def weather_override_of(uid):
    """手动天气覆盖：''=跟随实际天气, rain/snow/clear"""
    if not uid:
        return ''
    try:
        conn = get_db()
        r = conn.execute("SELECT weather_override FROM users WHERE id=?", (uid,)).fetchone()
        conn.close()
        v = (r['weather_override'] or '').strip() if r else ''
        return v if v in ('rain', 'snow', 'clear') else ''
    except Exception:
        return ''


def coins_of(uid):
    """当前学币余额"""
    if not uid:
        return 0
    try:
        conn = get_db()
        r = conn.execute("SELECT coins FROM users WHERE id=?", (uid,)).fetchone()
        conn.close()
        return int((r['coins'] if r else 0) or 0)
    except Exception:
        return 0


def add_coins(uid, amount, reason, ref=''):
    """发放/扣减学币，写流水。

    ref 用于防刷：同一 ref 对同一用户只记一次。传空表示不去重（可重复获得）。
    返回实际变动的学币数（被去重时为 0），余额不足时返回 None。
    """
    try:
        amount = int(amount)
    except Exception:
        return 0
    if not uid or amount == 0:
        return 0
    conn = get_db()
    try:
        # BEGIN IMMEDIATE + coin_logs 唯一索引：并发下 ref 去重与余额更新都原子化
        if not conn.in_transaction:
            conn.execute('BEGIN IMMEDIATE')
        if ref:
            dup = conn.execute("SELECT 1 FROM coin_logs WHERE user_id=? AND ref=?",
                               (uid, ref)).fetchone()
            if dup:
                conn.rollback()
                return 0
        cur = conn.execute("SELECT coins FROM users WHERE id=?", (uid,)).fetchone()
        bal = int((cur['coins'] if cur else 0) or 0)
        if bal + amount < 0:
            conn.rollback()
            return None               # 余额不足
        # 单条原子 UPDATE，避免读-改-写竞态丢失更新
        conn.execute("UPDATE users SET coins=coins+? WHERE id=? AND coins+?>=0",
                     (amount, uid, amount))
        conn.execute("""INSERT INTO coin_logs(user_id, amount, reason, ref, created_at)
            VALUES (?,?,?,?,?)""", (uid, amount, reason, ref, now_str()))
        conn.commit()
        return amount
    except Exception:
        try:
            conn.rollback()
        except Exception:
            pass
        return 0
    finally:
        conn.close()


def active_theme_of(uid):
    if not uid:
        return 'default'
    t = 'default'
    try:
        conn = get_db()
        r = conn.execute("SELECT theme FROM users WHERE id=?", (uid,)).fetchone()
        conn.close()
        if r and r['theme']:
            t = r['theme']
    except Exception:
        pass
    if t not in THEME_KEYS or t not in owned_themes(uid):
        return 'default'
    return t


# ---------- 洛谷难度体系（7 级 + 配色） ----------
DIFFICULTIES = ['入门', '普及−', '普及/提高−', '普及+/提高', '提高+/省选−', '省选/NOI−', 'NOI/NOI+/CTSC']
DIFF_COLOR = {
    '入门': '#FE4C61',
    '普及−': '#F39C11',
    '普及/提高−': '#FFC116',
    '普及+/提高': '#52C41A',
    '提高+/省选−': '#3498DB',
    '省选/NOI−': '#9D3DCF',
    'NOI/NOI+/CTSC': '#0E1D69',
}
# 旧三档难度 → 洛谷体系
OLD_DIFF_MAP = {'简单': '入门', '中等': '普及−', '困难': '普及+/提高'}

# ---------- 题型（主观题仅比赛/练习可用） ----------
# CODE_V1：编程题仅题库可创建/作答，wandbox 后台判题
QTYPE = {'choice': '选择题', 'fill': '填空题', 'special': '解答题', 'subjective': '主观题', 'code': '编程题(C++)'}
PROBLEM_TYPES = ['choice', 'fill', 'special', 'subjective']   # 不含 code：编程题仅题库可创建
# 可进入题库（自动判分）的题型
BANK_QTYPES = ['choice', 'fill', 'special', 'code']

# CODE_V1 判题配置
CODE_LANG = 'C++11'
CODE_KEEP_DAYS = 7          # 提交记录保留 7 天
CODE_MAX_CONCURRENT = 2     # 每用户最多 2 个判中提交
CODE_MAX_TESTS = 20         # 单题最多测试点
CODE_MAX_CODE = 100000      # 提交代码上限（字符）
CODE_MAX_IN = 8192          # 单测试点输入上限
CODE_MAX_OUT = 65536        # 单测试点输出上限
CODE_WANDBOX_URL = 'https://wandbox.org/api/compile.json'
CODE_COMPILER = 'gcc-head'
CODE_OPTS = '-std=c++11\n-O2\n'   # 注意：compiler-option-raw 每选项必须独占一行
CODE_JUDGE_TIMEOUT = 45     # 单个测试点网络超时（秒），含编译时间（原90秒过长）
CODE_JUDGE_STUCK_SEC = 300  # 看门狗：判中超过5分钟视为卡死，自动超时释放名额
# CODE_INFRA_RETRY_V1：公共判题服务瞬时故障（OCI 容器起不来等）自动重试，不误判为 CE
CODE_INFRA_RETRY = 5        # 单个测试点基础设施错误最多尝试次数（含首次，2026-12-05 提升到 5）
CODE_INFRA_RETRY_DELAY = 1  # 重试间隔基数（秒），第 n 次重试等待 n*基数（5 次累计等待约 10 秒）
CODE_INFRA_KEYS = ('oci runtime error', 'crun', 'resource temporarily unavailable',
                   'container runtime', 'failed to create container', 'cannot start container',
                   '判题服务不可用', 'service unavailable', 'too many requests',
                   'internal server error', 'bad gateway', 'gateway timeout',
                   'connection reset', 'connection timed out', 'temporarily unavailable')


def diff_color(d):
    return DIFF_COLOR.get(d, '#BBBBBB')


app.jinja_env.globals['diff_color'] = diff_color
app.jinja_env.globals['DIFFICULTIES'] = DIFFICULTIES


# ---------- 数据库 ----------

# ==========================================================
#      数据库保护：启动自动备份 + 空文件自动恢复
# ==========================================================
BACKUP_DIR = os.path.join(BASE_DIR, 'backups')
MAX_BACKUPS = 10


def _ensure_backup_dir():
    try:
        os.makedirs(BACKUP_DIR, exist_ok=True)
    except Exception:
        pass


def _list_backups():
    """返回按时间倒序的备份文件列表（新的在前）"""
    try:
        if not os.path.isdir(BACKUP_DIR):
            return []
        fs = [os.path.join(BACKUP_DIR, n) for n in os.listdir(BACKUP_DIR)
              if n.startswith('database_') and n.endswith('.db')]
        fs.sort(key=lambda x: os.path.getmtime(x), reverse=True)
        return fs
    except Exception:
        return []


def _backup_targets():
    """备份存放位置：项目内 + 项目外（上一级目录）
    项目外的那份保证即使整个 class-web 文件夹被覆盖/删除也还有救"""
    dirs = [BACKUP_DIR]
    try:
        parent = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(DB)), '..'))
        outside = os.path.join(parent, 'class_web_backups')
        if os.path.abspath(outside) != os.path.abspath(BACKUP_DIR):
            dirs.append(outside)
    except Exception:
        pass
    return dirs


def auto_backup_db():
    """启动前：若当前库有内容则备份一份；保留最近 MAX_BACKUPS 份"""
    try:
        if not os.path.exists(DB) or os.path.getsize(DB) <= 0:
            return
        stamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        for d in _backup_targets():
            try:
                os.makedirs(d, exist_ok=True)
                dst = os.path.join(d, 'database_%s.db' % stamp)
                # WAL 模式下不能 shutil.copy2：未 checkpoint 的事务还在 -wal 里，
                # 直接复制 .db 会丢数据。用 SQLite 在线备份 API 生成一致快照。
                _src = sqlite3.connect(DB, timeout=15)
                try:
                    _dstb = sqlite3.connect(dst)
                    try:
                        _src.backup(_dstb)
                    finally:
                        _dstb.close()
                finally:
                    _src.close()
                # 只保留最近的若干份
                fs = [os.path.join(d, n) for n in os.listdir(d)
                      if n.startswith('database_') and n.endswith('.db')]
                fs.sort(key=lambda x: os.path.getmtime(x), reverse=True)
                for old in fs[MAX_BACKUPS:]:
                    try:
                        os.remove(old)
                    except Exception:
                        pass
                print('[数据保护] 已备份 -> %s' % dst)
            except Exception as e:
                print('[数据保护] 备份到 %s 失败：%s' % (d, e))
    except Exception as e:
        print('[数据保护] 备份失败（不影响启动）：%s' % e)


def recover_if_empty():
    """若 database.db 不存在或为 0 字节，尝试从备份恢复"""
    need = (not os.path.exists(DB)) or os.path.getsize(DB) <= 0
    if not need:
        return
    # 收集所有备份位置（项目内 + 项目外）中所有非空备份
    fs = []
    for d in _backup_targets():
        try:
            if not os.path.isdir(d):
                continue
            for n in os.listdir(d):
                if n.startswith('database_') and n.endswith('.db'):
                    fp = os.path.join(d, n)
                    try:
                        if os.path.getsize(fp) > 0:
                            fs.append(fp)
                    except Exception:
                        pass
        except Exception:
            pass
    # 只认项目内的备份，避免隔壁目录里另一个实例的库被误当成主库
    _root = os.path.realpath(BASE_DIR) + os.sep
    fs = [p for p in fs if os.path.realpath(p).startswith(_root)]
    fs.sort(key=lambda x: os.path.getmtime(x), reverse=True)
    if not fs:
        return
    # 只接受通过完整性检查且包含核心表的备份
    _pick = None
    for _cand in fs[:5]:
        try:
            _ck = sqlite3.connect('file:%s?mode=ro' % _cand.replace('\\', '/'), uri=True)
            _ok = _ck.execute('PRAGMA integrity_check').fetchone()[0] == 'ok'
            _tabs = {r[0] for r in _ck.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            _ck.close()
            if _ok and 'users' in _tabs and 'questions' in _tabs:
                _pick = _cand
                break
        except Exception:
            continue
    if not _pick:
        print('[数据保护] 没有通过校验的备份，跳过自动恢复')
        return
    try:
        # 覆盖主库前清掉残留的 WAL 旁文件，避免旧日志与新库不匹配
        for _ext in ('-wal', '-shm'):
            try:
                os.remove(DB + _ext)
            except Exception:
                pass
        shutil.copy2(_pick, DB)
        print('=' * 60)
        print('[数据保护] database.db 为空，已自动从备份恢复：')
        print('           %s（%d 字节）' % (_pick, os.path.getsize(_pick)))
        print('=' * 60)
    except Exception as e:
        print('[数据保护] 恢复失败：%s' % e)



# ==================== SELF_JUDGE_V1 主观题自判引擎 ====================
def _sj_init_tables(conn):
    try:
        conn.execute("""CREATE TABLE IF NOT EXISTS self_judges (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            kind TEXT, parent_id INTEGER, user_id INTEGER, problem_id INTEGER,
            attempt INTEGER DEFAULT 1, answer TEXT, explanation TEXT, grading TEXT,
            full_score REAL DEFAULT 0, self_score REAL, self_reason TEXT,
            created_at TEXT, judged_at TEXT, title TEXT, content TEXT)""")
        conn.execute("CREATE INDEX IF NOT EXISTS ix_selfjudge_pending "
                     "ON self_judges(kind,parent_id,user_id,self_score)")
    except Exception:
        pass
    # RES_SUBJ_PART_V1：主观小问自判需要区分「第几问」；旧库平滑迁移
    try:
        if not col_exists(conn, 'self_judges', 'part_idx'):
            conn.execute("ALTER TABLE self_judges ADD COLUMN part_idx INTEGER DEFAULT 0")
    except Exception:
        pass
    # SELFJUDGE_SHOW_FIX_V1：题干/标题独立列，旧库平滑迁移
    for _c in ('title', 'content'):
        try:
            if not col_exists(conn, 'self_judges', _c):
                conn.execute("ALTER TABLE self_judges ADD COLUMN %s TEXT" % _c)
        except Exception:
            pass
    for _t in ('paper_sessions', 'res_attempts'):
        try:
            if not col_exists(conn, _t, 'judge_done'):
                conn.execute("ALTER TABLE %s ADD COLUMN judge_done INTEGER DEFAULT 1" % _t)
        except Exception:
            pass


def _sj_pending(conn, kind, parent_id, uid, attempt=None):
    sql = ("SELECT count(*) FROM self_judges WHERE kind=? AND parent_id=? "
           "AND user_id=? AND self_score IS NULL")
    args = [kind, parent_id, uid]
    if attempt is not None:
        sql += " AND attempt=?"
        args.append(attempt)
    try:
        return int(conn.execute(sql, args).fetchone()[0] or 0)
    except Exception:
        return 0


def _sj_finalize_paper(conn, pid, uid, attempt, sess, p):
    """主观题全部判完 -> 汇总出分、写回 paper_answers、发学币"""
    rows = conn.execute("SELECT * FROM self_judges WHERE kind='paper' AND parent_id=? "
                        "AND user_id=? AND attempt=? AND self_score IS NOT NULL",
                        (pid, uid, attempt)).fetchall()
    sub_total = 0.0
    sub_correct = 0
    for r in rows:
        v = float(r['self_score'] or 0)
        sub_total += v
        full = float(r['full_score'] or 0)
        ok = 1 if v >= full - 0.001 else 0
        if ok:
            sub_correct += 1
        conn.execute("""UPDATE paper_answers SET self_score=?, correct=?, self_reason=?
            WHERE paper_id=? AND problem_id=? AND user_id=? AND attempt=?""",
                     (v, ok, r['self_reason'] or '', pid, r['problem_id'], uid, attempt))
        try:
            q = {'id': r['problem_id'], 'qtype': 'subjective', 'title': '',
                 'question': r['content'] or '', 'answer': '', 'alt_answers': '',
                 'judge_mode': 1, 'rubric': ''}
            if not ok:
                add_wrong(conn, uid, q, r['answer'] or '', 'paper', ref_qid=r['problem_id'])
        except Exception:
            pass
    base = float(sess['total_score'] or 0) if sess else 0.0
    total = round(base + sub_total, 1)
    obj_correct = int(sess['correct_count'] or 0) if sess else 0
    conn.execute("""UPDATE paper_sessions SET total_score=?, correct_count=?, judge_done=1
        WHERE id=?""", (total, obj_correct + sub_correct, sess['id']))
    conn.commit()
    try:
        _award_paper_coins(pid, total, p['total_score'] or 0, sess)
    except Exception:
        pass
    return total


# ==================== 主观题自判引擎结束 ====================


def get_db():
    # WAL（由 apply_hardening.py 一次性开启）+ busy_timeout：
    # 48 线程 waitress 下读写不再全库互斥，遇锁等待而不是立刻抛异常
    conn = sqlite3.connect(DB, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute('PRAGMA busy_timeout=15000')
    return conn


def col_exists(conn, table, col):
    cols = [r[1] for r in conn.execute("PRAGMA table_info(%s)" % table).fetchall()]
    return col in cols


# NL_IMPORT_V1：\n 开头的常见 LaTeX 命令白名单——这些是命令，不是换行，必须保留
_NL_LATEX_CMDS = ('nabla', 'neq', 'ne', 'newline', 'notin', 'not', 'ni',
                  'neg', 'negmedspace', 'negthickspace', 'negthinspace', 'nu',
                  'natural', 'nrightarrow', 'nleftarrow', 'ngeq', 'nleq',
                  'nsubseteq', 'nsupseteq', 'ncong', 'nparallel', 'nmid',
                  'nvdash', 'nvDash', 'ntriangleleft', 'ntriangleright',
                  'nLeftarrow', 'nRightarrow', 'nleftrightarrow', 'nLeftrightarrow',
                  'nolimits', 'nonumber', 'normalsize')


def unescape_import_nl(s):
    """导入/迁移：把文本里字面的两字符 \\n 还原成真正的换行符。
    保护白名单内的 LaTeX 命令（\\neq / \\newline / \\notin 等）不被误转；
    双反斜杠 \\\\n 也保持原样。其余 \\n 一律视为用户约定的换行。"""
    if not s or not isinstance(s, str):
        return s
    _ph = chr(1)  # 用控制字符做占位，避免命令被后续替换
    saved = []

    def _save(val):
        saved.append(val)
        return _ph + str(len(saved) - 1) + _ph

    # 先保护双反斜杠 \\n（数学里的换行命令），整段替换后再处理
    s = s.replace('\\\\n', _save('\\\\n'))
    # 保护 \n 开头的 LaTeX 命令
    s = re.sub(r'\\(' + '|'.join(_NL_LATEX_CMDS) + r')\b',
               lambda m: _save(m.group(0)), s)
    # NL_IMPORT_V1：用户常把换行写成 $\n$（连 $ 一起），直接还原成真换行，
    # 去掉两边空 $，避免留下被 MathJax 吞掉换行的空公式
    s = s.replace('$\\n$', '\n')
    # 还原字面 \n 为真换行
    s = s.replace('\\n', '\n')
    # 还原被保护的命令
    for i, val in enumerate(saved):
        s = s.replace(_ph + str(i) + _ph, val)
    return s


def migrate():
    """老数据库平滑升级：加字段、补默认值、密码哈希化、难度转换"""
    conn = get_db()
    # 多小问：各题表统一加 parts（JSON）；旧数据为 NULL 时完全走单题逻辑
    for _t in ('questions', 'contest_problems', 'paper_problems',
               'wrong_questions', 'res_questions'):
        try:
            if not col_exists(conn, _t, 'parts'):
                conn.execute("ALTER TABLE %s ADD COLUMN parts TEXT" % _t)
        except Exception:
            pass
    _sj_init_tables(conn)
    if not col_exists(conn, 'users', 'banned'):
        conn.execute("ALTER TABLE users ADD COLUMN banned INTEGER DEFAULT 0")
    if not col_exists(conn, 'users', 'pwd_hash'):
        conn.execute("ALTER TABLE users ADD COLUMN pwd_hash TEXT")
    if not col_exists(conn, 'questions', 'title'):
        conn.execute("ALTER TABLE questions ADD COLUMN title TEXT")
    if not col_exists(conn, 'questions', 'difficulty'):
        conn.execute("ALTER TABLE questions ADD COLUMN difficulty TEXT")
    if not col_exists(conn, 'users', 'can_publish'):
        conn.execute("ALTER TABLE users ADD COLUMN can_publish INTEGER DEFAULT 0")
    if not col_exists(conn, 'users', 'can_paper'):
        conn.execute("ALTER TABLE users ADD COLUMN can_paper INTEGER DEFAULT 0")
    if not col_exists(conn, 'questions', 'qtype'):
        conn.execute("ALTER TABLE questions ADD COLUMN qtype TEXT")
    if not col_exists(conn, 'materials', 'uploader_id'):
        conn.execute("ALTER TABLE materials ADD COLUMN uploader_id INTEGER")
    if not col_exists(conn, 'materials', 'size'):
        conn.execute("ALTER TABLE materials ADD COLUMN size INTEGER DEFAULT 0")
    if not col_exists(conn, 'questions', 'judge_mode'):
        conn.execute("ALTER TABLE questions ADD COLUMN judge_mode INTEGER DEFAULT 1")
    if not col_exists(conn, 'html_pages', 'shared_store'):
        conn.execute("ALTER TABLE html_pages ADD COLUMN shared_store INTEGER DEFAULT 0")
    # PLATFORM_V1：HTML 作品发布为「公开平台」所需字段
    if not col_exists(conn, 'html_pages', 'platform_state'):
        conn.execute("ALTER TABLE html_pages ADD COLUMN platform_state TEXT DEFAULT 'none'")
    if not col_exists(conn, 'html_pages', 'platform_key'):
        conn.execute("ALTER TABLE html_pages ADD COLUMN platform_key TEXT")
    if not col_exists(conn, 'html_pages', 'store_quota_mb'):
        conn.execute("ALTER TABLE html_pages ADD COLUMN store_quota_mb INTEGER")
    if not col_exists(conn, 'html_pages', 'max_concurrent'):
        conn.execute("ALTER TABLE html_pages ADD COLUMN max_concurrent INTEGER")
    # 访客在线会话：公开平台并发计数（从站内登录访问不计数）
    conn.execute('''CREATE TABLE IF NOT EXISTS html_platform_sessions (
        token TEXT PRIMARY KEY, hid INTEGER, created_at TEXT, last_seen TEXT,
        last_seen_ts REAL DEFAULT 0)''')
    if not col_exists(conn, 'html_platform_sessions', 'last_seen_ts'):
        conn.execute("ALTER TABLE html_platform_sessions ADD COLUMN last_seen_ts REAL DEFAULT 0")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_hps_hid ON html_platform_sessions(hid)")
    # FEEDBACK_V1：问题反馈（文字 + 截图）。status: pending=待处理 / done=已处理。
    conn.execute('''CREATE TABLE IF NOT EXISTS feedbacks (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER, username TEXT,
        content TEXT, status TEXT DEFAULT 'pending',
        created_at TEXT, updated_at TEXT)''')
    conn.execute("CREATE INDEX IF NOT EXISTS idx_fb_status ON feedbacks(status)")
    conn.execute('''CREATE TABLE IF NOT EXISTS feedback_images (
        id INTEGER PRIMARY KEY AUTOINCREMENT, feedback_id INTEGER, filename TEXT)''')
    conn.execute("CREATE INDEX IF NOT EXISTS idx_fbi_fid ON feedback_images(feedback_id)")
    # COPY_PERM_V1：讨论区帖子 + 专栏文章的复制权限
    # copy_perm: all=所有人可复制 / author=仅发布者 / none=禁止复制
    # md_copy: 是否允许复制为 Markdown；md_author/md_link: Markdown 是否含作者/来源链接
    for _t in ('posts', 'column_articles'):
        for _c, _ddl in (
            ('copy_perm', "TEXT DEFAULT 'all'"),
            ('md_copy',   "INTEGER DEFAULT 1"),
            ('md_author', "INTEGER DEFAULT 1"),
            ('md_link',   "INTEGER DEFAULT 0"),
        ):
            try:
                if not col_exists(conn, _t, _c):
                    conn.execute("ALTER TABLE %s ADD COLUMN %s %s" % (_t, _c, _ddl))
            except Exception:
                pass
    # FEATURE_GATE_V1 + UPLOAD_QUEUE_V1：按人禁用功能（存 JSON 数组）+ 个人上传限速（字节/秒，0=用全局）
    if not col_exists(conn, 'users', 'disabled_features'):
        conn.execute("ALTER TABLE users ADD COLUMN disabled_features TEXT DEFAULT '[]'")
    if not col_exists(conn, 'users', 'upload_rate_kbps'):
        conn.execute("ALTER TABLE users ADD COLUMN upload_rate_kbps INTEGER DEFAULT 0")
    # GUIDE_V1：新手教程是否已看过（0=首次登录自动弹，1=已看；协议页可强制重看）
    if not col_exists(conn, 'users', 'guide_seen'):
        conn.execute("ALTER TABLE users ADD COLUMN guide_seen INTEGER DEFAULT 0")
    # 限速设置表：按人一条；全局默认存 settings(key=upload_global_kbps)
    conn.execute('''CREATE TABLE IF NOT EXISTS upload_rate_limits (
        user_id INTEGER PRIMARY KEY, kbps INTEGER DEFAULT 0)''')
    if not col_exists(conn, 'questions', 'rubric'):
        conn.execute("ALTER TABLE questions ADD COLUMN rubric TEXT")
    if not col_exists(conn, 'contest_problems', 'judge_mode'):
        conn.execute("ALTER TABLE contest_problems ADD COLUMN judge_mode INTEGER DEFAULT 1")
    if not col_exists(conn, 'contest_problems', 'rubric'):
        conn.execute("ALTER TABLE contest_problems ADD COLUMN rubric TEXT")
    if not col_exists(conn, 'contest_participants', 'submitted'):
        conn.execute("ALTER TABLE contest_participants ADD COLUMN submitted INTEGER DEFAULT 0")
    if not col_exists(conn, 'records', 'score'):
        conn.execute("ALTER TABLE records ADD COLUMN score REAL")
    if not col_exists(conn, 'records', 'full_score'):
        conn.execute("ALTER TABLE records ADD COLUMN full_score REAL")
    if not col_exists(conn, 'materials', 'orig_name'):
        conn.execute("ALTER TABLE materials ADD COLUMN orig_name TEXT")
    if not col_exists(conn, 'materials', 'folder_id'):
        conn.execute("ALTER TABLE materials ADD COLUMN folder_id INTEGER DEFAULT 0")
    if not col_exists(conn, 'materials', 'is_pinned'):
        conn.execute("ALTER TABLE materials ADD COLUMN is_pinned INTEGER DEFAULT 0")
    if not col_exists(conn, 'materials', 'tags'):
        conn.execute("ALTER TABLE materials ADD COLUMN tags TEXT")
    if not col_exists(conn, 'users', 'is_subadmin'):
        conn.execute("ALTER TABLE users ADD COLUMN is_subadmin INTEGER DEFAULT 0")
    if not col_exists(conn, 'users', 'last_login_ip'):
        conn.execute("ALTER TABLE users ADD COLUMN last_login_ip TEXT")
    if not col_exists(conn, 'questions', 'set_id'):
        conn.execute("ALTER TABLE questions ADD COLUMN set_id INTEGER")
    # 试卷补充说明（卷级 + 每题）
    if not col_exists(conn, 'papers', 'note'):
        conn.execute("ALTER TABLE papers ADD COLUMN note TEXT")
    if not col_exists(conn, 'paper_problems', 'note'):
        conn.execute("ALTER TABLE paper_problems ADD COLUMN note TEXT")
    # 错题本艾宾浩斯复习
    for _c, _d in [('stage', 'INTEGER DEFAULT 0'),
                   ('next_review', 'TEXT'),
                   ('review_count', 'INTEGER DEFAULT 0'),
                   ('last_review_at', 'TEXT'),
                   ('wrong_count', 'INTEGER DEFAULT 1')]:
        if not col_exists(conn, 'wrong_questions', _c):
            conn.execute("ALTER TABLE wrong_questions ADD COLUMN %s %s" % (_c, _d))
    # 校本资源错题：题库题没有独立 question_id，科目/解析/配图存在错题记录本身
    for _c, _d in [('subject', 'TEXT'), ('explanation', 'TEXT'), ('image', 'TEXT'),
                   ('judge_mode', 'INTEGER DEFAULT 1')]:
        if not col_exists(conn, 'wrong_questions', _c):
            conn.execute("ALTER TABLE wrong_questions ADD COLUMN %s %s" % (_c, _d))
    # v117 纸质错题本：多本 + 手账字段（老库平滑升级，不动原有数据）
    conn.execute('''CREATE TABLE IF NOT EXISTS wrong_books (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        name TEXT NOT NULL,
        is_default INTEGER DEFAULT 0,
        created_at TEXT
    )''')
    for _c, _d in [('book_id', 'INTEGER DEFAULT 0'),
                   ('review_plan', "TEXT DEFAULT ''"),
                   ('mastery', 'INTEGER DEFAULT 0'),
                   ('reason_flags', "TEXT DEFAULT ''"),
                   ('reason_other', "TEXT DEFAULT ''"),
                   ('knowledge', "TEXT DEFAULT ''"),
                   ('correct_solution', "TEXT DEFAULT ''")]:
        if not col_exists(conn, 'wrong_questions', _c):
            conn.execute("ALTER TABLE wrong_questions ADD COLUMN %s %s" % (_c, _d))
    conn.commit()

    # 团队：给各内容表加 team_id（NULL = 公开内容）
    for _t in ('materials', 'posts', 'questions', 'papers', 'problem_sets', 'html_pages'):
        if not col_exists(conn, _t, 'team_id'):
            conn.execute("ALTER TABLE %s ADD COLUMN team_id INTEGER" % _t)
    # TEAM_TIER_V1：团队分级（normal/advanced）+ 高级团队发题审核开关
    if not col_exists(conn, 'teams', 'level'):
        conn.execute("ALTER TABLE teams ADD COLUMN level TEXT DEFAULT 'normal'")
    if not col_exists(conn, 'teams', 'need_review'):
        conn.execute("ALTER TABLE teams ADD COLUMN need_review INTEGER DEFAULT 0")
    # TEAM_STORAGE_QUOTA_V1：主管理员可为每个团队单独设定资料限额(MB)；NULL=用级别默认
    if not col_exists(conn, 'teams', 'storage_limit_mb'):
        conn.execute("ALTER TABLE teams ADD COLUMN storage_limit_mb INTEGER DEFAULT NULL")
    # 高级团队出卷审核：'approved'（默认/老数据）/ 'pending'
    if not col_exists(conn, 'papers', 'review_state'):
        conn.execute("ALTER TABLE papers ADD COLUMN review_state TEXT DEFAULT 'approved'")
    # 比赛审核：'approved'（默认/老数据）/ 'pending'；award_cb=主管理员裁定的贡献分
    if not col_exists(conn, 'contests', 'review_state'):
        conn.execute("ALTER TABLE contests ADD COLUMN review_state TEXT DEFAULT 'approved'")
    if not col_exists(conn, 'contests', 'award_cb'):
        conn.execute("ALTER TABLE contests ADD COLUMN award_cb REAL DEFAULT 0")
    if not col_exists(conn, 'contests', 'award_by'):
        conn.execute("ALTER TABLE contests ADD COLUMN award_by INTEGER")
    # 存量回填：主管理员创建的团队视为高级团队（users 表无 is_admin 列，靠 student_id='admin'）
    try:
        conn.execute("""UPDATE teams SET level='advanced' WHERE owner_id IN
            (SELECT id FROM users WHERE student_id='admin') AND COALESCE(level,'normal')<>'advanced'""")
    except Exception:
        pass
    if not col_exists(conn, 'questions', 'uploader_id'):
        conn.execute("ALTER TABLE questions ADD COLUMN uploader_id INTEGER")
    for _t, _c, _d in [('questions', 'alt_answers', 'TEXT'),
                       ('questions', 'image', 'TEXT'),
                       ('contest_problems', 'alt_answers', 'TEXT'),
                       ('contest_problems', 'image', 'TEXT')]:
        if not col_exists(conn, _t, _c):
            conn.execute("ALTER TABLE %s ADD COLUMN %s %s" % (_t, _c, _d))
    for _t, _c, _d in [('contest_participants', 'cheated', 'INTEGER DEFAULT 0'),
                       ('contest_participants', 'locked', 'INTEGER DEFAULT 0'),
                       ('contest_participants', 'switch_count', 'INTEGER DEFAULT 0'),
                       ('contest_participants', 'cheat_reason', 'TEXT'),
                       ('contest_participants', 'cheat_at', 'TEXT')]:
        if not col_exists(conn, _t, _c):
            conn.execute("ALTER TABLE %s ADD COLUMN %s %s" % (_t, _c, _d))
    # 反作弊：每场比赛可单独配置（切出几次/单次多久直接判定）
    for _t, _c, _d in [('contests', 'no_exit', 'INTEGER DEFAULT 1'),
                       ('contests', 'cheat_max_switch', 'INTEGER'),
                       ('contests', 'cheat_max_away', 'INTEGER')]:
        if not col_exists(conn, _t, _c):
            conn.execute("ALTER TABLE %s ADD COLUMN %s %s" % (_t, _c, _d))
    # allow_resume=1：中途退出（回首页/关浏览器）不算违规，答案自动保存，可再次进入继续作答
    # allow_resume=0（默认）：禁止中途退出，离开答题页即锁定答卷，不可再次作答（不扣分）
    if not col_exists(conn, 'contests', 'allow_resume'):
        conn.execute("ALTER TABLE contests ADD COLUMN allow_resume INTEGER DEFAULT 0")
    # v94 默认值迁移：只跑一次，绝不覆盖管理员后来创建的「允许中途退出」比赛
    _ar = conn.execute("SELECT value FROM settings WHERE key='allow_resume_migrated'").fetchone()
    if not _ar:
        conn.execute("UPDATE contests SET allow_resume=0 WHERE allow_resume IS NULL OR allow_resume=1")
        conn.execute("INSERT OR REPLACE INTO settings(key,value) VALUES('allow_resume_migrated','1')")
    # leave_count：主动退出次数（区别于 switch_count 反作弊次数）
    if not col_exists(conn, 'contest_participants', 'leave_count'):
        conn.execute("ALTER TABLE contest_participants ADD COLUMN leave_count INTEGER DEFAULT 0")
    conn.execute("UPDATE contest_participants SET leave_count=0 WHERE leave_count IS NULL")
    # lock_kind：区分锁定性质 —— 'exit'=主动退出（不扣分）/ 'cheat'=反作弊判定（扣分）
    if not col_exists(conn, 'contest_participants', 'lock_kind'):
        conn.execute("ALTER TABLE contest_participants ADD COLUMN lock_kind TEXT")
    # auto_submitted：比赛截止时由系统自动交卷的标记（豁免后可撤销，恢复继续作答）
    if not col_exists(conn, 'contest_participants', 'auto_submitted'):
        conn.execute("ALTER TABLE contest_participants ADD COLUMN auto_submitted INTEGER DEFAULT 0")
    conn.execute("UPDATE contest_participants SET auto_submitted=0 WHERE auto_submitted IS NULL")
    # extra_minutes：发布者给该选手的补时（分钟），首次进入计时时一并计入；之后补时直接延长 deadline
    if not col_exists(conn, 'contest_participants', 'extra_minutes'):
        conn.execute("ALTER TABLE contest_participants ADD COLUMN extra_minutes INTEGER DEFAULT 0")
    conn.execute("UPDATE contest_participants SET extra_minutes=0 WHERE extra_minutes IS NULL")
    # 计时修复：限时改为「第一次进入答题页才开始计时」（以前是报名即计时，会白白吃掉时间）。
    # 凡尚未交卷的选手，把已开跑的计时清零，下次进入重新开始（不丢已填答案）。
    try:
        conn.execute("UPDATE contest_participants SET started_at=NULL, deadline=NULL "
                     "WHERE COALESCE(submitted,0)=0 AND deadline IS NOT NULL")
    except Exception:
        pass
    conn.commit()
    # 豁免：被误判的选手可由发布者放行，恢复成绩
    for _t, _c, _d in [('contest_participants', 'exempted', 'INTEGER DEFAULT 0'),
                       ('contest_participants', 'exempt_at', 'TEXT'),
                       ('contest_participants', 'exempt_by', 'INTEGER'),
                       ('contest_participants', 'exempt_note', 'TEXT')]:
        if not col_exists(conn, _t, _c):
            conn.execute("ALTER TABLE %s ADD COLUMN %s %s" % (_t, _c, _d))
    if not col_exists(conn, 'questions', 'verified_at'):
        conn.execute("ALTER TABLE questions ADD COLUMN verified_at TEXT")
    # 老题目回填作者 id（用 uploader 名字匹配）
    conn.execute("""UPDATE questions SET uploader_id =
        (SELECT id FROM users WHERE COALESCE(NULLIF(name,''),student_id)=questions.uploader)
        WHERE uploader_id IS NULL AND uploader IS NOT NULL""")
    conn.execute("UPDATE questions SET verified_at=upload_time WHERE verified=1 AND (verified_at IS NULL OR verified_at='')")
    if not col_exists(conn, 'users', 'last_login_at'):
        conn.execute("ALTER TABLE users ADD COLUMN last_login_at TEXT")
    if not col_exists(conn, 'users', 'pinned_post_id'):
        conn.execute("ALTER TABLE users ADD COLUMN pinned_post_id INTEGER")
    if not col_exists(conn, 'questions', 'in_main_bank'):
        conn.execute("ALTER TABLE questions ADD COLUMN in_main_bank INTEGER DEFAULT 0")
    if not col_exists(conn, 'users', 'can_paper'):
        conn.execute("ALTER TABLE users ADD COLUMN can_paper INTEGER DEFAULT 0")
    if not col_exists(conn, 'paper_problems', 'image'):
        conn.execute("ALTER TABLE paper_problems ADD COLUMN image TEXT")
    if not col_exists(conn, 'reports', 'target_type'):
        conn.execute("ALTER TABLE reports ADD COLUMN target_type TEXT DEFAULT 'material'")
    if not col_exists(conn, 'reports', 'target_id'):
        conn.execute("ALTER TABLE reports ADD COLUMN target_id INTEGER")
    # 试卷限时：支持退出后暂停计时、下次进入按剩余时间续算
    if not col_exists(conn, 'paper_sessions', 'left_sec'):
        conn.execute("ALTER TABLE paper_sessions ADD COLUMN left_sec INTEGER")
    if not col_exists(conn, 'paper_sessions', 'timing_started_at'):
        conn.execute("ALTER TABLE paper_sessions ADD COLUMN timing_started_at TEXT")
    if not col_exists(conn, 'paper_sessions', 'attempt'):
        conn.execute("ALTER TABLE paper_sessions ADD COLUMN attempt INTEGER DEFAULT 1")
    if not col_exists(conn, 'papers', 'show_explanation'):
        conn.execute("ALTER TABLE papers ADD COLUMN show_explanation INTEGER DEFAULT 0")
    if not col_exists(conn, 'papers', 'allow_retake'):
        conn.execute("ALTER TABLE papers ADD COLUMN allow_retake INTEGER DEFAULT 1")
    if not col_exists(conn, 'paper_problems', 'explanation'):
        conn.execute("ALTER TABLE paper_problems ADD COLUMN explanation TEXT")
    if not col_exists(conn, 'paper_problems', 'grading'):
        conn.execute("ALTER TABLE paper_problems ADD COLUMN grading TEXT")
    # 试卷/比赛题目是"快照"：记录来源题目的归属团队，防止公共卷里混入团队内部题
    if not col_exists(conn, 'paper_problems', 'src_team_id'):
        conn.execute("ALTER TABLE paper_problems ADD COLUMN src_team_id INTEGER")
    if not col_exists(conn, 'contest_problems', 'src_team_id'):
        conn.execute("ALTER TABLE contest_problems ADD COLUMN src_team_id INTEGER")
    if not col_exists(conn, 'paper_answers', 'attempt'):
        conn.execute("ALTER TABLE paper_answers ADD COLUMN attempt INTEGER DEFAULT 1")
    conn.commit()
    # 老举报记录统一标记为资料类型
    conn.execute("UPDATE reports SET target_type='material' WHERE target_type IS NULL OR target_type=''")
    conn.execute("UPDATE reports SET target_id=material_id WHERE target_id IS NULL AND material_id IS NOT NULL")
    conn.commit()
    # 主题库迁移：老数据里已通过的题默认纳入主题库，保证升级后题目不会凭空消失；
    # 管理员可随时在题目管理页把某题「移出主题库」。
    conn.execute("UPDATE questions SET in_main_bank=1 WHERE verified=1 AND (in_main_bank IS NULL OR in_main_bank=0)")
    conn.commit()
    # 主管理员默认拥有发卷权限
    conn.execute("UPDATE users SET can_paper=1 WHERE student_id='admin'")
    conn.commit()

    # 老题目默认选择题
    conn.execute("UPDATE questions SET qtype='choice' WHERE qtype IS NULL OR qtype=''")
    # 老资料补回显示名（去掉时间戳前缀）
    try:
        for m in conn.execute("SELECT id, filename, orig_name FROM materials").fetchall():
            if not m['orig_name']:
                fn = m['filename'] or ''
                guess = fn.split('_', 1)[-1] if '_' in fn else fn
                conn.execute("UPDATE materials SET orig_name=? WHERE id=?", (guess, m['id']))
        conn.commit()
    except Exception:
        pass
    # 管理员默认拥有发布比赛权限
    conn.execute("UPDATE users SET can_publish=1 WHERE student_id='admin'")
    conn.commit()

    # 修复历史比赛：引用题库但内容为空的题目，从题库回填
    bad = conn.execute("SELECT id, ref_qid FROM contest_problems "
                       "WHERE ref_qid IS NOT NULL AND (content IS NULL OR TRIM(content)='')").fetchall()
    for cp in bad:
        q = conn.execute("SELECT * FROM questions WHERE id=? AND verified=1 "
                         "AND qtype IN ('choice','fill')", (cp['ref_qid'],)).fetchone()
        if q:
            conn.execute("""UPDATE contest_problems SET qtype=?, content=?, option_a=?, option_b=?,
                option_c=?, option_d=?, answer=? WHERE id=?""",
                (q['qtype'], q['question'], q['option_a'] or '', q['option_b'] or '',
                 q['option_c'] or '', q['option_d'] or '', (q['answer'] or '').strip(), cp['id']))
    if bad:
        conn.commit()

    # 明文密码 → 哈希（幂等一次性；新库明文列恒为空，不会重复生成）
    for r in conn.execute("SELECT id, password, pwd_hash FROM users").fetchall():
        if not r['pwd_hash'] and (r['password'] or '').strip():
            conn.execute("UPDATE users SET pwd_hash=? WHERE id=?",
                         (generate_password_hash(r['password']), r['id']))
    # 登录只认 pwd_hash；兼容老库先完成上方哈希化，再清除所有历史明文。
    conn.execute("UPDATE users SET password='' WHERE password IS NOT NULL AND password<>''")
    # 标题 + 难度（旧三档 → 洛谷七档）
    for q in conn.execute("SELECT id, question, title, difficulty FROM questions").fetchall():
        title = q['title'] or (q['question'][:20] + ('...' if len(q['question']) > 20 else ''))
        diff = q['difficulty'] or '入门'
        diff = OLD_DIFF_MAP.get(diff, diff)
        if diff not in DIFFICULTIES:
            diff = '入门'
        conn.execute("UPDATE questions SET title=?, difficulty=? WHERE id=?", (title, diff, q['id']))
    # 限定主题：当前启用主题 + 已获得主题表
    if not col_exists(conn, 'users', 'theme'):
        conn.execute("ALTER TABLE users ADD COLUMN theme TEXT DEFAULT 'default'")
    conn.execute('''CREATE TABLE IF NOT EXISTS user_themes (
        user_id INTEGER, theme_key TEXT, got_time TEXT,
        PRIMARY KEY(user_id, theme_key))''')
    # 进入时的默认归属团队：NULL=未指定（自动取最早加入的团队），0=公共区，>0=指定团队
    if not col_exists(conn, 'users', 'default_team_id'):
        conn.execute("ALTER TABLE users ADD COLUMN default_team_id INTEGER")
    # 学币
    if not col_exists(conn, 'users', 'coins'):
        conn.execute("ALTER TABLE users ADD COLUMN coins INTEGER DEFAULT 0")
    # 动态特效总开关（对所有主题生效）：NULL/1=开，0=关
    if not col_exists(conn, 'users', 'theme_motion'):
        conn.execute("ALTER TABLE users ADD COLUMN theme_motion INTEGER DEFAULT 1")
    # 天气手动覆盖：''/NULL=跟随实际天气, rain=强制下雨, snow=强制下雪, clear=晴天
    if not col_exists(conn, 'users', 'weather_override'):
        conn.execute("ALTER TABLE users ADD COLUMN weather_override TEXT DEFAULT ''")
    # 自定义导航栏：隐藏模块 key 的 JSON 数组，NULL/'' = 全部显示
    if not col_exists(conn, 'users', 'nav_hidden'):
        conn.execute("ALTER TABLE users ADD COLUMN nav_hidden TEXT DEFAULT ''")
    # CTX_MERGE_V1：归属混合模式开关。1=不使用归属切换器，混合显示所有加入团队资源
    if not col_exists(conn, 'users', 'ctx_merge'):
        conn.execute("ALTER TABLE users ADD COLUMN ctx_merge INTEGER DEFAULT 0")
    # NAV_LAYOUT_V1：导航栏布局。'horizontal'=顶部横栏（默认），'vertical'=左侧竖栏（可收起）
    if not col_exists(conn, 'users', 'nav_layout'):
        conn.execute("ALTER TABLE users ADD COLUMN nav_layout TEXT DEFAULT 'horizontal'")
    conn.execute('''CREATE TABLE IF NOT EXISTS coin_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER, amount INTEGER, reason TEXT, ref TEXT, created_at TEXT)''')
    try:
        conn.execute("CREATE INDEX IF NOT EXISTS idx_coin_ref ON coin_logs(user_id, ref)")
    except Exception:
        pass
    # ---- 团队专栏 ----
    # 专栏：仅团队内部可见；由团队创建者/团队管理员建立。
    # write_mode: admin=仅创建者与团队管理员可写, member=全体成员可写,
    #             specific=指定成员可写（见 column_writers）
    conn.execute('''CREATE TABLE IF NOT EXISTS team_columns (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        team_id INTEGER NOT NULL,
        title TEXT NOT NULL,
        intro TEXT DEFAULT '',
        owner_id INTEGER,
        write_mode TEXT DEFAULT 'admin',
        created_at TEXT, updated_at TEXT)''')
    conn.execute('''CREATE TABLE IF NOT EXISTS column_articles (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        column_id INTEGER NOT NULL,
        team_id INTEGER NOT NULL,
        title TEXT DEFAULT '',
        content TEXT NOT NULL,
        author_id INTEGER NOT NULL,
        order_index INTEGER DEFAULT 0,
        created_at TEXT, updated_at TEXT)''')
    conn.execute('''CREATE TABLE IF NOT EXISTS column_article_imgs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        article_id INTEGER NOT NULL,
        filename TEXT NOT NULL,
        orig_name TEXT,
        created_at TEXT)''')
    conn.execute('''CREATE TABLE IF NOT EXISTS column_writers (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        column_id INTEGER NOT NULL,
        user_id INTEGER NOT NULL)''')
    try:
        conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_col_writer ON column_writers(column_id, user_id)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_col_art ON column_articles(column_id)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_col_img ON column_article_imgs(article_id)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_team_col ON team_columns(team_id)")
    except Exception:
        pass
    # ---- 网络准入：IP/MAC 黑白名单 + 异地登录封控 ----
    if not col_exists(conn, 'users', 'last_login_mac'):
        conn.execute("ALTER TABLE users ADD COLUMN last_login_mac TEXT")
    # 设备识别码：服务端下发的长期随机串，存在浏览器 cookie 里。
    # 浏览器不提供网卡 MAC，用它来认"是不是同一台设备"（外网/家里登录也有效）。
    if not col_exists(conn, 'users', 'devid'):
        conn.execute("ALTER TABLE users ADD COLUMN devid TEXT")
    # 名单：kind=ip / mac，黑白由 settings.acl_mode 决定，模式可切换
    conn.execute('''CREATE TABLE IF NOT EXISTS net_acl (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        kind TEXT NOT NULL,
        value TEXT NOT NULL,
        note TEXT DEFAULT '',
        created_by TEXT DEFAULT '',
        created_at TEXT)''')
    # 异地登录封控申请：status pending=待管理员处理 / approved=已放行 / rejected=已拒绝
    conn.execute('''CREATE TABLE IF NOT EXISTS login_guard (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER, student_id TEXT, user_name TEXT,
        known_ip TEXT, new_ip TEXT, known_mac TEXT, new_mac TEXT,
        reason TEXT, status TEXT DEFAULT 'pending',
        created_at TEXT, handled_by TEXT, handled_at TEXT)''')
    try:
        conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_acl ON net_acl(kind, value)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_guard ON login_guard(user_id, status)")
    except Exception:
        pass
    # login_guard 老库补列（必须放在建表之后）
    if not col_exists(conn, 'login_guard', 'new_devid'):
        conn.execute("ALTER TABLE login_guard ADD COLUMN new_devid TEXT")
    if not col_exists(conn, 'login_guard', 'known_devid'):
        conn.execute("ALTER TABLE login_guard ADD COLUMN known_devid TEXT")
    # 多信任设备：一个账号可同时信任家里的电脑、学校的机器、手机等多台
    conn.execute('''CREATE TABLE IF NOT EXISTS trusted_devices (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        devid TEXT DEFAULT '',
        mac TEXT DEFAULT '',
        ip TEXT DEFAULT '',
        label TEXT DEFAULT '',
        ua TEXT DEFAULT '',
        created_by TEXT DEFAULT '',
        created_at TEXT)''')
    try:
        conn.execute("CREATE INDEX IF NOT EXISTS idx_tdev ON trusted_devices(user_id)")
    except Exception:
        pass
    # 多信任 IP：与"信任设备"分开管理，一个账号可同时信任多个上网地点
    conn.execute('''CREATE TABLE IF NOT EXISTS trusted_ips (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        ip TEXT DEFAULT '',
        label TEXT DEFAULT '',
        created_by TEXT DEFAULT '',
        created_at TEXT)''')
    try:
        conn.execute("CREATE INDEX IF NOT EXISTS idx_tip ON trusted_ips(user_id, ip)")
    except Exception:
        pass
    # 远程更新记录：谁在什么时候用什么包更新过、写了多少文件、是否重启
    conn.execute('''CREATE TABLE IF NOT EXISTS update_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts TEXT, admin_id INTEGER, admin_name TEXT,
        filename TEXT, size INTEGER, files INTEGER,
        restarted INTEGER DEFAULT 0, version TEXT, note TEXT)''')
    # SOCIAL_V1：私信（保留7天）、团队群聊（保留3天）、讨论区配图
    conn.execute('''CREATE TABLE IF NOT EXISTS direct_messages (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        sender_id INTEGER, receiver_id INTEGER, content TEXT,
        created_at TEXT, created_ts REAL DEFAULT 0, seen INTEGER DEFAULT 0)''')
    try:
        conn.execute("CREATE INDEX IF NOT EXISTS idx_dm_pair ON direct_messages(sender_id, receiver_id, id)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_dm_ts ON direct_messages(created_ts)")
    except Exception:
        pass
    conn.execute('''CREATE TABLE IF NOT EXISTS team_chats (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        team_id INTEGER, user_id INTEGER, content TEXT,
        created_at TEXT, created_ts REAL DEFAULT 0,
        revoked INTEGER DEFAULT 0, revoked_at TEXT)''')
    try:
        conn.execute("CREATE INDEX IF NOT EXISTS idx_tc_team ON team_chats(team_id, id)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_tc_ts ON team_chats(created_ts)")
    except Exception:
        pass
    conn.execute('''CREATE TABLE IF NOT EXISTS forum_images (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        post_id INTEGER, comment_id INTEGER, filename TEXT, created_at TEXT)''')
    try:
        conn.execute("CREATE INDEX IF NOT EXISTS idx_fi_post ON forum_images(post_id)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_fi_comment ON forum_images(comment_id)")
    except Exception:
        pass
    # CODE_V1：编程题配置（题库题专用）。tests 为 JSON 数组，每项含 input/output/timeout/mem
    for _c, _d in [('code_fullscore', 'REAL DEFAULT 100'),
                   ('code_tests', 'TEXT'),
                   ('code_timelimit', 'INTEGER DEFAULT 3'),
                   ('code_memlimit', 'INTEGER DEFAULT 128')]:
        if not col_exists(conn, 'questions', _c):
            conn.execute("ALTER TABLE questions ADD COLUMN %s %s" % (_c, _d))
    # EXP_IMG_V1：解析配图（JSON 数组，最多3个 qimg 文件名）
    if not col_exists(conn, 'questions', 'explanation_images'):
        conn.execute("ALTER TABLE questions ADD COLUMN explanation_images TEXT DEFAULT ''")
    for _t in ('paper_problems', 'contest_problems', 'res_questions'):
        try:
            if col_exists(conn, _t, 'explanation_images'):
                continue
        except Exception:
            pass
        try:
            conn.execute("ALTER TABLE %s ADD COLUMN explanation_images TEXT DEFAULT ''" % _t)
        except Exception:
            pass
    # CODE_V1：提交记录（保留7天）。details 为 JSON 数组，每项含 point/verdict/output/expect/elapsed
    conn.execute('''CREATE TABLE IF NOT EXISTS code_submissions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER, question_id INTEGER, code TEXT,
        status TEXT DEFAULT 'queued', verdict TEXT DEFAULT 'PENDING',
        score REAL DEFAULT 0, full_score REAL DEFAULT 100,
        details TEXT, compiler_msg TEXT,
        created_at TEXT, created_ts REAL DEFAULT 0, done_ts REAL DEFAULT 0)''')
    try:
        conn.execute("CREATE INDEX IF NOT EXISTS idx_cs_user ON code_submissions(user_id, id)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_cs_q ON code_submissions(question_id, id)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_cs_status ON code_submissions(status)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_cs_ts ON code_submissions(created_ts)")
    except Exception:
        pass
    # CODE_RETRY_POINT_V1：单测试点手动重试标记（JSON 数组，存待重跑的测试点编号）；老库平滑补列
    if not col_exists(conn, 'code_submissions', 'retry_points'):
        conn.execute("ALTER TABLE code_submissions ADD COLUMN retry_points TEXT")
    # INBOX_V1：系统通知（管理员定向发布 / 权限变更自动通知）
    conn.execute('''CREATE TABLE IF NOT EXISTS system_notifications (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        recipient_id INTEGER, sender_id INTEGER, kind TEXT DEFAULT 'custom',
        title TEXT, content TEXT, is_read INTEGER DEFAULT 0,
        created_at TEXT, created_ts REAL DEFAULT 0)''')
    try:
        conn.execute("CREATE INDEX IF NOT EXISTS idx_sn_user ON system_notifications(recipient_id, id)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_sn_read ON system_notifications(recipient_id, is_read)")
    except Exception:
        pass
    # INBOX_V1：群聊每用户已读游标（会话级红点），scope 形如 dm:<uid> / chat:<tid> / sys
    conn.execute('''CREATE TABLE IF NOT EXISTS chat_reads (
        user_id INTEGER, scope TEXT, last_id INTEGER DEFAULT 0,
        PRIMARY KEY(user_id, scope))''')
    conn.commit()

    # NL_IMPORT_V1 存量迁移（一次性）：把历史导入题面里字面的 \n 还原成真换行。
    # 只处理题干/解析/评分标准文本列；复用 unescape_import_nl 保护 LaTeX 命令。
    try:
        _nl_done = conn.execute("SELECT value FROM settings WHERE key='literal_nl_migrated'").fetchone()
        if not _nl_done:
            _nl_specs = (
                ('questions', ('question', 'explanation', 'rubric', 'title')),
                ('paper_problems', ('content', 'explanation', 'rubric')),
                ('contest_problems', ('content', 'explanation', 'rubric')),
                ('res_questions', ('content', 'explanation', 'rubric')),
                ('wrong_questions', ('content',)),
            )
            _nl_n = 0
            for _t, _cols in _nl_specs:
                if not col_exists(conn, _t, 'id'):
                    continue
                for _c in _cols:
                    if not col_exists(conn, _t, _c):
                        continue
                    for _r in conn.execute("SELECT id, %s AS v FROM %s WHERE %s LIKE '%%\\n%%'" % (_c, _t, _c)).fetchall():
                        _new = unescape_import_nl(_r['v'])
                        if _new != _r['v']:
                            conn.execute("UPDATE %s SET %s=? WHERE id=?" % (_t, _c), (_new, _r['id']))
                            _nl_n += 1
            conn.execute("INSERT OR REPLACE INTO settings(key,value) VALUES('literal_nl_migrated','1')")
            conn.commit()
            print('[NL迁移] 已还原 %d 处字面 \\n 为真换行' % _nl_n)
    except Exception as _e:
        print('[NL迁移] 跳过：%s' % _e)
    conn.close()



def clean_orphan_penalties(conn=None):
    """清理孤儿惩罚记录：
    比赛被删除后，指向该比赛的作弊扣分应当一并取消，
    否则用户会背着永远无法归因、也无法申辩的扣分。
    返回被清理的条数。
    """
    own = False
    if conn is None:
        conn = get_db(); own = True
    try:
        rows = conn.execute("SELECT id, contest_id FROM user_penalties").fetchall()
        dead = []
        for r in rows:
            cid = r['contest_id']
            if not cid:
                continue
            exists = conn.execute("SELECT id FROM contests WHERE id=?", (cid,)).fetchone()
            if not exists:
                dead.append(r['id'])
        if dead:
            q = ','.join('?' * len(dead))
            conn.execute("DELETE FROM user_penalties WHERE id IN (%s)" % q, dead)
            conn.commit()
        return len(dead)
    except Exception:
        return 0
    finally:
        if own:
            try:
                conn.close()
            except Exception:
                pass


# ==========================================================
#  HTML 作品实时同步（SSE 广播）
#  --------------------------------------------------
#  结构：_HTML_HUB[(作品id, 存档槽)] = [Queue, ...]
#  存档槽 slot：独立存档 = user_id；共享存档 = 0（所有人同一槽）
#  写入走原 /api/html_store POST，写库成功后顺带广播；
#  SSE 只负责推，不参与写。
# ==========================================================
_HTML_HUB = {}
_HTML_HUB_LOCK = threading.Lock()
_HTML_HB_SEC = 20          # 心跳间隔（秒），防中间代理掐连接
_HTML_QMAX = 64            # 单连接待发消息队列上限，防内存爆


def _hub_publish(hid, slot, payload):
    """向同一作品同一存档槽的所有在线连接广播"""
    with _HTML_HUB_LOCK:
        qs = list(_HTML_HUB.get((hid, slot), []))
    if not qs:
        return 0
    n = 0
    for q in qs:
        try:
            q.put_nowait(payload)
            n += 1
        except Exception:
            # 队列满：丢弃最旧的一条再塞，保证新数据优先
            try:
                q.get_nowait()
                q.put_nowait(payload)
                n += 1
            except Exception:
                pass
    return n


def _hub_subscribe(hid, slot):
    q = _queue.Queue(maxsize=_HTML_QMAX)
    with _HTML_HUB_LOCK:
        _HTML_HUB.setdefault((hid, slot), []).append(q)
    return q


def _hub_unsubscribe(hid, slot, q):
    with _HTML_HUB_LOCK:
        arr = _HTML_HUB.get((hid, slot))
        if not arr:
            return
        try:
            arr.remove(q)
        except Exception:
            pass
        if not arr:
            _HTML_HUB.pop((hid, slot), None)


def _html_live_on(hid):
    """该作品是否开启了实时联机同步"""
    try:
        conn = get_db()
        r = conn.execute("SELECT live_sync FROM html_pages WHERE id=?", (hid,)).fetchone()
        conn.close()
        return bool(r and (r['live_sync'] or 0))
    except Exception:
        return False


def _ensure_html_rev():
    """html_storage 增加 rev 版本号列（老库自动迁移）"""
    try:
        conn = get_db()
        cols = [r['name'] for r in conn.execute("PRAGMA table_info(html_storage)").fetchall()]
        if 'rev' not in cols:
            conn.execute("ALTER TABLE html_storage ADD COLUMN rev INTEGER DEFAULT 0")
            conn.commit()
        conn.close()
    except Exception:
        pass
    # html_pages 增加 live_sync（是否开启实时联机同步）
    try:
        conn = get_db()
        cols = [r['name'] for r in conn.execute("PRAGMA table_info(html_pages)").fetchall()]
        if 'live_sync' not in cols:
            conn.execute("ALTER TABLE html_pages ADD COLUMN live_sync INTEGER DEFAULT 0")
            conn.commit()
        conn.close()
    except Exception:
        pass



def init_db():
    conn = get_db()
    conn.execute('''CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        student_id TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL,
        name TEXT,
        banned INTEGER DEFAULT 0,
        pwd_hash TEXT,
        is_subadmin INTEGER DEFAULT 0,
        can_publish INTEGER DEFAULT 0)''')
    conn.execute('''CREATE TABLE IF NOT EXISTS questions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        subject TEXT, title TEXT, question TEXT,
        option_a TEXT, option_b TEXT, option_c TEXT, option_d TEXT,
        answer TEXT, explanation TEXT, difficulty TEXT,
        uploader TEXT, upload_time TEXT,
        verified INTEGER DEFAULT 0, uploader_id INTEGER,
        alt_answers TEXT, image TEXT)''')
    conn.execute('''CREATE TABLE IF NOT EXISTS records (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER, question_id INTEGER,
        user_answer TEXT, correct INTEGER, time TEXT)''')
    conn.execute('''CREATE TABLE IF NOT EXISTS materials (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        subject TEXT, filename TEXT, uploader TEXT, time TEXT,
        uploader_id INTEGER, size INTEGER DEFAULT 0, orig_name TEXT,
        folder_id INTEGER DEFAULT 0, is_pinned INTEGER DEFAULT 0, tags TEXT)''')
    conn.execute('''CREATE TABLE IF NOT EXISTS team_folders (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        team_id INTEGER, name TEXT, parent_id INTEGER DEFAULT 0,
        created_by INTEGER, created_at TEXT)''')

    # ---- 比赛 ----
    conn.execute('''CREATE TABLE IF NOT EXISTS contests (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        title TEXT, description TEXT,
        ctype TEXT DEFAULT 'practice',
        start_time TEXT, end_time TEXT,
        duration INTEGER DEFAULT 0,
        invite_code TEXT,
        owner_id INTEGER,
        created_at TEXT,
        config_text TEXT,
        show_answer INTEGER DEFAULT 1,
        no_exit INTEGER DEFAULT 1,
        cheat_max_switch INTEGER,
        cheat_max_away INTEGER)''')
    conn.execute('''CREATE TABLE IF NOT EXISTS contest_problems (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        contest_id INTEGER,
        ref_qid INTEGER,
        qtype TEXT, title TEXT, content TEXT,
        option_a TEXT, option_b TEXT, option_c TEXT, option_d TEXT,
        answer TEXT, score INTEGER DEFAULT 10,
        order_index INTEGER DEFAULT 0, alt_answers TEXT, image TEXT,
        judge_mode INTEGER DEFAULT 1, rubric TEXT)''')
    conn.execute('''CREATE TABLE IF NOT EXISTS contest_participants (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        contest_id INTEGER, user_id INTEGER,
        joined_at TEXT, started_at TEXT, deadline TEXT,
        cheated INTEGER DEFAULT 0, locked INTEGER DEFAULT 0,
        switch_count INTEGER DEFAULT 0, cheat_reason TEXT, cheat_at TEXT,
        submitted INTEGER DEFAULT 0,
        exempted INTEGER DEFAULT 0, exempt_at TEXT, exempt_by INTEGER, exempt_note TEXT)''')
    conn.execute('''CREATE TABLE IF NOT EXISTS papers (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        title TEXT, description TEXT,
        owner_id INTEGER,
        duration INTEGER DEFAULT 0,
        password TEXT,
        created_at TEXT,
        config_text TEXT,
        total_score INTEGER DEFAULT 0,
        show_explanation INTEGER DEFAULT 0,
        allow_retake INTEGER DEFAULT 1)''')
    conn.execute('''CREATE TABLE IF NOT EXISTS paper_problems (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        paper_id INTEGER,
        ref_qid INTEGER,
        qtype TEXT, title TEXT, content TEXT,
        option_a TEXT, option_b TEXT, option_c TEXT, option_d TEXT,
        answer TEXT, score INTEGER DEFAULT 10,
        order_index INTEGER DEFAULT 0, alt_answers TEXT,
        judge_mode INTEGER DEFAULT 1, rubric TEXT,
        explanation TEXT, grading TEXT)''')
    conn.execute('''CREATE TABLE IF NOT EXISTS paper_answers (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        paper_id INTEGER, problem_id INTEGER, user_id INTEGER,
        answer TEXT, auto_score REAL, judge_score REAL,
        self_score REAL, self_reason TEXT,
        correct INTEGER DEFAULT 0, submitted_at TEXT,
        attempt INTEGER DEFAULT 1)''')
    conn.execute('''CREATE TABLE IF NOT EXISTS paper_drafts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        paper_id INTEGER, user_id INTEGER, problem_id INTEGER,
        answer TEXT, self_score REAL, self_reason TEXT, updated_at TEXT)''')
    conn.execute("""CREATE UNIQUE INDEX IF NOT EXISTS idx_pd
        ON paper_drafts(paper_id, user_id, problem_id)""")
    conn.execute('''CREATE TABLE IF NOT EXISTS paper_sessions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        paper_id INTEGER, user_id INTEGER,
        started_at TEXT, submitted_at TEXT,
        total_score REAL DEFAULT 0, full_score INTEGER DEFAULT 0,
        correct_count INTEGER DEFAULT 0)''')
    conn.execute('''CREATE TABLE IF NOT EXISTS wrong_questions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER, question_id INTEGER,
        ref_qid INTEGER, source TEXT,
        qtype TEXT, title TEXT, content TEXT,
        option_a TEXT, option_b TEXT, option_c TEXT, option_d TEXT,
        answer TEXT, alt_answers TEXT,
        user_answer TEXT, added_at TEXT,
        mastered INTEGER DEFAULT 0, redo_times INTEGER DEFAULT 0)''')
    conn.execute('''CREATE TABLE IF NOT EXISTS announcements (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        title TEXT, content TEXT, enabled INTEGER DEFAULT 0,
        updated_at TEXT, updated_by INTEGER)''')
    conn.execute('''CREATE TABLE IF NOT EXISTS announcement_reads (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER, ann_id INTEGER, read_at TEXT)''')
    conn.execute('''CREATE TABLE IF NOT EXISTS contest_announcements (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        contest_id INTEGER, title TEXT, content TEXT,
        author_id INTEGER, created_at TEXT)''')
    conn.execute('''CREATE TABLE IF NOT EXISTS contest_ann_reads (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER, ca_id INTEGER, read_at TEXT)''')
    conn.execute('''CREATE TABLE IF NOT EXISTS user_penalties (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER, contest_id INTEGER,
        points INTEGER DEFAULT 0, reason TEXT, created_at TEXT)''')
    conn.execute('''CREATE TABLE IF NOT EXISTS contest_answers (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        contest_id INTEGER, problem_id INTEGER, user_id INTEGER,
        answer_text TEXT, answer_image TEXT,
        auto_score REAL, judge_score REAL,
        judged_by INTEGER, judged_at TEXT, judge_comment TEXT,
        submitted_at TEXT)''')
    conn.execute('''CREATE TABLE IF NOT EXISTS contest_judges (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        contest_id INTEGER, user_id INTEGER)''')
    conn.execute('''CREATE TABLE IF NOT EXISTS settings (
        key TEXT PRIMARY KEY, value TEXT)''')
    conn.execute('''CREATE TABLE IF NOT EXISTS reports (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        material_id INTEGER, reporter_id INTEGER,
        reason TEXT, created_at TEXT,
        status INTEGER DEFAULT 0, handled_by INTEGER, handled_at TEXT,
        target_type TEXT DEFAULT 'material', target_id INTEGER)''')
    conn.execute('''CREATE TABLE IF NOT EXISTS posts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        title TEXT, content TEXT, author_id INTEGER,
        created_at TEXT, updated_at TEXT,
        pinned INTEGER DEFAULT 0, view_count INTEGER DEFAULT 0)''')
    conn.execute('''CREATE TABLE IF NOT EXISTS comments (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        post_id INTEGER, author_id INTEGER,
        content TEXT, created_at TEXT)''')
    conn.execute('''CREATE TABLE IF NOT EXISTS problem_sets (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT, description TEXT,
        owner_id INTEGER, is_official INTEGER DEFAULT 0,
        created_at TEXT)''')
    conn.execute('''CREATE TABLE IF NOT EXISTS problem_set_items (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        set_id INTEGER, question_id INTEGER, order_index INTEGER)''')
    # ---- 团队 ----
    conn.execute('''CREATE TABLE IF NOT EXISTS teams (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT, description TEXT, notice TEXT,
        owner_id INTEGER, created_at TEXT,
        join_mode TEXT DEFAULT 'open')''')
    conn.execute('''CREATE TABLE IF NOT EXISTS team_members (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        team_id INTEGER, user_id INTEGER,
        role TEXT DEFAULT 'member', joined_at TEXT)''')
    # 团队功能模块开关：空/NULL 表示全部开启（老团队兼容）
    if not col_exists(conn, 'teams', 'modules'):
        conn.execute("ALTER TABLE teams ADD COLUMN modules TEXT")
    # 加入申请（需创建者或团队管理员审核）
    conn.execute('''CREATE TABLE IF NOT EXISTS html_storage (
        hid INTEGER, user_id INTEGER, data TEXT, updated_at TEXT,
        PRIMARY KEY (hid, user_id))''')
    # 共享存档：user_id = 0 表示「所有人共用一份」
    conn.execute('''CREATE TABLE IF NOT EXISTS html_pages (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        title TEXT, content TEXT,
        owner_id INTEGER, owner_name TEXT,
        team_id INTEGER, verified INTEGER DEFAULT 0,
        verified_by INTEGER, verified_at TEXT,
        created_at TEXT, views INTEGER DEFAULT 0,
        live_sync INTEGER DEFAULT 0)''')
    conn.execute('''CREATE TABLE IF NOT EXISTS team_join_requests (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        team_id INTEGER, user_id INTEGER,
        message TEXT, status INTEGER DEFAULT 0,
        created_at TEXT, handled_by INTEGER, handled_at TEXT)''')
    # EVENT_V1：活动页（只有主管理员能上传 HTML，页面铺满导航栏以下整屏）
    conn.execute('''CREATE TABLE IF NOT EXISTS event_pages (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        slug TEXT UNIQUE, title TEXT, content TEXT,
        enabled INTEGER DEFAULT 0,
        updated_at TEXT, updated_by INTEGER)''')
    # 活动寄语：每人 1 句（UNIQUE），公开时间到点后全站可见
    conn.execute('''CREATE TABLE IF NOT EXISTS event_messages (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        slug TEXT, user_id INTEGER, user_name TEXT, content TEXT,
        created_at TEXT, UNIQUE(slug, user_id))''')
    # 活动奖励领取记录：同一活动每人只发一次（主题 + 学币）
    conn.execute('''CREATE TABLE IF NOT EXISTS event_claims (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        slug TEXT, user_id INTEGER, theme_key TEXT, coins INTEGER,
        created_at TEXT, UNIQUE(slug, user_id))''')
    conn.execute('''CREATE TABLE IF NOT EXISTS login_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER, student_id TEXT, user_name TEXT,
        ip TEXT, ip_raw TEXT, ua TEXT, device TEXT,
        success INTEGER DEFAULT 0, fail_reason TEXT,
        created_at TEXT)''')
    conn.commit()
    conn.execute("INSERT OR IGNORE INTO settings (key,value) VALUES ('max_upload_mb','100')")
    conn.execute("INSERT OR IGNORE INTO settings (key,value) VALUES ('chunk_mb','8')")
    conn.execute("INSERT OR IGNORE INTO settings (key,value) VALUES ('direct_mb','32')")
    conn.execute("INSERT OR IGNORE INTO settings (key,value) VALUES ('timeout_per_mb','15')")
    conn.execute("INSERT OR IGNORE INTO settings (key,value) VALUES ('timeout_base','30')")
    conn.execute("INSERT OR IGNORE INTO settings (key,value) VALUES ('upload_parallel','1')")
    conn.execute("INSERT OR IGNORE INTO settings (key,value) VALUES ('speed_limit_mb','0')")
    # 一次性迁移：v35 曾默认并发 3；实测并发只是把数据塞进缓冲、进度虚高，
    # v36 回到串行（每片等回包）。只迁一次，之后尊重用户设置。
    try:
        _m = conn.execute("SELECT value FROM settings WHERE key='upload_parallel_v36'").fetchone()
        if not _m:
            _cur = conn.execute("SELECT value FROM settings WHERE key='upload_parallel'").fetchone()
            if _cur and str(_cur['value']) == '3':
                conn.execute("UPDATE settings SET value='1' WHERE key='upload_parallel'")
            conn.execute("INSERT OR IGNORE INTO settings (key,value) VALUES ('upload_parallel_v36','1')")
    except Exception:
        pass
    conn.commit()

    if not conn.execute("SELECT * FROM users WHERE student_id='admin'").fetchone():
        # 空库首次初始化：随机强口令写入 .admin_initial_pwd，绝不内置弱口令
        _pf = os.path.join(BASE_DIR, '.admin_initial_pwd')
        try:
            with open(_pf, 'r', encoding='utf-8') as f:
                _ap = f.read().strip()
        except Exception:
            _ap = ''
        if not _ap:
            _ap = _secrets.token_urlsafe(18)
            try:
                with open(_pf, 'w', encoding='utf-8') as f:
                    f.write(_ap)
            except Exception:
                pass
        conn.execute("INSERT INTO users (student_id,password,name,pwd_hash) VALUES (?,?,?,?)",
                     ('admin', '', '管理员', generate_password_hash(_ap)))

    now = datetime.now().strftime('%Y-%m-%d %H:%M')
    sample = [
        ('Python', '函数定义关键字', 'Python中哪个关键字用于定义函数？', 'func', 'def', 'function', 'define', 'B', 'def 是 define function 的缩写', '入门'),
        ('Python', '列表索引', 'list[0] 访问的是？', '第一个元素', '最后一个元素', '报错', 'None', 'A', 'Python 索引从 0 开始', '入门'),
        ('数学', '幂函数积分', '∫2x dx = ?', 'x²+C', '2x²+C', 'x+C', '2+C', 'A', '幂函数积分公式 ∫xⁿdx = xⁿ⁺¹/(n+1) + C', '普及−'),
        ('数学', '链式求导', 'd/dx [sin(x²)] = ?', 'cos(x²)', '2x·cos(x²)', '2x·sin(x²)', 'x·cos(x²)', 'B', '复合函数求导：sin(x²)′ = cos(x²)·2x', '普及/提高−'),
        ('数据结构', '栈的性质', '栈的出栈顺序特点是？', '先进先出', '后进先出', '随机', '按优先级', 'B', '栈是 LIFO（Last In First Out）结构', '入门'),
        ('数据结构', '二叉树遍历', '已知前序和中序遍历，可以确定什么？', '只能确定树高', '可以唯一确定二叉树', '只能确定叶子数', '无法确定', 'B', '前序定根，中序分左右子树，可唯一重建', '普及+/提高'),
    ]
    for s in sample:
        if not conn.execute("SELECT id FROM questions WHERE question=?", (s[2],)).fetchone():
            conn.execute("""INSERT INTO questions
                (subject,title,question,option_a,option_b,option_c,option_d,answer,explanation,difficulty,uploader,upload_time,verified)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7], s[8], s[9], '管理员', now, 1))
    conn.commit()
    conn.close()
    migrate()


# ---- 启动前的数据保护 ----
auto_backup_db()
recover_if_empty()

init_db()
_ensure_html_rev()   # html_storage 版本号列（老库自动迁移）


def print_db_status():
    """启动时打印数据库状态，方便排查"数据不见了"的问题"""
    try:
        size = os.path.getsize(DB) if os.path.exists(DB) else 0
        conn = sqlite3.connect(DB)
        conn.row_factory = sqlite3.Row
        u = conn.execute("SELECT COUNT(*) c FROM users").fetchone()['c']
        q = conn.execute("SELECT COUNT(*) c FROM questions").fetchone()['c']
        m = conn.execute("SELECT COUNT(*) c FROM materials").fetchone()['c']
        ps = conn.execute("SELECT COUNT(*) c FROM posts").fetchone()['c']
        r = conn.execute("SELECT COUNT(*) c FROM records").fetchone()['c']
        conn.close()
        print('=' * 58)
        print('  DATABASE STATUS')
        print('=' * 58)
        print('  Path   : %s' % DB)
        print('  Size   : %d bytes' % size)
        print('  Users  : %d' % u)
        print('  Quest. : %d' % q)
        print('  Files  : %d' % m)
        print('  Posts  : %d' % ps)
        print('  Records: %d' % r)
        print('-' * 58)
        if size == 0:
            print('  WARNING: database file is EMPTY (0 bytes)!')
            print('           Data was lost. Check backups folder.')
        elif u <= 1 and q <= 6:
            print('  NOTE: Only default data present.')
            print('        If you had more data, it was lost.')
        print('=' * 58)
        print()
    except Exception as e:
        print('[启动诊断] 读取状态失败：%s' % e)


print_db_status()

# 修复历史数据：把 'YYYY-MM-DDTHH:MM' 归一化为 'YYYY-MM-DD HH:MM'
# 注意：此处在模块早期执行，norm_dt 尚未定义，故内联实现
try:
    def _norm_t(v):
        v = '' if v is None else str(v).strip()
        if len(v) > 10 and v[10] in ('T', 't'):
            v = v[:10] + ' ' + v[11:]
        return v[:16]
    _c = get_db()
    _fixed = 0
    for r in _c.execute("SELECT id,start_time,end_time FROM contests").fetchall():
        _ns, _ne = _norm_t(r['start_time']), _norm_t(r['end_time'])
        if _ns != (r['start_time'] or '') or _ne != (r['end_time'] or ''):
            _c.execute("UPDATE contests SET start_time=?, end_time=? WHERE id=?", (_ns, _ne, r['id']))
            _fixed += 1
    _c.commit(); _c.close()
    if _fixed:
        print('[时间修复] 已归一化 %d 场比赛的时间格式（T -> 空格）' % _fixed)
except Exception as _e:
    print('[时间修复] 跳过：%s' % _e)


# 清理指向已删除比赛的作弊扣分（历史遗留数据）
try:
    _n = clean_orphan_penalties()
    if _n:
        print('[反作弊] 已取消 %d 条孤儿扣分记录（对应比赛已被删除）' % _n)
        print('=' * 58)
        print()
except Exception as _e:
    print('[反作弊] 孤儿扣分清理跳过：%s' % _e)

# ---- 修正历史脏草稿：旧版前端把自评内容误写进作答字段（只跑一次）----
try:
    _c = get_db()
    if _c.execute("SELECT value FROM settings WHERE key='draft_cleanup_v1'").fetchone():
        raise RuntimeError('already migrated')
    _dirty = _c.execute("""
        SELECT d.id FROM paper_drafts d
        JOIN paper_problems pr ON pr.id = d.problem_id
        WHERE pr.qtype='subjective'
          AND d.answer IS NOT NULL AND d.answer <> ''
          AND d.answer = IFNULL(d.self_reason,'')
    """).fetchall()
    _dn = len(_dirty)
    if _dn:
        _c.execute("""
            UPDATE paper_drafts SET answer=''
            WHERE id IN (
              SELECT d.id FROM paper_drafts d
              JOIN paper_problems pr ON pr.id = d.problem_id
              WHERE pr.qtype='subjective'
                AND d.answer IS NOT NULL AND d.answer <> ''
                AND d.answer = IFNULL(d.self_reason,'')
            )
        """)
        _c.execute("INSERT OR REPLACE INTO settings(key,value) VALUES('draft_cleanup_v1','1')")
        _c.commit()
        print('[草稿修复] 已清理 %d 条被自评内容污染的作答（原文无法找回，已置空）' % _dn)
    else:
        _c.execute("INSERT OR REPLACE INTO settings(key,value) VALUES('draft_cleanup_v1','1')")
        _c.commit()
    _c.close()
except Exception as _e:
    print('[草稿修复] 跳过：%s' % _e)


def fmt_qid(qid):
    return "#T%05d" % qid


app.jinja_env.globals['fmt_qid'] = fmt_qid
app.jinja_env.globals['QTYPE'] = QTYPE


# ---------- 登录 ----------
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'


class User(UserMixin):
    def __init__(self, row):
        self.id = row['id']
        self.student_id = row['student_id']
        self.name = row['name']
        self.is_admin = (self.student_id == 'admin')
        self.is_subadmin = bool(row['is_subadmin']) if 'is_subadmin' in row.keys() else False
        # 副管理员：可审核题目、自己出题免审核
        self.can_review = self.is_admin or self.is_subadmin
        self.banned = row['banned']
        self.can_publish = bool(row['can_publish']) if 'can_publish' in row.keys() else False
        self.can_paper = bool(row['can_paper']) if 'can_paper' in row.keys() else False
        # 可发卷：主管理员、副管理员、被授权者
        self.can_make_paper = self.is_admin or self.is_subadmin or self.can_paper
        # 无账号团队成员：只能访问所属团队内部，不进排行榜、无个人主页
        self.user_type = (row['user_type'] if 'user_type' in row.keys() else None) or 'normal'
        self.is_guest = (self.user_type == 'guest')
        self.belong_team = (row['belong_team'] if 'belong_team' in row.keys() else None)


@login_manager.user_loader
def load_user(uid):
    conn = get_db()
    row = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    conn.close()
    return User(row) if row else None


def _ensure_guest_cols():
    """无账号团队成员所需字段（老库自动迁移）"""
    conn = get_db()
    if not col_exists(conn, 'users', 'user_type'):
        conn.execute("ALTER TABLE users ADD COLUMN user_type TEXT DEFAULT 'normal'")
    if not col_exists(conn, 'users', 'belong_team'):
        conn.execute("ALTER TABLE users ADD COLUMN belong_team INTEGER")
    if not col_exists(conn, 'users', 'created_by'):
        conn.execute("ALTER TABLE users ADD COLUMN created_by INTEGER")
    conn.commit(); conn.close()


try:
    _ensure_guest_cols()
except Exception:
    pass


@app.before_request
def kick_banned():
    if current_user.is_authenticated and getattr(current_user, 'banned', 0):
        logout_user()
        flash('你的账号已被管理员封禁')


# 无账号成员可访问的「非团队前缀」路由：这些是团队内容的实际详情页，
# 需按资源归属（team_id）判断是否属于 ta 所在的团队。
_GUEST_FREE_PATHS = {'/upload_question', '/batch_import', '/res'}   # 出题/批量导入（强制归属本团队）
# GUEST_REDIR_FIX：两个全局 before_request 钩子（guest_gate / force_weak_password_change）
# 共用的"无条件放行"路径。必须保持一致，否则访客改密流程会互相重定向死循环：
# guest_gate 把 /force_pwd 挡回团队页，force_weak_password_change 又把团队页弹回 /force_pwd。
_GATE_COMMON_FREE = {'/logout', '/terms', '/force_pwd', '/announcement/read'}  # GUEST_ANN_FIX_V1：公告"我知道了"必须放行，否则已读写不进去、每次都弹

# FEATURE_PATH_RULES_V1：功能禁用路径映射统一常量（feature_gate / _login_next_allowed 共用）
# 历史 bug：paper 写成 ('/paper/') 少了逗号 → 退化为字符串，被逐字符遍历成 '/'，
# 导致禁用 paper 后全站所有路径都被拦，/index 与 /login 形成无限重定向。
# 这里用 _norm_prefixes 兜底：任何单元素漏逗号都自动规整成 tuple，杜绝同类事故。
def _norm_prefixes(v):
    if isinstance(v, str):
        return (v,)
    try:
        return tuple(v)
    except TypeError:
        return (v,)


FEATURE_EXACT_PATHS = {
    '/upload': 'upload_material', '/upload_direct': 'upload_material',
    '/upload_queue': 'upload_material', '/upload_chunk': 'upload_material',
    '/upload_merge': 'upload_material', '/upload_check': 'upload_material',
    '/team/create': 'create_team',
    '/forum/new': 'publish_post', '/upload_question': 'publish_question',
    '/question/new': 'publish_question', '/html/new': 'publish_html',
    '/feedback': 'feedback', '/papers': 'paper',
}
FEATURE_PREFIX_RULES = tuple(
    (key, _norm_prefixes(prefixes))
    for key, prefixes in (
        ('publish_post',      ('/post/', '/comment/')),
        ('comment',           ('/comment/',)),
        ('publish_html',      ('/html/new',)),
        ('use_html',          ('/api/html_store/', '/api/html_stream/', '/platform/')),
        ('feedback',          ('/feedback/',)),
        ('contest',           ('/contest/', '/contests')),
        ('solve',             ('/question/', '/set/')),
        ('paper',             ('/paper/',)),
        ('res',               ('/res/', '/res')),
        ('download_material', ('/download/',)),
        ('use_html',          ('/html/',)),
    )
)


def _feature_of_path(path):
    """按统一规则返回路径对应的功能 key；非功能路径返回 None。"""
    if path in FEATURE_EXACT_PATHS:
        return FEATURE_EXACT_PATHS[path]
    for key, prefixes in FEATURE_PREFIX_RULES:
        for pre in prefixes:
            if not pre or path.startswith(pre):
                # /html/ 的编辑/发布/删除归 publish_html，不属于 use_html
                if key == 'use_html' and pre == '/html/':
                    seg = path[len('/html/'):]
                    if any(x in seg for x in ('/edit', '/new', '/publish', '/delete', '/storage')):
                        continue
                return key
    return None


_GUEST_TBL = {
    'post':     'posts',
    'set':      'problem_sets',
    'paper':    'papers',
    'question': 'questions',
    'download': 'materials',
    'preview':  'materials',     # LOGIN_NEXT_V1：预览页（含 raw/text/office 子接口）按资料归属判断
    'html':     'html_pages',
    'columns':  'team_columns',   # 团队专栏：按专栏所属团队判断
}


# ===== LOGIN_NEXT_V1：登录后回跳原页面（先登录 → 有权限才跳，否则回首页） =====
_LOGIN_NEXT_MAX = 512   # next 参数最大长度，防超长注入


def _safe_login_next(nxt):
    """把 next 规范成站内安全的相对 URL；不合法一律返回 ''（回首页）。
    防开放重定向：只收 / 开头、拒绝 //、拒绝反斜杠与控制字符、拒绝带 scheme/netloc。"""
    if not nxt or not isinstance(nxt, str):
        return ''
    nxt = nxt.strip()
    if not nxt or len(nxt) > _LOGIN_NEXT_MAX:
        return ''
    if not nxt.startswith('/') or nxt.startswith('//'):
        return ''
    if '\\' in nxt or any(ord(c) < 32 or ord(c) == 127 for c in nxt):
        return ''
    try:
        from urllib.parse import urlsplit, unquote
        p = urlsplit(nxt)
        if p.scheme or p.netloc:
            return ''
        # 解码后再查一次：/%2f%2fevil 这类编码斜杠在部分客户端会变成 //evil
        _decoded = unquote(p.path)
        if not _decoded.startswith('/') or _decoded.startswith('//') or '\\' in _decoded \
                or any(ord(c) < 32 or ord(c) == 127 for c in _decoded):
            return ''
        return p.path + (('?' + p.query) if p.query else '')
    except Exception:
        return ''


def _login_next_allowed(nxt, user):
    """严格校验：登录后这个账号能否访问 nxt 指向的页面。
    复用 guest_gate 的归属判定 + feature_gate 的功能禁用 + 管理员专属路径。
    返回 True/False；任何异常一律按"无权限"处理（fail-closed）。"""
    if not nxt:
        return False
    try:
        from urllib.parse import urlsplit
        path = urlsplit(nxt).path
        uid = getattr(user, 'id', None)
        is_admin = bool(getattr(user, 'is_admin', False))
        is_guest = bool(getattr(user, 'is_guest', False))

        # 1) 管理员专属页面：/admin 及 /admin/... 只允许管理账号
        if path == '/admin' or path.startswith('/admin/'):
            return is_admin

        # 2) 被禁用的功能（FEATURE_PATH_RULES_V1：与 feature_gate 共用同一映射）
        if not is_admin:
            feat = _feature_of_path(path)
            if feat and feat in _disabled_features(uid):
                return False

        # 3) 临时成员：完全复用 guest_gate 的归属判定
        if is_guest:
            tid = getattr(user, 'belong_team', None)
            if not tid:
                return False
            if path == '/team/%d' % tid or path.startswith('/team/%d/' % tid):
                return True
            if path.startswith('/static') or path.startswith('/uploads/') or path in _GATE_COMMON_FREE:
                return True
            if path == '/theme' or path.startswith('/api/theme/'):
                return True
            if path.startswith('/platform/') or path == '/api/platform/auth' \
                    or path.startswith('/api/platform/ping') or path.startswith('/api/platform/store') \
                    or path.startswith('/api/work_backend/'):
                return True
            if path.startswith('/api/html_store/') or path.startswith('/api/html_stream/'):
                return True
            r = guest_resource_team(path)  # 内部按路径解析资源归属团队（必须传纯路径）
            return r == -1 or r == tid

        # 4) 普通账号：资源详情页按归属团队判断（成员或管理可见）
        r = guest_resource_team(path)
        if r is None or r == -1:
            return True   # 非资源页 / 内部已按归属过滤的列表页，交给路由自身校验
        conn = get_db()
        try:
            return can_see_team(conn, r, uid, is_admin)
        finally:
            conn.close()
    except Exception:
        return False


def _resolve_login_target(nxt, user):
    """返回 (是否跳 next, 安全的 next)。两者都满足才回跳原页面。"""
    safe = _safe_login_next(nxt)
    if not safe:
        return False, ''
    if not _login_next_allowed(safe, user):
        return False, ''
    return True, safe


def guest_resource_team(path):
    """判断路径指向的资源属于哪个团队。
    返回：团队 id / -1（与团队无关，直接放行）/ None（查不到，拒绝）"""
    seg = [x for x in path.strip('/').split('/') if x]
    if not seg:
        return None
    head = seg[0]
    if head == 'qimg':            # 题目/试卷配图
        return -1
    if '/' + head in _GUEST_FREE_PATHS:
        return -1
    tbl = _GUEST_TBL.get(head)
    if not tbl:
        return None
    if len(seg) < 2:
        # 列表页本身（如 /columns）：内部已按归属上下文过滤，放行
        return -1 if head in ('columns',) else None
    # LOGIN_NEXT_V1：预览页子路由 /preview/text/<id>、/preview/raw/<key>、
    # /preview/office/<id>、/preview/pptimg/<id>/... 等，id 在第 3 段（raw 的 key 也带 id）
    if head == 'preview' and len(seg) >= 3:
        try:
            rid = int(seg[2])
        except Exception:
            return None  # 无法解析（如 /preview/raw/<文件名>）按拒绝处理，避免绕过归属校验
    else:
        try:
            rid = int(seg[1])
        except Exception:
            return None
    conn = get_db()
    try:
        row = conn.execute("SELECT team_id FROM %s WHERE id=?" % tbl, (rid,)).fetchone()
    except Exception:
        row = None
    conn.close()
    if not row:
        return None
    _tid = int(row['team_id'] or 0) if 'team_id' in row.keys() else 0
    # 公共区专栏（team_id=0）对无账号成员同样可见
    if head == 'columns' and _tid == 0:
        return -1
    return _tid


@app.before_request
def guest_gate():
    """无账号团队成员隔离：
    - 本团队页面 + 属于本团队的资源（帖子/题单/试卷/题目/资料）
    - 出题、批量导入（强制归属本团队）
    - 静态资源、退出登录
    其他一律挡回团队主页。"""
    if not current_user.is_authenticated:
        return
    if not getattr(current_user, 'is_guest', False):
        return
    path = request.path
    # GUEST_REDIR_FIX：改密页必须放行，否则与 force_weak_password_change 形成重定向死锁
    if (path.startswith('/static') or path.startswith('/uploads/')
            or path in _GATE_COMMON_FREE):
        return
    # GUEST_POLICY_V1：临时成员可换主题（装扮页与主题 API 全放行）
    if path == '/theme' or path.startswith('/api/theme/'):
        return
    # GUEST_POLICY_V1：临时成员可玩开放作品（公开平台），按匿名访客计名额；
    # 身份通过 platform_auth 的 is_guest 标注，由作品自行决定是否区别对待。
    if path.startswith('/platform/') or path == '/api/platform/auth' \
            or path.startswith('/api/platform/ping') or path.startswith('/api/platform/store') \
            or path.startswith('/api/work_backend/'):
        return
    # INBOX_V1：临时成员可看统一消息栏（仅自己团队群聊；私信/系统通知由路由内拦截）
    if path == '/inbox':
        return
    tid = getattr(current_user, 'belong_team', None)
    if not tid:
        # GUEST_ORPHAN_FIX：无归属的临时成员（所属团队已解散）安全退出，
        # 不能重定向到 /login——已登录状态会让 guest_gate 再挡一次，形成死循环白屏。
        flash('你所在的团队已解散，账号已失效，请重新登录或联系管理员')
        logout_user()
        try:
            session.pop(CTX_KEY, None)
        except Exception:
            pass
        return redirect(url_for('login'))
    # GUEST_ORPHAN_FIX：归属团队已不存在（残留脏数据）同样安全退出
    try:
        _c = get_db()
        _alive = _c.execute("SELECT 1 FROM teams WHERE id=?", (tid,)).fetchone()
        _c.close()
        if not _alive:
            flash('你所在的团队已不存在，账号已失效')
            logout_user()
            try:
                session.pop(CTX_KEY, None)
            except Exception:
                pass
            return redirect(url_for('login'))
    except Exception:
        pass
    # 团队页本身
    if path == '/team/%d' % tid or path.startswith('/team/%d/' % tid):
        return
    # HTML 作品存档接口：内部按作品归属团队校验，此处放行
    if path.startswith('/api/html_store/') or path.startswith('/api/html_stream/'):
        return
    r = guest_resource_team(path)
    if r == -1 or r == tid:
        return
    flash('你只能访问所属团队的内容')
    return redirect(url_for('team_home', tid=tid))


@app.before_request
def feature_gate():
    """FEATURE_GATE_V1：按人禁用功能。主管理员永远放行。
    用路径前缀统一映射，避免每个路由都要加判断、遗漏新入口。"""
    if not current_user.is_authenticated:
        return
    try:
        if current_user.is_admin:
            return
        dis = _disabled_features(current_user.id)
        if not dis:
            return
    except Exception:
        return
    p = request.path
    # FEATURE_PATH_RULES_V1：统一映射（含单元素元组防护），杜绝 paper 漏逗号引发的全站拦截
    feat = _feature_of_path(p)
    if feat and feat in dis:
        return _require_feature(feat)
    return


@app.before_request
def security_gate():
    """全局请求限流：单 IP 请求过密时临时封禁，防刷 / 防 DDoS"""
    # 静态资源与上传图片不参与限流统计，避免正常加载页面被误伤
    if request.path.startswith('/static') or request.path.startswith('/uploads/'):
        return
    ip = normalize_ip(client_ip())
    blocked, remain = is_ip_blocked(ip)
    if blocked:
        _purge()
        return render_template('blocked.html', remain=remain,
                               reason='请求过于频繁'), 429
    _trace_request(ip)   # RATE_TRACE_V1：诊断用，仅记 method+path
    if record_request(ip):
        return render_template('blocked.html', remain=DDOS_BLOCK_SECONDS,
                               reason='请求过于频繁，已临时限制'), 429


# ==========================================================
#      服务器运行状态采集（安全中心展示：CPU / 在线人数 / 请求数）
# ==========================================================
try:
    import psutil          # CPU / 内存占用，装了才有；没装就只显示请求类指标
except Exception:
    psutil = None

SRV_START       = time.time()   # 服务启动时刻
ONLINE_WINDOW   = 300           # 「在线」判定：5 分钟内有请求

_srv_lock     = threading.Lock()
_srv_req_total = 0              # 自启动累计请求数（不含静态资源）
_srv_req_ts   = []              # 请求时间戳，滚动保留
_srv_online   = {}              # 已登录用户 uid -> 最后活跃时间
_srv_visitor  = {}              # 未登录访客 ip  -> 最后活跃时间
_srv_cpu      = None            # CPU 利用率（后台线程采样）
_srv_mem      = None            # 内存占用率
_srv_cpu_note = ''

def _srv_sampler():
    """后台采样线程：每 2 秒采一次 CPU/内存，避免页面请求被阻塞"""
    global _srv_cpu, _srv_mem
    if psutil is None:
        return
    try:
        psutil.cpu_percent(interval=None)      # 预热，首次采样才有基准
    except Exception:
        pass
    while True:
        # 采样必须在锁外：cpu_percent(interval=1) 会阻塞 1 秒，
        # 持锁会让每个请求的 _srv_stat 卡住整整 1 秒。
        try:
            cpu = psutil.cpu_percent(interval=1)
            mem = psutil.virtual_memory().percent
            with _srv_lock:
                _srv_cpu, _srv_mem = cpu, mem
        except Exception:
            pass
        time.sleep(2)

if psutil is not None and not getattr(app, '_srv_sampler_started', False):
    try:
        app._srv_sampler_started = True
        _t = threading.Thread(target=_srv_sampler, daemon=True)
        _t.start()
    except Exception:
        pass

@app.before_request
def _srv_stat():
    """统计请求数与在线人数（放在限流之后，被封禁的请求不计入）"""
    global _srv_req_total
    try:
        if request.path.startswith('/static'):
            return
        now = time.time()
        with _srv_lock:
            _srv_req_total += 1
            _srv_req_ts.append(now)
            if len(_srv_req_ts) > 6000:
                del _srv_req_ts[:3000]
            if current_user.is_authenticated:
                _srv_online[current_user.id] = now
            else:
                _srv_visitor[normalize_ip(client_ip())] = now
    except Exception:
        pass

def server_stats():
    """汇总当前服务器状态，供安全中心页面与轮询接口使用"""
    now = time.time()
    with _srv_lock:
        total = _srv_req_total
        ts = list(_srv_req_ts)
        on_d = dict(_srv_online)
        vi_d = dict(_srv_visitor)
        cpu, mem = _srv_cpu, _srv_mem
    # 后台线程还没采到第一帧时（刚启动），临时同步采一次，避免页面显示「—」
    if cpu is None and psutil is not None:
        try:
            cpu = psutil.cpu_percent(interval=0.3)
            mem = psutil.virtual_memory().percent
        except Exception:
            pass
    cut = now - ONLINE_WINDOW
    users = {k: v for k, v in on_d.items() if v >= cut}
    vis   = {k: v for k, v in vi_d.items() if v >= cut}
    # 定期清理，避免内存里堆满过期条目
    with _srv_lock:
        for k in [k for k, v in _srv_online.items() if v < cut]:
            _srv_online.pop(k, None)
        for k in [k for k, v in _srv_visitor.items() if v < cut]:
            _srv_visitor.pop(k, None)
    # 在线用户名
    names = []
    if users:
        try:
            conn = get_db()
            q = ','.join('?' * len(users))
            rows = conn.execute(
                "SELECT id, COALESCE(NULLIF(name,''),student_id) nm FROM users WHERE id IN (%s)" % q,
                list(users.keys())).fetchall()
            conn.close()
            names = sorted([r['nm'] for r in rows])
        except Exception:
            names = []
    up = int(now - SRV_START)
    return {
        'cpu': cpu, 'mem': mem, 'psutil': psutil is not None,
        'req_total': total,
        'req_1m': sum(1 for x in ts if now - x <= 60),
        'req_5m': sum(1 for x in ts if now - x <= 300),
        'qps': round(sum(1 for x in ts if now - x <= 10) / 10.0, 2),
        'online_users': len(users), 'online_guests': len(vis),
        'online_names': names[:20],
        'window': ONLINE_WINDOW // 60,
        'uptime': up,
        'uptime_str': '%d 小时 %d 分' % (up // 3600, (up % 3600) // 60) if up >= 3600
                      else '%d 分 %d 秒' % (up // 60, up % 60),
    }

@app.route('/admin/security/stats')
@login_required
def admin_server_stats():
    """服务器状态轮询接口（仅主管理员）"""
    if not current_user.is_admin:
        return jsonify({'err': 'no permission'}), 403
    return jsonify(server_stats())


# ==========================================================
#      安全防护：登录失败锁定 + 请求限流（防刷 / 防 DDoS）
# ==========================================================
# 说明：状态保存在内存中，重启服务后清零（对本场景足够）
LOGIN_FAIL_LIMIT      = 5      # 同一 IP + 同一学号 连续失败多少次后锁定
LOGIN_LOCK_SECONDS    = 600    # 锁定时长：10 分钟
IP_SCAN_FAIL_LIMIT    = 15     # 同一 IP 对不同账号累计失败多少次后锁 IP（防扫号）
IP_SCAN_LOCK_SECONDS  = 600    # 锁定时长：10 分钟
REQ_WINDOW_SECONDS    = 60     # 限流统计窗口：60 秒
REQ_MAX_PER_WINDOW    = 240    # 单 IP 每窗口最大请求数
REQ_BURST_WINDOW      = 10     # 突发窗口：10 秒
REQ_BURST_MAX         = 60     # 突发窗口内最大请求数（防瞬间暴刷）
DDOS_BLOCK_SECONDS    = 300    # 触发限流后封禁时长：5 分钟

# ---------- 弱密码强制修改 ----------
# 管理员重置密码时会把密码设为 123456，这类弱密码必须强制用户改掉，
# 否则拿到重置后账号的人可以长期用弱密码登录（公共设备上风险尤其大）。
# 需要扩充弱密码字典时，直接往这个集合里加即可。
WEAK_PASSWORDS = {'123456', 'admin123', '000000', 'password', '12345678', 'abc123'}
FORCE_PWD_KEY = 'force_pwd'   # session 标记：处于"必须改密码"状态
LOGIN_NEXT_KEY = 'login_next'  # LOGIN_NEXT_V1：改完弱密码后要回跳的目标页


# ==========================================================
#      网络准入：IP / MAC 双判定 + 黑白名单 + 异地登录封控
# ==========================================================
# 三个可切换的开关（存 settings 表，管理员在安全中心改）：
#   acl_mode   黑名单 black（名单内禁止登录）/ 白名单 white（只有名单内可登录）
#   bind_mode  ip（只看IP）/ mac（只看MAC）/ both（两者都要对上）
#   geo_guard  异地登录封控开关：1 开启，检测到换 IP/MAC 就锁住等管理员放行
#   ip_seg     IP 比对粒度：full 全等 / seg 只比前三段（同一局域网算同地）
#
# ⚠️ 关于 MAC 的现实限制：浏览器出于隐私不提供网卡 MAC，网页 JS 拿不到。
#    只能在服务端对同网段做 ARP 反查（校园网/局域网有效）；
#    走内网穿透(cpolar)或跨网段时查不到，值为 'unknown'，按 mac_unknown 策略处理。
MAC_UNKNOWN = 'unknown'
_mac_cache = {}          # ip -> (mac, 时间戳)
_mac_cache_ttl = 120     # ARP 结果缓存 2 分钟，避免每次登录都执行 arp 命令
_mac_lock = threading.Lock()


def _decode_cmd(raw):
    """解码子进程输出。

    中文 Windows 的 arp/ipconfig 等命令输出是 GBK(cp936)，而 Python 3.15 起
    subprocess 的 text 模式默认按 UTF-8 解码，遇到 0xd5 这类 GBK 中文字节会
    抛 UnicodeDecodeError。更麻烦的是这个异常发生在 subprocess 内部的
    _readerthread 子线程里，外层 try/except 根本捕获不到，只会在控制台刷屏。
    所以这里统一拿 bytes 自己解码，多种编码依次尝试，全部失败也不抛异常。
    """
    if isinstance(raw, str):
        return raw
    if not raw:
        return ''
    for enc in ('utf-8', 'gbk', 'cp936', 'mbcs'):
        try:
            return raw.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
    return raw.decode('latin-1', errors='ignore')


def _read_arp_table(ip):
    """从系统 ARP 表反查 MAC。仅同网段（局域网/校园网）有效，跨网段查不到。"""
    try:
        norm = ip.replace('::ffff:', '')
        if norm in ('127.0.0.1', '::1', 'localhost'):
            return MAC_UNKNOWN
        if os.name == 'nt':
            # 不传 text=True：拿原始 bytes 自行解码，避免中文 Windows 的 GBK
            # 输出被子线程按 UTF-8 解码而抛 UnicodeDecodeError
            out = subprocess.run(['arp', '-a', norm], capture_output=True,
                                 timeout=2.5,
                                 creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
            txt = _decode_cmd(out.stdout)
            for line in txt.splitlines():
                if norm in line:
                    m = re.search(r'([0-9a-fA-F]{2}[-:]){5}[0-9a-fA-F]{2}', line)
                    if m:
                        return m.group(0).lower().replace('-', ':')
            return MAC_UNKNOWN
        # Linux / macOS：优先直接读内核 ARP 表，比调 arp 命令快且无需权限
        try:
            with open('/proc/net/arp') as f:
                for line in f.read().splitlines()[1:]:
                    parts = line.split()
                    if len(parts) >= 4 and parts[0] == norm:
                        mac = parts[3].lower()
                        if mac and mac != '00:00:00:00:00:00':
                            return mac
        except Exception:
            pass
        out = subprocess.run(['arp', '-n', norm], capture_output=True,
                             timeout=2.5)
        m = re.search(r'([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}',
                      _decode_cmd(out.stdout))
        return m.group(0).lower().replace('-', ':') if m else MAC_UNKNOWN
    except Exception:
        return MAC_UNKNOWN


def lookup_mac(ip):
    """带缓存的 MAC 反查。查不到返回 'unknown'（绝不抛异常，绝不阻塞登录）"""
    if not ip:
        return MAC_UNKNOWN
    with _mac_lock:
        rec = _mac_cache.get(ip)
        if rec and time.time() - rec[1] < _mac_cache_ttl:
            return rec[0]
    mac = _read_arp_table(ip)
    with _mac_lock:
        _mac_cache[ip] = (mac, time.time())
    return mac


def acl_setting(key, default):
    """读取网络准入相关设置（都存 settings 表）"""
    v = get_setting(key, None)
    return default if v is None else v


def ip_acl_key(ip, mode_seg):
    """按比对粒度把 IP 规约成比对用的 key"""
    if not ip:
        return ''
    s = ip.replace('::ffff:', '').strip()
    if mode_seg == 'seg' and s.count('.') == 3:
        return s.rsplit('.', 1)[0] + '.0/24'
    return s


def acl_entries(kind):
    """取某类名单条目，返回集合（小写）。kind: 'ip' / 'mac'"""
    try:
        conn = get_db()
        rows = conn.execute(
            "SELECT value FROM net_acl WHERE kind=?", (kind,)).fetchall()
        conn.close()
        return set((r['value'] or '').strip().lower() for r in rows if r['value'])
    except Exception:
        return set()


def acl_all():
    try:
        conn = get_db()
        rows = conn.execute(
            "SELECT * FROM net_acl ORDER BY kind, id DESC").fetchall()
        conn.close()
        return [dict(r) for r in rows]
    except Exception:
        return []


def ip_allowed(ip):
    """按当前黑白名单模式判断该 IP 是否允许登录。返回 (是否允许, 原因)"""
    mode = acl_setting('acl_mode', 'black')
    seg = acl_setting('ip_seg', 'full')
    entries = acl_entries('ip')
    if not entries:
        # 名单为空：黑名单模式等于不限制；白名单模式等于谁都进不来 —— 必须兜底放行管理员
        return (True, '') if mode == 'black' else (False, '白名单为空，且当前为白名单模式')
    key = ip_acl_key(ip, seg)
    hit = key in entries or (ip or '').strip().lower() in entries
    if mode == 'black':
        return (not hit, '该 IP 在黑名单中' if hit else '')
    return (hit, '' if hit else '该 IP 不在白名单中')


def mac_allowed(mac):
    """MAC 名单判定。查不到 MAC 时按 mac_unknown 策略放行或拒绝"""
    mode = acl_setting('acl_mode', 'black')
    entries = acl_entries('mac')
    if not entries:
        return (True, '') if mode == 'black' else (False, '白名单为空，且当前为白名单模式')
    if mac == MAC_UNKNOWN:
        # 拿不到 MAC（跨网段/穿透）：默认放行，避免把正常用户全挡在门外
        return (True, '')
    hit = mac in entries
    if mode == 'black':
        return (not hit, '该设备在黑名单中' if hit else '')
    return (hit, '' if hit else '该设备不在白名单中')


def net_gate_check(ip, mac):
    """准入总闸：按 bind_mode 组合 IP / MAC 判定。返回 (是否允许, 原因)"""
    bind = acl_setting('bind_mode', 'ip')
    if bind == 'ip':
        return ip_allowed(ip)
    if bind == 'mac':
        return mac_allowed(mac)
    # both：两者都要通过
    ok1, why1 = ip_allowed(ip)
    if not ok1:
        return False, why1
    return mac_allowed(mac)


def short_dev(v, n=10):
    """设备码很长，展示时截断便于阅读"""
    v = (v or '').strip()
    return v if len(v) <= n else v[:n] + '…'


MAX_TRUSTED_DEVICES = 10   # 每个账号最多可信任的设备数，防止无限膨胀
MAX_TRUSTED_IPS = 10       # 每个账号最多可信任的上网地点数


def trusted_rows(uid):
    """该账号已信任的设备列表"""
    try:
        conn = get_db()
        rows = conn.execute(
            "SELECT * FROM trusted_devices WHERE user_id=? ORDER BY id", (uid,)).fetchall()
        conn.close()
        return [dict(r) for r in rows]
    except Exception:
        return []


def trusted_sets(uid):
    """该账号已信任的 (设备码集合, MAC集合)"""
    devs, macs = set(), set()
    for r in trusted_rows(uid):
        d = (r.get('devid') or '').strip()
        m = (r.get('mac') or '').strip()
        if d:
            devs.add(d)
        if m and m != MAC_UNKNOWN:
            macs.add(m)
    return devs, macs


def trusted_count(uid):
    try:
        conn = get_db()
        n = conn.execute(
            "SELECT COUNT(*) c FROM trusted_devices WHERE user_id=?", (uid,)).fetchone()['c']
        conn.close()
        return n
    except Exception:
        return 0


def add_trusted_device(uid, devid='', mac='', ip='', label='', by='', ua=''):
    """把一台设备加入该账号的可信列表。已存在则只补空字段，返回 (ok, 说明)"""
    devid = (devid or '').strip()
    mac = (mac or '').strip()
    if not devid and (not mac or mac == MAC_UNKNOWN):
        return False, '缺少设备标识（既无设备码也无 MAC）'
    try:
        conn = get_db()
        n = conn.execute("SELECT COUNT(*) c FROM trusted_devices WHERE user_id=?",
                         (uid,)).fetchone()['c']
        if n >= MAX_TRUSTED_DEVICES:
            conn.close()
            return False, '已达上限（每个账号最多 %d 台）' % MAX_TRUSTED_DEVICES
        row = None
        if devid:
            row = conn.execute(
                "SELECT * FROM trusted_devices WHERE user_id=? AND devid=?",
                (uid, devid)).fetchone()
        if row is None and mac and mac != MAC_UNKNOWN:
            row = conn.execute(
                "SELECT * FROM trusted_devices WHERE user_id=? AND mac=?",
                (uid, mac)).fetchone()
        if row:
            conn.execute("UPDATE trusted_devices SET mac=COALESCE(NULLIF(mac,''), ?), "
                         "ip=?, ua=COALESCE(NULLIF(ua,''), ?) WHERE id=?",
                         (mac, ip or '', ua or '', row['id']))
            conn.commit(); conn.close()
            return True, '该设备已在信任列表中'
        conn.execute("INSERT INTO trusted_devices(user_id,devid,mac,ip,label,ua,created_by,created_at)"
                     " VALUES(?,?,?,?,?,?,?,?)",
                     (uid, devid, mac, ip or '', label or '', ua or '', by or '', now_str()))
        conn.commit(); conn.close()
        return True, '已加入信任列表'
    except Exception:
        return False, '写入失败'


def remove_trusted_device(uid, tid):
    """移除一台可信设备，返回是否真的删掉了"""
    try:
        conn = get_db()
        cur = conn.execute("DELETE FROM trusted_devices WHERE id=? AND user_id=?", (tid, uid))
        conn.commit()
        n = cur.rowcount if cur.rowcount is not None else 0
        conn.close()
        return n > 0
    except Exception:
        return False


def relabel_trusted_device(uid, tid, label):
    try:
        conn = get_db()
        cur = conn.execute("UPDATE trusted_devices SET label=? WHERE id=? AND user_id=?",
                           (label or '', tid, uid))
        conn.commit()
        n = cur.rowcount if cur.rowcount is not None else 0
        conn.close()
        return n > 0
    except Exception:
        return False


# ---------- 信任 IP（上网地点）：与"信任设备"分开管理 ----------

def trusted_ip_rows(uid):
    """该账号已信任的上网地点列表"""
    try:
        conn = get_db()
        rows = conn.execute(
            "SELECT * FROM trusted_ips WHERE user_id=? ORDER BY id", (uid,)).fetchall()
        conn.close()
        return [dict(r) for r in rows]
    except Exception:
        return []


def trusted_ip_set(uid):
    """该账号已信任的 IP 集合（按当前 ip_seg 粒度归一化后比对）"""
    seg = acl_setting('ip_seg', 'full')
    out = set()
    try:
        for r in trusted_ip_rows(uid):
            k = ip_acl_key(r.get('ip') or '', seg)
            if k:
                out.add(k)
    except Exception:
        pass
    return out


def add_trusted_ip(uid, ip, label='', by=''):
    """把一个上网地点加入该账号的信任 IP 列表（追加，不影响已有的）"""
    ip = normalize_ip(ip or '')
    if not ip:
        return False, 'IP 为空'
    try:
        conn = get_db()
        n = conn.execute("SELECT COUNT(*) c FROM trusted_ips WHERE user_id=?", (uid,)).fetchone()['c']
        if n >= MAX_TRUSTED_IPS:
            conn.close()
            return False, '已达上限（每个账号最多 %d 个）' % MAX_TRUSTED_IPS
        seg = acl_setting('ip_seg', 'full')
        key_new = ip_acl_key(ip, seg)
        exists = False
        for r in conn.execute("SELECT id, ip FROM trusted_ips WHERE user_id=?", (uid,)).fetchall():
            if ip_acl_key(r['ip'] or '', seg) == key_new:
                exists = True
                break
        if exists:
            conn.close()
            return True, '该上网地点已在信任列表中'
        conn.execute("INSERT INTO trusted_ips(user_id,ip,label,created_by,created_at)"
                     " VALUES(?,?,?,?,?)", (uid, ip, label or '', by or '', now_str()))
        conn.commit(); conn.close()
        return True, '已加入信任 IP'
    except Exception:
        return False, '写入失败'


def remove_trusted_ip(uid, tid):
    try:
        conn = get_db()
        cur = conn.execute("DELETE FROM trusted_ips WHERE id=? AND user_id=?", (tid, uid))
        conn.commit()
        n = cur.rowcount if cur.rowcount is not None else 0
        conn.close()
        return n > 0
    except Exception:
        return False


def relabel_trusted_ip(uid, tid, label):
    try:
        conn = get_db()
        cur = conn.execute("UPDATE trusted_ips SET label=? WHERE id=? AND user_id=?",
                           (label or '', tid, uid))
        conn.commit()
        n = cur.rowcount if cur.rowcount is not None else 0
        conn.close()
        return n > 0
    except Exception:
        return False


def auto_learn_trusted_ip(uid):
    """该账号还没有任何信任 IP 时，自动把"登录次数排名第一"的 IP 记进来。

    只统计成功登录的记录，避免把攻击者的 IP 学成可信地点。
    返回 (是否新增, IP 或 None)
    """
    try:
        conn = get_db()
        n = conn.execute("SELECT COUNT(*) c FROM trusted_ips WHERE user_id=?", (uid,)).fetchone()['c']
        if n:
            conn.close()
            return False, None
        row = conn.execute(
            "SELECT ip, COUNT(*) c FROM login_logs "
            "WHERE user_id=? AND success=1 AND ip IS NOT NULL AND ip!='' "
            "GROUP BY ip ORDER BY c DESC, id DESC LIMIT 1", (uid,)).fetchone()
        conn.close()
        if not row or not row['ip']:
            return False, None
        ok, _why = add_trusted_ip(uid, row['ip'], label='常用地点（自动）', by='auto')
        return ok, row['ip']
    except Exception:
        return False, None


def same_place(old_ip, new_ip, old_mac, new_mac, old_dev='', new_dev='', uid=0):
    """判断本次登录是否是"异地"。返回 (是否同地, 变化描述)

    geo_bind 决定异地封控看什么（与黑白名单的 bind_mode 相互独立）：
      ip     只看 IP —— 换网络就封（家里/机房来回切会频繁触发）
      device 只看设备识别码 —— 同一台设备换任何网络都不封（适合各自在家登录）
      both   IP 与设备都要对上 —— 任一变化即封（最严）
    设备码拿不到时（新设备首次登录、清了缓存）退回局域网 MAC；
    再拿不到则按 dev_strict 决定放行还是算异常。
    """
    bind = acl_setting('geo_bind', 'ip')
    seg = acl_setting('ip_seg', 'full')
    strict = acl_setting('dev_strict', '0') == '1'
    changes = []
    if bind in ('ip', 'both'):
        a = ip_acl_key(old_ip, seg)
        b = ip_acl_key(new_ip, seg)
        if a and b and a != b:
            # 多信任 IP：只要是管理员放行过、或本人登记过的上网地点，一律视为同地
            _tips = trusted_ip_set(uid) if uid else set()
            if b in _tips:
                pass                            # 已在信任列表中
            else:
                changes.append('IP 由 %s 变为 %s' % (old_ip or '未知', new_ip or '未知'))
    if bind in ('device', 'both'):
        _om = (old_mac or '').strip()      # 'unknown' 等于没查到，一律当空处理
        _nm = (new_mac or '').strip()
        if _om == MAC_UNKNOWN:
            _om = ''
        if _nm == MAC_UNKNOWN:
            _nm = ''
        od = (old_dev or '').strip() or _om
        nd = (new_dev or '').strip() or _nm
        # 多信任设备：只要是管理员放行过的设备 / MAC，一律视为同地
        tdevs, tmacs = trusted_sets(uid) if uid else (set(), set())
        if nd and nd in tdevs:
            pass                            # 已在信任列表中
        elif nd and od and nd == od:
            pass                            # 与上次同一台
        elif od and not nd:
            # 已知设备，这次却没带设备码（换了浏览器 / 清了缓存 / 无痕模式）
            if strict:
                changes.append('未能识别到原设备（设备码缺失），疑似更换设备')
        elif od and nd and od != nd and od != MAC_UNKNOWN and nd != MAC_UNKNOWN:
            if _nm and _nm in tmacs:
                pass                        # 设备码虽新，MAC 仍是信任过的机器
            else:
                changes.append('设备 由 %s 变为 %s' % (short_dev(od), short_dev(nd)))
    return (not changes), '；'.join(changes)


DEV_COOKIE = 'devid'


def current_devid():
    """读取浏览器带过来的设备识别码（服务端下发的长期 cookie）"""
    try:
        return (request.cookies.get(DEV_COOKIE) or '').strip()
    except Exception:
        return ''


def stamp_device(resp, uid, dev):
    """登录成功后给浏览器盖章：没有就新发一个，并记到账号上作为下次比对的基准"""
    try:
        if not dev:
            dev = uuid.uuid4().hex
        resp.set_cookie(DEV_COOKIE, dev, max_age=365 * 24 * 3600,
                        httponly=True, samesite='Lax')
        conn = get_db()
        row = conn.execute("SELECT devid FROM users WHERE id=?", (uid,)).fetchone()
        old = (row['devid'] if row else '') or ''
        # 已被封控/换设备时不要把新设备码覆盖成基准，基准只在首次登记或管理员放行时写
        conn.execute("UPDATE users SET devid=? WHERE id=?", (dev if not old else old, uid))
        conn.commit(); conn.close()
        # 多信任设备：首次登录即登记这台；老账号的旧基准也补进信任表，避免升级后被自己锁住
        try:
            base = old or dev
            if base:
                add_trusted_device(uid, devid=base, label='首次登记',
                                   by='system', ua=(request.headers.get('User-Agent') or '')[:200])
        except Exception:
            pass
    except Exception:
        pass
    return resp


def guard_pending_for(uid):
    """该账号是否已有待处理的异地封控申请（避免重复插记录）"""
    try:
        conn = get_db()
        r = conn.execute(
            "SELECT id FROM login_guard WHERE user_id=? AND status='pending'",
            (uid,)).fetchone()
        conn.close()
        return r['id'] if r else None
    except Exception:
        return None


def create_guard(uid, sid, name, old_ip, new_ip, old_mac, new_mac, reason,
                 known_devid='', new_devid=''):
    try:
        conn = get_db()
        gid = guard_pending_for(uid)
        if gid:
            conn.execute(
                "UPDATE login_guard SET new_ip=?, new_mac=?, new_devid=?, reason=?, created_at=? WHERE id=?",
                (new_ip, new_mac, new_devid, reason, now_str(), gid))
        else:
            conn.execute(
                "INSERT INTO login_guard(user_id,student_id,user_name,known_ip,new_ip,"
                "known_mac,new_mac,known_devid,new_devid,reason,status,created_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,'pending',?)",
                (uid, sid, name, old_ip, new_ip, old_mac, new_mac,
                 known_devid, new_devid, reason, now_str()))
        conn.commit(); conn.close()
    except Exception:
        pass


@app.before_request
def force_weak_password_change():
    """处于"必须改密码"状态时，除改密页 / 退出 / 静态资源外一律拦下。"""
    if not current_user.is_authenticated:
        return
    if not session.get(FORCE_PWD_KEY):
        return
    p = request.path
    # GUEST_REDIR_FIX：与 guest_gate 共用同一白名单，避免两钩子互相弹跳
    if (p.startswith('/static') or p.startswith('/uploads/')
            or p in _GATE_COMMON_FREE):
        return
    return redirect(url_for('force_pwd'))

_sec_lock = threading.RLock()
_fail_by_key  = {}   # "ip||学号" -> [count, lock_until]
_fail_by_ip   = {}   # ip -> [set(学号), lock_until]
_req_log      = {}   # ip -> [时间戳...]
_blocked_ip   = {}   # ip -> 解封时间戳
_attack_log   = []   # 安全事件流水（最近 200 条）
# RATE_TRACE_V1：限流诊断——ip -> [(时间戳, 'METHOD path'), ...]
# 只记 method+path（不含 query/表单/数据），固定长度上限，触发限流时写入事件详情
_req_trace    = {}   # ip -> [(ts, 'METHOD path')]
_REQ_TRACE_MAX = 120 # 每 IP 最多保留条数，防内存膨胀


def _trace_request(ip):
    """记录一次请求的 method+path（诊断用，仅在触发限流时输出）"""
    try:
        from collections import deque as _deque
        d = _req_trace.setdefault(ip, _deque(maxlen=_REQ_TRACE_MAX))
        d.append((_now_ts(), '%s %s' % (request.method, request.path)))
    except Exception:
        pass


def _trace_summary(ip):
    """返回该 IP 最近 10 秒内的路径分布文本（诊断用）"""
    try:
        now = _now_ts()
        hits = [p for t, p in _req_trace.get(ip, ()) if now - t <= REQ_BURST_WINDOW]
        if not hits:
            return ''
        from collections import Counter
        cnt = Counter(hits)
        top = '; '.join('%s×%d' % (p, n) for p, n in cnt.most_common(8))
        return ' | 路径分布: ' + top
    except Exception:
        return ''


def _now_ts():
    return time.time()


def _purge():
    """清理过期条目（全程持锁；_sec_lock 是 RLock，可被 record_request 重入）"""
    with _sec_lock:
        now = _now_ts()
        for k in list(_fail_by_key.keys()):
            if _fail_by_key[k][1] and _fail_by_key[k][1] < now:
                del _fail_by_key[k]
        for k in list(_fail_by_ip.keys()):
            if _fail_by_ip[k][1] and _fail_by_ip[k][1] < now:
                del _fail_by_ip[k]
        for k in list(_blocked_ip.keys()):
            if _blocked_ip[k] < now:
                del _blocked_ip[k]
        for ip in list(_req_log.keys()):
            keep = [t for t in _req_log[ip] if now - t < REQ_WINDOW_SECONDS]
            if keep:
                _req_log[ip] = keep
            else:
                del _req_log[ip]


def _log_event(kind, ip, detail):
    _attack_log.append({
        'ts': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        'kind': kind, 'ip': ip, 'detail': detail,
    })
    del _attack_log[:-200]


def is_ip_blocked(ip):
    """该 IP 是否处于封禁中，返回 (是否封禁, 剩余秒数)"""
    with _sec_lock:
        until = _blocked_ip.get(ip)
        if until and until > _now_ts():
            return True, int(until - _now_ts())
        return False, 0


def block_ip_manual(ip, seconds):
    with _sec_lock:
        _blocked_ip[ip] = _now_ts() + seconds
        _log_event('手动封禁', ip, '%d 秒' % seconds)


def unblock_ip(ip):
    with _sec_lock:
        _blocked_ip.pop(ip, None)
        _fail_by_key.pop(ip, None)
        for k in list(_fail_by_key.keys()):
            if k.startswith(ip + '||'):
                del _fail_by_key[k]
        _fail_by_ip.pop(ip, None)
        _req_log.pop(ip, None)
        _log_event('解除封禁', ip, '管理员手动解除')


def record_request(ip):
    """记录一次请求，返回是否触发限流（True = 应拒绝）"""
    with _sec_lock:
        now = _now_ts()
        arr = _req_log.setdefault(ip, [])
        arr.append(now)
        arr = [t for t in arr if now - t < REQ_WINDOW_SECONDS]
        if arr:
            _req_log[ip] = arr
        else:
            _req_log.pop(ip, None)
        # 公网下不同来源 IP 很多，定期做一次全量清理，避免字典无限增长
        record_request._n = getattr(record_request, '_n', 0) + 1
        if record_request._n % 500 == 0:
            _purge()

        if len(arr) > REQ_MAX_PER_WINDOW:
            _blocked_ip[ip] = now + DDOS_BLOCK_SECONDS
            _log_event('DDoS限流', ip, '%d秒内%d次请求%s' % (
                REQ_WINDOW_SECONDS, len(arr), _trace_summary(ip)))
            return True

        burst = [t for t in arr if now - t < REQ_BURST_WINDOW]
        if len(burst) > REQ_BURST_MAX:
            _blocked_ip[ip] = now + DDOS_BLOCK_SECONDS
            _log_event('突发暴刷', ip, '%d秒内%d次请求%s' % (
                REQ_BURST_WINDOW, len(burst), _trace_summary(ip)))
            return True
        return False


def login_lock_key(ip, sid):
    return '%s||%s' % (ip, (sid or '').strip().lower())


def is_login_locked(ip, sid):
    """登录是否被临时锁定，返回 (是否锁定, 剩余秒数, 原因)"""
    with _sec_lock:
        now = _now_ts()
        # 1. IP 级封禁（扫号 或 DDoS）
        until = _blocked_ip.get(ip)
        if until and until > now:
            return True, int(until - now), '该设备请求异常，已临时限制'
        # 2. IP + 账号 级锁定
        rec = _fail_by_key.get(login_lock_key(ip, sid))
        if rec and rec[1] and rec[1] > now:
            return True, int(rec[1] - now), '密码错误次数过多'
        # 3. IP 扫号锁定
        rec2 = _fail_by_ip.get(ip)
        if rec2 and rec2[1] and rec2[1] > now:
            return True, int(rec2[1] - now), '该设备尝试账号过多'
        return False, 0, ''


def record_login_fail(ip, sid):
    """记录一次登录失败，返回 (是否被锁, 剩余秒数, 原因)"""
    with _sec_lock:
        now = _now_ts()
        key = login_lock_key(ip, sid)

        rec = _fail_by_key.get(key)
        # 未锁定(rec[1]==0)时不能重置，否则计数永远归 1
        if not rec or (rec[1] and rec[1] < now):
            rec = [0, 0]
        rec[0] += 1
        if rec[0] >= LOGIN_FAIL_LIMIT:
            rec[1] = now + LOGIN_LOCK_SECONDS
            _fail_by_key[key] = rec
            _log_event('密码爆破', ip, '账号 %s 连续失败 %d 次' % (sid, rec[0]))
            return True, LOGIN_LOCK_SECONDS, '密码错误次数过多'
        _fail_by_key[key] = rec

        # IP 维度累计（不同账号）
        rec2 = _fail_by_ip.get(ip)
        if not rec2 or (rec2[1] and rec2[1] < now):
            rec2 = [set(), 0]
        rec2[0].add((sid or '').lower())
        if len(rec2[0]) >= IP_SCAN_FAIL_LIMIT:
            rec2[1] = now + IP_SCAN_LOCK_SECONDS
            _fail_by_ip[ip] = rec2
            _log_event('扫号行为', ip, '尝试了 %d 个不同账号' % len(rec2[0]))
            return True, IP_SCAN_LOCK_SECONDS, '该设备尝试账号过多'
        _fail_by_ip[ip] = rec2
        return False, 0, ''


def clear_login_fail(ip, sid):
    """登录成功，清除失败计数"""
    with _sec_lock:
        _fail_by_key.pop(login_lock_key(ip, sid), None)
        rec2 = _fail_by_ip.get(ip)
        if rec2:
            rec2[0].discard((sid or '').lower())
            if not rec2[0]:
                _fail_by_ip.pop(ip, None)


def security_snapshot():
    """给管理员页面用的当前安全状态"""
    with _sec_lock:
        _purge()
        now = _now_ts()
        locked_accounts = []
        for k, v in _fail_by_key.items():
            if v[1] and v[1] > now:
                ip, sid = k.split('||', 1)
                locked_accounts.append({'ip': ip, 'sid': sid, 'fails': v[0],
                                        'remain': int(v[1] - now)})
        locked_ips = []
        for ip, v in _fail_by_ip.items():
            if v[1] and v[1] > now:
                locked_ips.append({'ip': ip, 'accounts': len(v[0]),
                                   'remain': int(v[1] - now)})
        blocked = []
        for ip, until in _blocked_ip.items():
            if until > now:
                blocked.append({'ip': ip, 'remain': int(until - now)})
        top_req = sorted(
            [{'ip': ip, 'cnt': len(v)} for ip, v in _req_log.items()],
            key=lambda x: -x['cnt'])[:15]
        events = list(reversed(_attack_log[-30:]))
        return locked_accounts, locked_ips, blocked, top_req, events


# ---------- 登录日志 ----------
def client_ip():
    """cpolar 单跳隧道取真实 IP：
    仅当 TCP 对端是可信代理时才采信转发头，并取代理追加的最后一跳，
    防止客户端伪造 X-Forwarded-For 绕过限流 / IP 黑白名单 / 异地登录封控。"""
    ra = (request.remote_addr or '').strip().strip('[]')
    ra_n = ra[7:] if ra.lower().startswith('::ffff:') else ra
    trusted = (ra.lower() in TRUSTED_PROXIES or ra_n.lower() in TRUSTED_PROXIES)
    if not trusted:
        return _valid_ip(ra_n) or ra or '未知'
    if TRUST_PROXY_HOPS > 0:
        raw = request.headers.get(IP_HEADER, '')
        if raw:
            parts = [p.strip() for p in raw.split(',') if p.strip()]
            if len(parts) >= TRUST_PROXY_HOPS:
                v = _valid_ip(parts[-TRUST_PROXY_HOPS])
                if v:
                    return v
    for h in ('X-Real-IP', 'CF-Connecting-IP'):
        v = _valid_ip(request.headers.get(h, ''))
        if v:
            return v
    return _valid_ip(ra_n) or ra or '未知'


def normalize_ip(ip):
    """把 ::1 / ::ffff:192.168.1.10 规整成人能看懂的样子"""
    if not ip:
        return '未知'
    ip = ip.strip()
    if ip == '::1':
        return '127.0.0.1（本机）'
    if ip.startswith('::ffff:'):
        return ip.replace('::ffff:', '')
    return ip


def is_local_access():
    """是否本地/局域网访问。公网（如内网穿透域名）访问时不显示管理员默认账号提示"""
    try:
        host = (request.host or '').split(':')[0].strip().lower()
    except Exception:
        host = ''
    if host in ('localhost', '127.0.0.1', '::1', ''):
        return True
    try:
        ip = client_ip()
    except Exception:
        ip = ''
    ip = normalize_ip(ip).replace('（本机）', '').strip()
    if ip in ('127.0.0.1', '::1', '未知'):
        return True
    if ip.startswith('192.168.') or ip.startswith('10.'):
        return True
    if ip.startswith('172.'):
        # 172.16.0.0 ~ 172.31.255.255 才是私网段
        try:
            n = int(ip.split('.')[1])
            if 16 <= n <= 31:
                return True
        except Exception:
            pass
    return False


def ip_location(ip):
    """判断 IP 归属地类型（局域网 / 公网 / 本机）"""
    ip = normalize_ip(ip)
    if ip.startswith('127.') or '本机' in ip:
        return '本机'
    if ip.startswith('192.168.') or ip.startswith('10.') \
       or (ip.startswith('172.') and 16 <= int(ip.split('.')[1] or 0) <= 31):
        return '局域网'
    if ip == '未知':
        return '未知'
    return '公网'


def parse_device(ua):
    """从 User-Agent 粗略判断设备类型"""
    ua = (ua or '').lower()
    if not ua:
        return '未知'
    if 'micromessenger' in ua:
        return '微信内置浏览器'
    if any(k in ua for k in ('iphone', 'ipad', 'ipod')):
        return 'iPhone/iPad'
    if 'android' in ua:
        return 'Android 手机'
    if 'windows' in ua:
        return 'Windows 电脑'
    if 'macintosh' in ua or 'mac os' in ua:
        return 'Mac 电脑'
    if 'linux' in ua:
        return 'Linux 设备'
    return '其他设备'


def write_login_log(user_id, student_id, user_name, success, fail_reason=''):
    """写一条登录日志"""
    try:
        raw = client_ip()
        ip = normalize_ip(raw)
        ua = request.headers.get('User-Agent', '')[:250]
        conn = get_db()
        conn.execute("""INSERT INTO login_logs
            (user_id,student_id,user_name,ip,ip_raw,ua,device,success,fail_reason,created_at)
            VALUES (?,?,?,?,?,?,?,?,?,?)""",
            (user_id, student_id, user_name, ip, raw, ua,
             parse_device(ua), 1 if success else 0, fail_reason,
             datetime.now().strftime('%Y-%m-%d %H:%M:%S')))
        conn.commit(); conn.close()
    except Exception:
        pass  # 日志失败绝不能影响登录本身


def now_str():
    return datetime.now().strftime('%Y-%m-%d %H:%M')


def now_str_sec():
    return datetime.now().strftime('%Y-%m-%d %H:%M:%S')


def today_str():
    return datetime.now().strftime('%Y-%m-%d')


# ==========================================================
#          艾宾浩斯遗忘曲线 —— 错题复习调度
# ==========================================================
# 经典复习间隔（天）：答对后进入下一阶段，间隔逐步拉长。
# 阶段 0 表示刚错、还没复习过；每答对一次 +1 阶段。
# 走完全部阶段即视为「已掌握」，但记录保留、不删除。
EBB_INTERVALS = [1, 2, 4, 7, 15, 30, 60]     # 各阶段复习间隔（天）
EBB_GRADUATE_STAGE = len(EBB_INTERVALS)       # 达到该阶段 = 已掌握


def ebb_interval(stage):
    """某阶段对应的复习间隔天数"""
    try:
        i = int(stage or 0)
    except Exception:
        i = 0
    if i < 0:
        i = 0
    if i >= len(EBB_INTERVALS):
        return EBB_INTERVALS[-1]
    return EBB_INTERVALS[i]


def ebb_next_date(stage):
    """按阶段算出下次复习日期（YYYY-MM-DD）"""
    d = datetime.now().date() + timedelta(days=ebb_interval(stage))
    return d.strftime('%Y-%m-%d')


def ebb_init_new():
    """新错题的初始复习安排：明天复习"""
    return ebb_next_date(0)


def ebb_apply_result(conn, wid, correct):
    """复习结果写回：
    答对 -> 阶段 +1，按新间隔排下次复习；走完全部阶段则标记已掌握（保留不删）
    答错 -> 阶段归 0，明天重来，错误次数 +1
    返回 dict(stage, next_review, mastered, wrong_count)"""
    row = conn.execute("SELECT * FROM wrong_questions WHERE id=?", (wid,)).fetchone()
    if not row:
        return None
    try:
        stage = int(row['stage'] or 0)
    except Exception:
        stage = 0
    try:
        wc = int(row['wrong_count'] or 1)
    except Exception:
        wc = 1

    if correct:
        stage += 1
        mastered = 1 if stage >= EBB_GRADUATE_STAGE else 0
        nxt = ebb_next_date(stage) if not mastered else None
    else:
        stage = 0
        mastered = 0
        wc += 1
        nxt = ebb_next_date(0)

    conn.execute("""UPDATE wrong_questions
        SET stage=?, next_review=?, mastered=?, wrong_count=?, mastery=?,
            review_count=COALESCE(review_count,0)+1, last_review_at=?
        WHERE id=?""",
                 (stage, nxt, mastered, wc, _wb_mastery_from_stage(stage, mastered),
                  now_str(), wid))
    conn.commit()
    return {'stage': stage, 'next_review': nxt, 'mastered': mastered,
            'wrong_count': wc}


def ebb_due_count(conn, uid):
    """今日到期需要复习的错题数"""
    try:
        r = conn.execute("""SELECT COUNT(*) c FROM wrong_questions
            WHERE user_id=? AND mastered=0
              AND (next_review IS NULL OR next_review <= ?)""",
                         (uid, today_str())).fetchone()
        return r['c'] or 0
    except Exception:
        return 0


def ebb_due_rows(conn, uid, limit=50):
    """今日到期复习的错题（按到期日升序，先到期的先复习）"""
    try:
        return conn.execute("""SELECT w.*, q.subject, q.difficulty, q.explanation
            FROM wrong_questions w LEFT JOIN questions q ON q.id=w.question_id
            WHERE w.user_id=? AND w.mastered=0
              AND (w.next_review IS NULL OR w.next_review <= ?)
            ORDER BY COALESCE(w.next_review,'') ASC, w.id ASC
            LIMIT ?""", (uid, today_str(), limit)).fetchall()
    except Exception:
        return []


def _days_overdue(row, today=None):
    """逾期天数：到期日早于今天多少天，未到期返回 0"""
    today = today or today_str()
    nr = row['next_review'] if 'next_review' in row.keys() else None
    if not nr:
        return 0
    try:
        d = datetime.strptime(str(nr)[:10], '%Y-%m-%d').date()
        td = datetime.strptime(today, '%Y-%m-%d').date()
        return max(0, (td - d).days)
    except Exception:
        return 0


def ebb_priority(row, today=None):
    """到期题优先级得分，越大越该先复习
    构成：逾期天数×2 + 错误次数×3 + 剩余阶段数 − 已复习次数
    错误次数权重最高，错得多的优先；阶段低（刚归零）也更急。"""
    try:
        wc = int(row['wrong_count'] or 1)
    except Exception:
        wc = 1
    try:
        st = int(row['stage'] or 0)
    except Exception:
        st = 0
    try:
        rc = int(row['review_count'] or 0)
    except Exception:
        rc = 0
    remain = max(0, EBB_GRADUATE_STAGE - st)
    return _days_overdue(row, today) * 2 + wc * 3 + remain - rc


def ebb_due_sorted(conn, uid, limit=200):
    """今日到期复习题，按优先级从高到低排序"""
    rows = ebb_due_rows(conn, uid, limit)
    today = today_str()
    scored = []
    for r in rows:
        scored.append((ebb_priority(r, today), r))
    scored.sort(key=lambda x: -x[0])
    return [r for _, r in scored]


def exam_weight(row):
    """考前复习抽题权重：错误次数² + 1
    用平方是为了拉开差距——错 5 次抽中概率约为错 1 次的 13 倍"""
    try:
        wc = int(row['wrong_count'] or 1)
    except Exception:
        wc = 1
    if wc < 1:
        wc = 1
    return wc * wc + 1


def exam_draw(conn, uid, count, include_mastered=False, subject='', qtype=''):
    """考前复习加权随机抽题（无放回，不重复）
    include_mastered=True 时把「已掌握」的题也纳入候选
    返回抽中的错题行列表（已按权重随机，非排序）"""
    sql = """SELECT w.*, q.subject, q.difficulty, q.explanation
        FROM wrong_questions w LEFT JOIN questions q ON q.id=w.question_id
        WHERE w.user_id=?"""
    params = [uid]
    if not include_mastered:
        sql += " AND w.mastered=0"
    if subject:
        sql += " AND q.subject=?"
        params.append(subject)
    if qtype:
        sql += " AND w.qtype=?"
        params.append(qtype)
    try:
        pool = list(conn.execute(sql, params).fetchall())
    except Exception:
        pool = []
    if not pool:
        return []
    n = max(0, int(count or 0))
    if n <= 0 or n >= len(pool):
        random.shuffle(pool)
        return pool
    picked = []
    while pool and len(picked) < n:
        ws = [exam_weight(r) for r in pool]
        tot = float(sum(ws))
        x = random.uniform(0, tot)
        acc = 0.0
        hit = 0
        for i, r in enumerate(pool):
            acc += ws[i]
            if x <= acc:
                hit = i
                break
        picked.append(pool.pop(hit))
    return picked


# ---------- 系统设置 ----------
def get_setting(key, default=None):
    conn = get_db()
    row = conn.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    conn.close()
    return row['value'] if row else default


def set_setting(key, value):
    conn = get_db()
    conn.execute("INSERT OR REPLACE INTO settings (key,value) VALUES (?,?)", (key, str(value)))
    conn.commit(); conn.close()


# HTML 作品存档上限：默认 1MB，主管理员可在安全中心调，最高 68MB
HTML_STORE_MAX_MB = 68
HTML_STORE_DEFAULT_MB = 1


def html_store_max_mb():
    """当前生效的作品存档上限（MB），由主管理员设置"""
    try:
        v = int(get_setting('html_store_max_mb', HTML_STORE_DEFAULT_MB))
    except Exception:
        v = HTML_STORE_DEFAULT_MB
    if v < 1: v = 1
    if v > HTML_STORE_MAX_MB: v = HTML_STORE_MAX_MB
    return v


def preview_max_mb():
    """在线预览的文件大小上限（MB），主管理员可设；超过就只给下载，不解析"""
    try:
        v = int(get_setting('preview_max_mb', PREVIEW_MAX_MB_DEFAULT))
    except Exception:
        v = PREVIEW_MAX_MB_DEFAULT
    if v < 1: v = 1
    if v > PREVIEW_MAX_MB_CAP: v = PREVIEW_MAX_MB_CAP
    return v


def pptx_video_max_mb():
    """pptx 内嵌视频的预览上限（MB），主管理员可设；超过就不走预览，直接下载看"""
    try:
        v = int(get_setting('pptx_video_max_mb', PPTX_VID_MAX_MB_DEFAULT))
    except Exception:
        v = PPTX_VID_MAX_MB_DEFAULT
    if v < 1: v = 1
    if v > PPTX_VID_MAX_MB_CAP: v = PPTX_VID_MAX_MB_CAP
    return v


def pptx_img_max_mb():
    """pptx 单张幻灯片图片的预览上限（MB），主管理员可设"""
    try:
        v = int(get_setting('pptx_img_max_mb', PPTX_IMG_MAX_MB_DEFAULT))
    except Exception:
        v = PPTX_IMG_MAX_MB_DEFAULT
    if v < 1: v = 1
    if v > PPTX_IMG_MAX_MB_CAP: v = PPTX_IMG_MAX_MB_CAP
    return v


def upload_parallel():
    """分片并发数：1=串行(默认)，>1=同时传几片"""
    try:
        v = int(get_setting('upload_parallel', '1'))
    except Exception:
        v = 1
    return max(1, min(6, v))


def speed_limit_mb():
    """上传速度上限（MB/秒）。0 = 不限。
    >0 时所有文件强制走串行分片并按此速率节流，避免数据堆在缓冲区造成
    「进度条飞快、最后卡在合并」的假象。
    """
    try:
        v = float(get_setting('speed_limit_mb', '0'))
    except Exception:
        v = 0.0
    if v < 0:
        v = 0.0
    if v > 100:            # 读取时也夹紧，防止绕过设置页写入异常值
        v = 100.0
    return v


def chunk_mb():
    """分片大小（MB），管理员可配置；默认 8MB"""
    try:
        v = int(get_setting('chunk_mb', '8'))
    except Exception:
        v = 8
    return max(1, min(64, v))


def direct_mb():
    """直接上传阈值（MB）：小于该值的文件一次性上传（快），
    大于等于才走分片（稳）。设为 0 表示全部走分片。默认 32MB"""
    try:
        v = int(get_setting('direct_mb', '32'))
    except Exception:
        v = 32
    return max(0, min(1024, v))


def timeout_per_mb():
    """每 MB 分片分配多少秒超时（管理员可配，默认 15）"""
    try:
        v = int(get_setting('timeout_per_mb', '15'))
        return max(3, min(120, v))
    except:
        return 15


def timeout_base():
    """分片超时基础秒数（握手、排队等固定开销）"""
    try:
        v = int(get_setting('timeout_base', '30'))
        return max(10, min(300, v))
    except:
        return 30


def max_upload_mb():
    try:
        return int(get_setting('max_upload_mb', '100'))
    except:
        return 100


# ---------- 文件名安全化：保留中文，只过滤真正危险的字符 ----------
_UNSAFE_RE = re.compile(r'[\\/:*?"<>|\r\n\t]|\.\.')


def safe_filename(name):
    """保留中文/字母/数字，剔除路径分隔符等危险字符"""
    name = (name or '').strip()
    name = name.replace('\\', '/').split('/')[-1]
    name = _UNSAFE_RE.sub('_', name)
    name = name.strip(' .')
    return name[:120] or 'unnamed'


def fmt_size(n):
    # 字节转换为人类可读大小
    try:
        n = float(n or 0)
    except:
        return '0 B'
    for unit in ['B', 'KB', 'MB', 'GB']:
        if n < 1024 or unit == 'GB':
            return ('%.0f %s' % (n, unit)) if unit == 'B' else ('%.1f %s' % (n, unit))
        n /= 1024
    return '%.1f GB' % n


app.jinja_env.globals['fmt_size'] = fmt_size
app.jinja_env.globals['max_upload_mb'] = max_upload_mb
app.jinja_env.globals['chunk_mb'] = chunk_mb
app.jinja_env.globals['upload_parallel'] = upload_parallel
app.jinja_env.globals['speed_limit_mb'] = speed_limit_mb
app.jinja_env.globals['direct_mb'] = direct_mb
app.jinja_env.globals['timeout_per_mb'] = timeout_per_mb
app.jinja_env.globals['can_make_paper'] = lambda: (current_user.is_authenticated
    and (current_user.is_admin or getattr(current_user, 'is_subadmin', False)
         or getattr(current_user, 'can_paper', False)))
app.jinja_env.globals['timeout_base'] = timeout_base
app.jinja_env.globals['ip_location'] = ip_location
app.jinja_env.globals['parse_device'] = parse_device


# ---------- 首页 ----------
@app.route('/')
def home():
    return redirect(url_for('index') if current_user.is_authenticated else url_for('login'))


@app.route('/terms')
def terms():
    # TERMS_V1：服务协议，未登录 / 访客 / 强制改密状态均可查看
    return render_template('terms.html')


# ==================== GUIDE_V1：新手教程 ====================
@app.route('/guide')
@login_required
def guide_page():
    """新手教程：首次登录自动弹出；协议页点按钮可重看。
    带 force=1 时无论是否已看过都显示（重看场景）。"""
    _seen = False
    try:
        _c = get_db()
        _r = _c.execute("SELECT guide_seen FROM users WHERE id=?", (current_user.id,)).fetchone()
        _seen = bool(_r and _r['guide_seen'])
        _c.close()
    except Exception:
        pass
    _force = request.args.get('force') == '1'
    return render_template('guide.html', force=_force, seen=_seen,
                           show_guide=(_force or not _seen))


@app.route('/guide/done', methods=['POST'])
@login_required
def guide_done():
    """看完/跳过教程：写入已看标记，之后不再自动弹。"""
    try:
        _c = get_db()
        _c.execute("UPDATE users SET guide_seen=1 WHERE id=?", (current_user.id,))
        _c.commit(); _c.close()
    except Exception:
        pass
    return jsonify({'ok': True})


@app.route('/login', methods=['GET', 'POST'])
def login():
    ip = normalize_ip(client_ip())
    # LOGIN_NEXT_V1：登录前的目标页（GET 从查询串、POST 从隐藏字段取），回填到表单
    _login_next = _safe_login_next(request.values.get('next') or '')
    if request.method == 'POST':
        sid = (request.form.get('student_id') or '').strip()
        pwd = request.form.get('password') or ''

        # 先检查是否被临时锁定（密码爆破 / 扫号 / DDoS）
        locked, remain, why = is_login_locked(ip, sid)
        if locked:
            mins = max(1, round(remain / 60))
            return render_template('login.html', locked=True, login_next=_login_next,
                                   lock_remain=remain, lock_mins=mins, lock_reason=why)

        conn = get_db()
        row = conn.execute("SELECT * FROM users WHERE student_id=?", (sid,)).fetchone()

        ok = False
        if row:
            # 只认 pwd_hash：明文口令列已清空，禁止任何形式的明文比较
            ok = bool(row['pwd_hash']) and check_password_hash(row['pwd_hash'], pwd)

        if row and ok and row['banned']:
            write_login_log(row['id'], row['student_id'], row['name'], False, '账号已被封禁')
            conn.close()
            flash('该账号已被封禁，请联系管理员')
            return redirect(url_for('login'))

        conn.close()
        if ok:
            # ---------- 网络准入：IP / MAC 黑白名单 ----------
            # 主管理员永远豁免，否则白名单模式下可能把自己锁在门外
            _is_admin = (row['student_id'] == 'admin')
            _mac = lookup_mac(ip)
            if not _is_admin:
                allowed, why = net_gate_check(ip, _mac)
                if not allowed:
                    write_login_log(row['id'], row['student_id'], row['name'], False,
                                    '网络准入拒绝：%s' % why)
                    flash('%s，请联系管理员' % why)
                    return render_template('login.html', net_blocked=True, net_reason=why,
                                           login_next=_login_next)

            # ---------- 异地登录封控 ----------
            # 同一账号换了 IP（或按设置换了设备 MAC）→ 不直接放行，交管理员处理
            if (not _is_admin) and acl_setting('geo_guard', '0') == '1':
                try:
                    _old_ip = row['last_login_ip'] or ''
                    _old_mac = row['last_login_mac'] or ''
                    _old_dev = row['devid'] or ''
                except Exception:
                    _old_ip, _old_mac, _old_dev = '', '', ''
                _new_dev = current_devid()
                _has_base = _old_ip or _old_mac or _old_dev
                if _has_base:
                    same, desc = same_place(_old_ip, ip, _old_mac, _mac,
                                            _old_dev, _new_dev, uid=row['id'])
                    if not same:
                        create_guard(row['id'], row['student_id'], row['name'],
                                     _old_ip, ip, _old_mac, _mac, desc,
                                     known_devid=_old_dev, new_devid=_new_dev)
                        write_login_log(row['id'], row['student_id'], row['name'], False,
                                        '异地登录封控：%s' % desc)
                        flash('检测到异地登录（%s），账号已临时封控，请找管理员解决' % desc)
                        return render_template('login.html', geo_blocked=True, geo_reason=desc,
                                               login_next=_login_next)

            write_login_log(row['id'], row['student_id'], row['name'], True)
            # 记录最近登录 IP / MAC 到用户表（作为下次"是否异地"的基准）
            try:
                c2 = get_db()
                c2.execute("UPDATE users SET last_login_ip=?, last_login_mac=?, last_login_at=? WHERE id=?",
                           (normalize_ip(client_ip()), _mac, now_str(), row['id']))
                c2.commit(); c2.close()
            except Exception:
                pass
            # 还没有任何信任 IP 时，自动把"登录次数最多"的那个地点记进来
            try:
                auto_learn_trusted_ip(row['id'])
            except Exception:
                pass
            clear_login_fail(ip, sid)
            # 登录即重置归属上下文，防止继承上一位使用者留在 session 里的团队
            try:
                session.pop(CTX_KEY, None)
            except Exception:
                pass
            login_user(User(row))
            # LOGIN_NEXT_V1：登录成功后按"先登录→有权限才跳原页"决定落地页
            _u = User(row)
            _ok, _target = _resolve_login_target(_login_next, _u)
            # 设备识别码：首次登录给浏览器盖章，之后靠它认"是不是同一台设备"
            # 弱密码（如管理员重置后的 123456）→ 标记为必须修改，否则只能用改密页。
            # 目标页暂存在 session，改完密码后再跳（不丢原页面）。
            if (pwd or '').strip() in WEAK_PASSWORDS:
                session[FORCE_PWD_KEY] = 1
                if _ok:
                    session[LOGIN_NEXT_KEY] = _target
                flash('你的密码是初始弱密码，请先设置一个新密码')
                return stamp_device(redirect(url_for('force_pwd')), row['id'], current_devid())
            if getattr(_u, 'is_guest', False) and getattr(_u, 'belong_team', None):
                _dest = _target if _ok else url_for('team_home', tid=_u.belong_team)
                return stamp_device(redirect(_dest), row['id'], current_devid())
            return stamp_device(redirect(_target if _ok else url_for('index')),
                                row['id'], current_devid())

        # 登录失败：账号存在记账号，不存在也要记尝试
        write_login_log(row['id'] if row else None,
                        row['student_id'] if row else sid,
                        row['name'] if row else '', False, '学号或密码错误')

        locked, remain, why = record_login_fail(ip, sid)
        if locked:
            mins = max(1, round(remain / 60))
            flash('%s，请 %d 分钟后再试' % (why, mins))
            return render_template('login.html', locked=True, login_next=_login_next,
                                   lock_remain=remain, lock_mins=mins, lock_reason=why)

        left = LOGIN_FAIL_LIMIT - (_fail_by_key.get(login_lock_key(ip, sid), [0, 0])[0])
        flash('学号或密码错误（还可尝试 %d 次）' % max(0, left))
    return render_template('login.html', login_next=_login_next)


@app.route('/register')
def register_closed():
    """公开注册已关闭：账号由管理员统一开通"""
    if current_user.is_authenticated and current_user.is_admin:
        return redirect(url_for('admin_users'))
    flash('本站已关闭公开注册，请联系管理员开通账号')
    return redirect(url_for('login'))


@app.route('/logout')
@login_required
def logout():
    # 必须连同归属上下文一起清掉：否则公共设备上甲退出后，
    # 乙登录会继承甲的团队归属，直接看到甲团队的内部内容
    try:
        session.pop(CTX_KEY, None)
    except Exception:
        pass
    try:
        session.clear()
    except Exception:
        pass
    logout_user()
    return redirect(url_for('login'))


@app.route('/index')
@login_required
def index():
    conn = get_db()
    uid = current_user.id
    _tid = ctx_team_id()
    _mf, _mp = ctx_sql('team_id')
    subjects = conn.execute(
        "SELECT subject, COUNT(*) c FROM questions WHERE verified=1" + _mf + " GROUP BY subject",
        tuple(_mp)).fetchall()
    # MAT_PAGER_V1：资料改为翻页式（每页 24 条），搜索真正生效
    # 旧版搜索表单 action="/" 会 302 到 /index 并丢掉全部查询参数，等于没搜；
    # 现改为 action="/index" 并统一走 LIMIT/OFFSET 分页，归属过滤仍由 ctx_sql 决定。
    _mq = (request.args.get('mat_q') or '').strip()[:80]
    _mtag = (request.args.get('mat_tag') or '').strip()[:40]
    _mwhere = " WHERE 1=1" + _mf
    _margs = list(_mp)
    if _mq:
        _mwhere += " AND (COALESCE(orig_name,filename) LIKE ? OR COALESCE(subject,'') LIKE ? OR COALESCE(tags,'') LIKE ?)"
        _margs += ['%' + _mq + '%'] * 3
    if _mtag:
        _mwhere += " AND COALESCE(tags,'') LIKE ?"
        _margs.append('%' + _mtag + '%')
    mat_total = conn.execute("SELECT COUNT(*) FROM materials" + _mwhere,
                             tuple(_margs)).fetchone()[0]
    _mper = 24
    _mpages = max(1, (mat_total + _mper - 1) // _mper)
    try:
        _mpage = int(request.args.get('mat_page') or 1)
    except (TypeError, ValueError):
        _mpage = 1
    _mpage = max(1, min(_mpage, _mpages))
    materials = conn.execute("SELECT * FROM materials" + _mwhere + " ORDER BY id DESC LIMIT ? OFFSET ?",
                             tuple(_margs) + (_mper, (_mpage - 1) * _mper)).fetchall()
    # 待审数量只算公共区（团队内部免审），避免团队内容混进审核入口
    pending = conn.execute("SELECT COUNT(*) c FROM questions WHERE verified=0"
                           " AND (team_id IS NULL OR team_id=0)").fetchone()['c'] if current_user.can_review else 0
    total_q = conn.execute("SELECT COUNT(*) c FROM questions WHERE verified=1" + _mf,
                           tuple(_mp)).fetchone()['c']
    my_times = conn.execute("SELECT COUNT(*) c FROM records WHERE user_id=?", (uid,)).fetchone()['c']
    my_ac = conn.execute("SELECT COUNT(DISTINCT question_id) c FROM records WHERE user_id=? AND correct=1", (uid,)).fetchone()['c']
    reported = {}
    for r in conn.execute("SELECT material_id FROM reports WHERE reporter_id=?", (uid,)).fetchall():
        reported[r['material_id']] = 1
    rep_pending = conn.execute("SELECT COUNT(*) c FROM reports WHERE status=0").fetchone()['c'] if current_user.is_admin else 0

    # 全站公告（含更新公告）：由 UPDATE_NOTICE_V1 的 before_request 统一计算并缓存到 g
    ann = getattr(g, 'update_ann', None)
    # 注意：必须在 conn.close() 之前查询，否则连接已关闭、永远取不到团队
    try:
        my_teams = my_teams_of(conn, uid)
    except Exception:
        my_teams = []
    # GUIDE_V1：首次登录自动弹新手教程（用 session 兜底，避免每首页请求都查库）
    _show_guide = False
    try:
        if not session.get('guide_shown'):
            _s = conn.execute("SELECT guide_seen FROM users WHERE id=?", (uid,)).fetchone()
            _show_guide = bool(_s and not _s['guide_seen'])
            session['guide_shown'] = True   # 本次登录会话内只判断一次
    except Exception:
        pass
    conn.close()
    acc = round(my_ac / my_times * 100, 1) if my_times else 0
    return render_template('index.html', subjects=subjects, materials=materials,
                           pending=pending, total_q=total_q,
                           my_times=my_times, my_ac=my_ac, acc=acc,
                           reported=reported, rep_pending=rep_pending, ann=ann,
                           my_teams=my_teams, show_guide_first=_show_guide,
                           mat_q=_mq, mat_tag=_mtag, mat_page=_mpage,
                           mat_pages=_mpages, mat_total=mat_total,
                           mat_shown=len(materials), mat_per=_mper)


# ---------- 全站公告（管理员编辑，登录后首页自动弹出） ----------
# ==================== 活动页管理（仅主管理员） ====================
EVENT_HTML_MAX_MB = 4


@app.route('/admin/event')
@login_required
def admin_event_list():
    if not current_user.is_admin:
        flash('只有主管理员可以管理活动页')
        return redirect(url_for('more_page'))
    rows = []
    counts = {}
    try:
        conn = get_db()
        rows = [dict(r) for r in conn.execute("SELECT * FROM event_pages ORDER BY id").fetchall()]
        for s in EVENT_SLUGS:
            r = conn.execute("SELECT COUNT(*) c FROM event_messages WHERE slug=?", (s,)).fetchone()
            counts[s] = int((r['c'] if r else 0) or 0)
        conn.close()
    except Exception:
        rows = []
    known = set(r['slug'] for r in rows)
    for s, nm in EVENT_SLUGS.items():
        if s not in known:
            rows.append({'slug': s, 'title': nm, 'enabled': 0, 'updated_at': '',
                         'content': '', 'updated_by': None})
    for r in rows:
        r['msg_count'] = counts.get(r['slug'], 0)
        r['reveal'] = event_reveal_at(r['slug'])
    return render_template('admin_event.html', rows=rows, ev=None, slugs=EVENT_SLUGS,
                           msgs=[], msg_max=EVENT_MSG_MAXLEN,
                           reveal_default=EVENT_XMAS_REVEAL_DEFAULT)


@app.route('/admin/event/<slug>', methods=['GET', 'POST'])
@login_required
def admin_event_edit(slug):
    if not current_user.is_admin:
        flash('只有主管理员可以管理活动页')
        return redirect(url_for('more_page'))
    if slug not in EVENT_SLUGS:
        abort(404)
    if request.method == 'POST':
        title = (request.form.get('title') or '').strip() or EVENT_SLUGS[slug]
        content = request.form.get('content') or ''
        f = request.files.get('file')
        if f and f.filename:
            data = f.read()
            if len(data) > EVENT_HTML_MAX_MB * 1024 * 1024:
                flash('文件太大，上限 %dMB' % EVENT_HTML_MAX_MB)
                return redirect(url_for('admin_event_edit', slug=slug))
            for enc in ('utf-8-sig', 'utf-8', 'gb18030'):
                try:
                    content = data.decode(enc)
                    break
                except Exception:
                    continue
        enabled = 1 if request.form.get('enabled') else 0
        reveal = (request.form.get('reveal') or '').strip().replace('T', ' ')
        if len(reveal) == 16:
            pass
        elif len(reveal) == 10:
            reveal += ' 00:00'
        try:
            conn = get_db()
            row = conn.execute("SELECT id FROM event_pages WHERE slug=?", (slug,)).fetchone()
            if row:
                conn.execute("UPDATE event_pages SET title=?, content=?, enabled=?, "
                             "updated_at=?, updated_by=? WHERE slug=?",
                             (title, content, enabled, now_str_sec(),
                              current_user.id, slug))
            else:
                conn.execute("INSERT INTO event_pages(slug,title,content,enabled,updated_at,updated_by)"
                             " VALUES (?,?,?,?,?,?)",
                             (slug, title, content, enabled, now_str_sec(), current_user.id))
            if reveal:
                conn.execute("DELETE FROM settings WHERE key=?", ('event_%s_reveal' % slug,))
                conn.execute("INSERT INTO settings(key,value) VALUES(?,?)",
                             ('event_%s_reveal' % slug, reveal))
            conn.commit()
            conn.close()
        except Exception as ex:
            flash('保存失败：%s' % ex)
            return redirect(url_for('admin_event_edit', slug=slug))
        flash('已保存：%s%s' % (title, '（已开放）' if enabled else '（未开放）'))
        return redirect(url_for('admin_event_edit', slug=slug))

    ev = event_get(slug)
    if not ev:
        ev = {'slug': slug, 'title': EVENT_SLUGS[slug], 'content': '', 'enabled': 0,
              'updated_at': '', 'updated_by': None}
    rows = []
    try:
        conn = get_db()
        rows = [dict(r) for r in conn.execute("SELECT * FROM event_pages ORDER BY id").fetchall()]
        conn.close()
    except Exception:
        rows = []
    counts = {}
    try:
        conn = get_db()
        for s in EVENT_SLUGS:
            r = conn.execute("SELECT COUNT(*) c FROM event_messages WHERE slug=?", (s,)).fetchone()
            counts[s] = int((r['c'] if r else 0) or 0)
        conn.close()
    except Exception:
        pass
    for r in rows:
        r['msg_count'] = counts.get(r['slug'], 0)
        r['reveal'] = event_reveal_at(r['slug'])
    msgs = []
    try:
        conn = get_db()
        msgs = [dict(r) for r in conn.execute(
            "SELECT id,user_id,user_name,content,created_at FROM event_messages "
            "WHERE slug=? ORDER BY id DESC LIMIT 200", (slug,)).fetchall()]
        conn.close()
    except Exception:
        msgs = []
    return render_template('admin_event.html', rows=rows, ev=ev, slugs=EVENT_SLUGS,
                           msgs=msgs, msg_max=EVENT_MSG_MAXLEN,
                           reveal=event_reveal_at(slug),
                           reveal_default=EVENT_XMAS_REVEAL_DEFAULT,
                           msg_count=event_message_count(slug))


@app.route('/admin/event/<slug>/msg_delete/<int:mid>', methods=['POST'])
@login_required
def admin_event_msg_delete(slug, mid):
    if not current_user.is_admin:
        flash('只有主管理员可以删除寄语')
        return redirect(url_for('more_page'))
    if slug not in EVENT_SLUGS:
        abort(404)
    try:
        conn = get_db()
        conn.execute("DELETE FROM event_messages WHERE id=? AND slug=?", (mid, slug))
        conn.commit()
        conn.close()
        flash('已删除该条寄语')
    except Exception:
        flash('删除失败')
    return redirect(url_for('admin_event_edit', slug=slug))


@app.route('/admin/announcement', methods=['GET', 'POST'])
@login_required
def admin_announcement():
    if not current_user.is_admin:
        flash('仅主管理员可编辑公告'); return redirect(url_for('index'))
    conn = get_db()
    if request.method == 'POST':
        action = request.form.get('action', 'save')
        if action == 'delete':
            conn.execute("DELETE FROM announcements")
            conn.execute("DELETE FROM announcement_reads")
            conn.commit(); conn.close()
            flash('公告已删除')
            return redirect(url_for('admin_announcement'))
        title = (request.form.get('title') or '').strip()
        content = (request.form.get('content') or '').strip()
        enabled = 1 if request.form.get('enabled') else 0
        if not content:
            conn.close(); flash('公告内容不能为空'); return redirect(url_for('admin_announcement'))
        old = conn.execute("SELECT id FROM announcements ORDER BY id DESC LIMIT 1").fetchone()
        if old:
            conn.execute("UPDATE announcements SET title=?,content=?,enabled=?,updated_at=?,updated_by=? WHERE id=?",
                         (title, content, enabled, now_str(), current_user.id, old['id']))
            # 内容有变化时清空已读，让所有人重新看到
            conn.execute("DELETE FROM announcement_reads WHERE ann_id=?", (old['id'],))
        else:
            conn.execute("""INSERT INTO announcements (title,content,enabled,updated_at,updated_by)
                VALUES (?,?,?,?,?)""", (title, content, enabled, now_str(), current_user.id))
        conn.commit(); conn.close()
        flash('公告已保存' + ('（已启用，所有人下次进入首页会看到）' if enabled else '（未启用）'))
        return redirect(url_for('admin_announcement'))
    ann = conn.execute("SELECT * FROM announcements ORDER BY id DESC LIMIT 1").fetchone()
    reads = 0
    if ann:
        reads = conn.execute("SELECT COUNT(*) c FROM announcement_reads WHERE ann_id=?", (ann['id'],)).fetchone()['c']
    conn.close()
    return render_template('admin_announcement.html', ann=ann, reads=reads)


@app.route('/announcement/read', methods=['POST'])
@login_required
def announcement_read():
    """前端弹窗关闭时标记已读，避免反复弹"""
    aid = request.form.get('ann_id', '')
    if aid.isdigit():
        conn = get_db()
        conn.execute("INSERT OR IGNORE INTO announcement_reads (user_id,ann_id,read_at) VALUES (?,?,?)",
                     (current_user.id, int(aid), now_str()))
        conn.commit(); conn.close()
    return ('', 204)


# ---------- 题库列表 ----------
@app.route('/questions')
@login_required
def questions():
    subject = request.args.get('subject', '')
    difficulty = request.args.get('difficulty', '')
    kw = request.args.get('kw', '').strip()

    # 主题库规则：只显示「管理员发的」和「被管理员选入主题库的用户自出题」
    # 另：非管理员看不到自己出的题（防止自刷涨估值）
    sql = """SELECT q.*,
        (SELECT COUNT(*) FROM records r WHERE r.question_id=q.id AND r.user_id=?) AS my_times,
        (SELECT SUM(r.correct) FROM records r WHERE r.question_id=q.id AND r.user_id=?) AS my_correct,
        (SELECT r.correct FROM records r WHERE r.question_id=q.id AND r.user_id=? ORDER BY r.id DESC LIMIT 1) AS my_last
        FROM questions q WHERE q.verified=1"""
    params = [current_user.id, current_user.id, current_user.id]
    # 归属上下文：公共区只显示主题库内容；团队内显示该团队全部题目
    _tid = ctx_team_id()
    _hide_own = not current_user.can_review
    if _tid == CTX_ALL and _hide_own:
        # CTX_MERGE_FIX_V1：混合模式下，团队部分协作可见（含本人题），
        # 公共区部分仍隐藏本人题防自刷。原实现因 -1 为真跳过该过滤。
        _ids = ctx_team_ids(current_user.id)
        if _ids:
            _ph = ','.join('?' for _ in _ids)
            sql += " AND (q.team_id IN (%s) OR ((q.team_id IS NULL OR q.team_id=0) AND COALESCE(q.uploader_id,0) <> ?))" % _ph
            params += list(_ids) + [current_user.id]
        else:
            sql += " AND (q.team_id IS NULL OR q.team_id=0) AND COALESCE(q.uploader_id,0) <> ?"
            params.append(current_user.id)
    else:
        _qf, _qp = ctx_sql('q.team_id')
        if _tid:
            sql += _qf; params += _qp
        else:
            sql += " AND COALESCE(q.in_main_bank,0)=1 AND (q.team_id IS NULL OR q.team_id=0)"
        # 公共区才隐藏"自己出的题"（防自刷）；团队内部是协作空间，自己的题要能看见
        if _hide_own and not _tid:
            sql += " AND COALESCE(q.uploader_id,0) <> ?"
            params.append(current_user.id)
    if subject:
        sql += " AND q.subject=?"; params.append(subject)
    if difficulty:
        sql += " AND q.difficulty=?"; params.append(difficulty)
    if kw:
        sql += " AND (q.title LIKE ? OR q.question LIKE ?)"; params += ['%' + kw + '%', '%' + kw + '%']
    sql += " ORDER BY q.id"

    conn = get_db()
    qs = conn.execute(sql, params).fetchall()
    _sf, _sp = ctx_sql('team_id')
    _bank = "" if ctx_team_id() else " AND COALESCE(in_main_bank,0)=1"
    if current_user.can_review or ctx_team_id():
        all_subjects = conn.execute(
            "SELECT DISTINCT subject FROM questions WHERE verified=1" + _bank + _sf,
            tuple(_sp)).fetchall()
    else:
        all_subjects = conn.execute(
            "SELECT DISTINCT subject FROM questions WHERE verified=1" + _bank + _sf
            + " AND COALESCE(uploader_id,0)<>?", tuple(_sp + [current_user.id])).fetchall()
    conn.close()
    return render_template('questions.html', questions=qs, all_subjects=all_subjects,
                           difficulties=DIFFICULTIES, subject=subject,
                           difficulty=difficulty, kw=kw)


# ---------- 单题详情 ----------
@app.route('/question/<int:qid>', methods=['GET', 'POST'])
@login_required
def question_detail(qid):
    conn = get_db()
    q = conn.execute("SELECT * FROM questions WHERE id=? AND verified=1", (qid,)).fetchone()
    if not q:
        conn.close(); flash('题目不存在'); return redirect(url_for('questions'))
    # 团队内部题目：仅成员 / 主管理员可见
    if q['team_id'] if 'team_id' in q.keys() else None:
        if not can_see_team(conn, q['team_id'], current_user.id, current_user.is_admin):
            conn.close(); flash('该题目属于团队内部，你没有权限查看')
            return redirect(url_for('questions'))

    if request.method == 'POST' and q['qtype'] != 'code':
        ua = request.form.get('answer', '').strip()
        if q['qtype'] == 'choice':
            ua = ua.upper()
        full = 1.0
        if q['qtype'] == 'special':
            mode = q['judge_mode'] if 'judge_mode' in q.keys() else 1
            full = rubric_total(q['rubric'] if 'rubric' in q.keys() else '') if int(mode or 1) == 2 else 1.0
        got, correct, ua = judge_scored(q, ua, full)
        conn.execute("""INSERT INTO records
            (user_id,question_id,user_answer,correct,time,score,full_score)
            VALUES (?,?,?,?,?,?,?)""",
                     (current_user.id, qid, ua, correct, now_str(), got, full))
        conn.commit()
        if not correct:
            add_wrong(conn, current_user.id, q, ua, 'question')
            conn.commit()
        result = {'ok': correct, 'ua': ua, 'ans': q['answer'], 'exp': q['explanation'],
                  'alts': _answer_variants(q), 'score': got, 'full': full}
    else:
        result = None

    history = conn.execute("SELECT * FROM records WHERE question_id=? AND user_id=? ORDER BY id DESC LIMIT 10",
                           (qid, current_user.id)).fetchall()
    times = conn.execute("SELECT COUNT(*) c FROM records WHERE question_id=? AND user_id=?",
                         (qid, current_user.id)).fetchone()['c']
    cor = conn.execute("SELECT SUM(correct) c FROM records WHERE question_id=? AND user_id=?",
                       (qid, current_user.id)).fetchone()['c'] or 0
    # CODE_V1：编程题附加信息
    code_info = None
    if q['qtype'] == 'code':
        try:
            _tests = json.loads(q['code_tests'] or '[]')
        except Exception:
            _tests = []
        code_info = {
            'fullscore': q['code_fullscore'] if 'code_fullscore' in q.keys() else 100,
            'timelimit': q['code_timelimit'] if 'code_timelimit' in q.keys() else 3,
            'memlimit': q['code_memlimit'] if 'code_memlimit' in q.keys() else 128,
            'n_tests': len(_tests) if isinstance(_tests, list) else 0,
            'pending': _code_pending_count(conn, current_user.id),
            'max_concurrent': CODE_MAX_CONCURRENT,
        }
    code_last = None
    if q['qtype'] == 'code':
        code_last = conn.execute("""SELECT id,status,verdict,score,full_score FROM code_submissions
            WHERE question_id=? AND user_id=? ORDER BY id DESC LIMIT 1""",
            (qid, current_user.id)).fetchone()
    conn.close()
    acc = round(cor / times * 100, 1) if times else 0
    return render_template('question_detail.html', q=q, result=result,
                           history=history, times=times, cor=cor, acc=acc,
                           code_info=code_info, code_last=code_last)


# ---------- 题单刷题（取代按科目刷题） ----------
def _answer_variants(q):
    """返回该题所有可接受答案（主答案 + 备选答案）"""
    out = []
    main = (q['answer'] or '') if 'answer' in q.keys() else ''
    if main:
        out.append(main)
    alt = ''
    try:
        alt = q['alt_answers'] or ''
    except Exception:
        alt = ''
    if alt:
        for x in str(alt).split('||'):
            x = x.strip()
            if x:
                out.append(x)
    return out


def normalize_alt(text):
    """把用户填的多个备选答案规整成 'a||b||c' 形式
    支持换行、逗号、分号、|| 分隔"""
    if not text:
        return ''
    t = str(text)
    t = t.replace('\r', '\n').replace('，', ',').replace('；', ';').replace('、', ',')
    parts = []
    for line in t.split('\n'):
        for seg in line.replace(';', ',').split(','):
            v = seg.strip()
            if v and v not in parts:
                parts.append(v)
    return '||'.join(parts)


def save_question_image(f):
    """保存题干图片，返回文件名"""
    try:
        orig = (f.filename or '').strip()
        safe = safe_filename(orig)
        name = 'q%d_%s' % (int(datetime.now().timestamp() * 1000) % 100000000, safe)
        d = os.path.join(app.config['UPLOAD_FOLDER'], 'qimg')
        os.makedirs(d, exist_ok=True)
        try:
            f.save(os.path.join(d, name), buffer_size=1024 * 1024)
        except TypeError:
            f.save(os.path.join(d, name))
        return name
    except Exception:
        return None


# ==========================================================
#       解答题 special judge —— 两种模式
# ----------------------------------------------------------
#  mode 1（默认，关键串模式）
#      命中任一关键串即判对，得【满分】。
#  mode 2（给分点模式 / rubric）
#      题目预设若干给分点，每个给分点有「关键串」与「分值」。
#      作答中命中该给分点的任一关键串，即得该给分点的分。
#      最终得分 = 命中的给分点分值之和（不超过题目满分）。
#      只有【拿到满分】才算 AC，才计入估值。
#
#  rubric 文本格式（每行一个给分点，也可用 | 分隔写在一行）：
#      关键串1;关键串2@5
#      关键串3@3
#  即：@ 前面是该给分点的若干等价关键串（分号分隔），后面是分值。
# ==========================================================

def _rubric_segments(raw):
    """把一行给分点文本拆成多个段。
    优先级：§（推荐） > ;;（备选） > |（旧格式兼容，但保护绝对值 |...|）。
    """
    if '§' in raw:
        return raw.split('§')
    if ';;' in raw:
        return raw.split(';;')
    if '|' not in raw:
        return [raw]
    # 旧格式兜底：用占位符保护成对的 |...|（绝对值 / 区间），只拆剩余的 |
    import re as _re
    holes = []

    def _hold(m):
        holes.append(m.group(0))
        return '\x00ABS%d\x00' % (len(holes) - 1)

    tmp = _re.sub(r'\|[^@|]+\|', _hold, raw)  # 绝对值/区间内不含 @ 分值标记
    segs = tmp.split('|')
    out = []
    for s in segs:
        for i, v in enumerate(holes):
            s = s.replace('\x00ABS%d\x00' % i, v)
        out.append(s)
    return out


def parse_rubric(text):
    """解析给分点文本 → [(关键串列表, 分值), ...]
    多个给分点用 § 分隔（推荐）或 ;;；旧的单 | 仍兼容，
    且绝对值 |x| 中的竖线不会被误判为分隔符（RUBRIC_SEP_V1）。
    """
    items = []
    if not text:
        return items
    for raw in str(text).splitlines():
        for seg in _rubric_segments(raw):
            seg = seg.strip()
            if not seg or seg.startswith('#'):
                continue
            if '@' in seg:
                keys, _, sc = seg.rpartition('@')
            elif '=' in seg:
                keys, _, sc = seg.rpartition('=')
            else:
                keys, sc = seg, '1'
            keys = keys.strip()
            try:
                sc = float(sc.strip())
            except Exception:
                sc = 1.0
            vs = [x.strip() for x in _split_multi(keys) if x.strip()]
            if vs and sc > 0:
                items.append((vs, sc))
    return items


def _split_multi(txt):
    """把一行答案拆成多个等价写法：支持分号、逗号、||"""
    import re as _re
    t = str(txt or '')
    parts = _re.split(r'\|\||[;,，；]', t)
    return [x.strip() for x in parts]


def rubric_total(text):
    """给分点分值之和（题库无独立分值时用它当满分）"""
    return round(sum(sc for _, sc in parse_rubric(text)), 2)


def judge_special_score(q, ua, full_score):
    """解答题按模式判分，返回 (实得分数, 是否满分)
    - mode 1：命中任一关键串 → 满分
    - mode 2：逐给分点累加，满分才算 AC
    """
    ua = (ua or '').strip()
    try:
        mode = int(q['judge_mode'] if 'judge_mode' in q.keys() and q['judge_mode'] else 1)
    except Exception:
        mode = 1
    rubric = ''
    try:
        rubric = q['rubric'] if 'rubric' in q.keys() else ''
    except Exception:
        rubric = ''

    if mode == 2 and rubric:
        items = parse_rubric(rubric)
        if not items:
            return 0.0, False
        got = 0.0
        nlow = ua.lower()
        nnorm = norm_answer(ua)
        for vs, sc in items:
            hit = False
            for v in vs:
                needle = norm_answer(v)
                if needle and needle in nnorm:
                    hit = True; break
                if str(v).strip().lower() in nlow:
                    hit = True; break
            if hit:
                got += sc
        _fs = float(full_score or 0)
        if _fs <= 0:
            return 0.0, False
        got = min(got, _fs)
        return round(got, 2), (got >= _fs - 1e-6)
    # mode 1 或退化
    ok, _ = judge_one(q, ua)
    return (float(full_score or 0) if ok else 0.0), bool(ok)


# ==================== 多小问（一题多问） ====================
SUBQ_ANS_SEP = '||'


def parts_of(q):
    """返回题目的小问列表 [{stem, ans, score, type}]；无小问返回 []。
    兼容 sqlite3.Row / dict / 任何带 keys() 的映射；旧数据 parts 为空时完全不影响原逻辑。"""
    try:
        raw = q['parts'] if 'parts' in q.keys() else None
    except Exception:
        raw = None
    if not raw:
        return []
    try:
        data = json.loads(raw) if isinstance(raw, str) else raw
    except Exception:
        return []
    if not isinstance(data, list):
        return []
    out = []
    for p in data:
        if not isinstance(p, dict):
            continue
        try:
            sc = max(0.1, float(p.get('score') or 1))
        except Exception:
            sc = 1.0
        # SUBQ_OPT_V1：小问自带 4 个选项时保留下来（英语阅读每问选项不同）
        _o = p.get('opts')
        _opts = [str(x).strip() for x in _o][:4] if isinstance(_o, list) else []
        out.append({'stem': str(p.get('stem') or ''),
                    'ans': str(p.get('ans') or ''),
                    # SUBQ_ALT_V1：小问自带备选答案（如「④/4」「10/-4」），
                    # 用 || 分隔，避免整题 alt_answers 串味
                    'alt_answers': str(p.get('alt_answers') or p.get('alt') or ''),
                    'score': sc,
                    'type': str(p.get('type') or 'fill'),
                    'opts': _opts})
    return out


def _part_judgeable(p):
    """ANS_BLANK_FIX_V1：小问能否机器判。
    主观小问、以及答案段为空的小问都不能机器判——空答案说明题目数据缺参考答案，
    硬判会把答对的题判成 0 分。这类小问统一转自判（题库/比赛侧则跳过机器分母）。"""
    if p.get('type') == 'subjective':
        return False
    return bool(str(p.get('ans') or '').strip())


def subq_answers(ua):
    return [x.strip() for x in str(ua or '').split(SUBQ_ANS_SEP)]


def _form_subq_answer(qid):
    """SUBQ_OPT_V1：取一道题的作答。
    多小问时表单里是 q_<id>_p1..pN，优先按序拼成 || 串；
    其次才回退到 q_<id>（subq.js 会把合并结果写进隐藏字段）。"""
    vals = []
    i = 1
    while ('q_%d_p%d' % (qid, i)) in request.form:
        vals.append((request.form.get('q_%d_p%d' % (qid, i)) or '').strip())
        i += 1
    if i > 1:
        return SUBQ_ANS_SEP.join(vals)
    return (request.form.get('q_%d' % qid) or '').strip()


app.jinja_env.globals['parts_of'] = parts_of
# ==========================================================


def judge_scored(q, ua, full_score):
    """统一判分入口：返回 (实得分数, 是否全对/AC, 规范化答案)
    多小问题：按 || 拆分逐问判分并按分值加权；返回结构与签名不变。"""
    parts = parts_of(q)
    if parts:
        ua_s = (ua or '').strip()
        answers = subq_answers(ua_s)
        # RES_SUBJ_PART_V1 + ANS_BLANK_FIX_V1：主观小问、以及答案段为空的小问
        # 都不机器判、也不计入机器分母（空答案转交卷后自判，不能硬判成 0 分）
        _machine = [p for p in parts if _part_judgeable(p)]
        total_w = sum(p['score'] for p in _machine) or 1.0
        got_w = 0.0
        for i, p in enumerate(parts):
            if not _part_judgeable(p):
                continue
            sub = {k: q[k] for k in q.keys()}
            sub['answer'] = p['ans']
            # SUBQ_ALT_V1：小问自带备选答案覆盖整题备选，避免多小问之间串味
            sub['alt_answers'] = p.get('alt_answers') or ''
            if p['type']:
                sub['qtype'] = p['type']
            ok, _ = judge_one(sub, answers[i] if i < len(answers) else '')
            if ok:
                got_w += p['score']
        ratio = min(1.0, max(0.0, got_w / total_w))
        return round(ratio * float(full_score or 0), 2), (1 if got_w >= total_w - 1e-6 else 0), ua_s
    try:
        qtype = q['qtype'] if 'qtype' in q.keys() else None
    except Exception:
        qtype = None
    qtype = qtype or 'choice'
    if qtype == 'special':
        sc, ac = judge_special_score(q, ua, full_score)
        return sc, (1 if ac else 0), (ua or '').strip()
    ok, ua2 = judge_one(q, ua)
    return (float(full_score or 0) if ok else 0.0), (1 if ok else 0), ua2


# ===== 填空题开放答案判定 =====
# 有些题答案不唯一（"写出一个大于-1且小于1的负有理数"），
# 或表述自由（"-30g表示什么"），穷举所有可接受答案不现实。
# 因此给填空题加两种判定模式，规则直接写在答案栏里：
#   模式2 数值区间：-1<x<0   学生填区间内任意数值即算对
#   模式3 关键词组：少|不足|低|轻&&30
#                   && 分隔"组"，每组内 | 分隔同义词；必须每组都命中一个

def parse_num_range(expr):
    """解析形如 -1<x<0 / -1<=x<=0 / x>0 / x<=5 / >=60 的区间。
    返回 (下界, 下界可取等, 上界, 上界可取等)，缺省一侧为 None。
    注意：不能简单把 x 删掉（-1<x<0 删 x 会变成 -1<<0），
    必须按完整区间语法匹配。
    """
    if not expr:
        return None
    import re as _re
    t = str(expr).strip().lower().replace(' ', '')
    t = t.replace('＜', '<').replace('＞', '>')
    t = t.replace('≤', '<=').replace('≥', '>=')
    t = t.replace('−', '-')          # 全角减号

    def num(x):
        try:
            return float(x)
        except Exception:
            return None

    # 双边：-1<x<0 / 0<=x<=100 / -1<=x<0 / 0>x>-5
    m = _re.match(r'^(-?[\d.]+)(<=|>=|<|>)[xX]?(<=|>=|<|>)(-?[\d.]+)$', t)
    if m:
        a, op1, op2, b = num(m.group(1)), m.group(2), m.group(3), num(m.group(4))
        if a is None or b is None:
            return None
        lo = hi = None
        lo_eq = hi_eq = True
        if op1 in ('<', '<='):
            lo, lo_eq = a, (op1 == '<=')
        else:
            hi, hi_eq = a, (op1 == '>=')
        if op2 in ('<', '<='):
            hi, hi_eq = b, (op2 == '<=')
        else:
            lo, lo_eq = b, (op2 == '>=')
        return (lo, lo_eq, hi, hi_eq)

    # 单侧：x>0 / >=60 / <=5 / 0<x / 5>=x
    m = _re.match(r'^[xX]?(<=|>=|<|>)(-?[\d.]+)$', t)
    if m:
        v = num(m.group(2))
        if v is None:
            return None
        op = m.group(1)
        if op in ('<', '<='):
            return (None, True, v, op == '<=')
        return (v, op == '>=', None, True)
    m = _re.match(r'^(-?[\d.]+)(<=|>=|<|>)[xX]?$', t)
    if m:
        v = num(m.group(1))
        if v is None:
            return None
        op = m.group(2)
        if op in ('<', '<='):
            return (v, op == '<=', None, True)
        return (None, True, v, op == '>=')

    # 纯数字：精确值
    v = num(t)
    if v is not None:
        return (v, True, v, True)
    # 区间写法：-1~0
    m = _re.match(r'^(-?[\d.]+)~(-?[\d.]+)$', t)
    if m:
        a, b = num(m.group(1)), num(m.group(2))
        if a is not None and b is not None:
            return (min(a, b), True, max(a, b), True)
    return None


def in_num_range(expr, ua):
    """学生作答是否落在区间内"""
    r = parse_num_range(expr)
    if not r:
        return False
    lo, lo_eq, hi, hi_eq = r
    t = str(ua or '').strip().lower().replace(' ', '')
    t = t.replace('＜', '<').replace('＞', '>')
    # 支持分数 1/2
    try:
        if '/' in t:
            a, b = t.split('/', 1)
            v = float(a) / float(b)
        else:
            v = float(t)
    except Exception:
        return False
    if not _math.isfinite(v):     # nan/inf 会让所有区间比较为 False，必须拒绝
        return False
    if lo is not None:
        if v < lo or (v == lo and not lo_eq):
            return False
    if hi is not None:
        if v > hi or (v == hi and not hi_eq):
            return False
    return True


def match_kw_groups(expr, ua):
    """关键词组判定：&& 分组，组内 | 同义，每组都要命中一个"""
    t = norm_answer(ua)
    if not t:
        return False
    groups = [g.strip() for g in str(expr or '').split('&&') if g.strip()]
    if not groups:
        return False
    for g in groups:
        alts = [a.strip() for a in g.split('|') if a.strip()]
        if not alts:
            continue
        hit = False
        for a in alts:
            na = norm_answer(a)
            if na and (na in t or str(a).strip().lower() in str(ua or '').lower()):
                hit = True
                break
        if not hit:
            return False
    return True


def judge_one(q, ua):
    """对单题判分，返回 (是否正确, 规范化后的答案)
    - choice  : 单选比对
    - fill    : 归一化后，命中任一可接受答案即对
    - special : 解答题 special judge，作答中包含任一关键串即对
    """
    ua = (ua or '').strip()
    try:
        qtype = q['qtype'] if 'qtype' in q.keys() else None
    except Exception:
        qtype = None
    if not qtype:
        qtype = 'choice'

    if qtype == 'choice':
        ua = ua.strip().upper()
        return (1 if ua == (q['answer'] or '').strip().upper() else 0), ua

    variants = _answer_variants(q)
    if not variants:
        return 0, ua

    if qtype == 'special':
        # 只要作答里"搜到"指定的字符串就算对
        low = ua.lower()
        for v in variants:
            needle = norm_answer(v)
            if not needle:
                continue
            # 关键串本身已归一化，作答也归一化后查找
            if needle in norm_answer(ua):
                return 1, ua
            if str(v).strip().lower() in low:
                return 1, ua
        return 0, ua

    # fill：按判定模式处理
    #   1 = 精确匹配任一可接受答案（默认，兼容所有老题）
    #   2 = 数值区间：答案栏写 -1<x<0，学生填区间内任意数值即算对
    #   3 = 关键词组：少|不足|低|轻&&30，每组命中一个即算对
    try:
        fmode = int(q['judge_mode']) if ('judge_mode' in q.keys() and q['judge_mode']) else 1
    except Exception:
        fmode = 1
    if fmode == 2:
        for v in variants:
            if in_num_range(v, ua):
                return 1, ua
        # 区间没匹配上，再退一步：允许精确匹配（防止学生填了标准答案本身）
        for v in variants:
            if norm_answer(ua) == norm_answer(v):
                return 1, ua
        return 0, ua
    if fmode == 3:
        for v in variants:
            if match_kw_groups(v, ua):
                return 1, ua
        return 0, ua

    for v in variants:
        if norm_answer(ua) == norm_answer(v):
            return 1, ua
    return 0, ua


@app.route('/set/<int:sid>')
@login_required
def set_detail(sid):
    conn = get_db()
    ps = conn.execute("SELECT * FROM problem_sets WHERE id=?", (sid,)).fetchone()
    if not ps:
        conn.close(); flash('题单不存在'); return redirect(url_for('sets'))
    _tid = ps['team_id'] if 'team_id' in ps.keys() else None
    if _tid:
        _u = conn.execute("SELECT user_type,belong_team FROM users WHERE id=?", (current_user.id,)).fetchone()
        if getattr(current_user, 'is_guest', False):
            if (_u['belong_team'] if _u else None) != _tid:
                conn.close(); flash('无权访问该团队题单'); return redirect(url_for('team_sets', tid=_tid))
        elif not is_team_member(conn, _tid, current_user.id) and not current_user.is_admin:
            conn.close(); flash('该团队题单仅成员可见'); return redirect(url_for('sets'))
    _qf, _qp = q_scope_sql('q')
    qs = conn.execute("""
        SELECT q.* FROM problem_set_items i
        JOIN questions q ON q.id=i.question_id
        WHERE i.set_id=? AND q.verified=1""" + _qf + """
        ORDER BY i.order_index, q.id""", (sid,) + tuple(_qp)).fetchall()
    conn.close()
    return render_template('set_detail.html', ps=ps, questions=qs)


@app.route('/set/<int:sid>/exam')
@login_required
def set_exam(sid):
    conn = get_db()
    ps = conn.execute("SELECT * FROM problem_sets WHERE id=?", (sid,)).fetchone()
    if not ps:
        conn.close(); flash('题单不存在'); return redirect(url_for('sets'))
    # 容器校验：团队题单限成员（exam 以前漏了这一步，导致私有题单可被直接刷）
    if not can_open_set(conn, ps, current_user.id, current_user.is_admin):
        conn.close(); flash('该团队题单仅成员可见'); return redirect(url_for('sets'))
    _qf, _qp = q_scope_sql('q')
    qs = conn.execute("""
        SELECT q.* FROM problem_set_items i
        JOIN questions q ON q.id=i.question_id
        WHERE i.set_id=? AND q.verified=1""" + _qf + """
        ORDER BY i.order_index, q.id""", (sid,) + tuple(_qp)).fetchall()
    # 每题最近一次作答结果（用于单题提交后就地展示）
    last = {}
    for r in conn.execute("""
        SELECT r.* FROM records r
        JOIN (SELECT question_id, MAX(id) mid FROM records
              WHERE user_id=? GROUP BY question_id) m
          ON m.mid=r.id""", (current_user.id,)):
        last[r['question_id']] = r
    conn.close()
    if not qs:
        flash('该题单还没有题目'); return redirect(url_for('set_detail', sid=sid))
    return render_template('exam.html', subject=ps['name'], questions=qs, sid=sid, last=last)


@app.route('/set/<int:sid>/submit_one', methods=['POST'])
@login_required
def set_submit_one(sid):
    """题单刷题：单题独立提交，提交后就地显示结果"""
    qid = request.form.get('qid', '')
    if not qid.isdigit():
        flash('题目参数错误'); return redirect(url_for('set_exam', sid=sid))
    qid = int(qid)
    conn = get_db()
    ps = conn.execute("SELECT * FROM problem_sets WHERE id=?", (sid,)).fetchone()
    if not ps:
        conn.close(); flash('题单不存在'); return redirect(url_for('sets'))
    if not can_open_set(conn, ps, current_user.id, current_user.is_admin):
        conn.close(); flash('该团队题单仅成员可见'); return redirect(url_for('sets'))
    _qf, _qp = q_scope_sql('q')
    q = conn.execute("""
        SELECT q.* FROM problem_set_items i
        JOIN questions q ON q.id=i.question_id
        WHERE i.set_id=? AND q.id=? AND q.verified=1""" + _qf, (sid, qid) + tuple(_qp)).fetchone()
    if not q:
        conn.close(); flash('题目不在该题单中'); return redirect(url_for('set_exam', sid=sid))

    ua = request.form.get('answer', '').strip()
    if q['qtype'] == 'choice':
        ua = ua.upper()
    full = 1.0
    if q['qtype'] == 'special':
        mode = q['judge_mode'] if 'judge_mode' in q.keys() else 1
        full = rubric_total(q['rubric'] if 'rubric' in q.keys() else '') if int(mode or 1) == 2 else 1.0
    got, ok, ua = judge_scored(q, ua, full)
    conn.execute("""INSERT INTO records
        (user_id,question_id,user_answer,correct,time,score,full_score)
        VALUES (?,?,?,?,?,?,?)""",
                 (current_user.id, qid, ua, ok, now_str(), got, full))
    conn.commit()
    _ofq = ok and is_official_question(conn, qid)
    if not ok:
        add_wrong(conn, current_user.id, q, ua, 'set')
        conn.commit()
    conn.close()
    # 学币：官方题单里的题答对 +2（同一题每天只给一次，避免反复刷同一题）
    if _ofq:
        try:
            add_coins(current_user.id, COIN_OFFICIAL_Q, '答对官方题单的题目 #%d' % qid,
                      'ofq:%d:%s' % (qid, _today()))
        except Exception:
            pass
    return redirect(url_for('set_exam', sid=sid) + '#q%d' % qid)


@app.route('/submit', methods=['POST'])
@login_required
def submit():
    """按题单提交判分"""
    sid = request.form.get('sid', '')
    conn = get_db()
    if sid.isdigit():
        ps = conn.execute("SELECT * FROM problem_sets WHERE id=?", (int(sid),)).fetchone()
        if not can_open_set(conn, ps, current_user.id, current_user.is_admin):
            conn.close(); flash('该团队题单仅成员可见'); return redirect(url_for('sets'))
        _qf, _qp = q_scope_sql('q')
        qs = conn.execute("""
            SELECT q.* FROM problem_set_items i
            JOIN questions q ON q.id=i.question_id
            WHERE i.set_id=? AND q.verified=1""" + _qf + """
            ORDER BY i.order_index, q.id""", (int(sid),) + tuple(_qp)).fetchall()
        name = ps['name'] if ps else '题单'
    else:
        # 兼容旧入口：按科目
        subject = request.form.get('subject', '')
        _qf, _qp = q_scope_sql(alias='questions')
        qs = conn.execute(
            "SELECT * FROM questions WHERE subject=? AND verified=1" + _qf,
            (subject,) + tuple(_qp)).fetchall()
        name = subject

    correct = 0; total = len(qs); _ofq_ids = []
    for q in qs:
        ua = request.form.get('q%d' % q['id'], '').strip()
        full = 1.0
        if q['qtype'] == 'special':
            mode = q['judge_mode'] if 'judge_mode' in q.keys() else 1
            full = rubric_total(q['rubric'] if 'rubric' in q.keys() else '') if int(mode or 1) == 2 else 1.0
        _got, ok, ua = judge_scored(q, ua, full)
        if ok: correct += 1
        conn.execute("""INSERT INTO records
            (user_id,question_id,user_answer,correct,time,score,full_score)
            VALUES (?,?,?,?,?,?,?)""",
                     (current_user.id, q['id'], ua, ok, now_str(), _got, full))
        if ok and is_official_question(conn, q['id']):
            _ofq_ids.append(q['id'])
    conn.commit(); conn.close()
    # 学币：官方题单里的题答对 +2（同一题每天只给一次）
    for _qid in _ofq_ids:
        try:
            add_coins(current_user.id, COIN_OFFICIAL_Q, '答对官方题单的题目 #%d' % _qid,
                      'ofq:%d:%s' % (_qid, _today()))
        except Exception:
            pass
    score = round(correct / total * 100) if total else 0
    return render_template('result.html', subject=name, score=score,
                           correct=correct, total=total, sid=sid)




# ==========================================================
#                    题 单 系 统
# ==========================================================

@app.route('/sets')
@login_required
def sets():
    """题单列表：官方题单第一页，我的/他人自定义题单第二页"""
    tab = request.args.get('tab', 'official')
    conn = get_db()
    _sf, _sp = ctx_sql('ps.team_id')  # PERF_V1：单次计算复用，不再 [0]/[1] 各调一次
    official = conn.execute("""
        SELECT ps.*, COALESCE(NULLIF(u.name,''),u.student_id) owner_name,
        (SELECT COUNT(*) FROM problem_set_items i JOIN questions q ON q.id=i.question_id
         WHERE i.set_id=ps.id AND q.verified=1) qcnt
        FROM problem_sets ps LEFT JOIN users u ON u.id=ps.owner_id
        WHERE ps.is_official=1""" + _sf + """ ORDER BY ps.id DESC""",
        tuple(_sp)).fetchall()

    custom = conn.execute("""
        SELECT ps.*, COALESCE(NULLIF(u.name,''),u.student_id) owner_name,
        (SELECT COUNT(*) FROM problem_set_items i JOIN questions q ON q.id=i.question_id
         WHERE i.set_id=ps.id AND q.verified=1) qcnt
        FROM problem_sets ps LEFT JOIN users u ON u.id=ps.owner_id
        WHERE ps.is_official=0""" + _sf + """ ORDER BY ps.id DESC""",
        tuple(_sp)).fetchall()
    conn.close()
    return render_template('sets.html', official=official, custom=custom, tab=tab)


@app.route('/sets/new', methods=['GET', 'POST'])
@login_required
def set_new():
    # 无账号成员：只允许在团队内建题单
    if getattr(current_user, 'is_guest', False):
        return redirect(url_for('team_sets', tid=getattr(current_user, 'belong_team', 0)))
    if request.method == 'POST':
        name = (request.form.get('name') or '').strip()
        desc = (request.form.get('description') or '').strip()
        if not name:
            flash('题单名称不能为空'); return redirect(url_for('set_new'))
        # 管理员可创建官方题单
        is_official = 1 if (current_user.is_admin and request.form.get('is_official')) else 0
        conn = get_db()
        _s_team = _resolve_team_id(request.form.get('team_id'))
        cur = conn.execute("""INSERT INTO problem_sets (name,description,owner_id,is_official,created_at,team_id)
            VALUES (?,?,?,?,?,?)""", (name, desc, current_user.id, is_official, now_str(), _s_team))
        sid = cur.lastrowid
        conn.commit(); conn.close()
        flash('团队内部题单已创建' if _s_team else '题单已创建')
        return redirect(url_for('set_detail', sid=sid))
    conn = get_db()
    my_teams = my_teams_of(conn, current_user.id)
    conn.close()
    return render_template('set_new.html', my_teams=my_teams)


@app.route('/set/<int:sid>/add_question', methods=['GET', 'POST'])
@login_required
def set_add_question(sid):
    conn = get_db()
    ps = conn.execute("SELECT * FROM problem_sets WHERE id=?", (sid,)).fetchone()
    if not ps:
        conn.close(); flash('题单不存在'); return redirect(url_for('sets'))
    # 权限：官方题单仅管理员/副管理员可加题；自定义题单仅创建者可加
    if ps['is_official'] and not current_user.can_review:
        conn.close(); flash('官方题单仅管理员可添加题目'); return redirect(url_for('set_detail', sid=sid))
    if not ps['is_official'] and ps['owner_id'] != current_user.id and not current_user.is_admin:
        # 团队内部题单：同团队成员也能往里加题
        _ptid = ps['team_id'] if 'team_id' in ps.keys() else None
        _ok = False
        if _ptid:
            if getattr(current_user, 'is_guest', False):
                _u = conn.execute("SELECT belong_team FROM users WHERE id=?", (current_user.id,)).fetchone()
                _ok = (_u and _u['belong_team'] == _ptid)
            else:
                _ok = is_team_member(conn, _ptid, current_user.id)
        if not _ok:
            conn.close(); flash('只能往自己的题单加题'); return redirect(url_for('set_detail', sid=sid))

    if request.method == 'POST':
        qid = request.form.get('qid', '')
        if not qid.isdigit():
            flash('请选择题目'); return redirect(url_for('set_add_question', sid=sid))
        exists = conn.execute("SELECT id FROM problem_set_items WHERE set_id=? AND question_id=?",
                              (sid, int(qid))).fetchone()
        if exists:
            flash('该题已在题单中'); return redirect(url_for('set_detail', sid=sid))
        # 题目归属必须与题单一致：团队内部题不能塞进公共题单（否则会被外人刷到）
        _qrow = conn.execute("SELECT id, team_id FROM questions WHERE id=? AND verified=1",
                             (int(qid),)).fetchone()
        if not _qrow:
            conn.close(); flash('题目不存在'); return redirect(url_for('set_add_question', sid=sid))
        _ptid2 = ps['team_id'] if 'team_id' in ps.keys() else None
        _qtid2 = _row_team_id(_qrow)
        if _qtid2 and _qtid2 != _ptid2:
            conn.close(); flash('不能把团队内部题目加入该题单')
            return redirect(url_for('set_add_question', sid=sid))
        mx = conn.execute("SELECT MAX(order_index) m FROM problem_set_items WHERE set_id=?", (sid,)).fetchone()
        conn.execute("INSERT INTO problem_set_items (set_id,question_id,order_index) VALUES (?,?,?)",
                     (sid, int(qid), (mx['m'] or 0) + 1))
        conn.commit(); conn.close()
        flash('已加入题单')
        return redirect(url_for('set_detail', sid=sid))

    # 可选题目（已审核通过的）
    kw = request.args.get('kw', '').strip()
    # 团队题单：本团队内部题 + 公开题都能加
    _ptid = ps['team_id'] if 'team_id' in ps.keys() else None
    sql = "SELECT id,title,subject,difficulty,qtype,team_id FROM questions WHERE verified=1"
    params = []
    if _ptid:
        sql += " AND (team_id IS NULL OR team_id=0 OR team_id=?)"; params.append(_ptid)
    else:
        sql += " AND (team_id IS NULL OR team_id=0)"
    if kw:
        sql += " AND (title LIKE ? OR question LIKE ?)"; params += ['%' + kw + '%', '%' + kw + '%']
    sql += " ORDER BY id DESC LIMIT 200"
    rows = conn.execute(sql, params).fetchall()
    conn.close()
    return render_template('set_add_question.html', ps=ps, rows=rows, kw=kw)


@app.route('/set/<int:sid>/remove/<int:qid>')
@login_required
def set_remove_question(sid, qid):
    conn = get_db()
    ps = conn.execute("SELECT * FROM problem_sets WHERE id=?", (sid,)).fetchone()
    if not ps:
        conn.close(); flash('题单不存在'); return redirect(url_for('sets'))
    if ps['is_official'] and not current_user.can_review:
        conn.close(); flash('无权限'); return redirect(url_for('set_detail', sid=sid))
    if not ps['is_official'] and ps['owner_id'] != current_user.id and not current_user.is_admin:
        conn.close(); flash('无权限'); return redirect(url_for('set_detail', sid=sid))
    conn.execute("DELETE FROM problem_set_items WHERE set_id=? AND question_id=?", (sid, qid))
    conn.commit(); conn.close()
    flash('已移出题单')
    return redirect(url_for('set_detail', sid=sid))


@app.route('/set/<int:sid>/official', methods=['POST'])
@login_required
def set_toggle_official(sid):
    """官方题单开关：仅主管理员可切换。
    官方 = 由管理员维护、任何人都能刷的公共题单；取消后变回普通自定义题单。
    """
    if not current_user.is_admin:
        flash('只有主管理员可以切换官方题单'); return redirect(url_for('set_detail', sid=sid))
    conn = get_db()
    ps = conn.execute("SELECT * FROM problem_sets WHERE id=?", (sid,)).fetchone()
    if not ps:
        conn.close(); flash('题单不存在'); return redirect(url_for('sets'))
    new_v = 0 if ps['is_official'] else 1
    conn.execute("UPDATE problem_sets SET is_official=? WHERE id=?", (new_v, sid))
    conn.commit(); conn.close()
    flash('已设为官方题单' if new_v else '已取消官方题单')
    return redirect(url_for('set_detail', sid=sid))


@app.route('/set/<int:sid>/delete')
@login_required
def set_delete(sid):
    conn = get_db()
    ps = conn.execute("SELECT * FROM problem_sets WHERE id=?", (sid,)).fetchone()
    if not ps:
        conn.close(); flash('题单不存在'); return redirect(url_for('sets'))
    if ps['owner_id'] != current_user.id and not current_user.is_admin:
        # 团队内部题单：团队创建者/团队管理员也能删
        _dtid = ps['team_id'] if 'team_id' in ps.keys() else None
        _ok = False
        if _dtid:
            try:
                _ok = team_role(conn, _dtid, current_user.id) in ('owner', 'admin')
            except Exception:
                _ok = False
        if not _ok:
            conn.close(); flash('只能删除自己的题单'); return redirect(url_for('set_detail', sid=sid))
    _back_tid = ps['team_id'] if 'team_id' in ps.keys() else None
    conn.execute("DELETE FROM problem_set_items WHERE set_id=?", (sid,))
    conn.execute("DELETE FROM problem_sets WHERE id=?", (sid,))
    conn.commit(); conn.close()
    flash('题单已删除')
    return redirect(url_for('team_sets', tid=_back_tid) if _back_tid else url_for('sets'))


# ---------- 出题 ----------
@app.route('/upload_queue')
@login_required
def upload_queue():
    """UPLOAD_QUEUE_V1：多文件排队上传页（逐个上传，显示进度）。"""
    _block = _require_feature('upload_material')
    if _block:
        return _block
    kbps = _effective_upload_kbps(current_user.id)
    # UPLOAD_QUEUE_TEAM_V1：把用户所属团队传给前端下拉框，支持归属团队上传
    _conn = get_db()
    try:
        _my_teams = [dict(x) for x in my_teams_of(_conn, current_user.id)]
    except Exception:
        _my_teams = []
    _guest_team = None
    if getattr(current_user, 'is_guest', False):
        _gid = getattr(current_user, 'belong_team', None)
        if _gid:
            _r = _conn.execute("SELECT id,name FROM teams WHERE id=?", (_gid,)).fetchone()
            if _r:
                _guest_team = {'id': _r['id'], 'name': _r['name']}
    _conn.close()
    return render_template('upload_queue.html', rate_kbps=kbps, max_mb=max_upload_mb(),
                           my_teams=_my_teams, guest_team=_guest_team)


# QEDIT_V1：编辑题目（主管理员或题目发布者本人；公共区非主管理员编辑后需重新审核）
def _qedit_can(conn, q, uid, is_admin):
    """编辑权限：主管理员 或 题目发布者本人（按 uploader_id 严格判定）。"""
    if is_admin:
        return True
    try:
        return int(q['uploader_id'] or 0) == int(uid)
    except Exception:
        return False


def _qedit_parse_form():
    """解析出题/编辑共用的表单字段，返回字段 dict；校验失败返回 (None, 错误提示)。"""
    subject = request.form['subject'].strip()
    title = request.form['title'].strip()
    question = request.form['question'].strip()
    _qt = request.form.get('qtype', 'choice')
    if _qt == 'choice':
        opts = [request.form['option_' + x].strip() for x in 'abcd']
    else:
        opts = [request.form.get('option_' + x, '').strip() for x in 'abcd']
    explanation = request.form.get('explanation', '').strip()
    difficulty = request.form.get('difficulty', '入门')
    qtype = _qt
    if qtype not in BANK_QTYPES:
        qtype = 'choice'
    parts = []
    _pj_raw = (request.form.get('parts_json') or '').strip()
    if _pj_raw:
        try:
            _pj = json.loads(_pj_raw)
            if isinstance(_pj, list):
                for _p in _pj:
                    if not isinstance(_p, dict):
                        continue
                    _stem = str(_p.get('stem') or '').strip()
                    _ans = str(_p.get('ans') or '').strip()
                    if not _stem and not _ans:
                        continue
                    try:
                        _sc = max(0.1, float(_p.get('score') or 1))
                    except Exception:
                        _sc = 1.0
                    parts.append({'stem': _stem[:2000], 'ans': _ans[:500],
                                  'score': _sc, 'type': str(_p.get('type') or 'fill')})
        except Exception:
            parts = []
    answer = ''
    alt_answers = ''
    # CODE_V1：编程题配置
    code_fullscore = 100.0
    code_tests = []
    code_timelimit = 3
    code_memlimit = 128
    if qtype == 'code':
        try:
            code_fullscore = max(1.0, min(1000.0, float(request.form.get('code_fullscore', 100) or 100)))
        except Exception:
            code_fullscore = 100.0
        try:
            code_timelimit = max(1, min(30, int(request.form.get('code_timelimit', 3) or 3)))
        except Exception:
            code_timelimit = 3
        try:
            code_memlimit = max(16, min(1024, int(request.form.get('code_memlimit', 128) or 128)))
        except Exception:
            code_memlimit = 128
        try:
            _cj = json.loads((request.form.get('code_tests_json') or '').strip() or '[]')
            if isinstance(_cj, list):
                for _t in _cj:
                    if not isinstance(_t, dict):
                        continue
                    _in = str(_t.get('input') or '')[:CODE_MAX_IN]
                    _out = str(_t.get('output') or '')
                    if not _in and not _out:
                        continue
                    code_tests.append({'input': _in, 'output': _out,
                                       'timeout': _t.get('timeout') or code_timelimit,
                                       'mem': _t.get('mem') or code_memlimit})
        except Exception:
            code_tests = []
        parts = []   # 编程题不使用多小问
    if qtype == 'fill':
        answer = request.form.get('answer_text', '').strip()
        # 填空题三种判定模式：1=精确 2=数值区间 3=关键词组
        try:
            judge_mode = int(request.form.get('fill_mode', 1) or 1)
        except Exception:
            judge_mode = 1
        if judge_mode not in (1, 2, 3):
            judge_mode = 1
        if judge_mode == 1:
            alt_answers = normalize_alt(request.form.get('alt_answers', ''))
        else:
            # 规则整串存答案，不做多答案拆分
            alt_answers = ''
    elif qtype == 'special':
        answer = request.form.get('answer_text', '').strip()
        alt_answers = normalize_alt(request.form.get('alt_answers', ''))
    else:
        answer = request.form.get('answer', '').strip().upper()

    # 解答题判分模式：1=关键串（命中即满分） 2=给分点（逐点给分，满分才算AC）
    # 注意：填空题的模式已在上面 fill 分支设置，这里不要重置
    if qtype != 'fill':
        judge_mode = 1
    rubric = ''
    if qtype == 'special':
        try:
            judge_mode = int(request.form.get('judge_mode', 1) or 1)
        except Exception:
            judge_mode = 1
        if judge_mode not in (1, 2):
            judge_mode = 1
        if judge_mode == 2:
            rubric = (request.form.get('rubric', '') or '').strip()
            if not parse_rubric(rubric):
                return None, '给分点模式必须至少填写一个有效的给分点（格式：关键串@分值）'
            # 主答案取第一个给分点的第一个关键串，便于展示
            first = parse_rubric(rubric)[0][0][0]
            answer = first
            alt_answers = ''

    if not subject or not title or (not question and not parts):
        return None, '请完整填写科目、题名、题干'
    if qtype == 'choice' and (not all(opts) or answer not in 'ABCD'):
        return None, '选择题必须填完四个选项并指定答案'
    if qtype == 'fill' and not answer.strip():
        return None, '必须填写标准答案'
    if qtype == 'fill' and judge_mode == 2 and parse_num_range(answer) is None:
        return None, '数值区间格式无效，应如 -1<x<0 或 >=60'
    if qtype == 'fill' and judge_mode == 3 and not [g for g in answer.split('&&') if g.strip()]:
        return None, '关键词组不能为空'
    if qtype == 'special' and judge_mode == 1 and not answer.strip() and not alt_answers:
        return None, '关键串模式必须填写至少一个关键串'
    if qtype == 'code' and not code_tests:
        return None, '编程题必须至少配置一个测试点（输入/输出）'
    if qtype == 'code' and len(code_tests) > CODE_MAX_TESTS:
        return None, '编程题测试点最多 %d 个' % CODE_MAX_TESTS
    if difficulty not in DIFFICULTIES:
        difficulty = '入门'

    # 填空/解答/编程题清空选项
    if qtype in ('fill', 'special', 'code'):
        opts = ['', '', '', '']
    else:
        answer = answer.upper()

    # 多小问：主答案存 || 拼接便于展示，题型统一 fill（逐问判分由 judge_scored 处理）
    if parts:
        answer = SUBQ_ANS_SEP.join(p['ans'] for p in parts)
        qtype = 'fill'
        judge_mode = 1
        opts = ['', '', '', '']
        alt_answers = ''

    # 题干图片
    q_image = None
    img = request.files.get('question_image')
    if img and img.filename:
        q_image = save_question_image(img)

    # EXP_IMG_V1：解析配图（JSON 数组，最多 3 个文件名），仅保留安全的 qimg 文件名
    exp_imgs = []
    try:
        _eij = json.loads((request.form.get('explanation_images_json') or '').strip() or '[]')
        if isinstance(_eij, list):
            for _n in _eij:
                _ns = safe_filename(str(_n or ''))
                if _ns and _ns not in exp_imgs:
                    exp_imgs.append(_ns)
                if len(exp_imgs) >= 3:
                    break
    except Exception:
        exp_imgs = []

    fields = dict(subject=subject, title=title, question=question, opts=opts,
                  answer=answer, explanation=explanation, difficulty=difficulty,
                  qtype=qtype, alt_answers=alt_answers, q_image=q_image,
                  judge_mode=judge_mode, rubric=rubric, parts=parts,
                  code_fullscore=code_fullscore, code_tests=code_tests,
                  code_timelimit=code_timelimit, code_memlimit=code_memlimit,
                  explanation_images=exp_imgs)
    return fields, None


@app.route('/upload_question', methods=['GET', 'POST'])
@login_required
def upload_question():
    if request.method == 'POST':
        fields, err = _qedit_parse_form()
        if err:
            flash(err); return redirect(url_for('upload_question'))
        (subject, title, question, opts, answer, explanation, difficulty,
         qtype, alt_answers, q_image, judge_mode, rubric, parts,
         code_fullscore, code_tests, code_timelimit, code_memlimit, exp_imgs) = (
            fields['subject'], fields['title'], fields['question'], fields['opts'],
            fields['answer'], fields['explanation'], fields['difficulty'],
            fields['qtype'], fields['alt_answers'], fields['q_image'],
            fields['judge_mode'], fields['rubric'], fields['parts'],
            fields['code_fullscore'], fields['code_tests'],
            fields['code_timelimit'], fields['code_memlimit'], fields['explanation_images'])
        conn = get_db()
        auto_pub = 1 if current_user.can_review else 0
        # 主题库准入：管理员/副管理员发的题自动进主题库；普通用户需管理员选中
        in_bank = 1 if current_user.can_review else 0
        _q_team = _resolve_team_id(request.form.get('team_id'))
        # 团队内部题：不进主题库；高级团队若开启「发题需审核」则先待团队管理员审核
        if _q_team:
            in_bank = 0
            auto_pub = 0 if team_need_review(conn, _q_team) else 1
        cur = conn.execute("""INSERT INTO questions
            (subject,title,question,option_a,option_b,option_c,option_d,answer,explanation,difficulty,qtype,uploader,upload_time,verified,uploader_id,verified_at,alt_answers,image,judge_mode,rubric,in_main_bank,team_id,parts,code_fullscore,code_tests,code_timelimit,code_memlimit,explanation_images)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (subject, title, question, opts[0], opts[1], opts[2], opts[3], answer, explanation, difficulty, qtype,
             current_user.name or current_user.student_id, now_str(), auto_pub,
             current_user.id, now_str() if auto_pub else None, alt_answers, q_image, judge_mode, rubric,
             in_bank, _q_team, json.dumps(parts, ensure_ascii=False) if parts else None,
             code_fullscore, json.dumps(code_tests, ensure_ascii=False) if code_tests else None,
             code_timelimit, code_memlimit, json.dumps(exp_imgs[:3], ensure_ascii=False)))
        qid = cur.lastrowid
        conn.commit()

        # 加入用户勾选的题单
        picked = request.form.getlist('sets')
        added = 0
        for sid in picked:
            if not str(sid).isdigit():
                continue
            sid = int(sid)
            ps = conn.execute("SELECT * FROM problem_sets WHERE id=?", (sid,)).fetchone()
            if not ps:
                continue
            # 官方题单只有管理员/副管理员能加；自己的题单随便加
            if ps['is_official'] and not current_user.can_review:
                continue
            if (not ps['is_official']) and ps['owner_id'] != current_user.id and not current_user.is_admin:
                continue
            exists = conn.execute("SELECT id FROM problem_set_items WHERE set_id=? AND question_id=?",
                                  (sid, qid)).fetchone()
            if not exists:
                mx = conn.execute("SELECT MAX(order_index) m FROM problem_set_items WHERE set_id=?",
                                  (sid,)).fetchone()
                conn.execute("INSERT INTO problem_set_items (set_id,question_id,order_index) VALUES (?,?,?)",
                             (sid, qid, (mx['m'] or 0) + 1))
                added += 1
        conn.commit(); conn.close()
        if added:
            flash('题目已提交，并加入 %d 个题单' % added
                  if not current_user.can_review else '题目已发布，并加入 %d 个题单' % added)
        else:
            flash('提交成功，等待管理员审核' if not current_user.can_review else '题目已发布')
        return redirect(url_for('upload_question'))
    conn = get_db()
    sets = conn.execute(
        "SELECT id,name,is_official,owner_id FROM problem_sets ORDER BY is_official DESC, id DESC").fetchall()
    _my_teams = my_teams_of(conn, current_user.id)
    conn.close()
    try:
        _pre = int(request.args.get('team') or 0)
    except Exception:
        _pre = 0
    return render_template('upload_question.html', difficulties=DIFFICULTIES,
                           my_teams=_my_teams, pre_team=_pre,
                           qtypes=QTYPE, sets=sets,
                           ai_prompt=BANK_AI_PROMPT, latex_guide=LATEX_GUIDE)


@app.route('/question/<int:qid>/edit', methods=['GET', 'POST'])
@login_required
def edit_question(qid):
    """QEDIT_V1：编辑题目。
    权限：主管理员 或 题目发布者本人。
    归属不变：team_id / in_main_bank / uploader_id 均保持原值，编辑不搬题。
    审核：非主管理员编辑公共区题目 -> verified=0 重新审核；团队题或主管理员编辑 -> 保持原审核态。
    """
    conn = get_db()
    q = conn.execute("SELECT * FROM questions WHERE id=?", (qid,)).fetchone()
    if not q:
        conn.close(); flash('题目不存在'); return redirect(url_for('questions'))
    if not _qedit_can(conn, q, current_user.id, current_user.is_admin):
        conn.close(); flash('只有主管理员或题目发布者本人可以编辑该题')
        return redirect(url_for('question_detail', qid=qid))

    if request.method == 'POST':
        fields, err = _qedit_parse_form()
        if err:
            conn.close(); flash(err)
            return redirect(url_for('edit_question', qid=qid))
        _team = q['team_id'] if 'team_id' in q.keys() else None
        _in_public = not bool(_team)  # team_id 为 NULL/0 视为公共区
        # 非主管理员编辑公共区题目必须重新审核；团队题与主管理员编辑保持原状
        if (not current_user.is_admin) and _in_public:
            _new_verified = 0
            _new_verified_at = None
        else:
            _new_verified = q['verified']
            _new_verified_at = q['verified_at'] if 'verified_at' in q.keys() else None
        _img = fields['q_image'] or (q['image'] if 'image' in q.keys() else None)
        conn.execute("""UPDATE questions SET
            subject=?, title=?, question=?, option_a=?, option_b=?, option_c=?, option_d=?,
            answer=?, explanation=?, difficulty=?, qtype=?, alt_answers=?, image=?,
            judge_mode=?, rubric=?, parts=?, code_fullscore=?, code_tests=?,
            code_timelimit=?, code_memlimit=?, verified=?, verified_at=?, explanation_images=?
            WHERE id=?""",
            (fields['subject'], fields['title'], fields['question'],
             fields['opts'][0], fields['opts'][1], fields['opts'][2], fields['opts'][3],
             fields['answer'], fields['explanation'], fields['difficulty'], fields['qtype'],
             fields['alt_answers'], _img, fields['judge_mode'], fields['rubric'],
             json.dumps(fields['parts'], ensure_ascii=False) if fields['parts'] else None,
             fields['code_fullscore'],
             json.dumps(fields['code_tests'], ensure_ascii=False) if fields['code_tests'] else None,
             fields['code_timelimit'], fields['code_memlimit'],
             _new_verified, _new_verified_at,
             json.dumps(fields['explanation_images'][:3], ensure_ascii=False), qid))
        conn.commit(); conn.close()
        if _new_verified == 0:
            flash('题目已更新，因公共区题目被修改，需管理员重新审核后才能继续展示')
            return redirect(url_for('questions'))
        flash('题目已更新')
        return redirect(url_for('question_detail', qid=qid))

    sets = conn.execute(
        "SELECT id,name,is_official,owner_id FROM problem_sets ORDER BY is_official DESC, id DESC").fetchall()
    conn.close()
    # 把已有题干填入表单：选择题答案在 answer，其余在 answer_text/rubric
    _prefill = dict(q)
    _answer_text = ''
    if q['qtype'] in ('fill', 'special') and q['qtype'] != 'choice':
        _answer_text = q['answer'] or ''
    _prefill['answer_text'] = _answer_text
    _prefill['alt_answers'] = q['alt_answers'] or ''
    try:
        _prefill['parts_parsed'] = json.loads(q['parts'] or '[]')
    except Exception:
        _prefill['parts_parsed'] = []
    try:
        _prefill['code_tests_parsed'] = json.loads(q['code_tests'] or '[]')
    except Exception:
        _prefill['code_tests_parsed'] = []
    # EXP_IMG_V1：解析配图数组（JSON 文本）预置给编辑表单
    _exp_imgs = []
    try:
        _exp_imgs = json.loads((q['explanation_images'] if 'explanation_images' in q.keys() else '') or '[]')
        if not isinstance(_exp_imgs, list):
            _exp_imgs = []
    except Exception:
        _exp_imgs = []
    _prefill['explanation_images_json'] = json.dumps(_exp_imgs[:3], ensure_ascii=False)
    return render_template('upload_question.html', difficulties=DIFFICULTIES,
                           my_teams=[], pre_team=0, qtypes=QTYPE, sets=sets,
                           ai_prompt=BANK_AI_PROMPT, latex_guide=LATEX_GUIDE,
                           edit_q=_prefill)


# ---------- 个人主页（洛谷风） ----------
def build_calendar(uid, days=30):
    """最近 N 天刷题热力图数据"""
    conn = get_db()
    today = datetime.now().date()
    start = today - timedelta(days=days - 1)
    rows = conn.execute(
        "SELECT substr(time,1,10) d, COUNT(*) c, SUM(correct) ac FROM records WHERE user_id=? GROUP BY d",
        (uid,)).fetchall()
    conn.close()
    stat = {r['d']: (r['c'], r['ac'] or 0) for r in rows}

    cells = [None] * start.weekday()  # 周一开头对齐
    cur = start
    while cur <= today:
        ds = cur.strftime('%Y-%m-%d')
        c, ac = stat.get(ds, (0, 0))
        cells.append({'date': ds, 'count': c, 'ac': ac,
                      'level': 0 if c == 0 else (1 if c <= 2 else (2 if c <= 5 else (3 if c <= 9 else 4)))})
        cur += timedelta(days=1)
    while len(cells) % 7:
        cells.append(None)
    return cells, today.strftime('%Y-%m-%d')


@app.route('/user/<int:uid>')
@login_required
def user_page(uid):
    conn = get_db()
    u = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    if not u:
        conn.close(); abort(404)

    total_sub = conn.execute("SELECT COUNT(*) c FROM records WHERE user_id=?", (uid,)).fetchone()['c']
    ac_cnt = conn.execute("SELECT COUNT(DISTINCT question_id) c FROM records WHERE user_id=? AND correct=1", (uid,)).fetchone()['c']
    acc = round(ac_cnt / total_sub * 100, 1) if total_sub else 0

    # 综合估值
    _rt = calc_one_rating(conn, uid)
    rating = _rt['rating']
    rating_practice = _rt['practice']
    rating_contest = _rt['contest']
    rating_ct_cnt = _rt['ct_cnt']
    rating_items = rating_breakdown(conn, uid)

    # 贡献分明细
    _cb = calc_one_contribution(conn, uid)
    rating_contrib = round(_cb['score'], 1)
    rating_contrib_raw = round(_cb['raw'], 1)
    contrib_items = _cb['items']
    contest_items = calc_contest_items(conn, uid)
    penalty, penalty_items = calc_penalty(conn, uid)

    # 各难度：已通过题数 / 该难度总题数
    diff_stats = []
    for d in DIFFICULTIES:
        total_d = conn.execute("SELECT COUNT(*) c FROM questions WHERE difficulty=? AND verified=1", (d,)).fetchone()['c']
        ac_d = conn.execute("""SELECT COUNT(DISTINCT question_id) c FROM records r
            JOIN questions q ON r.question_id=q.id
            WHERE r.user_id=? AND r.correct=1 AND q.difficulty=? AND q.verified=1""", (uid, d)).fetchone()['c']
        diff_stats.append({'name': d, 'ac': ac_d, 'total': total_d,
                           'pct': round(ac_d / total_d * 100) if total_d else 0})

    # 最近 30 天
    month_sub = conn.execute(
        "SELECT COUNT(*) c FROM records WHERE user_id=? AND substr(time,1,10)>=?",
        (uid, (datetime.now().date() - timedelta(days=29)).strftime('%Y-%m-%d'))).fetchone()['c']
    month_ac = conn.execute(
        "SELECT COUNT(DISTINCT question_id) c FROM records WHERE user_id=? AND correct=1 AND substr(time,1,10)>=?",
        (uid, (datetime.now().date() - timedelta(days=29)).strftime('%Y-%m-%d'))).fetchone()['c']

    # 最近提交
    recent = conn.execute("""SELECT r.*, q.title, q.subject, q.difficulty, q.id AS qid
        FROM records r JOIN questions q ON r.question_id=q.id
        WHERE r.user_id=? ORDER BY r.id DESC LIMIT 15""", (uid,)).fetchall()

    # 已通过题目
    solved = conn.execute("""SELECT DISTINCT q.id, q.title, q.subject, q.difficulty
        FROM records r JOIN questions q ON r.question_id=q.id
        WHERE r.user_id=? AND r.correct=1 AND q.verified=1 ORDER BY q.id""", (uid,)).fetchall()

    up_cnt = conn.execute("SELECT COUNT(*) c FROM questions WHERE uploader=? OR uploader=?",
                          (u['student_id'], u['name'] or '')).fetchone()['c']

    # 我的出题（自己出的所有题，无论是否进入主题库）
    my_questions = conn.execute(
        "SELECT * FROM questions WHERE uploader_id=? ORDER BY id DESC LIMIT 200", (uid,)).fetchall()
    # 我的试卷
    my_papers = conn.execute(
        "SELECT * FROM papers WHERE owner_id=? ORDER BY id DESC", (uid,)).fetchall()
    # 错题概览
    wrong_cnt = conn.execute(
        "SELECT COUNT(*) c FROM wrong_questions WHERE user_id=? AND mastered=0", (uid,)).fetchone()['c']

    # 个人文章
    posts = conn.execute("""
        SELECT p.*, (SELECT COUNT(*) FROM comments c WHERE c.post_id=p.id) comment_count
        FROM posts p WHERE p.author_id=? ORDER BY p.id DESC""", (uid,)).fetchall()
    pinned_post = None
    if u['pinned_post_id']:
        pinned_post = conn.execute("""
            SELECT p.*, (SELECT COUNT(*) FROM comments c WHERE c.post_id=p.id) comment_count
            FROM posts p WHERE p.id=? AND p.author_id=?""", (u['pinned_post_id'], uid)).fetchone()
    conn.close()

    cells, today_str = build_calendar(uid, 30)
    return render_template('user.html', u=u, total_sub=total_sub, ac_cnt=ac_cnt, acc=acc,
                           diff_stats=diff_stats, month_sub=month_sub, month_ac=month_ac,
                           recent=recent, solved=solved, cells=cells, today=today_str,
                           up_cnt=up_cnt, is_me=(uid == current_user.id),
                           rating=rating, rating_practice=rating_practice,
                           rating_contest=rating_contest, rating_ct_cnt=rating_ct_cnt,
                           rating_items=rating_items, base_rating=BASE_RATING,
                           rating_contrib=rating_contrib,
                           rating_contrib_raw=rating_contrib_raw,
                           contrib_items=contrib_items,
                           contest_items=contest_items,
                           rating_contest_raw=_rt.get('contest_raw', 0),
                           rating_paper=_rt.get('paper', 0),
                           rating_paper_cnt=_rt.get('paper_cnt', 0),
                           paper_items=_rt.get('paper_items', []),
                           rating_practice_raw=_rt.get('practice_raw', 0),
                           practice_divisor=PRACTICE_DIVISOR,
                           penalty=penalty, penalty_items=penalty_items,
                           cheat_recover=CHEAT_RECOVER_DAY, cheat_penalty=CHEAT_PENALTY,
                           posts=posts, pinned_post=pinned_post,
                           my_questions=my_questions, my_papers=my_papers,
                           wrong_cnt=wrong_cnt, qtypes=QTYPE)


# ---------- 我的账号设置 ----------
@app.route('/force_pwd', methods=['GET', 'POST'])
@login_required
def force_pwd():
    """弱密码登录后强制修改：不设新密码就用不了站点的其他功能。"""
    if request.method == 'POST':
        new = (request.form.get('new_password') or '').strip()
        new2 = (request.form.get('new_password2') or '').strip()
        if len(new) < 4:
            flash('新密码至少 4 位')
            return redirect(url_for('force_pwd'))
        if new != new2:
            flash('两次输入的新密码不一致')
            return redirect(url_for('force_pwd'))
        if new in WEAK_PASSWORDS:
            flash('不能使用 123456 这类弱密码，请换一个')
            return redirect(url_for('force_pwd'))
        conn = get_db()
        conn.execute("UPDATE users SET pwd_hash=?, password='' WHERE id=?",
                     (generate_password_hash(new), current_user.id))
        conn.commit(); conn.close()
        session.pop(FORCE_PWD_KEY, None)
        # LOGIN_NEXT_V1：改完密码后回到登录前的目标页（有权限才跳，否则首页）
        _lp = session.pop(LOGIN_NEXT_KEY, '')
        _ok, _target = _resolve_login_target(_lp, current_user)
        flash('密码已更新，请妥善保管')
        return redirect(_target if _ok else url_for('index'))

    conn = get_db()
    me = conn.execute("SELECT * FROM users WHERE id=?", (current_user.id,)).fetchone()
    conn.close()
    return render_template('force_pwd.html', me=me, weak=', '.join(sorted(WEAK_PASSWORDS)))


@app.route('/profile', methods=['GET', 'POST'])
@login_required
def profile():
    if request.method == 'POST':
        action = request.form.get('action')
        conn = get_db()
        if action == 'name':
            new_name = request.form.get('name', '').strip()
            conn.execute("UPDATE users SET name=? WHERE id=?", (new_name, current_user.id))
            conn.commit(); conn.close()
            flash('昵称已更新'); return redirect(url_for('profile'))
        elif action == 'pwd':
            old = request.form.get('old_password', '')
            new = request.form.get('new_password', '')
            new2 = request.form.get('new_password2', '')
            row = conn.execute("SELECT * FROM users WHERE id=?", (current_user.id,)).fetchone()
            if not row['pwd_hash'] or not check_password_hash(row['pwd_hash'], old):
                conn.close(); flash('原密码不正确'); return redirect(url_for('profile'))
            if len(new) < 4:
                conn.close(); flash('新密码至少4位'); return redirect(url_for('profile'))
            if new != new2:
                conn.close(); flash('两次输入的新密码不一致'); return redirect(url_for('profile'))
            if new in WEAK_PASSWORDS:
                conn.close(); flash('不能使用 123456 这类弱密码'); return redirect(url_for('profile'))
            conn.execute("UPDATE users SET pwd_hash=?, password='' WHERE id=?",
                         (generate_password_hash(new), current_user.id))
            conn.commit(); conn.close()
            flash('密码修改成功，下次登录生效'); return redirect(url_for('profile'))

    conn = get_db()
    me = conn.execute("SELECT * FROM users WHERE id=?", (current_user.id,)).fetchone()
    conn.close()
    my_devs = trusted_rows(current_user.id)
    _cur = current_devid()
    for _d in my_devs:
        _d['dev_short'] = short_dev(_d.get('devid'), 12)
        _d['is_current'] = bool(_cur and _cur == (_d.get('devid') or ''))
    my_ips = trusted_ip_rows(current_user.id)
    _cur_ip = normalize_ip(client_ip())
    for _i in my_ips:
        _i['is_current'] = bool(_cur_ip and _cur_ip == (_i.get('ip') or ''))
    return render_template('profile.html', me=me, my_devs=my_devs,
                           dev_max=MAX_TRUSTED_DEVICES, cur_dev=short_dev(_cur, 12),
                           my_ips=my_ips, ip_max=MAX_TRUSTED_IPS, cur_ip=_cur_ip)


# ---------- 管理员：题目审核 ----------
@app.route('/admin')
@login_required
def admin():
    if not current_user.can_review: return redirect(url_for('index'))
    kw = request.args.get('kw', '').strip()
    subject = request.args.get('subject', '')
    conn = get_db()
    sql = "SELECT * FROM questions WHERE verified=0 AND (team_id IS NULL OR team_id=0)"
    params = []
    if subject:
        sql += " AND subject=?"; params.append(subject)
    if kw:
        sql += " AND (title LIKE ? OR question LIKE ?)"; params += ['%' + kw + '%', '%' + kw + '%']
    sql += " ORDER BY id DESC"
    pending = conn.execute(sql, params).fetchall()
    subjects = conn.execute("SELECT DISTINCT subject FROM questions WHERE verified=0").fetchall()
    # 已发布题库（供管理删除）
    published = conn.execute(
        "SELECT * FROM questions WHERE verified=1 ORDER BY id DESC LIMIT 300").fetchall()
    conn.close()
    return render_template('admin.html', pending=pending, published=published,
                           subjects=subjects, kw=kw, subject=subject)


@app.route('/admin/qdel/<int:qid>', methods=['POST'])
@login_required
def admin_delete_question(qid):
    # 管理员与副管理员均可删除题目
    if not current_user.can_review:
        flash('无权限删除题目'); return redirect(url_for('questions'))
    reason = (request.form.get('reason') or '').strip()
    conn = get_db()
    q = conn.execute("SELECT * FROM questions WHERE id=?", (qid,)).fetchone()
    if not q:
        conn.close(); flash('题目不存在'); return redirect(url_for('admin'))
    # 连带清理：答题记录、题单引用、错题本、试卷引用、比赛引用
    conn.execute("DELETE FROM records WHERE question_id=?", (qid,))
    conn.execute("DELETE FROM problem_set_items WHERE question_id=?", (qid,))
    conn.execute("DELETE FROM wrong_questions WHERE question_id=?", (qid,))
    conn.execute("UPDATE paper_problems SET ref_qid=NULL WHERE ref_qid=?", (qid,))
    conn.execute("DELETE FROM contest_answers WHERE problem_id IN "
                 "(SELECT id FROM contest_problems WHERE ref_qid=?)", (qid,))
    conn.execute("UPDATE contest_problems SET ref_qid=NULL WHERE ref_qid=?", (qid,))
    conn.execute("DELETE FROM questions WHERE id=?", (qid,))
    conn.commit(); conn.close()
    flash('已删除题目 %s%s' % (fmt_qid(qid), ('（原因：%s）' % reason) if reason else ''))
    return redirect(url_for('admin'))


@app.route('/admin/bank/<int:qid>/<action>', methods=['GET', 'POST'])
@login_required
def admin_bank_toggle(qid, action):
    """主/副管理员：把题目加入或移出主题库"""
    if not current_user.can_review:
        flash('无权限操作主题库'); return redirect(url_for('index'))
    conn = get_db()
    q = conn.execute("SELECT * FROM questions WHERE id=?", (qid,)).fetchone()
    if not q:
        conn.close(); flash('题目不存在'); return redirect(url_for('admin_qdel_page'))
    if action == 'add':
        conn.execute("UPDATE questions SET in_main_bank=1, verified=1 WHERE id=?", (qid,))
        flash('已加入主题库：%s' % (q['title'] or fmt_qid(qid)))
    else:
        conn.execute("UPDATE questions SET in_main_bank=0 WHERE id=?", (qid,))
        flash('已移出主题库：%s' % (q['title'] or fmt_qid(qid)))
    conn.commit(); conn.close()
    return redirect(request.referrer or url_for('admin_qdel_page'))


@app.route('/admin/bank_batch', methods=['POST'])
@login_required
def admin_bank_batch():
    """批量加入/移出主题库"""
    if not current_user.can_review:
        flash('无权限操作主题库'); return redirect(url_for('index'))
    ids = [int(x) for x in request.form.getlist('qids') if x.isdigit()]
    act = request.form.get('action', 'add')
    if not ids:
        flash('请先勾选题目'); return redirect(url_for('admin_qdel_page'))
    conn = get_db()
    n = 0
    for qid in ids:
        if act == 'add':
            conn.execute("UPDATE questions SET in_main_bank=1, verified=1 WHERE id=?", (qid,))
        else:
            conn.execute("UPDATE questions SET in_main_bank=0 WHERE id=?", (qid,))
        n += 1
    conn.commit(); conn.close()
    flash('已%s主题库 %d 道题目' % ('加入' if act == 'add' else '移出', n))
    return redirect(url_for('admin_qdel_page'))


@app.route('/admin/qdel_batch', methods=['POST'])
@login_required
def admin_delete_batch():
    """批量删除题目：管理员与副管理员均可"""
    if not current_user.can_review:
        flash('无权限删除题目'); return redirect(url_for('index'))
    ids = request.form.getlist('qids')
    reason = (request.form.get('reason') or '').strip()
    ids = [int(x) for x in ids if x.isdigit()]
    if not ids:
        flash('请先勾选要删除的题目'); return redirect(url_for('admin_qdel_page'))
    conn = get_db()
    titles = []
    done = 0
    for qid in ids:
        q = conn.execute("SELECT title FROM questions WHERE id=?", (qid,)).fetchone()
        if not q:
            continue
        titles.append(q['title'] or fmt_qid(qid))
        # 连带清理：答题记录、题单引用、错题本、试卷引用、比赛引用
        conn.execute("DELETE FROM records WHERE question_id=?", (qid,))
        conn.execute("DELETE FROM problem_set_items WHERE question_id=?", (qid,))
        conn.execute("DELETE FROM wrong_questions WHERE question_id=?", (qid,))
        conn.execute("UPDATE paper_problems SET ref_qid=NULL WHERE ref_qid=?", (qid,))
        conn.execute("DELETE FROM contest_answers WHERE problem_id IN "
                     "(SELECT id FROM contest_problems WHERE ref_qid=?)", (qid,))
        conn.execute("UPDATE contest_problems SET ref_qid=NULL WHERE ref_qid=?", (qid,))
        conn.execute("DELETE FROM questions WHERE id=?", (qid,))
        done += 1
    conn.commit(); conn.close()
    preview = '、'.join(titles[:5]) + ('等' if len(titles) > 5 else '')
    flash('已批量删除 %d 道题目：%s%s' % (done, preview, ('（原因：%s）' % reason) if reason else ''))
    return redirect(url_for('admin_qdel_page'))


@app.route('/admin/qdel_page')
@login_required
def admin_qdel_page():
    if not current_user.can_review: return redirect(url_for('index'))
    kw = request.args.get('kw', '').strip()
    subject = request.args.get('subject', '')
    # 管理端能看到全部已通过的题（含尚未进入主题库的用户自出题）
    sql = "SELECT * FROM questions WHERE verified=1"
    params = []
    if subject:
        sql += " AND subject=?"; params.append(subject)
    bank = request.args.get('bank', '')
    if bank == 'in':
        sql += " AND COALESCE(in_main_bank,0)=1"
    elif bank == 'out':
        sql += " AND COALESCE(in_main_bank,0)=0"
    if kw:
        sql += " AND (title LIKE ? OR question LIKE ?)"; params += ['%' + kw + '%', '%' + kw + '%']
    sql += " ORDER BY id DESC LIMIT 300"
    conn = get_db()
    rows = conn.execute(sql, params).fetchall()
    subjects = conn.execute("SELECT DISTINCT subject FROM questions WHERE verified=1").fetchall()
    pending = conn.execute("SELECT COUNT(*) c FROM questions WHERE verified=0"
                           " AND (team_id IS NULL OR team_id=0)").fetchone()['c']
    out_cnt = conn.execute("SELECT COUNT(*) c FROM questions WHERE verified=1 AND COALESCE(in_main_bank,0)=0").fetchone()['c']
    conn.close()
    return render_template('admin_questions.html', rows=rows, subjects=subjects,
                           kw=kw, subject=subject, bank=bank,
                           pending=pending, out_cnt=out_cnt)


@app.route('/admin/<int:qid>/<action>')
@login_required
def moderate(qid, action):
    if not current_user.can_review: return redirect(url_for('index'))
    conn = get_db()
    if action == 'pass':
        conn.execute("UPDATE questions SET verified=1, verified_at=? WHERE id=?", (now_str(), qid))
        q = conn.execute("SELECT title FROM questions WHERE id=?", (qid,)).fetchone()
        if q:
            flash('已通过：%s（作者贡献分已增加）' % q['title'])
    elif action == 'reject':
        # 与统一删除逻辑保持一致，避免留下孤儿引用
        conn.execute("DELETE FROM records WHERE question_id=?", (qid,))
        conn.execute("DELETE FROM problem_set_items WHERE question_id=?", (qid,))
        conn.execute("DELETE FROM wrong_questions WHERE question_id=?", (qid,))
        conn.execute("UPDATE paper_problems SET ref_qid=NULL WHERE ref_qid=?", (qid,))
        conn.execute("DELETE FROM contest_answers WHERE problem_id IN "
                     "(SELECT id FROM contest_problems WHERE ref_qid=?)", (qid,))
        conn.execute("UPDATE contest_problems SET ref_qid=NULL WHERE ref_qid=?", (qid,))
        conn.execute("DELETE FROM questions WHERE id=?", (qid,))
        flash('已拒绝并删除')
    else:
        conn.close()
        flash('未知操作'); return redirect(url_for('admin'))
    conn.commit(); conn.close()
    return redirect(url_for('admin'))


@app.route('/admin/moderate_batch', methods=['POST'])
@login_required
def admin_moderate_batch():
    """批量审核待审题目：通过 / 通过并加入主题库 / 拒绝（删除）"""
    if not current_user.can_review:
        flash('无权限审核题目'); return redirect(url_for('index'))
    ids = [int(x) for x in request.form.getlist('qids') if x.isdigit()]
    act = request.form.get('action', 'pass')
    reason = (request.form.get('reason') or '').strip()
    if not ids:
        flash('请先勾选要审核的题目'); return redirect(url_for('admin'))
    conn = get_db()
    done = 0
    titles = []
    skipped = 0
    for qid in ids:
        q = conn.execute("SELECT * FROM questions WHERE id=?", (qid,)).fetchone()
        if not q:
            skipped += 1; continue
        # 只处理仍处于待审状态的题目，避免重复通过/误删已发布题目
        if q['verified']:
            skipped += 1; continue
        if act == 'reject':
            # 连带清理：答题记录、比赛引用（与单题删除一致）
            conn.execute("DELETE FROM records WHERE question_id=?", (qid,))
            conn.execute("DELETE FROM contest_answers WHERE problem_id IN "
                         "(SELECT id FROM contest_problems WHERE ref_qid=?)", (qid,))
            conn.execute("UPDATE contest_problems SET ref_qid=NULL WHERE ref_qid=?", (qid,))
            conn.execute("DELETE FROM questions WHERE id=?", (qid,))
            titles.append(q['title'] or fmt_qid(qid))
        else:
            if act == 'pass_bank':
                conn.execute("UPDATE questions SET verified=1, verified_at=?, in_main_bank=1 WHERE id=?",
                             (now_str(), qid))
            else:
                conn.execute("UPDATE questions SET verified=1, verified_at=? WHERE id=?", (now_str(), qid))
            titles.append(q['title'] or fmt_qid(qid))
        done += 1
    conn.commit(); conn.close()
    preview = '、'.join(titles[:5]) + ('等' if len(titles) > 5 else '')
    if act == 'reject':
        flash('已批量拒绝并删除 %d 道题目：%s%s' % (done, preview, ('（原因：%s）' % reason) if reason else ''))
    elif act == 'pass_bank':
        flash('已批量通过并加入主题库 %d 道题目：%s' % (done, preview))
    else:
        flash('已批量通过 %d 道题目：%s' % (done, preview))
    if skipped:
        flash('其中 %d 道已不在待审状态（已通过或不存在），已跳过' % skipped)
    return redirect(url_for('admin'))


# ---------- 管理员：用户功能/限速配置 ----------
@app.route('/admin/user_policy', methods=['GET', 'POST'])
@login_required
def admin_user_policy():
    """FEATURE_GATE_V1 + UPLOAD_QUEUE_V1：按人配置禁用功能与上传限速（仅主管理员）。"""
    if not current_user.is_admin:
        flash('仅主管理员可配置'); return redirect(url_for('index'))
    conn = get_db()
    if request.method == 'POST':
        uid = int(request.form.get('uid') or 0)
        u = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
        if not u or u['student_id'] == 'admin':
            conn.close(); flash('用户无效或不可配置'); return redirect(url_for('admin_user_policy'))
        # 禁用功能：勾选的 key
        picked = [k for k in FEATURE_KEYS if request.form.get('feat_' + k)]
        _old_dis = set()
        try:
            _old_raw = json.loads(u['disabled_features'] or '[]')
            if isinstance(_old_raw, list):
                _old_dis = set(str(x) for x in _old_raw)
        except Exception:
            pass
        try:
            conn.execute("UPDATE users SET disabled_features=? WHERE id=?", (json.dumps(picked), uid))
        except Exception:
            pass
        # INBOX_V1：功能权限变化通知
        if set(picked) != _old_dis:
            _added = [x for x in picked if x not in _old_dis]
            _removed = [x for x in _old_dis if x not in picked]
            _parts = []
            if _added:
                _parts.append('被禁用功能：' + '、'.join(_added))
            if _removed:
                _parts.append('恢复功能：' + '、'.join(_removed))
            _sys_notify(conn, uid, '功能权限变更通知',
                        '管理员调整了你的功能权限。' + '；'.join(_parts) + '。如有疑问请联系管理员。',
                        kind='perm', sender_id=current_user.id)
        # 个人限速 KB/s
        try:
            kbps = max(0, min(1024 * 1024, int(request.form.get('kbps') or 0)))
            conn.execute("UPDATE users SET upload_rate_kbps=? WHERE id=?", (kbps, uid))
        except Exception:
            pass
        conn.commit(); conn.close()
        flash('已保存 %s 的功能与限速配置' % (u['name'] or u['student_id']))
        return redirect(url_for('admin_user_policy', uid=uid))

    global_kbps = _setting('upload_global_kbps', '0')
    total_kbps = _setting('upload_total_kbps', '0')
    users = conn.execute("""SELECT id,student_id,name,user_type,disabled_features,upload_rate_kbps
        FROM users WHERE student_id<>'admin' ORDER BY id""").fetchall()
    uid = int(request.args.get('uid') or 0)
    target = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone() if uid else None
    conn.close()
    target_dis = set()
    if target:
        try:
            v = json.loads(target['disabled_features'] or '[]')
            target_dis = set(str(x) for x in v) if isinstance(v, list) else set()
        except Exception:
            pass
    return render_template('admin_user_policy.html', users=users, target=target,
                           feature_defs=FEATURE_DEFS, target_dis=target_dis,
                           global_kbps=global_kbps, total_kbps=total_kbps)


@app.route('/admin/user_policy/global', methods=['POST'])
@login_required
def admin_user_policy_global():
    if not current_user.is_admin:
        flash('仅主管理员可配置'); return redirect(url_for('index'))
    try:
        g = max(0, min(1024 * 1024, int(request.form.get('global_kbps') or 0)))
        t = max(0, min(1024 * 1024, int(request.form.get('total_kbps') or 0)))
        conn = get_db()
        conn.execute("INSERT OR REPLACE INTO settings(key,value) VALUES('upload_global_kbps',?)", (str(g),))
        conn.execute("INSERT OR REPLACE INTO settings(key,value) VALUES('upload_total_kbps',?)", (str(t),))
        conn.commit(); conn.close()
        flash('全局上传限速已保存')
    except Exception as e:
        flash('保存失败：%s' % e)
    return redirect(url_for('admin_user_policy'))


@app.route('/admin_users', methods=['GET', 'POST'])
@login_required
def admin_users():
    if not current_user.is_admin: return redirect(url_for('index'))
    conn = get_db()

    if request.method == 'POST':
        sid = request.form.get('student_id', '').strip()
        name = request.form.get('name', '').strip()
        pwd = request.form.get('password', '').strip() or '123456'
        if not sid:
            flash('学号不能为空')
        elif sid == 'admin':
            flash('该学号保留')
        else:
            exists = conn.execute("SELECT id FROM users WHERE student_id=?", (sid,)).fetchone()
            if exists:
                flash('学号 %s 已存在' % sid)
            else:
                conn.execute("INSERT INTO users (student_id,password,name,pwd_hash) VALUES (?,?,?,?)",
                             (sid, '', name, generate_password_hash(pwd)))
                conn.commit()
                flash('已开通账号：%s（初始密码 %s）' % (sid, pwd))
        conn.close()
        return redirect(url_for('admin_users'))

    users = conn.execute("""
        SELECT u.*,
        (SELECT COUNT(*) FROM records r WHERE r.user_id=u.id) AS times,
        (SELECT SUM(r.correct) FROM records r WHERE r.user_id=u.id) AS cor,
        (SELECT COUNT(*) FROM questions q WHERE q.uploader=u.student_id OR q.uploader=u.name) AS up
        FROM users u ORDER BY u.id""").fetchall()
    conn.close()
    return render_template('admin_users.html', users=users,
                           batch_created=session.get('batch_created') or [])


# ---------- 管理员：批量开通账号（一行一个） ----------
BATCH_SPLIT = re.compile(r'[\s,，、|\t]+')

@app.route('/admin_users/batch', methods=['POST'])
@login_required
def admin_users_batch():
    """一行一个：学号 昵称 密码（密码可省略，用统一默认密码）。"""
    if not current_user.is_admin:
        return redirect(url_for('index'))
    raw = request.form.get('batch_text', '') or ''
    default_pwd = (request.form.get('batch_default_pwd', '') or '').strip() or '123456'

    lines = [l.strip() for l in raw.replace('\r\n', '\n').replace('\r', '\n').split('\n')]
    lines = [l for l in lines if l and not l.startswith('#')]
    if not lines:
        flash('没有读到任何有效行')
        return redirect(url_for('admin_users'))
    if len(lines) > 500:
        flash('一次最多 500 行，本次读到 %d 行，请分批提交' % len(lines))
        return redirect(url_for('admin_users'))

    conn = get_db()
    created, skipped, failed = [], [], []
    seen = set()
    for i, line in enumerate(lines, 1):
        parts = [p for p in BATCH_SPLIT.split(line) if p]
        if len(parts) < 2:
            failed.append('第%d行：至少需要「学号 昵称」，实际读到 %d 项 → %s' % (i, len(parts), line))
            continue
        sid = parts[0].strip()
        # 昵称可能本身含空格，取中间所有段作昵称、最后一段若看起来像密码则当密码
        pwd = default_pwd
        name = parts[1].strip()
        if len(parts) >= 3:
            name = ' '.join(parts[1:-1]).strip() or parts[1].strip()
            if parts[-1].strip():
                pwd = parts[-1].strip()
        if not sid or sid == 'admin':
            skipped.append('第%d行：学号 %s 保留或为空' % (i, sid or '(空)'))
            continue
        if sid in seen:
            skipped.append('第%d行：学号 %s 在本次名单中重复' % (i, sid))
            continue
        seen.add(sid)
        if conn.execute("SELECT id FROM users WHERE student_id=?", (sid,)).fetchone():
            skipped.append('第%d行：学号 %s 已存在' % (i, sid))
            continue
        try:
            conn.execute("INSERT INTO users (student_id,password,name,pwd_hash) VALUES (?,?,?,?)",
                         (sid, '', name, generate_password_hash(pwd)))
            created.append((sid, name, pwd))
        except Exception as e:
            failed.append('第%d行：%s 写入失败（%s）' % (i, sid, e))
    conn.commit()
    conn.close()

    if created:
        flash('批量开通成功 %d 个：%s' % (
            len(created), '、'.join('%s(%s)' % (s, n) for s, n, _ in created[:15])
            + ('…' if len(created) > 15 else '')))
        session['batch_created'] = [{'sid': s, 'name': n, 'pwd': p} for s, n, p in created]
    for s in skipped[:8]:
        flash('跳过 · ' + s)
    if len(skipped) > 8:
        flash('跳过 · 其余 %d 条类似原因' % (len(skipped) - 8))
    for f in failed[:8]:
        flash('失败 · ' + f)
    if not created and not skipped and not failed:
        flash('没有可开通的账号')
    return redirect(url_for('admin_users'))


@app.route('/admin_users/batch/export')
@login_required
def admin_users_batch_export():
    """把刚批量开通的账号导出为 txt，便于发给同学。"""
    if not current_user.is_admin:
        return redirect(url_for('index'))
    rows = session.get('batch_created') or []
    if not rows:
        flash('没有可导出的记录（仅保留最近一次批量开通的结果）')
        return redirect(url_for('admin_users'))
    txt = '\n'.join('%s\t%s\t%s' % (r['sid'], r['name'], r['pwd']) for r in rows)
    return Response(('学号\t昵称\t密码\n' + txt).encode('utf-8-sig'),
                    mimetype='text/plain; charset=utf-8',
                    headers={'Content-Disposition': 'attachment; filename=accounts.txt'})


@app.route('/admin_users/<int:uid>/<action>')
@login_required
def user_action(uid, action):
    if not current_user.is_admin: return redirect(url_for('index'))
    conn = get_db()
    u = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    if not u:
        conn.close(); flash('用户不存在'); return redirect(url_for('admin_users'))
    if u['student_id'] == 'admin':
        conn.close(); flash('管理员账号不可操作'); return redirect(url_for('admin_users'))

    if action == 'ban':
        conn.execute("UPDATE users SET banned=1 WHERE id=?", (uid,)); flash('已封禁 %s' % u['student_id'])
    elif action == 'unban':
        conn.execute("UPDATE users SET banned=0 WHERE id=?", (uid,)); flash('已解封 %s' % u['student_id'])
    elif action == 'reset':
        conn.execute("UPDATE users SET pwd_hash=?, password='' WHERE id=?",
                     (generate_password_hash('123456'), uid))
        flash('已重置 %s 的密码为 123456' % u['student_id'])
    elif action == 'grant':
        conn.execute("UPDATE users SET can_publish=1 WHERE id=?", (uid,))
        flash('已授予 %s 发布比赛权限' % u['student_id'])
    elif action == 'subadmin':
        conn.execute("UPDATE users SET is_subadmin=1, can_publish=1 WHERE id=?", (uid,))
        flash('已设置 %s 为副管理员（可审核题目、出题免审）' % u['student_id'])
    elif action == 'unsubadmin':
        conn.execute("UPDATE users SET is_subadmin=0 WHERE id=?", (uid,))
        flash('已取消 %s 的副管理员身份' % u['student_id'])
    elif action == 'revoke':
        conn.execute("UPDATE users SET can_publish=0 WHERE id=?", (uid,))
        flash('已收回 %s 的发布比赛权限' % u['student_id'])
    elif action == 'grantpaper':
        conn.execute("UPDATE users SET can_paper=1 WHERE id=?", (uid,))
        flash('已授予 %s 发布试卷权限' % u['student_id'])
    elif action == 'revokepaper':
        conn.execute("UPDATE users SET can_paper=0 WHERE id=?", (uid,))
        flash('已收回 %s 的发布试卷权限' % u['student_id'])
    elif action == 'delete':
        conn.execute("DELETE FROM records WHERE user_id=?", (uid,))
        conn.execute("DELETE FROM users WHERE id=?", (uid,))
        flash('已删除用户 %s' % u['student_id'])
    # INBOX_V1：权限变更自动通知本人
    _perm_msgs = {
        'ban': ('账号封禁通知', '你的账号已被管理员封禁，暂时无法登录。如有疑问请联系管理员。'),
        'unban': ('账号解封通知', '你的账号已被解封，可以正常登录使用了。'),
        'reset': ('密码重置通知', '你的密码已被管理员重置为 123456，请登录后尽快修改。'),
        'grant': ('权限变更通知', '管理员已授予你「发布比赛」权限。'),
        'subadmin': ('权限变更通知', '管理员已设置你为副管理员，可以审核题目、免审出题。'),
        'unsubadmin': ('权限变更通知', '管理员已取消你的副管理员身份。'),
        'revoke': ('权限变更通知', '管理员已收回你的「发布比赛」权限。'),
        'grantpaper': ('权限变更通知', '管理员已授予你「发布试卷」权限。'),
        'revokepaper': ('权限变更通知', '管理员已收回你的「发布试卷」权限。'),
    }
    if action in _perm_msgs and action != 'delete':
        _t, _c = _perm_msgs[action]
        _sys_notify(conn, uid, _t, _c, kind='perm', sender_id=current_user.id)
    conn.commit(); conn.close()
    return redirect(url_for('admin_users'))


# ---------- 资料 ----------
# ---------- 分片上传（解决大文件传输中断） ----------
CHUNK_DIR = os.path.join(app.config['UPLOAD_FOLDER'], '_chunks')
os.makedirs(CHUNK_DIR, exist_ok=True)


@app.route('/upload_chunk', methods=['POST'])
@login_required
def upload_chunk():
    """接收单个分片。单片小、可重试，避免大文件一次性传输出错中断。"""
    from flask import jsonify
    uid = request.form.get('uploadId', '')
    idx = request.form.get('index', '')
    total = request.form.get('total', '')
    f = request.files.get('file')
    if not uid or not idx.isdigit() or not total.isdigit() or not f:
        return {'ok': False, 'msg': '参数不完整'}, 400
    _t, _i = int(total), int(idx)
    if _t < 1 or _t > MAX_CHUNKS or _i < 0 or _i >= _t:
        return {'ok': False, 'msg': '分片参数越界'}, 400
    if (request.content_length or 0) > app.config['MAX_CONTENT_LENGTH']:
        return {'ok': False, 'msg': '单片超过请求体上限'}, 413

    # 简单的会话校验，防止被滥用
    safe_uid = re.sub(r'[^0-9a-zA-Z]', '', uid)[:40]
    if not safe_uid:
        return {'ok': False, 'msg': 'uploadId 非法'}, 400

    folder = os.path.join(CHUNK_DIR, '%d_%s' % (current_user.id, safe_uid))
    os.makedirs(folder, exist_ok=True)
    try:
        if len([n for n in os.listdir(folder) if n.startswith('part_')]) > _t + 2:
            return {'ok': False, 'msg': '分片数量异常'}, 400
    except Exception:
        pass

    # 已存在则跳过（支持断点续传 / 重复重试）
    part = os.path.join(folder, 'part_%05d' % int(idx))
    tmp = part + '.tmp'
    # UPLOAD_STREAM_THROTTLE_V1：限速已在 wsgi.input 层「边收边限」完成，
    # 这里不再收完 sleep（否则双重限速、进度条卡死）。
    try:
        f.save(tmp, buffer_size=1024 * 1024)
        if os.path.exists(part):
            os.remove(part)
        os.rename(tmp, part)
    except Exception as e:
        return {'ok': False, 'msg': '写入失败：%s' % e}, 500

    try:
        done = len([n for n in os.listdir(folder) if n.startswith('part_') and not n.endswith('.tmp')])
    except Exception:
        done = 0
    return {'ok': True, 'index': int(idx), 'received': done, 'total': int(total)}


def cleanup_old_chunks(max_age_hours=24):
    """清理超过指定时长的分片临时目录，避免磁盘被废弃上传占满"""
    import time
    try:
        now = time.time()
        for name in os.listdir(CHUNK_DIR):
            d = os.path.join(CHUNK_DIR, name)
            if not os.path.isdir(d):
                continue
            try:
                if now - os.path.getmtime(d) > max_age_hours * 3600:
                    for fn in os.listdir(d):
                        try:
                            os.remove(os.path.join(d, fn))
                        except Exception:
                            pass
                    os.rmdir(d)
            except Exception:
                pass
    except Exception:
        pass


@app.route('/upload_check', methods=['POST'])
@login_required
def upload_check():
    """查询已收到的分片，返回缺失索引。
    用途：先把所有片并发甩出去（不等回包），最后统一问服务端缺哪几片，只补传缺失的。
    服务端是权威——有些片前端以为失败、其实服务端已收到，check 后就不会重传。"""
    from flask import jsonify
    uid = request.form.get('uploadId', '')
    total = request.form.get('total', '0')
    if not uid or not total.isdigit():
        return {'ok': False, 'msg': '参数不完整'}, 400
    safe_uid = re.sub(r'[^0-9a-zA-Z]', '', uid)[:40]
    if not safe_uid:
        return {'ok': False, 'msg': 'uploadId 非法'}, 400
    total = int(total)
    if total < 1 or total > MAX_CHUNKS:
        return {'ok': False, 'msg': '分片数越界'}, 400
    folder = os.path.join(CHUNK_DIR, '%d_%s' % (current_user.id, safe_uid))

    cleanup_old_chunks()

    got = set()
    if os.path.isdir(folder):
        try:
            for n in os.listdir(folder):
                if n.startswith('part_') and not n.endswith('.tmp'):
                    try:
                        got.add(int(n.split('_')[1]))
                    except Exception:
                        pass
        except Exception:
            pass
    # 超出 total 的脏片忽略
    got = {i for i in got if 0 <= i < total}
    missing = [i for i in range(total) if i not in got]
    return {'ok': True, 'received': sorted(got), 'missing': missing,
            'done': len(got), 'total': total}


@app.route('/upload_merge', methods=['POST'])
@login_required
def upload_merge():
    """所有分片到齐后合并成正式文件"""
    from flask import jsonify
    uid = request.form.get('uploadId', '')
    total = request.form.get('total', '')
    subject = request.form.get('subject', '通用').strip()
    filename = request.form.get('filename', '')
    size = request.form.get('size', '0')

    if not uid or not total.isdigit():
        return {'ok': False, 'msg': '参数不完整'}, 400
    safe_uid = re.sub(r'[^0-9a-zA-Z]', '', uid)[:40]
    folder = os.path.join(CHUNK_DIR, '%d_%s' % (current_user.id, safe_uid))
    if not os.path.isdir(folder):
        return {'ok': False, 'msg': '分片不存在，请重新上传'}, 400

    parts = sorted([n for n in os.listdir(folder) if n.startswith('part_') and not n.endswith('.tmp')],
                   key=lambda x: int(x.split('_')[1]))
    if len(parts) != int(total):
        return {'ok': False, 'msg': '分片不完整（%d/%s）' % (len(parts), total)}, 400

    orig = (filename or '').strip()
    safe = safe_filename(orig)
    save_name = 'm%s_%s' % (uuid.uuid4().hex[:16], safe)
    dest = os.path.join(app.config['UPLOAD_FOLDER'], save_name)

    try:
        with open(dest, 'wb') as out:
            for n in parts:
                with open(os.path.join(folder, n), 'rb') as pf:
                    while True:
                        buf = pf.read(1024 * 1024)
                        if not buf:
                            break
                        out.write(buf)
    except Exception as e:
        return {'ok': False, 'msg': '合并失败：%s' % e}, 500

    try:
        total_size = os.path.getsize(dest)
    except Exception:
        total_size = int(size or 0)

    # 合并后再做一次大小校验
    limit_bytes = max_upload_mb() * 1024 * 1024
    if total_size > limit_bytes:
        try:
            os.remove(dest)
        except Exception:
            pass
        return {'ok': False, 'msg': '文件超过上限 %d MB' % max_upload_mb()}, 400

    conn = None
    try:
        conn = get_db()
        _tid = _resolve_team_id(request.form.get('team_id'))
        _qmsg = team_quota_msg(conn, _tid, add_bytes=total_size)
        if _qmsg:
            try: os.remove(dest)
            except Exception: pass
            conn.close()
            return {'ok': False, 'msg': _qmsg}, 400
        conn.execute("""INSERT INTO materials (subject,filename,orig_name,uploader,time,uploader_id,size,team_id,folder_id,tags)
            VALUES (?,?,?,?,?,?,?,?,?,?)""",
                     (subject, save_name, orig, current_user.name or current_user.student_id,
                      now_str(), current_user.id, total_size, _tid,
                      _norm_folder_id(conn, _tid, request.form.get('folder_id')),
                      _norm_tags(request.form.get('tags'))))
        conn.commit(); conn.close()
    except Exception as e:
        try: conn.close()
        except Exception: pass
        try: os.remove(dest)
        except Exception: pass
        return {'ok': False, 'msg': '写入资料记录失败：%s' % e}, 500

    # 清理分片
    try:
        for n in parts:
            os.remove(os.path.join(folder, n))
        os.rmdir(folder)
    except Exception:
        pass

    return {'ok': True, 'msg': '上传成功：%s（%s）' % (orig, fmt_size(total_size))}


@app.route('/upload_direct', methods=['POST'])
@login_required
def upload_direct():
    """小文件：一次性上传（比分片快很多），返回 JSON 供前端显示进度"""
    subject = request.form.get('subject', '通用').strip()
    f = request.files.get('file')
    if not f or not f.filename:
        return {'ok': False, 'msg': '请选择要上传的文件'}, 400

    limit_mb = max_upload_mb()
    limit_bytes = limit_mb * 1024 * 1024

    f.seek(0, os.SEEK_END)
    size = f.tell()
    f.seek(0)

    if size > limit_bytes:
        return {'ok': False,
                'msg': '文件 %s 超过大小上限（当前限制 %d MB），无法上传。' % (fmt_size(size), limit_mb)}, 400
    if size == 0:
        return {'ok': False, 'msg': '文件内容为空'}, 400

    # UPLOAD_STREAM_THROTTLE_V1：限速已在 wsgi.input 层「边收边限」完成，
    # 这里不再收完 sleep（否则双重限速、进度条卡死）。
    orig = (f.filename or '').strip()
    safe = safe_filename(orig)
    save_name = 'm%s_%s' % (uuid.uuid4().hex[:16], safe)
    try:
        try:
            f.save(os.path.join(app.config['UPLOAD_FOLDER'], save_name), buffer_size=1024 * 1024)
        except TypeError:
            f.save(os.path.join(app.config['UPLOAD_FOLDER'], save_name))
    except Exception as e:
        return {'ok': False, 'msg': '写入失败：%s' % e}, 500

    conn = None
    try:
        conn = get_db()
        _tid = _resolve_team_id(request.form.get('team_id'))
        _qmsg = team_quota_msg(conn, _tid, add_bytes=size)
        if _qmsg:
            try: os.remove(os.path.join(app.config['UPLOAD_FOLDER'], save_name))
            except Exception: pass
            conn.close()
            return {'ok': False, 'msg': _qmsg}, 400
        conn.execute("""INSERT INTO materials (subject,filename,orig_name,uploader,time,uploader_id,size,team_id,folder_id,tags)
            VALUES (?,?,?,?,?,?,?,?,?,?)""",
                     (subject, save_name, orig,
                      current_user.name or current_user.student_id,
                      now_str(), current_user.id, size, _tid,
                      _norm_folder_id(conn, _tid, request.form.get('folder_id')),
                      _norm_tags(request.form.get('tags'))))
        conn.commit(); conn.close()
    except Exception as e:
        try: conn.close()
        except Exception: pass
        try: os.remove(os.path.join(app.config['UPLOAD_FOLDER'], save_name))
        except Exception: pass
        return {'ok': False, 'msg': '写入资料记录失败：%s' % e}, 500
    return {'ok': True, 'msg': '上传成功：%s（%s）' % (orig, fmt_size(size))}


@app.route('/upload', methods=['POST'])
@login_required
def upload_file():
    subject = request.form.get('subject', '通用').strip()
    f = request.files.get('file')
    if not f or not f.filename:
        flash('请选择要上传的文件'); return redirect(url_for('index'))

    limit_mb = max_upload_mb()
    limit_bytes = limit_mb * 1024 * 1024

    # 先取文件大小（指针移到末尾）
    f.seek(0, os.SEEK_END)
    size = f.tell()
    f.seek(0)

    if size > limit_bytes:
        flash('文件 %s 超过大小上限（当前限制 %d MB），无法上传。大文件建议改用网盘分享链接。'
              % (fmt_size(size), limit_mb))
        return redirect(url_for('index'))
    if size == 0:
        flash('文件内容为空'); return redirect(url_for('index'))

    conn = get_db()
    _tid = _resolve_team_id(request.form.get('team_id'))
    _qmsg = team_quota_msg(conn, _tid, add_bytes=size)
    if _qmsg:
        conn.close(); flash(_qmsg); return redirect(url_for('index'))

    orig = (f.filename or '').strip()
    safe = safe_filename(orig)
    save_name = 'm%s_%s' % (uuid.uuid4().hex[:16], safe)
    try:
        f.save(os.path.join(app.config['UPLOAD_FOLDER'], save_name), buffer_size=1024 * 1024)
    except TypeError:
        f.save(os.path.join(app.config['UPLOAD_FOLDER'], save_name))

    try:
        conn.execute("""INSERT INTO materials (subject,filename,orig_name,uploader,time,uploader_id,size,team_id,folder_id,tags)
            VALUES (?,?,?,?,?,?,?,?,?,?)""",
                     (subject, save_name, orig, current_user.name or current_user.student_id,
                      now_str(), current_user.id, size, _tid,
                      _norm_folder_id(conn, _tid, request.form.get('folder_id')),
                      _norm_tags(request.form.get('tags'))))
        conn.commit(); conn.close()
    except Exception as e:
        try: conn.close()
        except Exception: pass
        try: os.remove(os.path.join(app.config['UPLOAD_FOLDER'], save_name))
        except Exception: pass
        flash('写入资料记录失败：%s' % e)
        return redirect(url_for('index'))
    flash('上传成功：%s（%s）' % (orig, fmt_size(size)))
    return redirect(url_for('index'))


@app.route('/material/<int:mid>/meta', methods=['POST'])
@login_required
def material_meta(mid):
    """MAT_CARD_V1：资料卡内编辑分类/标签（仅发布者或主管理员）"""
    conn = get_db()
    m = conn.execute("SELECT * FROM materials WHERE id=?", (mid,)).fetchone()
    if not m:
        conn.close(); flash('资料不存在'); return redirect(url_for('index'))
    if not (m['uploader_id'] == current_user.id or current_user.is_admin):
        conn.close(); flash('只有发布者或管理员可以修改资料分类/标签'); return redirect(url_for('index'))
    subject = (request.form.get('subject') or '').strip()[:40] or '通用'
    tags = _norm_tags(request.form.get('tags'))
    conn.execute("UPDATE materials SET subject=?, tags=? WHERE id=?", (subject, tags, mid))
    conn.commit(); conn.close()
    flash('资料分类/标签已更新'); return redirect(url_for('index'))


@app.route('/material/<int:mid>/delete')
@login_required
def material_delete(mid):
    conn = get_db()
    m = conn.execute("SELECT * FROM materials WHERE id=?", (mid,)).fetchone()
    if not m:
        conn.close(); flash('资料不存在'); return redirect(url_for('index'))

    is_owner = (m['uploader_id'] == current_user.id)
    if not (is_owner or current_user.is_admin):
        conn.close(); flash('只有发布者或管理员可以删除该资料'); return redirect(url_for('index'))

    _disk = os.path.join(app.config['UPLOAD_FOLDER'], m['filename'])
    if os.path.exists(_disk):
        try:
            os.remove(_disk)
        except Exception as e:
            conn.close()
            flash('磁盘文件删除失败，已保留记录：%s' % e)
            return redirect(url_for('index'))
    conn.execute("DELETE FROM reports WHERE material_id=?", (mid,))
    conn.execute("DELETE FROM materials WHERE id=?", (mid,))
    conn.commit(); conn.close()
    flash('资料已删除'); return redirect(url_for('index'))


@app.route('/material/<int:mid>/report', methods=['POST'])
@login_required
def material_report(mid):
    conn = get_db()
    m = conn.execute("SELECT * FROM materials WHERE id=?", (mid,)).fetchone()
    if not m:
        conn.close(); flash('资料不存在'); return redirect(url_for('index'))
    reason = (request.form.get('reason') or '').strip()
    if not reason:
        conn.close(); flash('请填写举报原因'); return redirect(url_for('index'))
    dup = conn.execute("SELECT id FROM reports WHERE material_id=? AND reporter_id=? AND status=0",
                       (mid, current_user.id)).fetchone()
    if dup:
        conn.close(); flash('你已举报过该资料，管理员会尽快处理'); return redirect(url_for('index'))
    conn.execute("INSERT INTO reports (material_id,reporter_id,reason,created_at) VALUES (?,?,?,?)",
                 (mid, current_user.id, reason, now_str()))
    conn.commit(); conn.close()
    flash('举报已提交，管理员会尽快处理'); return redirect(url_for('index'))


@app.route('/admin/reports')
@login_required
def admin_reports():
    if not current_user.is_admin: return redirect(url_for('index'))
    conn = get_db()
    rows = conn.execute("""SELECT r.*, m.filename, m.subject, m.uploader, m.uploader_id AS mid_owner,
        COALESCE(NULLIF(u.name,''),u.student_id) reporter_name
        FROM reports r LEFT JOIN materials m ON r.material_id=m.id
        LEFT JOIN users u ON r.reporter_id=u.id
        ORDER BY r.status ASC, r.id DESC""").fetchall()
    pending = conn.execute("SELECT COUNT(*) c FROM reports WHERE status=0").fetchone()['c']
    conn.close()
    return render_template('admin_reports.html', reports=rows, pending=pending)


@app.route('/admin/report/<int:rid>/<action>')
@login_required
def handle_report(rid, action):
    if not current_user.is_admin: return redirect(url_for('index'))
    conn = get_db()
    r = conn.execute("SELECT * FROM reports WHERE id=?", (rid,)).fetchone()
    if not r:
        conn.close(); flash('记录不存在'); return redirect(url_for('admin_reports'))

    if action == 'dismiss':
        conn.execute("UPDATE reports SET status=1, handled_by=?, handled_at=? WHERE id=?",
                     (current_user.id, now_str(), rid))
        conn.commit(); conn.close()
        flash('已标记为已处理（保留资料）'); return redirect(url_for('admin_reports'))

    if action == 'delete':
        m = conn.execute("SELECT * FROM materials WHERE id=?", (r['material_id'],)).fetchone()
        if m:
            try:
                os.remove(os.path.join(app.config['UPLOAD_FOLDER'], m['filename']))
            except:
                pass
            conn.execute("UPDATE reports SET status=1, handled_by=?, handled_at=? WHERE material_id=?",
                         (current_user.id, now_str(), m['id']))
            conn.execute("DELETE FROM materials WHERE id=?", (m['id'],))
            conn.commit()
            flash('资料已下架')
        else:
            conn.execute("UPDATE reports SET status=1 WHERE id=?", (rid,))
            conn.commit(); flash('资料已不存在，举报标记处理')
        conn.close()
        return redirect(url_for('admin_reports'))
    conn.close()
    return redirect(url_for('admin_reports'))








# ==========================================================
#                安 全 中 心（主管理员）
# ==========================================================

@app.route('/admin/security')
@login_required
def admin_security():
    if not current_user.is_admin:
        flash('仅主管理员可访问安全中心'); return redirect(url_for('index'))
    locked_accounts, locked_ips, blocked, top_req, events = security_snapshot()
    conn = get_db()
    guards = [dict(r) for r in conn.execute(
        "SELECT * FROM login_guard WHERE status='pending' ORDER BY id DESC").fetchall()]
    done_guards = [dict(r) for r in conn.execute(
        "SELECT * FROM login_guard WHERE status!='pending' ORDER BY id DESC LIMIT 20").fetchall()]
    for _g in guards:                      # 待处理申请旁显示该账号已信任几台
        try:
            _g['trusted_n'] = trusted_count(_g['user_id'])
        except Exception:
            _g['trusted_n'] = 0
    # 信任设备总览：谁的账号上有几台可信设备
    _q = (request.args.get('q') or '').strip()
    if _q:
        _rows = conn.execute(
            "SELECT u.id uid, u.student_id, u.name, COUNT(t.id) n "
            "FROM users u JOIN trusted_devices t ON t.user_id=u.id "
            "WHERE u.student_id LIKE ? OR u.name LIKE ? "
            "GROUP BY u.id ORDER BY n DESC LIMIT 50",
            ('%%%s%%' % _q, '%%%s%%' % _q)).fetchall()
    else:
        _rows = conn.execute(
            "SELECT u.id uid, u.student_id, u.name, COUNT(t.id) n "
            "FROM users u JOIN trusted_devices t ON t.user_id=u.id "
            "GROUP BY u.id ORDER BY n DESC LIMIT 50").fetchall()
    dev_users = [dict(r) for r in _rows]
    dev_of = []
    _sel = request.args.get('uid', type=int)
    if _sel:
        dev_of = trusted_rows(_sel)
        for _d in dev_of:
            _d['dev_short'] = short_dev(_d.get('devid'), 12)
        _u = conn.execute("SELECT student_id, name FROM users WHERE id=?", (_sel,)).fetchone()
        dev_owner = dict(_u) if _u else {'student_id': '?', 'name': '?'}
    else:
        dev_owner = None
    # 信任 IP（上网地点）总览
    ip_users = []
    ip_of = []
    ip_owner = None
    try:
        if _q:
            _irows = conn.execute(
                "SELECT u.id uid, u.student_id, u.name, COUNT(t.id) n "
                "FROM users u JOIN trusted_ips t ON t.user_id=u.id "
                "WHERE u.student_id LIKE ? OR u.name LIKE ? "
                "GROUP BY u.id ORDER BY n DESC LIMIT 50",
                ('%%%s%%' % _q, '%%%s%%' % _q)).fetchall()
        else:
            _irows = conn.execute(
                "SELECT u.id uid, u.student_id, u.name, COUNT(t.id) n "
                "FROM users u JOIN trusted_ips t ON t.user_id=u.id "
                "GROUP BY u.id ORDER BY n DESC LIMIT 50").fetchall()
        ip_users = [dict(r) for r in _irows]
        if _sel:
            ip_of = trusted_ip_rows(_sel)
            ip_owner = dev_owner
    except Exception:
        pass
    conn.close()
    return render_template('admin_security.html',
                           srv=server_stats(),
                           locked_accounts=locked_accounts, locked_ips=locked_ips,
                           blocked=blocked, top_req=top_req, events=events,
                           acl=acl_all(), guards=guards, done_guards=done_guards,
                           netcfg=dict(acl_mode=acl_setting('acl_mode', 'black'),
                                       bind_mode=acl_setting('bind_mode', 'ip'),
                                       ip_seg=acl_setting('ip_seg', 'full'),
                                       geo_guard=acl_setting('geo_guard', '0'),
                                       geo_bind=acl_setting('geo_bind', 'ip'),
                                       dev_strict=acl_setting('dev_strict', '0')),
                           cfg=dict(fail_limit=LOGIN_FAIL_LIMIT,
                                    lock_sec=LOGIN_LOCK_SECONDS,
                                    scan_limit=IP_SCAN_FAIL_LIMIT,
                                    req_max=REQ_MAX_PER_WINDOW,
                                    burst_max=REQ_BURST_MAX,
                                    ddos_sec=DDOS_BLOCK_SECONDS),
                           dev_users=dev_users, dev_of=dev_of, dev_owner=dev_owner,
                           dev_q=_q, dev_sel=_sel, dev_max=MAX_TRUSTED_DEVICES,
                           ip_users=ip_users, ip_of=ip_of, ip_owner=ip_owner,
                           ip_max=MAX_TRUSTED_IPS)


# ==========================================================
#   网络准入管理：IP / MAC 黑白名单 + 异地登录封控处理
# ==========================================================

@app.route('/admin/security/acl/add', methods=['POST'])
@login_required
def admin_acl_add():
    if not current_user.is_admin:
        flash('无权限'); return redirect(url_for('index'))
    kind = (request.form.get('kind') or 'ip').strip().lower()
    if kind not in ('ip', 'mac'):
        flash('类型只能是 IP 或 MAC'); return redirect(url_for('admin_security'))
    val = (request.form.get('value') or '').strip().lower()
    if not val:
        flash('请填写要加入名单的值'); return redirect(url_for('admin_security'))
    if kind == 'mac':
        if not re.match(r'^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$', val):
            flash('MAC 格式不对，应形如 aa:bb:cc:dd:ee:ff'); return redirect(url_for('admin_security'))
        val = val.replace('-', ':')
    note = (request.form.get('note') or '').strip()
    try:
        conn = get_db()
        conn.execute("INSERT OR IGNORE INTO net_acl(kind,value,note,created_by,created_at) "
                     "VALUES(?,?,?,?,?)",
                     (kind, val, note, current_user.student_id, now_str()))
        conn.commit(); conn.close()
        flash('已加入名单：%s %s' % (kind.upper(), val))
    except Exception as e:
        flash('添加失败：%s' % e)
    return redirect(url_for('admin_security') + '#acl')


@app.route('/admin/security/acl/del', methods=['POST'])
@login_required
def admin_acl_del():
    if not current_user.is_admin:
        flash('无权限'); return redirect(url_for('index'))
    try:
        aid = int(request.form.get('id'))
    except Exception:
        flash('参数错误'); return redirect(url_for('admin_security'))
    conn = get_db()
    conn.execute("DELETE FROM net_acl WHERE id=?", (aid,))
    conn.commit(); conn.close()
    flash('已移除该条目')
    return redirect(url_for('admin_security') + '#acl')


@app.route('/admin/security/netcfg', methods=['POST'])
@login_required
def admin_netcfg():
    """切换黑名单/白名单模式、判定方式、IP 粒度、异地封控开关"""
    if not current_user.is_admin:
        flash('无权限'); return redirect(url_for('index'))
    acl_mode = (request.form.get('acl_mode') or 'black').strip()
    if acl_mode not in ('black', 'white'):
        acl_mode = 'black'
    bind_mode = (request.form.get('bind_mode') or 'ip').strip()
    if bind_mode not in ('ip', 'mac', 'both'):
        bind_mode = 'ip'
    ip_seg = (request.form.get('ip_seg') or 'full').strip()
    if ip_seg not in ('full', 'seg'):
        ip_seg = 'full'
    geo_guard = '1' if request.form.get('geo_guard') else '0'
    geo_bind = (request.form.get('geo_bind') or 'ip').strip()
    if geo_bind not in ('ip', 'device', 'both'):
        geo_bind = 'ip'
    dev_strict = '1' if request.form.get('dev_strict') else '0'
    set_setting('acl_mode', acl_mode)
    set_setting('bind_mode', bind_mode)
    set_setting('ip_seg', ip_seg)
    set_setting('geo_guard', geo_guard)
    set_setting('geo_bind', geo_bind)
    set_setting('dev_strict', dev_strict)
    if acl_mode == 'white':
        entries = acl_entries('ip') | acl_entries('mac')
        if not entries:
            flash('⚠️ 已切到白名单模式，但名单是空的 —— 除主管理员外所有人都将无法登录，请尽快添加条目')
        else:
            flash('已切到白名单模式：仅名单内的 IP / 设备可登录（主管理员始终放行）')
    else:
        flash('已切到黑名单模式：名单内的 IP / 设备禁止登录')
    return redirect(url_for('admin_security') + '#acl')


@app.route('/admin/security/guard/handle', methods=['POST'])
@login_required
def admin_guard_handle():
    """处理异地登录封控申请：放行（把新 IP/MAC 记为可信）或拒绝"""
    if not current_user.is_admin:
        flash('无权限'); return redirect(url_for('index'))
    try:
        gid = int(request.form.get('id'))
    except Exception:
        flash('参数错误'); return redirect(url_for('admin_security'))
    action = (request.form.get('action') or '').strip()
    if action not in ('approve', 'reject'):
        flash('参数错误'); return redirect(url_for('admin_security'))
    conn = get_db()
    g = conn.execute("SELECT * FROM login_guard WHERE id=?", (gid,)).fetchone()
    if not g:
        conn.close(); flash('记录不存在'); return redirect(url_for('admin_security'))
    if action == 'approve':
        # 放行：把本次这台设备"加进"信任列表，而不是替换掉原来的
        try:
            _nd = (g['new_devid'] or '').strip()
        except Exception:
            _nd = ''
        try:
            _kd = (g['known_devid'] or '').strip()
        except Exception:
            _kd = ''
        ok, why = add_trusted_device(
            g['user_id'], devid=_nd, mac=(g['new_mac'] or ''), ip=(g['new_ip'] or ''),
            label='管理员放行', by=current_user.student_id)
        if _kd:      # 老基准也补进列表，升级前就在用的机器不会被踢掉
            add_trusted_device(g['user_id'], devid=_kd, label='历史设备', by='migrate')
        # 上网地点：新 IP 追加进信任列表，老 IP 保留不动
        _ip_new_ok = False
        try:
            _ni = (g['new_ip'] or '').strip()
            if _ni:
                _ip_new_ok, _ip_why = add_trusted_ip(g['user_id'], _ni,
                                                     label='管理员放行', by=current_user.student_id)
            _ki = (g['known_ip'] or '').strip()
            if _ki:
                add_trusted_ip(g['user_id'], _ki, label='历史地点', by='migrate')
        except Exception:
            pass
        conn.execute("UPDATE users SET last_login_ip=?, last_login_mac=? WHERE id=?",
                     (g['new_ip'], g['new_mac'], g['user_id']))
        conn.execute("UPDATE login_guard SET status='approved', handled_by=?, handled_at=? WHERE id=?",
                     (current_user.student_id, now_str(), gid))
        conn.commit(); conn.close()
        _cnt = trusted_count(g['user_id'])
        _icnt = len(trusted_ip_rows(g['user_id']))
        if ok or _ip_new_ok:
            flash('已放行：%s 的这台设备/地点已加入信任列表'
                  '（现已信任 %d 台设备、%d 个上网地点，原有记录均未作废）'
                  % (g['user_name'] or g['student_id'], _cnt, _icnt))
        else:
            flash('已放行，但未能写入信任列表（%s）' % why)
    else:
        conn.execute("UPDATE login_guard SET status='rejected', handled_by=?, handled_at=? WHERE id=?",
                     (current_user.student_id, now_str(), gid))
        conn.commit(); conn.close()
        flash('已拒绝：该账号仍需在当前可信位置登录')
    return redirect(url_for('admin_security') + '#guard')


@app.route('/admin/security/devices/add', methods=['POST'])
@login_required
def admin_device_add():
    """管理员手动为某账号添加一台可信设备（按设备码或 MAC）"""
    if not current_user.is_admin:
        flash('无权限'); return redirect(url_for('index'))
    sid = (request.form.get('student_id') or '').strip()
    devid = (request.form.get('devid') or '').strip()
    mac = (request.form.get('mac') or '').strip()
    label = (request.form.get('label') or '').strip()
    conn = get_db()
    u = conn.execute("SELECT id, name FROM users WHERE student_id=?", (sid,)).fetchone()
    conn.close()
    if not u:
        flash('学号不存在：%s' % sid)
        return redirect(url_for('admin_security') + '#devices')
    ok, why = add_trusted_device(u['id'], devid=devid, mac=mac,
                                 label=label or '管理员添加', by=current_user.student_id)
    flash(('已为 %s 添加可信设备（现有 %d 台）' % (u['name'] or sid, trusted_count(u['id'])))
          if ok else ('添加失败：%s' % why))
    return redirect(url_for('admin_security', uid=u['id']) + '#devices')


@app.route('/admin/security/devices/remove', methods=['POST'])
@login_required
def admin_device_remove():
    """管理员移除某账号的一台可信设备（移除后该设备再登录会被封控）"""
    if not current_user.is_admin:
        flash('无权限'); return redirect(url_for('index'))
    try:
        tid = int(request.form.get('id'))
    except Exception:
        flash('参数错误'); return redirect(url_for('admin_security') + '#devices')
    conn = get_db()
    row = conn.execute(
        "SELECT t.user_id, u.student_id, u.name FROM trusted_devices t "
        "JOIN users u ON u.id=t.user_id WHERE t.id=?", (tid,)).fetchone()
    conn.close()
    if not row:
        flash('记录不存在'); return redirect(url_for('admin_security') + '#devices')
    ok = remove_trusted_device(row['user_id'], tid)
    flash(('已移除 %s 的一台可信设备，该设备下次登录将触发封控' % (row['name'] or row['student_id']))
          if ok else '移除失败')
    return redirect(url_for('admin_security', uid=row['user_id']) + '#devices')


@app.route('/admin/security/devices/label', methods=['POST'])
@login_required
def admin_device_label():
    """给可信设备写备注，如"家里电脑 / 学校机房 3 号机" """
    if not current_user.is_admin:
        flash('无权限'); return redirect(url_for('index'))
    try:
        tid = int(request.form.get('id'))
    except Exception:
        flash('参数错误'); return redirect(url_for('admin_security') + '#devices')
    label = (request.form.get('label') or '').strip()[:30]
    conn = get_db()
    row = conn.execute("SELECT user_id FROM trusted_devices WHERE id=?", (tid,)).fetchone()
    conn.close()
    if not row:
        flash('记录不存在'); return redirect(url_for('admin_security') + '#devices')
    relabel_trusted_device(row['user_id'], tid, label)
    flash('备注已更新' if label else '备注已清空')
    return redirect(url_for('admin_security', uid=row['user_id']) + '#devices')


@app.route('/profile/devices/remove', methods=['POST'])
@login_required
def profile_device_remove():
    """用户自己移除名下的可信设备（手机丢了、机器送人了就用这个）"""
    try:
        tid = int(request.form.get('id'))
    except Exception:
        flash('参数错误'); return redirect(url_for('profile'))
    ok = remove_trusted_device(current_user.id, tid)
    flash('已移除该设备，它下次登录需要管理员放行' if ok else '移除失败')
    return redirect(url_for('profile') + '#devices')


@app.route('/profile/devices/label', methods=['POST'])
@login_required
def profile_device_label():
    try:
        tid = int(request.form.get('id'))
    except Exception:
        flash('参数错误'); return redirect(url_for('profile'))
    label = (request.form.get('label') or '').strip()[:30]
    ok = relabel_trusted_device(current_user.id, tid, label)
    flash('备注已更新' if ok else '更新失败')
    return redirect(url_for('profile') + '#devices')


# ---------- 信任 IP（上网地点）：本人与管理员都可管理 ----------

@app.route('/profile/ips/add', methods=['POST'])
@login_required
def profile_ip_add():
    """本人不能自行新增信任上网地点（防绕过异地封控），只能移除；
    新增一律由管理员在「安全中心 → 信任 IP」办理，或异地登录时由管理员放行。"""
    flash('信任上网地点不能自行添加，请联系管理员；如需作废某个地点，可直接移除。')
    return redirect(url_for('profile') + '#ips')


@app.route('/profile/ips/remove', methods=['POST'])
@login_required
def profile_ip_remove():
    try:
        tid = int(request.form.get('id'))
    except Exception:
        flash('参数错误'); return redirect(url_for('profile'))
    ok = remove_trusted_ip(current_user.id, tid)
    flash('已移除该上网地点，从那里登录需要管理员放行' if ok else '移除失败')
    return redirect(url_for('profile') + '#ips')


@app.route('/profile/ips/label', methods=['POST'])
@login_required
def profile_ip_label():
    try:
        tid = int(request.form.get('id'))
    except Exception:
        flash('参数错误'); return redirect(url_for('profile'))
    label = (request.form.get('label') or '').strip()[:30]
    ok = relabel_trusted_ip(current_user.id, tid, label)
    flash('备注已更新' if ok else '更新失败')
    return redirect(url_for('profile') + '#ips')


@app.route('/admin/security/ips/add', methods=['POST'])
@login_required
def admin_ip_add():
    """管理员为某账号添加一个信任的上网地点"""
    if not current_user.is_admin:
        flash('无权限'); return redirect(url_for('index'))
    sid = (request.form.get('student_id') or '').strip()
    ip = (request.form.get('ip') or '').strip()
    label = (request.form.get('label') or '').strip()[:30]
    conn = get_db()
    u = conn.execute("SELECT id, name FROM users WHERE student_id=?", (sid,)).fetchone()
    conn.close()
    if not u:
        flash('学号不存在：%s' % sid)
        return redirect(url_for('admin_security') + '#ips')
    ok, why = add_trusted_ip(u['id'], ip, label=label or '管理员添加',
                             by=current_user.student_id)
    flash(('已为 %s 添加信任地点（现有 %d 个）' % (u['name'] or sid, len(trusted_ip_rows(u['id']))))
          if ok else ('添加失败：%s' % why))
    return redirect(url_for('admin_security', uid=u['id']) + '#ips')


@app.route('/admin/security/ips/remove', methods=['POST'])
@login_required
def admin_ip_remove():
    if not current_user.is_admin:
        flash('无权限'); return redirect(url_for('index'))
    try:
        tid = int(request.form.get('id'))
    except Exception:
        flash('参数错误'); return redirect(url_for('admin_security') + '#ips')
    conn = get_db()
    row = conn.execute("SELECT user_id, ip FROM trusted_ips WHERE id=?", (tid,)).fetchone()
    conn.close()
    if not row:
        flash('记录不存在'); return redirect(url_for('admin_security') + '#ips')
    ok = remove_trusted_ip(row['user_id'], tid)
    flash(('已移除信任地点 %s' % (row['ip'] or '')) if ok else '移除失败')
    return redirect(url_for('admin_security', uid=row['user_id']) + '#ips')


@app.route('/admin/security/ips/label', methods=['POST'])
@login_required
def admin_ip_label():
    if not current_user.is_admin:
        flash('无权限'); return redirect(url_for('index'))
    try:
        tid = int(request.form.get('id'))
    except Exception:
        flash('参数错误'); return redirect(url_for('admin_security') + '#ips')
    label = (request.form.get('label') or '').strip()[:30]
    conn = get_db()
    row = conn.execute("SELECT user_id FROM trusted_ips WHERE id=?", (tid,)).fetchone()
    conn.close()
    if not row:
        flash('记录不存在'); return redirect(url_for('admin_security') + '#ips')
    relabel_trusted_ip(row['user_id'], tid, label)
    flash('备注已更新' if label else '备注已清空')
    return redirect(url_for('admin_security', uid=row['user_id']) + '#ips')


@app.route('/admin/security/ips/autofill', methods=['POST'])
@login_required
def admin_ip_autofill():
    """一键为"还没有信任地点"的账号，按登录次数第一的 IP 自动补齐"""
    if not current_user.is_admin:
        flash('无权限'); return redirect(url_for('index'))
    try:
        conn = get_db()
        uids = [r['user_id'] for r in conn.execute(
            "SELECT DISTINCT user_id FROM login_logs WHERE user_id IS NOT NULL").fetchall()]
        conn.close()
        n = 0
        for uid in uids:
            ok, _ip = auto_learn_trusted_ip(uid)
            if ok:
                n += 1
        flash('已为 %d 个账号自动补齐常用上网地点' % n)
    except Exception:
        flash('自动补齐失败')
    return redirect(url_for('admin_security') + '#ips')


@app.route('/admin/security/unblock', methods=['POST'])
@login_required
def admin_unblock():
    if not current_user.is_admin:
        flash('无权限'); return redirect(url_for('index'))
    ip = (request.form.get('ip') or '').strip()
    if not ip:
        flash('请提供 IP'); return redirect(url_for('admin_security'))
    unblock_ip(ip)
    flash('已解除 %s 的限制' % ip)
    return redirect(url_for('admin_security'))


@app.route('/admin/security/block', methods=['POST'])
@login_required
def admin_block():
    if not current_user.is_admin:
        flash('无权限'); return redirect(url_for('index'))
    ip = (request.form.get('ip') or '').strip()
    try:
        minutes = int(request.form.get('minutes', 10))
    except:
        minutes = 10
    if not ip:
        flash('请提供 IP'); return redirect(url_for('admin_security'))
    block_ip_manual(ip, minutes * 60)
    flash('已封禁 %s %d 分钟' % (ip, minutes))
    return redirect(url_for('admin_security'))


# ==========================================================
#                登 录 记 录 / IP 记 录
# ==========================================================

@app.route('/admin/logs')
@login_required
def admin_logs():
    if not current_user.is_admin:
        flash('仅主管理员可查看登录记录'); return redirect(url_for('index'))

    page = max(1, int(request.args.get('page', 1) or 1))
    per_page = 50
    uid = request.args.get('uid', '')
    only_fail = request.args.get('fail', '')
    kw = request.args.get('kw', '').strip()

    sql = "SELECT * FROM login_logs WHERE 1=1"
    params = []
    if uid.isdigit():
        sql += " AND user_id=?"; params.append(int(uid))
    if only_fail == '1':
        sql += " AND success=0"
    if kw:
        sql += " AND (student_id LIKE ? OR user_name LIKE ? OR ip LIKE ?)"
        params += ['%' + kw + '%', '%' + kw + '%', '%' + kw + '%']

    conn = get_db()
    total = conn.execute("SELECT COUNT(*) c FROM (" + sql + ")", params).fetchone()['c']
    rows = conn.execute(sql + " ORDER BY id DESC LIMIT ? OFFSET ?",
                        params + [per_page, (page - 1) * per_page]).fetchall()

    # 统计概览
    total_login = conn.execute("SELECT COUNT(*) c FROM login_logs").fetchone()['c']
    fail_cnt = conn.execute("SELECT COUNT(*) c FROM login_logs WHERE success=0").fetchone()['c']
    today = datetime.now().strftime('%Y-%m-%d')
    today_cnt = conn.execute("SELECT COUNT(*) c FROM login_logs WHERE created_at LIKE ?",
                             (today + '%',)).fetchone()['c']

    # 最近活跃 IP 排行（近 30 天，仅成功登录）
    top_ips = conn.execute("""
        SELECT ip, COUNT(*) c, MAX(created_at) last_at,
               COUNT(DISTINCT user_id) ucnt
        FROM login_logs WHERE success=1 AND ip IS NOT NULL AND ip != ''
        GROUP BY ip ORDER BY c DESC LIMIT 20""").fetchall()

    # 各用户最近登录
    users = conn.execute("""
        SELECT u.id, COALESCE(NULLIF(u.name,''),u.student_id) nm, u.student_id,
               u.last_login_ip, u.last_login_at,
               (SELECT COUNT(*) FROM login_logs l WHERE l.user_id=u.id) log_cnt
        FROM users u ORDER BY u.id""").fetchall()
    conn.close()

    # sqlite3.Row 不可写，转成 dict 并补上归属地
    rows = [dict(r) for r in rows]
    for r in rows:
        r['loc'] = ip_location(r['ip'])

    return render_template('admin_logs.html', rows=rows, users=users,
                           total=total, page=page, per_page=per_page,
                           total_login=total_login, fail_cnt=fail_cnt,
                           today_cnt=today_cnt, top_ips=top_ips,
                           uid=uid, only_fail=only_fail, kw=kw)


@app.route('/admin/logs/clear', methods=['POST'])
@login_required
def admin_logs_clear():
    if not current_user.is_admin:
        flash('无权限'); return redirect(url_for('index'))
    days = int(request.form.get('days', 0) or 0)
    conn = get_db()
    if days <= 0:
        conn.execute("DELETE FROM login_logs")
        flash('已清空全部登录记录')
    else:
        cutoff = (datetime.now() - timedelta(days=days)).strftime('%Y-%m-%d %H:%M:%S')
        conn.execute("DELETE FROM login_logs WHERE created_at < ?", (cutoff,))
        flash('已清理 %d 天前的登录记录' % days)
    conn.commit(); conn.close()
    return redirect(url_for('admin_logs'))


# ==========================================================
#                    讨 论 区 模 块
# ==========================================================

# SOCIAL_V1：讨论区配图（发帖/回帖可各附最多 5 张，单张 ≤5MB）
FORUM_IMG_DIR = os.path.join(app.config['UPLOAD_FOLDER'], 'forum')
os.makedirs(FORUM_IMG_DIR, exist_ok=True)
FORUM_IMG_EXT = {'.png', '.jpg', '.jpeg', '.gif', '.webp', '.bmp'}
FORUM_IMG_MAX = 5
FORUM_IMG_MB = 5


@app.route('/forum/img/<fn>')
@login_required
def forum_img(fn):
    """讨论区配图：文件名白名单校验防目录穿越。"""
    safe = secure_filename(fn or '')
    if not safe or safe != fn:
        abort(404)
    return send_from_directory(FORUM_IMG_DIR, safe)


_FORUM_MD_IMG_RE = re.compile(r'!\[([^\]]*)\]\((/forum/img/[^\s)]+)\)')


def render_forum_content(raw):
    """把讨论区正文里的 ![] 配图标记渲染成 <img>，其余转义后按换行分段。"""
    def esc(s):
        return (s or '').replace('&', '&amp;').replace('<', '&lt;') \
                        .replace('>', '&gt;').replace('"', '&quot;')
    raw = raw or ''
    out, pos = [], 0
    for m in _FORUM_MD_IMG_RE.finditer(raw):
        out.append(esc(raw[pos:m.start()]))
        fn = secure_filename(m.group(2)[len('/forum/img/'):])
        if fn and fn == m.group(2)[len('/forum/img/'):]:
            out.append('<img src="/forum/img/%s" alt="%s" class="forum-img">'
                       % (esc(fn), esc(m.group(1))))
        else:
            out.append(esc(m.group(0)))
        pos = m.end()
    out.append(esc(raw[pos:]))
    html = ''.join(out)
    html = re.sub(r'\n{2,}', '</p><p>', html)
    html = html.replace('\n', '<br>')
    return Markup('<p>' + html + '</p>')


def _save_forum_images(files, post_id, comment_id=None):
    """保存讨论区配图，返回追加到正文的 markdown 串。失败抛 ValueError（已回滚已存文件）。"""
    saved, marks = [], []
    try:
        for f in [x for x in files if x and x.filename]:
            ext = os.path.splitext(f.filename)[1].lower()
            if ext not in FORUM_IMG_EXT:
                raise ValueError('仅支持 png/jpg/gif/webp/bmp 图片')
            f.seek(0, os.SEEK_END); size = f.tell(); f.seek(0)
            if size == 0:
                continue
            if size > FORUM_IMG_MB * 1024 * 1024:
                raise ValueError('单张图片不能超过 %dMB' % FORUM_IMG_MB)
            name = 'fm%s_%s%s' % (uuid.uuid4().hex[:16], uuid.uuid4().hex[:6], ext)
            f.save(os.path.join(FORUM_IMG_DIR, name), buffer_size=1024 * 1024)
            conn = get_db()
            conn.execute("INSERT INTO forum_images(post_id,comment_id,filename,created_at) VALUES(?,?,?,?)",
                         (post_id, comment_id, name, now_str()))
            conn.commit(); conn.close()
            saved.append(name)
            marks.append('![配图](/forum/img/%s)' % name)
    except Exception:
        for n in saved:
            try: os.remove(os.path.join(FORUM_IMG_DIR, n))
            except Exception: pass
        conn = get_db()
        try:
            conn.execute("DELETE FROM forum_images WHERE filename IN (%s)" %
                         ','.join('?' * len(saved)), tuple(saved))
            conn.commit()
        except Exception:
            pass
        conn.close()
        raise
    return '\n\n' + '\n'.join(marks) if marks else ''


@app.route('/forum')
@login_required
def forum():
    conn = get_db()
    _ff, _fp = ctx_sql('p.team_id')  # PERF_V1：单次计算复用
    posts = conn.execute("""
        SELECT p.*, COALESCE(NULLIF(u.name,''),u.student_id) author_name,
        (SELECT COUNT(*) FROM comments c WHERE c.post_id=p.id) comment_count
        FROM posts p JOIN users u ON p.author_id=u.id
        WHERE 1=1""" + _ff + """ ORDER BY p.pinned DESC, p.id DESC""",
        tuple(_fp)).fetchall()
    conn.close()
    return render_template('forum.html', posts=posts)


@app.route('/forum/new', methods=['GET', 'POST'])
@login_required
def forum_new():
    if request.method == 'POST':
        title = (request.form.get('title') or '').strip()
        content = (request.form.get('content') or '').strip()
        if not title:
            flash('标题不能为空'); return redirect(url_for('forum_new'))
        if not content:
            flash('正文不能为空'); return redirect(url_for('forum_new'))
        files = [x for x in request.files.getlist('images') if x and x.filename]
        if len(files) > FORUM_IMG_MAX:
            flash('最多附带 %d 张图片' % FORUM_IMG_MAX); return redirect(url_for('forum_new'))
        cp = _parse_copy_form()
        conn = get_db()
        cur = conn.execute("""INSERT INTO posts
            (title,content,author_id,created_at,updated_at,team_id,copy_perm,md_copy,md_author,md_link)
            VALUES (?,?,?,?,?,?,?,?,?,?)""",
                           (title, content, current_user.id, now_str(), now_str(),
                            _resolve_team_id(request.form.get('team_id'))) + cp)
        pid = cur.lastrowid
        conn.commit(); conn.close()
        try:
            marks = _save_forum_images(files, pid)
            if marks:
                conn = get_db()
                row = conn.execute("SELECT content FROM posts WHERE id=?", (pid,)).fetchone()
                conn.execute("UPDATE posts SET content=? WHERE id=?",
                             ((row['content'] or '') + marks, pid))
                conn.commit(); conn.close()
        except ValueError as e:
            flash('配图上传失败：%s' % e)
        flash('文章已发布')
        return redirect(url_for('post_detail', pid=pid))
    return render_template('forum_new.html')


@app.route('/post/<int:pid>', methods=['GET', 'POST'])
@login_required
def post_detail(pid):
    conn = get_db()
    p = conn.execute("""
        SELECT p.*, COALESCE(NULLIF(u.name,''),u.student_id) author_name
        FROM posts p JOIN users u ON p.author_id=u.id WHERE p.id=?""", (pid,)).fetchone()
    if not p:
        conn.close(); flash('文章不存在'); return redirect(url_for('forum'))
    _tid = p['team_id'] if 'team_id' in p.keys() else None
    if _tid and not can_see_team(conn, _tid, current_user.id, current_user.is_admin):
        conn.close(); flash('该文章属于团队内部，你没有权限查看')
        return redirect(url_for('forum'))

    if request.method == 'POST':
        content = (request.form.get('content') or '').strip()
        files = [x for x in request.files.getlist('images') if x and x.filename]
        if not content and not files:
            flash('评论内容不能为空'); return redirect(url_for('post_detail', pid=pid))
        if len(files) > FORUM_IMG_MAX:
            flash('最多附带 %d 张图片' % FORUM_IMG_MAX); return redirect(url_for('post_detail', pid=pid))
        cur = conn.execute("INSERT INTO comments (post_id,author_id,content,created_at) VALUES (?,?,?,?)",
                           (pid, current_user.id, content or ' ', now_str()))
        cid = cur.lastrowid
        conn.commit()
        try:
            marks = _save_forum_images(files, pid, comment_id=cid)
            if marks:
                conn.execute("UPDATE comments SET content=? WHERE id=?",
                             (((content or '') + marks), cid))
                conn.commit()
        except ValueError as e:
            flash('配图上传失败：%s' % e)
        conn.close()
        flash('评论已发布')
        return redirect(url_for('post_detail', pid=pid))

    conn.execute("UPDATE posts SET view_count=view_count+1 WHERE id=?", (pid,))
    conn.commit()
    comments = conn.execute("""
        SELECT c.*, COALESCE(NULLIF(u.name,''),u.student_id) author_name
        FROM comments c JOIN users u ON c.author_id=u.id
        WHERE c.post_id=? ORDER BY c.id""", (pid,)).fetchall()
    reported = conn.execute("SELECT id FROM reports WHERE target_type='post' AND target_id=? AND reporter_id=?",
                            (pid, current_user.id)).fetchone()
    me = conn.execute("SELECT pinned_post_id FROM users WHERE id=?", (current_user.id,)).fetchone()
    cp = _copy_perms(p)
    can_copy = _can_copy_article(p, current_user.id, current_user.is_admin)
    copy_plain = p['content'] or ''
    copy_md = _article_markdown(p['title'], p['author_name'], p['content'],
                                request.base_url, cp) if (can_copy and cp['md']) else ''
    conn.close()
    comments = [dict(c, content_html=render_forum_content(c['content'])) for c in comments]
    return render_template('post_detail.html', p=p, comments=comments, reported=reported,
                           u_pinned=(me['pinned_post_id'] if me else None),
                           can_copy=can_copy, show_md=(can_copy and cp['md']),
                           copy_plain=copy_plain, copy_md=copy_md,
                           content_html=render_forum_content(p['content']))


@app.route('/post/<int:pid>/edit', methods=['GET', 'POST'])
@login_required
def post_edit(pid):
    conn = get_db()
    p = conn.execute("SELECT * FROM posts WHERE id=?", (pid,)).fetchone()
    if not p:
        conn.close(); flash('文章不存在'); return redirect(url_for('forum'))
    if p['author_id'] != current_user.id and not current_user.is_admin:
        conn.close(); flash('无权编辑他人文章'); return redirect(url_for('post_detail', pid=pid))

    if request.method == 'POST':
        title = (request.form.get('title') or '').strip()
        content = (request.form.get('content') or '').strip()
        if not title or not content:
            conn.close(); flash('标题和正文不能为空'); return redirect(url_for('post_edit', pid=pid))
        cp = _parse_copy_form()
        conn.execute("""UPDATE posts SET title=?, content=?, updated_at=?,
            copy_perm=?, md_copy=?, md_author=?, md_link=? WHERE id=?""",
                     (title, content, now_str()) + cp + (pid,))
        conn.commit(); conn.close()
        flash('文章已更新')
        return redirect(url_for('post_detail', pid=pid))

    conn.close()
    return render_template('forum_new.html', p=p, editing=True)


@app.route('/post/<int:pid>/delete')
@login_required
def post_delete(pid):
    conn = get_db()
    p = conn.execute("SELECT * FROM posts WHERE id=?", (pid,)).fetchone()
    if not p:
        conn.close(); flash('文章不存在'); return redirect(url_for('forum'))
    if p['author_id'] != current_user.id and not current_user.is_admin:
        conn.close(); flash('无权删除他人文章'); return redirect(url_for('post_detail', pid=pid))
    conn.execute("DELETE FROM comments WHERE post_id=?", (pid,))
    conn.execute("UPDATE reports SET status=1, handled_by=?, handled_at=? WHERE target_type='post' AND target_id=?",
                 (current_user.id, now_str(), pid))
    conn.execute("DELETE FROM posts WHERE id=?", (pid,))
    conn.commit(); conn.close()
    flash('文章已删除')
    return redirect(url_for('forum'))


@app.route('/post/<int:pid>/report', methods=['POST'])
@login_required
def post_report(pid):
    conn = get_db()
    p = conn.execute("SELECT * FROM posts WHERE id=?", (pid,)).fetchone()
    if not p:
        conn.close(); flash('文章不存在'); return redirect(url_for('forum'))
    if p['author_id'] == current_user.id:
        conn.close(); flash('不能举报自己的文章'); return redirect(url_for('post_detail', pid=pid))
    reason = (request.form.get('reason') or '').strip()
    if not reason:
        conn.close(); flash('请填写举报原因'); return redirect(url_for('post_detail', pid=pid))
    dup = conn.execute("""SELECT id FROM reports WHERE target_type='post' AND target_id=?
        AND reporter_id=? AND status=0""", (pid, current_user.id)).fetchone()
    if dup:
        conn.close(); flash('你已举报过该文章'); return redirect(url_for('post_detail', pid=pid))
    conn.execute("""INSERT INTO reports (target_type,target_id,reporter_id,reason,created_at)
        VALUES ('post',?,?,?,?)""", (pid, current_user.id, reason, now_str()))
    conn.commit(); conn.close()
    flash('举报已提交，管理员会尽快处理')
    return redirect(url_for('post_detail', pid=pid))


# ---------- 管理员：私信/群聊消息举报处理 ----------
@app.route('/admin/message_reports')
@login_required
def admin_message_reports():
    if not current_user.is_admin: return redirect(url_for('index'))
    conn = get_db()
    rows = conn.execute("""
        SELECT r.*, COALESCE(NULLIF(u.name,''),u.student_id) reporter_name,
        m.content AS msg_content, m.sender_id AS msg_sender,
        COALESCE(NULLIF(au.name,''),au.student_id) sender_name
        FROM reports r
        LEFT JOIN direct_messages m ON r.target_type='dm' AND r.target_id=m.id
        LEFT JOIN team_chats c ON r.target_type='chat' AND r.target_id=c.id
        LEFT JOIN users u ON r.reporter_id=u.id
        LEFT JOIN users au ON m.sender_id=au.id
        WHERE r.target_type IN ('dm','chat')
        ORDER BY r.status ASC, r.id DESC""").fetchall()
    # 群聊消息的发送者名另取
    out = []
    for r in rows:
        d = dict(r)
        if d['target_type'] == 'chat':
            cm = conn.execute("""SELECT c.content, COALESCE(NULLIF(u.name,''),u.student_id) sender_name
                FROM team_chats c JOIN users u ON c.user_id=u.id WHERE c.id=?""",
                (d['target_id'],)).fetchone()
            if cm:
                d['msg_content'] = cm['content']
                d['sender_name'] = cm['sender_name']
        out.append(d)
    pending = conn.execute("""SELECT COUNT(*) c FROM reports
        WHERE target_type IN ('dm','chat') AND status=0""").fetchone()['c']
    conn.close()
    return render_template('admin_message_reports.html', reports=out, pending=pending)


@app.route('/admin/message_report/<int:rid>/<action>')
@login_required
def handle_message_report(rid, action):
    if not current_user.is_admin: return redirect(url_for('index'))
    conn = get_db()
    r = conn.execute("SELECT * FROM reports WHERE id=? AND target_type IN ('dm','chat')",
                     (rid,)).fetchone()
    if not r:
        conn.close(); flash('记录不存在'); return redirect(url_for('admin_message_reports'))
    if action == 'dismiss':
        conn.execute("UPDATE reports SET status=1,handled_by=?,handled_at=? WHERE id=?",
                     (current_user.id, now_str(), rid))
        conn.commit(); conn.close()
        flash('已驳回举报'); return redirect(url_for('admin_message_reports'))
    if action == 'delete':
        tbl = 'direct_messages' if r['target_type'] == 'dm' else 'team_chats'
        conn.execute("DELETE FROM %s WHERE id=?" % tbl, (r['target_id'],))
        conn.execute("""UPDATE reports SET status=1,handled_by=?,handled_at=?
            WHERE target_type=? AND target_id=?""",
            (current_user.id, now_str(), r['target_type'], r['target_id']))
        conn.commit(); conn.close()
        flash('违规消息已删除'); return redirect(url_for('admin_message_reports'))
    conn.close()
    return redirect(url_for('admin_message_reports'))


# ==========================================================
#           SOCIAL_V1：站内私信 / 团队群聊
# ==========================================================
DM_KEEP_DAYS = 7
CHAT_KEEP_DAYS = 3
CHAT_REVOKE_SEC = 60
DM_MAX_CHARS = 1000
CHAT_MAX_CHARS = 500


def _ts_cleanup(conn):
    """惰性清理过期消息：私信 7 天、群聊 3 天。"""
    try:
        now = time.time()
        conn.execute("DELETE FROM direct_messages WHERE created_ts>0 AND created_ts<?",
                     (now - DM_KEEP_DAYS * 86400,))
        conn.execute("DELETE FROM team_chats WHERE created_ts>0 AND created_ts<?",
                     (now - CHAT_KEEP_DAYS * 86400,))
        conn.commit()
    except Exception:
        pass


def _guest_denied():
    return getattr(current_user, 'is_guest', False)


# INBOX_V1：系统通知
SYS_NOTIFY_KEEP_DAYS = 30


def _sys_notify(conn, uid, title, content, kind='custom', sender_id=None):
    """给指定用户发一条系统通知。conn 需为调用方持有的连接（不在此 commit）。"""
    try:
        uid = int(uid)
        if uid <= 0:
            return False
        conn.execute("""INSERT INTO system_notifications
            (recipient_id,sender_id,kind,title,content,created_at,created_ts)
            VALUES(?,?,?,?,?,?,?)""",
            (uid, sender_id or 0, kind, str(title)[:200], str(content)[:2000],
             now_str_sec(), time.time()))
        return True
    except Exception:
        return False


def _sys_notify_many(conn, uids, title, content, kind='custom', sender_id=None):
    """批量发系统通知，去重。"""
    seen = set(); n = 0
    for u in (uids or []):
        try:
            u = int(u)
        except Exception:
            continue
        if u in seen:
            continue
        seen.add(u)
        if _sys_notify(conn, u, title, content, kind, sender_id):
            n += 1
    return n


def _sys_notify_cleanup(conn):
    try:
        conn.execute("DELETE FROM system_notifications WHERE created_ts>0 AND created_ts<?",
                     (time.time() - SYS_NOTIFY_KEEP_DAYS * 86400,))
    except Exception:
        pass


def _unread_sys_count(conn, uid):
    try:
        r = conn.execute("SELECT COUNT(*) c FROM system_notifications WHERE recipient_id=? AND is_read=0",
                         (uid,)).fetchone()
        return int(r['c'] if r else 0)
    except Exception:
        return 0


@app.route('/messages')
@login_required
def messages():
    """私信会话列表。临时用户不可用。"""
    if _guest_denied():
        flash('临时成员不能使用私信'); return redirect(url_for('index'))
    conn = get_db()
    _ts_cleanup(conn)
    uid = current_user.id
    rows = conn.execute("""
        SELECT m.*, COALESCE(NULLIF(u.name,''),u.student_id) peer_name
        FROM direct_messages m
        JOIN users u ON u.id = CASE WHEN m.sender_id=? THEN m.receiver_id ELSE m.sender_id END
        WHERE m.sender_id=? OR m.receiver_id=?
        ORDER BY m.id DESC""", (uid, uid, uid)).fetchall()
    conn.close()
    sessions = {}
    for r in rows:
        peer = r['receiver_id'] if r['sender_id'] == uid else r['sender_id']
        if peer not in sessions:
            sessions[peer] = {
                'peer_id': peer, 'peer_name': r['peer_name'],
                'last': r['content'], 'last_at': r['created_at'],
                'last_mine': (r['sender_id'] == uid),
            }
    return render_template('messages.html', sessions=list(sessions.values()))


@app.route('/messages/<int:uid>', methods=['GET', 'POST'])
@login_required
def message_thread(uid):
    """与某用户的私信对话。临时用户不可用。"""
    if _guest_denied():
        flash('临时成员不能使用私信'); return redirect(url_for('index'))
    conn = get_db()
    _ts_cleanup(conn)
    uid_me = current_user.id
    if uid == uid_me:
        conn.close(); flash('不能给自己发私信'); return redirect(url_for('messages'))
    peer = conn.execute("SELECT id, COALESCE(NULLIF(name,''),student_id) uname, user_type "
                        "FROM users WHERE id=?", (uid,)).fetchone()
    if not peer:
        conn.close(); flash('用户不存在'); return redirect(url_for('messages'))
    if (peer['user_type'] or 'normal') == 'guest':
        conn.close(); flash('不能给临时成员发私信'); return redirect(url_for('messages'))
    if request.method == 'POST':
        content = (request.form.get('content') or '').strip()
        if not content:
            flash('消息不能为空')
        elif len(content) > DM_MAX_CHARS:
            flash('消息不能超过 %d 字' % DM_MAX_CHARS)
        else:
            conn.execute("""INSERT INTO direct_messages
                (sender_id,receiver_id,content,created_at,created_ts,seen)
                VALUES (?,?,?,?,?,0)""",
                (uid_me, uid, content, now_str_sec(), time.time()))
            conn.execute("UPDATE direct_messages SET seen=1 WHERE sender_id=? AND receiver_id=? AND seen=0",
                         (uid, uid_me))
            conn.commit()
            flash('消息已发送')
        return redirect(url_for('message_thread', uid=uid))
    conn.execute("UPDATE direct_messages SET seen=1 WHERE sender_id=? AND receiver_id=? AND seen=0",
                 (uid, uid_me))
    conn.commit()
    rows = conn.execute("""SELECT m.*, COALESCE(NULLIF(u.name,''),u.student_id) sender_name
        FROM direct_messages m JOIN users u ON m.sender_id=u.id
        WHERE (m.sender_id=? AND m.receiver_id=?) OR (m.sender_id=? AND m.receiver_id=?)
        ORDER BY m.id ASC""", (uid_me, uid, uid, uid_me)).fetchall()
    conn.close()
    return render_template('message_thread.html', peer=peer, msgs=rows, me_id=uid_me,
                           max_chars=DM_MAX_CHARS, keep_days=DM_KEEP_DAYS)


@app.route('/message/<int:mid>/report', methods=['POST'])
@login_required
def message_report(mid):
    """举报私信。"""
    if _guest_denied():
        flash('临时成员不能使用私信'); return redirect(url_for('index'))
    reason = (request.form.get('reason') or '').strip()
    if not reason:
        flash('请填写举报原因'); return redirect(url_for('messages'))
    conn = get_db()
    m = conn.execute("SELECT * FROM direct_messages WHERE id=?", (mid,)).fetchone()
    if not m:
        conn.close(); flash('消息不存在'); return redirect(url_for('messages'))
    if m['sender_id'] == current_user.id:
        conn.close(); flash('不能举报自己发送的消息'); return redirect(url_for('messages'))
    dup = conn.execute("""SELECT id FROM reports
        WHERE target_type='dm' AND target_id=? AND reporter_id=? AND status=0""",
        (mid, current_user.id)).fetchone()
    if not dup:
        conn.execute("""INSERT INTO reports(target_type,target_id,reporter_id,reason,created_at)
            VALUES('dm',?,?,?,?)""", (mid, current_user.id, reason, now_str()))
        conn.commit()
    conn.close()
    flash('举报已提交，管理员会尽快处理')
    peer = m['receiver_id'] if m['sender_id'] == current_user.id else m['sender_id']
    return redirect(url_for('message_thread', uid=peer))


# ==========================================================
#   INBOX_V1：统一消息栏（类微信：左会话列表 + 右聊天框）
# ==========================================================

def _chat_last_read(conn, uid, scope):
    try:
        r = conn.execute("SELECT last_id FROM chat_reads WHERE user_id=? AND scope=?",
                         (uid, scope)).fetchone()
        return int(r['last_id'] if r else 0)
    except Exception:
        return 0


def _chat_mark_read(conn, uid, scope, last_id):
    try:
        conn.execute("""INSERT INTO chat_reads(user_id,scope,last_id) VALUES(?,?,?)
            ON CONFLICT(user_id,scope) DO UPDATE SET last_id=MAX(last_id,excluded.last_id)""",
            (uid, scope, int(last_id or 0)))
    except Exception:
        pass


def _unread_total(conn, uid, include_chat=True):
    """NAV_DOT_V1：全站导航红点用的未读总数（系统通知 + 私信 + 群聊）。
    与 _inbox_sessions 完全同一口径：私信/群聊都按 chat_reads 的游标算，
    而不是 direct_messages.seen（inbox 页不会写 seen，用它会永远清不掉红点）。
    出错一律返回 0，绝不因为红点把页面搞崩。"""
    try:
        n = _unread_sys_count(conn, uid)
        lr_map = {}
        try:
            for x in conn.execute("SELECT scope,last_id FROM chat_reads WHERE user_id=?",
                                  (uid,)).fetchall():
                lr_map[x['scope']] = int(x['last_id'] or 0)
        except Exception:
            pass
        # 私信：每个会话只看最新一条，最新一条来自对方才算有未读（同 _inbox_sessions）
        try:
            for p in conn.execute("""
                    SELECT CASE WHEN sender_id=? THEN receiver_id ELSE sender_id END AS peer,
                           sender_id, MAX(id) AS mid
                    FROM direct_messages WHERE sender_id=? OR receiver_id=?
                    GROUP BY peer""", (uid, uid, uid)).fetchall():
                if p['sender_id'] == uid:
                    continue
                peer = int(p['peer'])
                r = conn.execute("""SELECT COUNT(*) c FROM direct_messages
                    WHERE sender_id=? AND receiver_id=? AND id>?""",
                    (peer, uid, lr_map.get('dm:%d' % peer, 0))).fetchone()
                n += int((r['c'] if r else 0) or 0)
        except Exception:
            pass
        if not include_chat:
            return n
        r = conn.execute("SELECT COUNT(*) c FROM team_chats WHERE team_id=0 AND id>?",
                         (lr_map.get('chat:0', 0),)).fetchone()
        n += int((r['c'] if r else 0) or 0)
        for t in conn.execute("""SELECT t.id FROM teams t JOIN team_members tm ON tm.team_id=t.id
            WHERE tm.user_id=?""", (uid,)).fetchall():
            tid = int(t['id'])
            r = conn.execute("SELECT COUNT(*) c FROM team_chats WHERE team_id=? AND id>?",
                             (tid, lr_map.get('chat:%d' % tid, 0))).fetchone()
            n += int((r['c'] if r else 0) or 0)
        return n
    except Exception:
        return 0


def _inbox_sessions(conn, uid, is_guest=False):
    """构建统一会话列表：系统通知 + 私信 + 公共区群聊 + 我所在团队群聊。"""
    _sys_notify_cleanup(conn)
    _ts_cleanup(conn)
    out = []
    # 系统通知
    sys_unread = _unread_sys_count(conn, uid)
    sys_last = conn.execute("SELECT title,created_at FROM system_notifications WHERE recipient_id=? ORDER BY id DESC LIMIT 1",
                            (uid,)).fetchone()
    out.append({'key': 'sys', 'type': 'sys', 'id': 0, 'name': '📢 系统通知',
                'last': (sys_last['title'] if sys_last else '暂无系统通知'),
                'at': (sys_last['created_at'] if sys_last else ''),
                'unread': sys_unread, 'avatar': '📢'})
    # 私信会话
    dms = conn.execute("""SELECT m.*, COALESCE(NULLIF(u.name,''),u.student_id) peer_name
        FROM direct_messages m
        JOIN users u ON u.id = CASE WHEN m.sender_id=? THEN m.receiver_id ELSE m.sender_id END
        WHERE m.sender_id=? OR m.receiver_id=?
        ORDER BY m.id DESC""", (uid, uid, uid)).fetchall()
    seen = set()
    for r in dms:
        peer = r['receiver_id'] if r['sender_id'] == uid else r['sender_id']
        if peer in seen:
            continue
        seen.add(peer)
        lr = _chat_last_read(conn, uid, 'dm:%d' % peer)
        unread = 0
        if r['sender_id'] != uid and r['id'] > lr:
            unread = conn.execute("""SELECT COUNT(*) c FROM direct_messages
                WHERE sender_id=? AND receiver_id=? AND id>?""", (peer, uid, lr)).fetchone()['c'] or 0
        out.append({'key': 'dm:%d' % peer, 'type': 'dm', 'id': peer,
                    'name': r['peer_name'], 'last': ('我：' if r['sender_id'] == uid else '') + (r['content'] or ''),
                    'at': r['created_at'], 'unread': int(unread), 'avatar': (r['peer_name'] or '?')[:1]})
    # 公共区群聊
    pub = conn.execute("""SELECT c.*, COALESCE(NULLIF(u.name,''),u.student_id) uname
        FROM team_chats c JOIN users u ON c.user_id=u.id
        WHERE c.team_id=0 ORDER BY c.id DESC LIMIT 1""").fetchone()
    if pub:
        lr = _chat_last_read(conn, uid, 'chat:0')
        unread = 0
        if pub['id'] > lr:
            unread = conn.execute("SELECT COUNT(*) c FROM team_chats WHERE team_id=0 AND id>?", (lr,)).fetchone()['c'] or 0
        out.append({'key': 'chat:0', 'type': 'chat', 'id': 0, 'name': '🌐 公共区群聊',
                    'last': ('我：' if pub['user_id'] == uid else (pub['uname'] + '：')) + (pub['content'] or ''),
                    'at': pub['created_at'], 'unread': int(unread), 'avatar': '🌐'})
    else:
        out.append({'key': 'chat:0', 'type': 'chat', 'id': 0, 'name': '🌐 公共区群聊',
                    'last': '暂无消息', 'at': '', 'unread': 0, 'avatar': '🌐'})
    # 我所在团队群聊
    teams = conn.execute("""SELECT t.id, t.name FROM teams t JOIN team_members tm ON tm.team_id=t.id
        WHERE tm.user_id=? ORDER BY t.id DESC""", (uid,)).fetchall()
    for t in teams:
        c = conn.execute("""SELECT c.*, COALESCE(NULLIF(u.name,''),u.student_id) uname
            FROM team_chats c JOIN users u ON c.user_id=u.id
            WHERE c.team_id=? ORDER BY c.id DESC LIMIT 1""", (t['id'],)).fetchone()
        scope = 'chat:%d' % t['id']
        lr = _chat_last_read(conn, uid, scope)
        unread = 0
        last_txt = '暂无消息'; last_at = ''
        if c:
            if c['id'] > lr:
                unread = conn.execute("SELECT COUNT(*) cc FROM team_chats WHERE team_id=? AND id>?",
                                      (t['id'], lr)).fetchone()['cc'] or 0
            last_txt = ('我：' if c['user_id'] == uid else (c['uname'] + '：')) + (c['content'] or '')
            last_at = c['created_at']
        out.append({'key': scope, 'type': 'chat', 'id': t['id'], 'name': '👥 ' + t['name'],
                    'last': last_txt, 'at': last_at, 'unread': int(unread), 'avatar': (t['name'] or '?')[:1]})
    # 按最后时间粗略排序：有 unread 的在前，其次保持顺序（系统通知置顶）
    out.sort(key=lambda x: (-1 if x['type'] == 'sys' else 0, -x['unread']))
    return out


@app.route('/inbox')
@login_required
def inbox():
    """统一消息栏。临时用户只看到自己团队的群聊。"""
    conn = get_db()
    uid = current_user.id
    is_guest = _guest_denied()
    sessions = _inbox_sessions(conn, uid, is_guest)
    typ = (request.args.get('type') or '').strip()
    sid = request.args.get('id', '')
    if not typ:
        typ = 'sys'
    try:
        sid = int(sid)
    except Exception:
        sid = 0
    # 权限校验
    if typ == 'dm' and is_guest:
        flash('临时成员不能使用私信'); typ = 'sys'; sid = 0
    if typ == 'dm' and sid == uid:
        typ = 'sys'; sid = 0
    if typ == 'chat' and sid:
        from flask import abort
        if not can_see_team(conn, sid, uid, current_user.is_admin):
            conn.close(); flash('你无权查看该团队群聊'); return redirect(url_for('inbox'))

    msgs = []
    peer = None
    if typ == 'sys':
        # CHAT_ASC_V1：先倒序取「最近 200 条」，再正序展示——新消息固定在最下面
        msgs = conn.execute("""SELECT * FROM (
            SELECT n.*, COALESCE(NULLIF(u.name,''),u.student_id) sender_name
            FROM system_notifications n LEFT JOIN users u ON n.sender_id=u.id
            WHERE n.recipient_id=? ORDER BY n.id DESC LIMIT 200
            ) ORDER BY id ASC""", (uid,)).fetchall()
        conn.execute("UPDATE system_notifications SET is_read=1 WHERE recipient_id=? AND is_read=0", (uid,))
        conn.commit()
    elif typ == 'dm':
        peer = conn.execute("SELECT id, COALESCE(NULLIF(name,''),student_id) uname FROM users WHERE id=?",
                            (sid,)).fetchone()
        if peer:
            msgs = conn.execute("""SELECT * FROM (
                SELECT m.*, COALESCE(NULLIF(u.name,''),u.student_id) sender_name
                FROM direct_messages m JOIN users u ON m.sender_id=u.id
                WHERE (m.sender_id=? AND m.receiver_id=?) OR (m.sender_id=? AND m.receiver_id=?)
                ORDER BY m.id DESC LIMIT 200
                ) ORDER BY id ASC""", (uid, sid, sid, uid)).fetchall()
            _chat_mark_read(conn, uid, 'dm:%d' % sid,
                            max([m['id'] for m in msgs], default=0))
            # 顺手把 seen 也置位，保持与旧会话页 /messages 的字段语义一致
            conn.execute("UPDATE direct_messages SET seen=1 WHERE sender_id=? AND receiver_id=? AND seen=0",
                         (sid, uid))
            conn.commit()
    elif typ == 'chat':
        msgs = conn.execute("""SELECT * FROM (
            SELECT c.*, COALESCE(NULLIF(u.name,''),u.student_id) uname
            FROM team_chats c JOIN users u ON c.user_id=u.id
            WHERE c.team_id=? ORDER BY c.id DESC LIMIT 200
            ) ORDER BY id ASC""", (sid,)).fetchall()
        _chat_mark_read(conn, uid, 'chat:%d' % sid,
                        max([m['id'] for m in msgs], default=0))
        conn.commit()
    conn.close()
    return render_template('inbox.html', sessions=sessions, typ=typ, sid=sid,
                           msgs=msgs, peer=peer, me_id=uid,
                           max_chars=DM_MAX_CHARS, chat_max=CHAT_MAX_CHARS,
                           chat_keep=CHAT_KEEP_DAYS, dm_keep=DM_KEEP_DAYS,
                           revoke_sec=CHAT_REVOKE_SEC, now_ts=time.time(),
                           is_guest=is_guest)


@app.route('/api/inbox/users')
@login_required
def api_inbox_users():
    """按昵称/学号搜索用户（发新私信用）。"""
    if _guest_denied():
        return jsonify(ok=False, users=[])
    q = (request.args.get('q') or '').strip()
    if len(q) < 1:
        return jsonify(ok=False, users=[])
    conn = get_db()
    like = '%' + q + '%'
    rows = conn.execute("""SELECT id, student_id, name, user_type FROM users
        WHERE student_id<>'admin' AND (name LIKE ? OR student_id LIKE ?)
        AND COALESCE(user_type,'normal')<>'guest'
        ORDER BY id LIMIT 20""", (like, like)).fetchall()
    conn.close()
    users = [{'id': r['id'], 'name': r['name'] or r['student_id'], 'sid': r['student_id']} for r in rows]
    return jsonify(ok=True, users=users)


@app.route('/api/inbox/unread')
@login_required
def api_inbox_unread():
    """未读总数（导航栏红点轮询）。NAV_DOT_V1：口径含群聊，与 _unread_total 一致。"""
    conn = get_db()
    uid = current_user.id
    n = _unread_total(conn, uid)
    conn.close()
    return jsonify(ok=True, count=n)


@app.route('/admin/sys_notify', methods=['GET', 'POST'])
@login_required
def admin_sys_notify():
    """管理员向指定用户发布系统通知。"""
    if not current_user.is_admin:
        flash('仅主管理员可发布系统通知'); return redirect(url_for('index'))
    conn = get_db()
    if request.method == 'POST':
        title = (request.form.get('title') or '').strip()
        content = (request.form.get('content') or '').strip()
        uids = request.form.getlist('uids')
        send_all = request.form.get('send_all') == '1'
        if not title or not content:
            conn.close(); flash('标题和内容不能为空'); return redirect(url_for('admin_sys_notify'))
        if send_all:
            rows = conn.execute("SELECT id FROM users WHERE student_id<>'admin'").fetchall()
            uids = [r['id'] for r in rows]
        if not uids:
            conn.close(); flash('请至少选择一位用户'); return redirect(url_for('admin_sys_notify'))
        n = _sys_notify_many(conn, uids, title, content, kind='custom', sender_id=current_user.id)
        conn.commit(); conn.close()
        flash('已向 %d 位用户发送系统通知' % n)
        return redirect(url_for('admin_sys_notify'))
    users = conn.execute("""SELECT id, student_id, name, user_type FROM users
        WHERE student_id<>'admin' ORDER BY id""").fetchall()
    conn.close()
    return render_template('admin_sys_notify.html', users=users)


# ==========================================================
#   CODE_V1：编程题（C++11）—— wandbox 后台异步判题
# ==========================================================
import json as _code_json


def _code_cleanup(conn):
    """惰性清理 7 天前的提交记录。"""
    try:
        conn.execute("DELETE FROM code_submissions WHERE created_ts>0 AND created_ts<?",
                     (time.time() - CODE_KEEP_DAYS * 86400,))
        conn.commit()
    except Exception:
        pass


def _code_pending_count(conn, uid):
    """用户当前判中（排队+判题中）的提交数。"""
    try:
        r = conn.execute("SELECT COUNT(*) c FROM code_submissions WHERE user_id=? AND status IN ('queued','judging')",
                         (uid,)).fetchone()
        return int(r['c'] if r else 0)
    except Exception:
        return 0


def _code_guard(sec, mem_mb):
    """注入守护头：alarm 实现真超时；RLIMIT_AS 限制内存；malloc/new 失败主动退出以便判 MLE。"""
    try:
        sec = max(1, min(60, int(sec or 3)))
    except Exception:
        sec = 3
    try:
        mem_mb = max(16, min(1024, int(mem_mb or 128)))
    except Exception:
        mem_mb = 128
    return ("#include <signal.h>\n#include <sys/resource.h>\n#include <unistd.h>\n#include <cstdlib>\n"
            "struct __CWGuard{__CWGuard(){"
            "struct rlimit r;r.rlim_cur=(rlim_t)%d*1024*1024;r.rlim_max=r.rlim_cur;"
            "setrlimit(RLIMIT_AS,&r);alarm(%d);}}__cwguard;\n" % (mem_mb, sec))


def _code_is_infra_error(text):
    """CODE_INFRA_RETRY_V1：判题服务基础设施故障（非学员代码问题）关键词识别。"""
    low = (text or '').lower()
    return any(k in low for k in CODE_INFRA_KEYS)


def _code_wandbox_run(code, inp, sec, mem_mb):
    """向 wandbox 提交一次编译运行。返回 dict(status, output, ce, infra)。"""
    import urllib.request, json as _code_json
    payload = {
        'compiler': CODE_COMPILER,
        'code': _code_guard(sec, mem_mb) + code,
        'stdin': inp[:CODE_MAX_IN],
        'compiler-option-raw': CODE_OPTS,
    }
    req = urllib.request.Request(CODE_WANDBOX_URL,
                                 data=_code_json.dumps(payload).encode('utf-8'),
                                 headers={'Content-Type': 'application/json',
                                          'User-Agent': 'class-web/1.0'},
                                 method='POST')
    try:
        with urllib.request.urlopen(req, timeout=CODE_JUDGE_TIMEOUT) as resp:
            d = _code_json.loads(resp.read().decode('utf-8', 'ignore'))
    except Exception as e:
        # 网络层/HTTP 错误（超时、连接重置、5xx、429 等）一律视为基础设施故障，可重试
        return {'status': '', 'output': '', 'ce': '判题服务不可用：%s' % str(e)[:120],
                'infra': True}
    st = str(d.get('status') or '')
    ce = (d.get('compiler_error') or d.get('compiler_message') or d.get('compiler_output') or '')
    out = (d.get('program_output') or d.get('program_message') or '')
    ce = str(ce)[:CODE_MAX_OUT]
    out = str(out)[:CODE_MAX_OUT]
    # OCI runtime error / crun 等会出现在 compiler_error 或 program_message 中
    infra = _code_is_infra_error(ce + '\n' + out)
    return {'status': st, 'output': out, 'ce': ce, 'infra': infra}


def _code_wandbox_run_retry(code, inp, sec, mem_mb):
    """CODE_INFRA_RETRY_V1：遇基础设施故障自动重试，返回最后一次结果。"""
    last = None
    for attempt in range(CODE_INFRA_RETRY):
        last = _code_wandbox_run(code, inp, sec, mem_mb)
        if not last.get('infra'):
            return last
        if attempt < CODE_INFRA_RETRY - 1:
            time.sleep(CODE_INFRA_RETRY_DELAY * (attempt + 1))
    return last


def _code_map_point(run, expect, sec):
    """把一次 wandbox 运行结果映射为测试点状态。返回 (verdict, output, elapsed)。"""
    st = run['status']
    ce = (run.get('ce') or '').strip()
    out = (run.get('output') or '')[:CODE_MAX_OUT]
    low = (ce + '\n' + out).lower()
    # CODE_INFRA_RETRY_V1：重试耗尽后仍为基础设施故障 → SE（系统错误），不当作学员 CE
    if run.get('infra'):
        return ('SE', ce or out, 0)
    # CE：wandbox status=1 且有编译错误
    if st == '1' and ce:
        return ('CE', ce, 0)
    if ce and st != '0':
        return ('CE', ce, 0)
    # MLE：关键词（bad_alloc / cannot allocate / memory）或段错误信号（wandbox 内存超限返回 139）
    if any(k in low for k in ('bad_alloc', 'cannot allocate memory', 'std::bad_array_new_length')):
        return ('MLE', out, 0)
    if st in ('139', '134', '9') and not (ce and st == '1'):
        # 139/134 区分 RE 与 MLE：内存类关键词优先，否则按 RE；wandbox 无峰值内存，近似处理
        return ('RE', out, 0)
    # TLE：alarm 触发返回 142（128+SIGALRM=14），或 137（SIGKILL）
    if st in ('142', '137'):
        return ('TLE', out, 0)
    # 非 0 且非已知信号 → RE
    if st not in ('0', ''):
        return ('RE', out, 0)
    # 输出比对：去除行尾空白与末尾换行差异
    def norm(s):
        return '\n'.join(line.rstrip() for line in str(s).replace('\r\n', '\n').replace('\r', '\n').rstrip('\n').split('\n'))
    if norm(out) == norm(expect or ''):
        return ('AC', out, 0)
    return ('WA', out, 0)


def _code_verdict_rank(v):
    """判题失败优先级：数值越大越靠前，用于汇总整题结果。"""
    return {'SE': 7, 'CE': 6, 'MLE': 5, 'TLE': 4, 'RE': 3, 'WA': 2, 'AC': 0, 'PENDING': -1}.get(v, 1)


def _code_judge_one(sid):
    """后台判题：对单个提交逐测试点运行 wandbox，写回结果。
    CODE_RETRY_POINT_V1：若 sub.retry_points 非空，只重跑列出的测试点，其余沿用旧结果。"""
    conn = get_db()
    try:
        sub = conn.execute("SELECT * FROM code_submissions WHERE id=?", (sid,)).fetchone()
        if not sub or sub['status'] != 'judging':
            return
        q = conn.execute("SELECT * FROM questions WHERE id=?", (sub['question_id'],)).fetchone()
        if not q:
            conn.execute("UPDATE code_submissions SET status='done',verdict='CE',compiler_msg='题目不存在' WHERE id=?", (sid,))
            conn.commit(); return
        try:
            tests = _code_json.loads(q['code_tests'] or '[]')
        except Exception:
            tests = []
        if not isinstance(tests, list):
            tests = []
        tests = tests[:CODE_MAX_TESTS]
        sec = q['code_timelimit'] if 'code_timelimit' in q.keys() else 3
        mem = q['code_memlimit'] if 'code_memlimit' in q.keys() else 128
        full = float(sub['full_score'] or 100)
        n = len(tests)

        # CODE_RETRY_POINT_V1：解析本次要重跑的测试点编号（1-based），其余沿用旧 details
        retry_set = set()
        old_map = {}
        try:
            retry_set = set(int(x) for x in (_code_json.loads(sub['retry_points'] or '[]')))
        except Exception:
            retry_set = set()
        if retry_set:
            try:
                for _d in (_code_json.loads(sub['details'] or '[]')):
                    if isinstance(_d, dict) and _d.get('point') is not None:
                        old_map[int(_d['point'])] = {
                            'point': int(_d['point']),
                            'verdict': _d.get('verdict') or 'SE',
                            'elapsed': _d.get('elapsed') or 0,
                        }
            except Exception:
                old_map = {}

        details = []
        first_ce = ''
        for i, t in enumerate(tests):
            pno = i + 1
            if pno in old_map and pno not in retry_set:
                # 沿用旧结果（防骗分：old_map 里也只有判定字段）
                details.append(old_map[pno])
                continue
            if not isinstance(t, dict):
                t = {}
            inp = str(t.get('input') or '')[:CODE_MAX_IN]
            expect = str(t.get('output') or '')
            tsec = t.get('timeout') or sec
            tmem = t.get('mem') or mem
            try:
                run = _code_wandbox_run_retry(sub['code'] or '', inp, tsec, tmem)
            except Exception as e:
                run = {'status': '', 'output': '', 'ce': '判题服务不可用：%s' % str(e)[:80],
                       'infra': True}
            verdict, output, elapsed = _code_map_point(run, expect, tsec)
            # CODE_ANTICHEAT_V1：不落库学员输出与标准输出，只保留判定结果与耗时，杜绝翻记录骗分
            details.append({'point': pno, 'verdict': verdict, 'elapsed': elapsed})
            if verdict in ('CE', 'SE') and not first_ce:
                first_ce = (run.get('ce') or '')[:CODE_MAX_OUT]
                if verdict == 'SE':
                    first_ce = ('判题服务暂时不可用（已自动重试 %d 次），非代码问题：%s'
                                % (CODE_INFRA_RETRY, first_ce))[:CODE_MAX_OUT]
        # 汇总
        if n == 0:
            final = 'CE'
            score = 0.0
            first_ce = '该题未配置测试点'
        else:
            passed = sum(1 for d in details if d['verdict'] == 'AC')
            score = round(full * passed / n, 2)
            if passed == n:
                final = 'AC'
            else:
                fails = [d['verdict'] for d in details if d['verdict'] != 'AC']
                final = max(fails, key=_code_verdict_rank)
        conn.execute("""UPDATE code_submissions
            SET status='done',verdict=?,score=?,details=?,compiler_msg=?,done_ts=?,retry_points=NULL
            WHERE id=?""",
                     (final, score, _code_json.dumps(details, ensure_ascii=False), first_ce, time.time(), sid))
        # CODE_RESULT_SYNC_V1：判题完成同步写一条 records，驱动题库列表 AC 标签 / 正确率 / 个人统计
        # CODE_INFRA_RETRY_V1：final=SE（判题系统故障）不写 records，不计入学生正确率/AC 状态
        # CODE_RETRY_POINT_V1：部分点重试时先清掉本提交旧 records，避免同一提交重复计入统计
        if retry_set:
            try:
                conn.execute("DELETE FROM records WHERE user_id=? AND question_id=? AND user_answer=?",
                             (sub['user_id'], sub['question_id'], '[编程题提交 #%d]' % sid))
            except Exception:
                pass
        if final != 'SE':
            try:
                conn.execute("""INSERT INTO records
                    (user_id,question_id,user_answer,correct,time,score,full_score)
                    VALUES (?,?,?,?,?,?,?)""",
                    (sub['user_id'], sub['question_id'], '[编程题提交 #%d]' % sid,
                     1 if final == 'AC' else 0, now_str(), score, full))
            except Exception:
                pass
        conn.commit()
    except Exception as e:
        try:
            conn.execute("UPDATE code_submissions SET status='done',verdict='RE',compiler_msg=?,done_ts=?,retry_points=NULL WHERE id=?",
                         ('判题异常：%s' % str(e)[:120], time.time(), sid))
            conn.commit()
        except Exception:
            pass
    finally:
        conn.close()


_CODE_QUEUE = _queue.Queue()
_CODE_WORKER_STARTED = False
_CODE_WATCHDOG_STARTED = False


def _code_worker():
    """后台判题线程：串行消费队列，避免并发压垮 wandbox。"""
    while True:
        sid = _CODE_QUEUE.get()
        try:
            # CODE_FIX_V1：worker 取出时先把 queued 转成 judging，否则 _code_judge_one 会直接跳过
            conn = get_db()
            conn.execute("UPDATE code_submissions SET status='judging' WHERE id=? AND status='queued'", (sid,))
            conn.commit(); conn.close()
            _code_judge_one(sid)
        except Exception:
            # 异常时兜底：把该提交标记完成，避免永久卡在 judging
            try:
                conn = get_db()
                conn.execute("""UPDATE code_submissions SET status='done',verdict='RE',
                    compiler_msg='判题线程异常',done_ts=? WHERE id=? AND status='judging'""",
                    (time.time(), sid))
                conn.commit(); conn.close()
            except Exception:
                pass
        finally:
            _CODE_QUEUE.task_done()


def _code_watchdog():
    """看门狗：每30秒扫描判中超过5分钟的提交，标记超时释放并发名额。"""
    while True:
        time.sleep(30)
        try:
            conn = get_db()
            cutoff = time.time() - CODE_JUDGE_STUCK_SEC
            conn.execute("""UPDATE code_submissions
                SET status='done',verdict='TLE',compiler_msg='判题超时（后台服务未返回结果，已自动释放）',done_ts=?
                WHERE status='judging' AND created_ts>0 AND created_ts<?""",
                (time.time(), cutoff))
            conn.commit(); conn.close()
        except Exception:
            pass


def _code_recover_stuck():
    """启动恢复：把上次进程遗留的 queued/judging 记录重新入队。"""
    try:
        conn = get_db()
        rows = conn.execute("SELECT id FROM code_submissions WHERE status IN ('queued','judging')").fetchall()
        conn.execute("UPDATE code_submissions SET status='queued' WHERE status='judging'")
        conn.commit(); conn.close()
        for r in rows:
            _CODE_QUEUE.put(r['id'])
    except Exception:
        pass


def _code_start_worker():
    global _CODE_WORKER_STARTED, _CODE_WATCHDOG_STARTED
    if _CODE_WORKER_STARTED:
        return
    _CODE_WORKER_STARTED = True
    _code_recover_stuck()
    t = threading.Thread(target=_code_worker, daemon=True)
    t.start()
    if not _CODE_WATCHDOG_STARTED:
        _CODE_WATCHDOG_STARTED = True
        w = threading.Thread(target=_code_watchdog, daemon=True)
        w.start()


_code_start_worker()


@app.route('/my_submissions')
@login_required
def my_submissions():
    """我的提交：展示历史提交代码、各测试点结果与总分。"""
    if _guest_denied():
        flash('临时成员不能使用编程题'); return redirect(url_for('index'))
    conn = get_db()
    _code_cleanup(conn)
    rows = conn.execute("""SELECT s.*, q.title qtitle, q.subject
        FROM code_submissions s LEFT JOIN questions q ON s.question_id=q.id
        WHERE s.user_id=? ORDER BY s.id DESC LIMIT 100""", (current_user.id,)).fetchall()
    # 附加每题详情解析
    out = []
    for r in rows:
        d = dict(r)
        try:
            _raw_points = _code_json.loads(r['details'] or '[]')
        except Exception:
            _raw_points = []
        # CODE_ANTICHEAT_V1：历史记录里残留的 output/expect 一律不下发前端
        d['points'] = [{'point': p.get('point'), 'verdict': p.get('verdict'),
                        'elapsed': p.get('elapsed')}
                       for p in _raw_points if isinstance(p, dict)]
        # CODE_RETRY_POINT_V1：仅 done 状态下收集 SE 测试点编号，供模板显示手动重试按钮
        d['se_points'] = ([p['point'] for p in d['points'] if p.get('verdict') == 'SE']
                          if r['status'] == 'done' else [])
        out.append(d)
    conn.close()
    return render_template('my_submissions.html', subs=out, keep_days=CODE_KEEP_DAYS,
                           max_concurrent=CODE_MAX_CONCURRENT)


@app.route('/question/<int:qid>/submit_code', methods=['POST'])
@login_required
def submit_code(qid):
    """提交编程题代码：并发限制 + 入队后台判题。"""
    if _guest_denied():
        flash('临时成员不能使用编程题'); return redirect(url_for('index'))
    code = (request.form.get('code') or '').strip()
    if not code:
        flash('代码不能为空'); return redirect(url_for('question_detail', qid=qid))
    if len(code) > CODE_MAX_CODE:
        flash('代码过长'); return redirect(url_for('question_detail', qid=qid))
    conn = get_db()
    _code_cleanup(conn)
    q = conn.execute("SELECT * FROM questions WHERE id=? AND verified=1 AND qtype='code'", (qid,)).fetchone()
    if not q:
        conn.close(); flash('编程题不存在'); return redirect(url_for('questions'))
    if _code_pending_count(conn, current_user.id) >= CODE_MAX_CONCURRENT:
        conn.close()
        flash('最多同时判题 %d 道，请等待当前提交判完再提交' % CODE_MAX_CONCURRENT)
        return redirect(url_for('question_detail', qid=qid))
    full = float(q['code_fullscore'] if 'code_fullscore' in q.keys() and q['code_fullscore'] else 100)
    cur = conn.execute("""INSERT INTO code_submissions
        (user_id,question_id,code,status,verdict,full_score,created_at,created_ts)
        VALUES(?,?,?,'queued','PENDING',?,?,?)""",
        (current_user.id, qid, code, full, now_str_sec(), time.time()))
    sid = cur.lastrowid
    conn.commit(); conn.close()
    _CODE_QUEUE.put(sid)
    flash('已提交，正在后台判题，可在「更多功能 → 我的提交」查看结果')
    return redirect(url_for('question_detail', qid=qid))


@app.route('/api/submission/<int:sid>')
@login_required
def api_submission(sid):
    """前端轮询单个提交状态。"""
    conn = get_db()
    s = conn.execute("SELECT id,status,verdict,score,full_score,done_ts FROM code_submissions WHERE id=? AND user_id=?",
                     (sid, current_user.id)).fetchone()
    conn.close()
    if not s:
        return jsonify(ok=False)
    return jsonify(ok=True, status=s['status'], verdict=s['verdict'],
                   score=s['score'], full_score=s['full_score'], done_ts=s['done_ts'])


@app.route('/submission/<int:sid>/retry', methods=['POST'])
@login_required
def submission_retry(sid):
    """CODE_FIX_V1：手动重试判题（针对卡死/失败/超时的自己的提交）。"""
    if _guest_denied():
        flash('临时成员不能使用编程题'); return redirect(url_for('index'))
    conn = get_db()
    _code_cleanup(conn)
    s = conn.execute("SELECT * FROM code_submissions WHERE id=? AND user_id=?", (sid, current_user.id)).fetchone()
    if not s:
        conn.close(); flash('提交记录不存在'); return redirect(url_for('my_submissions'))
    if s['status'] in ('queued', 'judging'):
        conn.close(); flash('该提交正在判题中，请稍候'); return redirect(url_for('my_submissions'))
    if _code_pending_count(conn, current_user.id) >= CODE_MAX_CONCURRENT:
        conn.close(); flash('最多同时判题 %d 道，请等待其它提交判完' % CODE_MAX_CONCURRENT)
        return redirect(url_for('my_submissions'))
    conn.execute("""UPDATE code_submissions
        SET status='queued',verdict='PENDING',score=0,details=NULL,compiler_msg=NULL,
            created_ts=?,done_ts=0 WHERE id=?""", (time.time(), sid))
    conn.commit(); conn.close()
    _CODE_QUEUE.put(sid)
    flash('已重新提交判题，可在「我的提交」查看进度')
    return redirect(url_for('my_submissions'))


@app.route('/submission/<int:sid>/retry_points', methods=['POST'])
@login_required
def submission_retry_points(sid):
    """CODE_RETRY_POINT_V1：手动重试指定测试点（仅允许重试本人提交中当前为 SE 的点）。"""
    if _guest_denied():
        flash('临时成员不能使用编程题'); return redirect(url_for('index'))
    raw = request.form.get('points') or ''
    try:
        wanted = set(int(x) for x in raw.split(',') if x.strip().isdigit())
    except Exception:
        wanted = set()
    if not wanted:
        flash('未指定要重试的测试点'); return redirect(url_for('my_submissions'))
    conn = get_db()
    _code_cleanup(conn)
    s = conn.execute("SELECT * FROM code_submissions WHERE id=? AND user_id=?",
                     (sid, current_user.id)).fetchone()
    if not s:
        conn.close(); flash('提交记录不存在'); return redirect(url_for('my_submissions'))
    if s['status'] in ('queued', 'judging'):
        conn.close(); flash('该提交正在判题中，请稍候'); return redirect(url_for('my_submissions'))
    if _code_pending_count(conn, current_user.id) >= CODE_MAX_CONCURRENT:
        conn.close(); flash('最多同时判题 %d 道，请等待其它提交判完' % CODE_MAX_CONCURRENT)
        return redirect(url_for('my_submissions'))
    try:
        pts = _code_json.loads(s['details'] or '[]')
    except Exception:
        pts = []
    se_points = set(int(p.get('point')) for p in pts
                    if isinstance(p, dict) and p.get('verdict') == 'SE' and p.get('point') is not None)
    valid = sorted(wanted & se_points)
    if not valid:
        conn.close(); flash('所选测试点不是可重试的 SE 状态'); return redirect(url_for('my_submissions'))
    # 只重跑选中的 SE 点；状态回到 queued 走既有 worker / 看门狗 / 并发控制
    conn.execute("""UPDATE code_submissions
        SET status='queued',verdict='PENDING',retry_points=?,done_ts=0 WHERE id=?""",
                 (_code_json.dumps(valid), sid))
    conn.commit(); conn.close()
    _CODE_QUEUE.put(sid)
    flash('已重新判题测试点 %s，可在「我的提交」查看进度'
          % ('、'.join(str(p) for p in valid)))
    return redirect(url_for('my_submissions'))


@app.route('/comment/<int:cid>/delete')
@login_required
def comment_delete(cid):
    conn = get_db()
    c = conn.execute("SELECT * FROM comments WHERE id=?", (cid,)).fetchone()
    if not c:
        conn.close(); flash('评论不存在'); return redirect(url_for('forum'))
    pid = c['post_id']
    if c['author_id'] != current_user.id and not current_user.is_admin:
        conn.close(); flash('无权删除他人评论'); return redirect(url_for('post_detail', pid=pid))
    conn.execute("DELETE FROM comments WHERE id=?", (cid,))
    conn.commit(); conn.close()
    flash('评论已删除')
    return redirect(url_for('post_detail', pid=pid))


# ---------- 管理员：置顶 / 取消置顶 ----------
@app.route('/admin/post/<int:pid>/<action>')
@login_required
def post_admin_action(pid, action):
    if not current_user.is_admin:
        flash('仅管理员可操作'); return redirect(url_for('forum'))
    conn = get_db()
    p = conn.execute("SELECT * FROM posts WHERE id=?", (pid,)).fetchone()
    if not p:
        conn.close(); flash('文章不存在'); return redirect(url_for('forum'))
    if action == 'pin':
        conn.execute("UPDATE posts SET pinned=1 WHERE id=?", (pid,)); flash('已置顶：%s' % p['title'])
    elif action == 'unpin':
        conn.execute("UPDATE posts SET pinned=0 WHERE id=?", (pid,)); flash('已取消置顶')
    elif action == 'delete':
        conn.execute("DELETE FROM comments WHERE post_id=?", (pid,))
        conn.execute("""UPDATE reports SET status=1, handled_by=?, handled_at=?
            WHERE target_type='post' AND target_id=?""", (current_user.id, now_str(), pid))
        conn.execute("DELETE FROM posts WHERE id=?", (pid,)); flash('文章已删除')
    conn.commit(); conn.close()
    return redirect(url_for('forum'))


# ---------- 个人主页置顶自己的文章 ----------
@app.route('/pin_post/<int:pid>')
@login_required
def pin_post(pid):
    conn = get_db()
    p = conn.execute("SELECT * FROM posts WHERE id=?", (pid,)).fetchone()
    if not p:
        conn.close(); flash('文章不存在'); return redirect(url_for('forum'))
    if p['author_id'] != current_user.id:
        conn.close(); flash('只能置顶自己的文章'); return redirect(url_for('user_page', uid=current_user.id))
    cur = conn.execute("SELECT pinned_post_id FROM users WHERE id=?", (current_user.id,)).fetchone()
    new_val = None if (cur and cur['pinned_post_id'] == pid) else pid
    conn.execute("UPDATE users SET pinned_post_id=? WHERE id=?", (new_val, current_user.id))
    conn.commit(); conn.close()
    flash('已取消主页置顶' if new_val is None else '已在个人主页置顶该文章')
    return redirect(url_for('user_page', uid=current_user.id))


# ---------- 管理员：文章举报处理 ----------
@app.route('/admin/post_reports')
@login_required
def admin_post_reports():
    if not current_user.is_admin: return redirect(url_for('index'))
    conn = get_db()
    rows = conn.execute("""
        SELECT r.*, p.title AS post_title, p.id AS pid,
        COALESCE(NULLIF(u.name,''),u.student_id) reporter_name
        FROM reports r LEFT JOIN posts p ON r.target_id=p.id
        LEFT JOIN users u ON r.reporter_id=u.id
        WHERE r.target_type='post'
        ORDER BY r.status ASC, r.id DESC""").fetchall()
    pending = conn.execute("SELECT COUNT(*) c FROM reports WHERE target_type='post' AND status=0").fetchone()['c']
    conn.close()
    return render_template('admin_post_reports.html', reports=rows, pending=pending)


@app.route('/admin/post_report/<int:rid>/<action>')
@login_required
def handle_post_report(rid, action):
    if not current_user.is_admin: return redirect(url_for('index'))
    conn = get_db()
    r = conn.execute("SELECT * FROM reports WHERE id=?", (rid,)).fetchone()
    if not r:
        conn.close(); flash('记录不存在'); return redirect(url_for('admin_post_reports'))

    if action == 'dismiss':
        conn.execute("UPDATE reports SET status=1, handled_by=?, handled_at=? WHERE id=?",
                     (current_user.id, now_str(), rid))
        conn.commit(); conn.close()
        flash('已驳回举报'); return redirect(url_for('admin_post_reports'))

    if action == 'delete':
        pid = r['target_id']
        p = conn.execute("SELECT * FROM posts WHERE id=?", (pid,)).fetchone()
        if p:
            conn.execute("DELETE FROM comments WHERE post_id=?", (pid,))
            conn.execute("""UPDATE reports SET status=1, handled_by=?, handled_at=?
                WHERE target_type='post' AND target_id=?""", (current_user.id, now_str(), pid))
            conn.execute("DELETE FROM posts WHERE id=?", (pid,))
            conn.commit(); flash('文章已删除')
        else:
            conn.execute("UPDATE reports SET status=1 WHERE id=?", (rid,))
            conn.commit(); flash('文章已不存在')
        conn.close()
        return redirect(url_for('admin_post_reports'))
    conn.close()
    return redirect(url_for('admin_post_reports'))


# ---------- 系统设置（管理员） ----------
@app.route('/settings', methods=['GET', 'POST'])
@login_required
def settings():
    if not current_user.is_admin:
        flash('仅管理员可修改系统设置'); return redirect(url_for('index'))
    if request.method == 'POST':
        try:
            v = int(request.form.get('max_upload_mb', '100'))
            cv = int(request.form.get('chunk_mb', '8'))
            dv = int(request.form.get('direct_mb', '32'))
            tm = int(request.form.get('timeout_per_mb', '15'))
            tb = int(request.form.get('timeout_base', '30'))
            pv = int(request.form.get('upload_parallel', '1'))
            sl = float(request.form.get('speed_limit_mb', '0'))
            hs = int(request.form.get('html_store_max_mb', str(HTML_STORE_DEFAULT_MB)))
            pm = int(request.form.get('preview_max_mb', str(PREVIEW_MAX_MB_DEFAULT)))
            vm = int(request.form.get('pptx_video_max_mb', str(PPTX_VID_MAX_MB_DEFAULT)))
            im = int(request.form.get('pptx_img_max_mb', str(PPTX_IMG_MAX_MB_DEFAULT)))
        except:
            flash('请输入有效数字'); return redirect(url_for('settings'))
        if v < 1:
            v = 1
        if v > 1024:
            v = 1024
        cv = max(1, min(64, cv))
        dv = max(0, min(1024, dv))
        tm = max(3, min(120, tm))
        tb = max(10, min(300, tb))
        pv = max(1, min(6, pv))
        sl = max(0.0, min(100.0, sl))
        hs = max(1, min(HTML_STORE_MAX_MB, hs))
        pm = max(1, min(PREVIEW_MAX_MB_CAP, pm))
        vm = max(1, min(PPTX_VID_MAX_MB_CAP, vm))
        im = max(1, min(PPTX_IMG_MAX_MB_CAP, im))
        set_setting('html_store_max_mb', hs)
        set_setting('preview_max_mb', pm)
        set_setting('pptx_video_max_mb', vm)
        set_setting('pptx_img_max_mb', im)
        set_setting('max_upload_mb', v)
        set_setting('chunk_mb', cv)
        set_setting('direct_mb', dv)
        set_setting('timeout_per_mb', tm)
        set_setting('timeout_base', tb)
        set_setting('upload_parallel', pv)
        set_setting('speed_limit_mb', sl)
        # CPP_OPEN_V1：管理员可把「在线完整编译（STL）」开放给全部登录用户
        set_setting('cpp_online_open', '1' if request.form.get('cpp_online_open') else '0')
        flash('已保存：上限 %d MB，分片 %d MB，直接上传阈值 %d MB，超时 %d+%d 秒/MB，并发 %d 路，限速 %s，HTML存档上限 %d MB，在线预览上限 %d MB，PPT视频上限 %d MB，PPT单图上限 %d MB'
              % (v, cv, dv, tb, tm, pv, ('%.1f MB/s' % sl) if sl > 0 else '不限', hs, pm, vm, im))
        return redirect(url_for('settings'))
    return render_template('settings.html', max_mb=max_upload_mb(),
                           tmo_per_mb=timeout_per_mb(), tmo_base=timeout_base(),
                           chunk_mb=chunk_mb(), direct_mb=direct_mb(),
                           parallel=upload_parallel(), speed_limit=speed_limit_mb(),
                           html_store_max=html_store_max_mb(),
                           html_store_cap=HTML_STORE_MAX_MB,
                           preview_max=preview_max_mb(),
                           preview_cap=PREVIEW_MAX_MB_CAP,
                           pptx_vid_max=pptx_video_max_mb(),
                           pptx_vid_cap=PPTX_VID_MAX_MB_CAP,
                           pptx_img_max=pptx_img_max_mb(),
                           pptx_img_cap=PPTX_IMG_MAX_MB_CAP,
                           cpp_online_open=(get_setting('cpp_online_open', '0') == '1'))


@app.route('/qimg/<fn>')
@login_required
def qimg(fn):
    """题干图片（若被私有团队题目引用，则限成员可见）"""
    _safefn = safe_filename(fn)
    try:
        _c = get_db()
        _ok = _can_access_qimg(_c, _safefn, current_user.id,
                               bool(getattr(current_user, 'is_admin', False)))
        _c.close()
    except Exception:
        _ok = False          # 校验失败一律拒绝，不能 fail-open
    if not _ok:
        return abort(403)
    d = os.path.join(app.config['UPLOAD_FOLDER'], 'qimg')
    try:
        return send_from_directory(d, safe_filename(fn))
    except TypeError:
        return send_from_directory(d, safe_filename(fn), as_attachment=False)


def _row_team_id(row):
    """安全取一行的 team_id（老库可能没这列）"""
    try:
        keys = row.keys()
    except Exception:
        return 0
    if 'team_id' not in keys:
        return 0
    try:
        return int(row['team_id'] or 0)
    except Exception:
        return 0


def _can_access_material(conn, m, uid, is_admin=False):
    """资料下载权限：公共资料人人可下，团队内部资料限成员/主管理员"""
    if not m:
        return False
    tid = _row_team_id(m)
    if not tid:
        return True
    if is_admin:
        return True
    return is_team_member(conn, tid, uid)


def q_scope_sql(alias='q', uid=None, is_admin=None):
    """题目可见范围 SQL（统一入口）——任何"取出题目给用户看/判"的查询都必须拼上。

    返回 (sql_fragment, params)，拼在 WHERE 之后即可。
    规则：公共题（team_id 为空/0）人人可见；团队内部题仅该团队成员与主管理员可见。
    无账号成员在创建时已写入 team_members，因此走同一套判定，天然只认本团队。
    """
    if is_admin is None:
        is_admin = bool(getattr(current_user, 'is_admin', False))
    if is_admin:
        return '', []
    if uid is None:
        uid = getattr(current_user, 'id', None)
    a = alias
    if uid is None:
        return (" AND (%s.team_id IS NULL OR %s.team_id=0)" % (a, a)), []
    return ((" AND (%s.team_id IS NULL OR %s.team_id=0 "
             "OR %s.team_id IN (SELECT tm.team_id FROM team_members tm WHERE tm.user_id=?))"
             % (a, a, a)), [uid])


def can_open_set(conn, ps, uid, is_admin=False):
    """题单容器可见性：公共题单人人可开，团队题单限成员/主管理员"""
    if not ps:
        return False
    tid = _row_team_id(ps)
    if not tid:
        return True
    return can_see_team(conn, tid, uid, is_admin)


def container_ref_teams(conn, table, oid):
    """容器（题单/试卷）内引用题目所属的团队集合——只返回非空归属，公共题不计。

    用于改归属时拦截：把装着团队内部题的容器移到别处，会绕过题目自身的可见性。
    """
    try:
        if table == 'problem_sets':
            rows = conn.execute("""SELECT DISTINCT q.team_id AS t FROM problem_set_items i
                JOIN questions q ON q.id=i.question_id
                WHERE i.set_id=? AND q.team_id IS NOT NULL AND q.team_id<>0""", (oid,)).fetchall()
        elif table == 'papers':
            rows = conn.execute("""SELECT DISTINCT COALESCE(pp.src_team_id, q.team_id) AS t
                FROM paper_problems pp LEFT JOIN questions q ON q.id=pp.ref_qid
                WHERE pp.paper_id=? AND COALESCE(pp.src_team_id, q.team_id) IS NOT NULL
                  AND COALESCE(pp.src_team_id, q.team_id)<>0""", (oid,)).fetchall()
        else:
            return []
    except Exception:
        return []
    out = []
    for r in rows:
        t = r['t']
        if t and t not in out:
            out.append(t)
    return out


def has_forbidden_snapshot(conn, table, keycol, keyval, uid, is_admin=False):
    """快照式容器（试卷/比赛）里是否混入了当前用户无权查看的团队内部题。

    试卷和比赛的题目是"快照"（内容复制进 *_problems 表），只过滤 questions 表没用。
    来源归属优先取 src_team_id（题被删也不丢），老数据用 ref_qid 反查 questions 兜底。
    """
    if is_admin:
        return False
    try:
        rows = conn.execute(
            "SELECT DISTINCT COALESCE(pp.src_team_id, q.team_id) AS t FROM %s pp "
            "LEFT JOIN questions q ON q.id=pp.ref_qid "
            "WHERE pp.%s=? AND COALESCE(pp.src_team_id, q.team_id) IS NOT NULL "
            "AND COALESCE(pp.src_team_id, q.team_id)<>0" % (table, keycol), (keyval,)).fetchall()
    except Exception:
        return False
    for r in rows:
        if not is_team_member(conn, r['t'], uid):
            return True
    return False


def _can_access_qimg(conn, fn, uid, is_admin=False):
    """题目配图权限：覆盖题干图与解析图；查不到归属才放行公共图片。"""
    if not fn:
        return False
    like = '%' + fn + '%'
    queries = (
        ("SELECT team_id FROM questions WHERE image LIKE ? OR question LIKE ? "
         "OR explanation_images LIKE ?", (like, like, like)),
        ("SELECT src_team_id AS team_id FROM paper_problems "
         "WHERE image LIKE ? OR images LIKE ? OR explanation_images LIKE ?", (like, like, like)),
        ("SELECT p.team_id AS team_id FROM paper_problems pp "
         "JOIN papers p ON p.id=pp.paper_id "
         "WHERE pp.image LIKE ? OR pp.images LIKE ? OR pp.explanation_images LIKE ?",
         (like, like, like)),
        ("SELECT src_team_id AS team_id FROM contest_problems "
         "WHERE image LIKE ? OR images LIKE ? OR explanation_images LIKE ?", (like, like, like)),
        ("SELECT NULL AS team_id FROM res_questions "
         "WHERE images LIKE ? OR explanation_images LIKE ?", (like, like)),
        ("SELECT ca.team_id AS team_id FROM column_article_imgs ci "
         "JOIN column_articles ca ON ca.id=ci.article_id WHERE ci.filename LIKE ?", (like,)),
    )
    tids = set()
    for sql, params in queries:
        try:
            for r in conn.execute(sql, params).fetchall():
                try:
                    t = int(r['team_id'] or 0)
                except Exception:
                    t = 0
                if t:
                    tids.add(t)
        except Exception:
            continue
    if not tids:
        return True          # 公共图片 / 历史未登记图片，保持兼容
    if is_admin:
        return True
    for t in tids:
        if is_team_member(conn, t, uid):
            return True
    return False


@app.route('/download/<path:mid>')
@login_required
def download(mid):
    # 兼容两种链接：
    #   /download/3        -> 按资料 ID（新）
    #   /download/xxx.pdf  -> 按文件名（旧链接，避免老页面 404）
    conn = get_db()
    m = None
    key = str(mid).strip()
    if key.isdigit():
        m = conn.execute("SELECT * FROM materials WHERE id=?", (int(key),)).fetchone()
    if not m:
        m = conn.execute("SELECT * FROM materials WHERE filename=?", (key,)).fetchone()
    if not m:
        # 老数据可能是被 secure_filename 剥掉中文的名字，尝试模糊匹配
        m = conn.execute("SELECT * FROM materials WHERE filename LIKE ?", ('%' + key,)).fetchone()

    if not m:
        conn.close()
        flash('资料不存在或已被删除')
        return redirect(url_for('index'))

    # 归属校验：团队内部资料只允许成员/主管理员下载。
    # 之前这里完全没有校验，只要登录就能按 id 或文件名下载任意私有文件。
    # 注意：校验要用到 conn（查 team_members），必须等查完再 close。
    # 上一版提前 close，is_team_member 里的 except 把
    # "Cannot operate on a closed database" 吞成 False，导致团队成员本人也被判无权限。
    if not _can_access_material(conn, m, current_user.id,
                                bool(getattr(current_user, 'is_admin', False))):
        conn.close()
        flash('你没有权限下载这份资料（它属于某个团队的内部资料）')
        return redirect(url_for('index'))
    conn.close()

    disk_name = m['filename']
    show_name = m['orig_name'] or disk_name
    try:
        return send_from_directory(app.config['UPLOAD_FOLDER'], disk_name,
                                   as_attachment=True, download_name=show_name)
    except TypeError:
        return send_from_directory(app.config['UPLOAD_FOLDER'], disk_name,
                                   as_attachment=True, attachment_filename=show_name)


@app.route('/uploads/<fn>')
@login_required
def uploads(fn):
    # 若是登记在册的资料文件，则同样校验团队归属；
    # 查不到来源的（如比赛作答图片）维持原行为，避免影响既有功能
    _fn = secure_filename(fn)
    _deny = False
    try:
        _c = get_db()
        _m = _c.execute("SELECT * FROM materials WHERE filename=?", (_fn,)).fetchone()
        if _m:
            _deny = not _can_access_material(_c, _m, current_user.id,
                                             bool(getattr(current_user, 'is_admin', False)))
        else:
            # 团队专栏里的配图：同样要校验团队归属，否则非成员拿到链接就能下载
            _a = _c.execute("""SELECT ca.team_id FROM column_article_imgs ci
                JOIN column_articles ca ON ci.article_id=ca.id
                WHERE ci.filename=?""", (_fn,)).fetchone()
            if _a:
                # 公共区专栏（team_id=0）的配图所有人可见；团队专栏配图仅成员可见
                _atid = int(_a['team_id'] or 0)
                if _atid:
                    _deny = not can_see_team(_c, _atid, current_user.id,
                                             bool(getattr(current_user, 'is_admin', False)))
                else:
                    _deny = False
            else:
                # 比赛作答图片（手写答案照片等）：仅本人、出题者、判题者、主管理员可见。
                # 此前这一类没有校验，任何登录用户拿到文件名就能下载他人作答图。
                _ans = _c.execute("""SELECT a.user_id, c.owner_id AS owner_id, a.contest_id
                    FROM contest_answers a JOIN contests c ON c.id=a.contest_id
                    WHERE a.answer_image=?""", (_fn,)).fetchall()
                if _ans:
                    _allow = False
                    _uid = current_user.id
                    _isadm = bool(getattr(current_user, 'is_admin', False))
                    for _r in _ans:
                        if (_r['user_id'] == _uid or _r['owner_id'] == _uid
                                or _isadm or is_contest_judge(_r['contest_id'], _uid)):
                            _allow = True
                            break
                    _deny = not _allow
        _c.close()
    except Exception:
        # 已经确认这个文件属于某团队，但校验过程出错 —— 一律拒绝，不能放行
        _deny = True
    # 注意：abort() 必须在 try 之外调用。HTTPException 是 Exception 的子类，
    # 写在 try 里会被 except 吞掉，导致拦截失效、文件照样被下载。
    if _deny:
        return abort(403)
    # v88 改在线预览时漏掉了这一句，函数末尾返回 None，Flask 直接 500，
    # 导致专栏配图 / 作答图等所有 /uploads/ 图片加载失败。按 v87 原样补回。
    _resp = send_from_directory(app.config['UPLOAD_FOLDER'], _fn)
    # 兜底：中文名上传时 secure_filename 可能把 ".jpg" 压成 "jpg"，
    # Flask 猜不出 MIME，浏览器会把图片当下载或显示破图。按文件头补正确类型。
    try:
        with open(os.path.join(app.config['UPLOAD_FOLDER'], _fn), 'rb') as _fh:
            _head = _fh.read(16)
        _mt = None
        if _head.startswith(b'\xff\xd8\xff'):
            _mt = 'image/jpeg'
        elif _head.startswith(b'\x89PNG\r\n\x1a\n'):
            _mt = 'image/png'
        elif _head.startswith((b'GIF87a', b'GIF89a')):
            _mt = 'image/gif'
        elif _head[:4] == b'RIFF' and _head[8:12] == b'WEBP':
            _mt = 'image/webp'
        elif _head[:2] == b'BM':
            _mt = 'image/bmp'
        if _mt:
            _resp.headers['Content-Type'] = _mt
    except Exception:
        pass
    return _neutralize_user_content(_resp, _fn)

# ==================== 文件在线预览（按需加载） ====================
# 原则：数据只在用户真正看到的地方才加载
#   图片   → 浏览器原生渐进渲染 + loading="lazy"
#   PDF    → 交给浏览器内置阅读器，天然按页流式解析
#   音视频 → HTTP Range(206)，拖到哪一秒才取那一小段
#   文本   → 后端按字节分片，前端滚到底再取下一段
# 三个入口全部复用 _can_access_material，团队私有文件不会被预览绕过

PREVIEW_IMAGE = {'png', 'jpg', 'jpeg', 'gif', 'bmp', 'webp', 'avif', 'ico', 'svg'}
PREVIEW_PDF = {'pdf'}
PREVIEW_VIDEO = {'mp4', 'webm', 'ogv', 'mov', 'm4v', 'mkv', 'avi'}
PREVIEW_AUDIO = {'mp3', 'wav', 'ogg', 'oga', 'm4a', 'flac', 'aac', 'opus'}
PREVIEW_TEXT = {
    'txt', 'md', 'markdown', 'log', 'csv', 'json', 'xml', 'yaml', 'yml', 'ini', 'cfg', 'conf',
    'py', 'js', 'ts', 'jsx', 'tsx', 'java', 'c', 'h', 'cpp', 'cc', 'cxx', 'hpp', 'hh', 'cs', 'php', 'rb',
    'go', 'rs', 'swift', 'kt', 'sql', 'sh', 'bash', 'bat', 'ps1', 'html', 'htm', 'css',
    'vue', 'r', 'm', 'lua', 'pl', 'properties', 'gradle', 'toml', 'diff', 'patch',
}
PREVIEW_OFFICE = {'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx'}




def preview_kind(name):
    """按扩展名判断预览方式，返回 None 表示不支持在线预览"""
    if not name:
        return None
    ext = name.rsplit('.', 1)[-1].lower() if '.' in name else ''
    if ext in PREVIEW_IMAGE:
        return 'image'
    if ext in PREVIEW_PDF:
        return 'pdf'
    if ext in PREVIEW_VIDEO:
        return 'video'
    if ext in PREVIEW_AUDIO:
        return 'audio'
    if ext in PREVIEW_TEXT:
        return 'text'
    # docx / xlsx / pptx 现在支持在线预览（服务端解析成 HTML），
    # doc / xls / ppt（97-2003 二进制格式）仍是「只能下载」
    # 注意：'office' 是一个保留值，表示"老格式，不支持预览"，
    # 列表页靠 `kind != 'office'` 来决定要不要画「👁 预览」按钮，
    # 所以任何能预览的格式都不能再返回 'office'，否则按钮会消失。
    if ext in {'docx'}:
        return 'docx'
    if ext in {'xlsx'}:
        return 'xlsx'
    if ext in {'pptx'}:
        return 'pptx'
    if ext in {'doc', 'xls', 'ppt'}:
        return 'office'
    return None


app.jinja_env.globals['preview_kind'] = preview_kind


def _norm_tags(raw):
    """把用户填写的标签整理成统一格式，存储为 ',标签1,标签2,'
    留空或不合法时自动归到「通用」"""
    if not raw:
        return ',通用,'
    parts = [x.strip() for x in str(raw).replace('，', ',').replace('、', ',')
             .replace(' ', ',').split(',')]
    out, seen = [], set()
    for x in parts:
        if not x or len(x) > 20 or x in seen:
            continue
        seen.add(x)
        out.append(x)
        if len(out) >= 8:
            break
    return ',' + ','.join(out) + ',' if out else ',通用,'


def _tag_list(tags_raw):
    """从存储格式还原出标签列表"""
    if not tags_raw:
        return ['通用']
    return [x for x in str(tags_raw).split(',') if x] or ['通用']


# MAT_CARD_V1：模板内解析资料标签
app.jinja_env.globals['tag_list'] = _tag_list


def _norm_folder_id(conn, team_id, raw, default=0):
    """校验文件夹属于本团队，非法则回落到根目录"""
    if not team_id:
        return 0
    try:
        fid = int(raw or 0)
    except Exception:
        return default
    if fid <= 0:
        return 0
    try:
        row = conn.execute("SELECT id FROM team_folders WHERE id=? AND team_id=?",
                           (fid, team_id)).fetchone()
    except Exception:
        return 0
    return fid if row else 0


def _folder_path(conn, team_id, fid):
    """文件夹面包屑：[(id,name), ...]"""
    path = []
    guard = 0
    cur = int(fid or 0)
    while cur and guard < 20:
        guard += 1
        r = conn.execute("SELECT id,name,parent_id FROM team_folders WHERE id=? AND team_id=?",
                         (cur, team_id)).fetchone()
        if not r:
            break
        path.append({'id': r['id'], 'name': r['name']})
        cur = int(r['parent_id'] or 0)
    path.reverse()
    return path


def _resolve_material(conn, key):
    """预览链接兼容 资料ID / 文件名 两种写法"""
    key = str(key).strip()
    if key.isdigit():
        m = conn.execute("SELECT * FROM materials WHERE id=?", (int(key),)).fetchone()
        if m:
            return m
    m = conn.execute("SELECT * FROM materials WHERE filename=?", (key,)).fetchone()
    if m:
        return m
    return conn.execute("SELECT * FROM materials WHERE filename LIKE ?", ('%' + key,)).fetchone()


def _decode_chunk(raw):
    """字节块解码为文本，返回 (文本, 消耗字节数)。
    末尾若刚好截断多字节字符，就少消耗几字节留给下一块，避免出现半个汉字。"""
    for trim in range(0, 4):
        if trim >= len(raw):
            break
        try:
            return raw[:len(raw) - trim].decode('utf-8'), len(raw) - trim
        except UnicodeDecodeError:
            continue
    for enc in ('gbk', 'gb18030', 'latin-1'):
        try:
            return raw.decode(enc), len(raw)
        except Exception:
            continue
    return raw.decode('latin-1', 'ignore'), len(raw)


@app.route('/preview/<int:mid>')
@login_required
def preview_file(mid):
    """在线预览页（外壳）。真正的数据由 raw / text 两个接口按需供给。"""
    conn = get_db()
    m = conn.execute("SELECT * FROM materials WHERE id=?", (mid,)).fetchone()
    if not m:
        conn.close()
        flash('资料不存在或已被删除')
        return redirect(url_for('index'))
    if not _can_access_material(conn, m, current_user.id,
                                bool(getattr(current_user, 'is_admin', False))):
        conn.close()
        flash('你没有权限预览这份资料（它属于某个团队的内部资料）')
        return redirect(url_for('index'))
    conn.close()

    disk = m['filename']
    show = m['orig_name'] or disk
    path = os.path.join(app.config['UPLOAD_FOLDER'], disk)
    exists = os.path.isfile(path)
    try:
        size = os.path.getsize(path) if exists else int(m['size'] or 0)
    except Exception:
        size = int(m['size'] or 0)
    k = preview_kind(show)
    # 老格式（office）再细分一次：docx / xlsx / pptx 走解析预览，其余保持"只能下载"
    k2 = preview_kind2(show)
    if k2 in ('docx', 'xlsx', 'pptx'):
        k = k2
    _ext = show.rsplit('.', 1)[-1].lower() if '.' in show else ''
    # HEVC_HINT_V1：探测 H.265/HEVC 编码（浏览器/Windows 播放器常只出声不出画面），
    # 只读头尾各 2MB，够覆盖 moov 在头或在尾两种情况，开销可忽略。
    _codec_hint = ''
    if k in ('video', 'audio') and exists and path:
        try:
            with open(path, 'rb') as _cf:
                _head = _cf.read(2 * 1024 * 1024)
                _cf.seek(max(0, size - 2 * 1024 * 1024))
                _tail = _cf.read(2 * 1024 * 1024)
            _blob = _head + _tail
            if b'hvc1' in _blob or b'hev1' in _blob or b'hevx' in _blob or b'hevc' in _blob:
                _codec_hint = 'hevc'
            elif b'avc1' in _blob or b'avc3' in _blob:
                _codec_hint = 'h264'
        except Exception:
            pass
    # CPP_OPEN_V1：在线完整编译默认仅管理员；管理员在设置页开启后对全部登录用户开放
    _cpp_on = (get_setting('cpp_online_open', '0') == '1')
    return render_template('preview.html', m=m, mid=mid, name=show,
                           kind=k, size=size, exists=exists, codec_hint=_codec_hint,
                           is_cpp=(_ext in ('cpp', 'cc', 'cxx', 'hpp', 'hh', 'h', 'c')),
                           cpp_online_allowed=(current_user.is_admin or _cpp_on))


@app.route('/preview/raw/<path:key>')
@login_required
def preview_raw(key):
    """inline 文件流，支持 HTTP Range（206）。
    音视频拖动进度条、PDF 翻页都靠它做到"看到哪里才取哪一段"。"""
    conn = get_db()
    m = _resolve_material(conn, key)
    if not m:
        conn.close()
        return abort(404)
    if not _can_access_material(conn, m, current_user.id,
                                bool(getattr(current_user, 'is_admin', False))):
        conn.close()
        return abort(403)
    conn.close()

    disk = m['filename']
    show = m['orig_name'] or disk
    path = os.path.join(app.config['UPLOAD_FOLDER'], disk)
    if not os.path.isfile(path):
        return abort(404)

    file_size = os.path.getsize(path)
    start, end, status = 0, file_size - 1, 200
    rh = request.headers.get('Range')
    if rh:
        # 只接受单段、纯 ASCII 数字、每段至多 18 位的 Range。多段 / 超长 /
        # 非法字符一律返回 416，避免 Python 3.13 的 int_max_str_digits 限制
        # 让 int() 抛 ValueError 变成 500；$ 锚定防止 "0-1,5-9" 被静默截断。
        mr = re.match(r'bytes=([0-9]{0,18})-([0-9]{0,18})$', rh.strip())
        if not mr or (not mr.group(1) and not mr.group(2)):
            r416 = Response('', 416)
            r416.headers['Content-Range'] = 'bytes */%d' % file_size
            return r416
        _g1, _g2 = mr.group(1), mr.group(2)
        try:
            if not _g1 and _g2:      # CPP_PDF_V1: bytes=-N 取末尾 N 字节
                start = max(0, file_size - int(_g2))
                end = file_size - 1
            else:
                if _g1:
                    start = int(_g1)
                if _g2:
                    end = int(_g2)
        except (ValueError, OverflowError):
            r416 = Response('', 416)
            r416.headers['Content-Range'] = 'bytes */%d' % file_size
            return r416
        if start >= file_size or start < 0 or end < start:
            r416 = Response('', 416)
            r416.headers['Content-Range'] = 'bytes */%d' % file_size
            return r416
        end = min(end, file_size - 1)
        status = 206
    length = max(0, end - start + 1)

    ext_l = show.rsplit('.', 1)[-1].lower() if '.' in show else ''
    _is_av = ext_l in PREVIEW_VIDEO or ext_l in {'mp3', 'wav', 'm4a', 'aac', 'ogg', 'flac', 'wma'}
    # VIDEO_BUFFER_V1：音视频走大块读取（512KB），减少 waitress 写次数与
    # cpolar 隧道里的小包往返；其余文件（PDF 等）仍用 64KB 细块按需取。
    _read_block = 512 * 1024 if _is_av else 64 * 1024

    def _gen():
        with open(path, 'rb') as f:
            f.seek(start)
            left = length
            while left > 0:
                buf = f.read(min(_read_block, left))
                if not buf:
                    break
                left -= len(buf)
                yield buf

    mt = mimetypes.guess_type(show)[0] or 'application/octet-stream'
    ext = show.rsplit('.', 1)[-1].lower() if '.' in show else ''
    if ext == 'pdf':
        mt = 'application/pdf'
    elif ext == 'svg':
        mt = 'image/svg+xml'

    # 注意：这里刻意不用 stream_with_context。_gen 只用到 path/start/length 三个局部变量，
    # 不需要请求上下文；而 stream_with_context 在客户端中途断开（视频拖动进度条很常见）
    # 时会在生成器被回收时抛出 "Popped wrong request context"，污染后续请求。
    resp = Response(_gen(), status=status, mimetype=mt)
    resp.headers['Content-Length'] = str(length)
    resp.headers['Accept-Ranges'] = 'bytes'
    resp.headers['Content-Disposition'] = "inline; filename*=UTF-8''%s" % quote(show)
    if status == 206:
        resp.headers['Content-Range'] = 'bytes %d-%d/%d' % (start, end, file_size)
    # VIDEO_BUFFER_V1：音视频缓存延长到 24 小时（仍为 private，团队资料不进中间代理），
    # 拖动回看/重复播放可命中浏览器缓存，不再每次穿透 cpolar 隧道；
    # 其余文件维持 300 秒。注意 Range 分段本身也可被浏览器缓存命中。
    resp.headers['Cache-Control'] = ('private, max-age=86400' if _is_av
                                     else 'private, max-age=300')
    return _neutralize_user_content(resp, show)



# ==================== docx / xlsx 解析（零依赖） ====================
W = '{http://schemas.openxmlformats.org/wordprocessingml/2006/main}'
NS = {'m': 'http://schemas.openxmlformats.org/spreadsheetml/2006/main',
      'r': 'http://schemas.openxmlformats.org/officeDocument/2006/relationships'}

# 解析上限：防止超大文件 / zip 炸弹把服务器拖死
#
# 重要：管理员在系统设置里调高了「在线预览大小上限」之后，
# 这里的 zip 预检也必须跟着放开，否则会出现「明明调大了却还是被拦、
# 预览一片空白」的情况（管理员调到 200MB，内部仍按 80MB 卡死）。
# 所以真正的上限由 _zip_limit_bytes() 动态算，MAX_UNCOMPRESSED 只作兜底默认值。
MAX_UNCOMPRESSED = 80 * 1024 * 1024   # 单个条目解压后上限（兜底默认值）
DOCX_MAX_CHARS = 300000              # 正文最多输出多少字符
XLSX_MAX_ROWS = 3000                 # 单个工作表最多渲染多少行
XLSX_MAX_COLS = 80                   # 单行最多渲染多少列
BOMB_RATIO = 120                     # 压缩比超过 120 倍视为压缩包炸弹
BOMB_MIN_BYTES = 50 * 1024 * 1024    # 且解压后超过 50MB 才启用压缩比判定
_HINT_CAP = ('如需预览更大的文件，请让管理员在「系统设置 → 在线预览大小上限」'
             '里调高（本处限制会跟着一起放开）。')


class OfficeError(Exception):
    pass


def _preview_cap_bytes():
    """管理员设置的预览上限（字节）。取不到就退回默认值。"""
    try:
        return int(preview_max_mb()) * 1024 * 1024
    except Exception:
        return PREVIEW_MAX_MB_DEFAULT * 1024 * 1024


def _zip_limit_bytes():
    """zip 预检允许的解压总量：跟随管理员设置，但不低于默认保护值。"""
    try:
        return max(MAX_UNCOMPRESSED, _preview_cap_bytes())
    except Exception:
        return MAX_UNCOMPRESSED


def _safe_open(path):
    """打开 zip 并做 zip-bomb 预检，返回 ZipFile 对象

    两道检查：
      1) 体积上限：跟随管理员设置的预览上限（不再写死 80MB）
      2) 压缩比：极端压缩比 + 大体积才判为炸弹，真实课件（图片/视频
         本身就是压缩格式）不会被误伤
    """
    try:
        z = zipfile.ZipFile(path)
    except Exception:
        raise OfficeError('不是有效的 Office 文档（新版 .docx/.xlsx 本质是 zip 压缩包）')
    try:
        limit = _zip_limit_bytes()
        try:
            raw = os.path.getsize(path)
        except Exception:
            raw = 0
        total = 0
        for i in z.infolist():
            total += i.file_size
            if i.file_size > limit:
                z.close()
                raise OfficeError('文档内部条目过大（%.0f MB），已跳过解析。%s'
                                  % (i.file_size / 1048576.0, _HINT_CAP))
            if total > limit:
                z.close()
                raise OfficeError('文档解压后体积过大（%.0f MB），已跳过解析。%s'
                                  % (total / 1048576.0, _HINT_CAP))
        if raw > 0 and total > BOMB_MIN_BYTES and total > raw * BOMB_RATIO:
            z.close()
            raise OfficeError('检测到异常压缩比（疑似压缩包炸弹），已拒绝解析')
    except OfficeError:
        raise
    except Exception:
        pass
    return z


# ------------------------------ docx ------------------------------

def _p_text(p):
    """提取一个 w:p 段落里的可见文字（含 w:tab / w:br）"""
    parts = []
    for node in p.iter():
        tag = node.tag
        if tag == W + 't':
            parts.append(node.text or '')
        elif tag == W + 'tab':
            parts.append('\t')
        elif tag in (W + 'br', W + 'cr'):
            parts.append('\n')
    return ''.join(parts)


def _tbl_rows(tbl):
    """提取 w:tbl 表格，返回二维列表"""
    rows = []
    for tr in tbl.findall(W + 'tr'):
        cells = []
        for tc in tr.findall(W + 'tc'):
            buf = []
            for p in tc.findall(W + 'p'):
                buf.append(_p_text(p))
            txt = '\n'.join(x for x in buf if x.strip())
            cells.append(txt.strip())
        if cells:
            rows.append(cells)
    return rows


def docx_to_html(path, max_chars=DOCX_MAX_CHARS):
    """把 docx 转成 HTML 片段，返回 (html, 元信息 dict)"""
    z = _safe_open(path)
    try:
        names = z.namelist()
        if 'word/document.xml' not in names:
            raise OfficeError('缺少 word/document.xml，可能不是标准 docx')
        xml = z.read('word/document.xml')
    finally:
        z.close()

    try:
        root = ET.fromstring(xml)
    except Exception:
        raise OfficeError('文档 XML 解析失败，文件可能已损坏')

    body = root.find(W + 'body')
    if body is None:
        raise OfficeError('文档结构异常（找不到 body）')

    out = []
    used = 0
    truncated = False
    para_n = 0
    tbl_n = 0

    for node in body:
        tag = node.tag
        if tag == W + 'p':
            txt = _p_text(node).strip()
            if not txt:
                continue
            if used + len(txt) > max_chars:
                truncated = True
                break
            out.append('<p>%s</p>' % _esc(txt).replace('\n', '<br>'))
            used += len(txt)
            para_n += 1
        elif tag == W + 'tbl':
            rows = _tbl_rows(node)
            if not rows:
                continue
            frag = ['<table class="of-tbl"><tbody>']
            for ri, row in enumerate(rows):
                cell_tag = 'th' if ri == 0 else 'td'
                frag.append('<tr>')
                for c in row[:XLSX_MAX_COLS]:
                    frag.append('<%s>%s</%s>' % (
                        cell_tag, _esc(c).replace('\n', '<br>'), cell_tag))
                frag.append('</tr>')
            frag.append('</tbody></table>')
            piece = ''.join(frag)
            if used + len(piece) > max_chars:
                truncated = True
                break
            out.append(piece)
            used += len(piece)
            tbl_n += 1

    if not out:
        out.append('<p class="of-empty">（文档正文为空，或只包含图片 / 文本框等无法直接提取的内容）</p>')
    meta = {'paragraphs': para_n, 'tables': tbl_n, 'truncated': truncated,
            'chars': used}
    return ''.join(out), meta


# ------------------------------ xlsx ------------------------------

def _col_idx(ref):
    """单元格引用 A12 -> 列序号 0"""
    m = re.match(r'([A-Z]+)', ref or '')
    if not m:
        return 0
    n = 0
    for ch in m.group(1):
        n = n * 26 + (ord(ch) - 64)
    return n - 1


def _load_shared(z):
    shared = []
    if 'xl/sharedStrings.xml' not in z.namelist():
        return shared
    try:
        root = ET.fromstring(z.read('xl/sharedStrings.xml'))
    except Exception:
        return shared
    for si in root.findall('m:si', NS):
        buf = []
        for t in si.iter('{%s}t' % NS['m']):
            buf.append(t.text or '')
        shared.append(''.join(buf))
    return shared


def _sheets(z):
    """返回 [(名称, 内部路径)]，按 workbook 顺序"""
    try:
        names = z.namelist()
        rels = {}
        if 'xl/_rels/workbook.xml.rels' in names:
            rroot = ET.fromstring(z.read('xl/_rels/workbook.xml.rels'))
            for rel in rroot:
                rels[rel.get('Id')] = rel.get('Target')
        root = ET.fromstring(z.read('xl/workbook.xml'))
        out = []
        for sh in root.iter('{%s}sheet' % NS['m']):
            rid = sh.get('{%s}id' % NS['r'])
            tgt = rels.get(rid)
            if not tgt:
                continue
            if not tgt.startswith('xl/'):
                tgt = 'xl/' + tgt.lstrip('/')
            out.append((sh.get('name') or 'Sheet', tgt))
        return out
    except Exception:
        return [('Sheet1', 'xl/worksheets/sheet1.xml')]


def _cell_text(c, shared):
    t = c.get('t')
    if t == 'inlineStr':
        buf = []
        for node in c.iter('{%s}t' % NS['m']):
            buf.append(node.text or '')
        return ''.join(buf)
    v = c.find('m:v', NS)
    if v is None or v.text is None:
        return ''
    val = v.text
    if t == 's':
        try:
            return shared[int(val)]
        except Exception:
            return ''
    if t == 'b':
        return 'TRUE' if val == '1' else 'FALSE'
    if t == 'e':
        return val
    return val


def xlsx_sheet_to_html(z, target, shared, max_rows=XLSX_MAX_ROWS,
                       max_cols=XLSX_MAX_COLS):
    if target not in z.namelist():
        raise OfficeError('工作表文件缺失：%s' % target)
    try:
        root = ET.fromstring(z.read(target))
    except Exception:
        raise OfficeError('工作表解析失败，文件可能已损坏')

    rows = []
    truncated = False
    hidden_hint = False
    data = root.find('m:sheetData', NS)
    if data is None:
        return '<p class="of-empty">（空工作表）</p>', {'rows': 0, 'cols': 0, 'truncated': False}

    for r in data.findall('m:row', NS):
        if len(rows) >= max_rows:
            truncated = True
            break
        cells = {}
        for c in r.findall('m:c', NS):
            idx = _col_idx(c.get('r'))
            if idx >= max_cols:
                hidden_hint = True
                continue
            txt = _cell_text(c, shared).strip()
            if txt:
                cells[idx] = txt
        # 一律用 dict 存（列号 -> 文本），空行就存空 dict，
        # 否则后面 max(r.keys()) 会撞上 list 类型不一致的问题
        rows.append(cells)

    # 去掉尾部整片空行
    while rows and not rows[-1]:
        rows.pop()

    if not rows:
        return '<p class="of-empty">（空工作表）</p>', {'rows': 0, 'cols': 0, 'truncated': False}

    width = max((max(r.keys()) + 1) for r in rows if r) if any(rows) else 0
    width = max(1, min(width, max_cols))

    frag = ['<div class="of-scroll"><table class="of-tbl of-sheet"><tbody>']
    for ri, r in enumerate(rows):
        frag.append('<tr>')
        frag.append('<th class="of-rownum">%d</th>' % (ri + 1))
        for ci in range(width):
            frag.append('<td>%s</td>' % _esc(r.get(ci, '')))
        frag.append('</tr>')
    frag.append('</tbody></table></div>')
    return ''.join(frag), {'rows': len(rows), 'cols': width,
                           'truncated': truncated or hidden_hint}


def xlsx_to_html(path, sheet=0, max_rows=XLSX_MAX_ROWS, max_cols=XLSX_MAX_COLS):
    """把 xlsx 转成 HTML，返回 (html, 元信息 dict)"""
    z = _safe_open(path)
    try:
        sheets = _sheets(z)
        if not sheets:
            raise OfficeError('工作簿里没有工作表')
        idx = 0
        if isinstance(sheet, str):
            s = sheet.strip()
            if s.lstrip('-').isdigit():
                # 纯数字 -> 按下标取（前端切页传的就是下标）
                idx = max(0, min(int(s), len(sheets) - 1))
            else:
                # 否则按工作表名匹配
                for i, (nm, _) in enumerate(sheets):
                    if nm == s:
                        idx = i
                        break
        else:
            try:
                idx = max(0, min(int(sheet), len(sheets) - 1))
            except Exception:
                idx = 0
        shared = _load_shared(z)
        name, target = sheets[idx]
        html, meta = xlsx_sheet_to_html(z, target, shared, max_rows, max_cols)
    finally:
        z.close()
    meta['sheet'] = name
    meta['sheets'] = [n for n, _ in sheets]
    return html, meta


def _esc(s):
    return (s or '').replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')


# ------------------------------ pptx ------------------------------
# pptx 同样是 zip + XML，用标准库解析即可，不需要装 python-pptx / LibreOffice。
# 提取范围：每页的文本框（含缩进层级）、表格、图片占位、演讲者备注。
# 不还原排版（母版、图形、动画、字体颜色），只保证"文字内容完整、顺序正确"。

A = '{http://schemas.openxmlformats.org/drawingml/2006/main}'
PML = '{http://schemas.openxmlformats.org/presentationml/2006/main}'
RID = '{http://schemas.openxmlformats.org/officeDocument/2006/relationships}'

PPTX_MAX_SLIDES = 300      # 最多渲染多少页
PPTX_MAX_CHARS = 400000    # 全部正文字符上限
PPTX_MAX_SHAPES = 300      # 单页最多处理多少形状
PPTX_IMG_MAX_BYTES = 12 * 1024 * 1024   # 单张幻灯片图片上限（解压后），超过就不内联
PPTX_VID_MAX_BYTES = 300 * 1024 * 1024  # 单段内嵌视频上限，再大就不走预览（直接下载）
PREVIEW_MAX_MB_DEFAULT = 100            # 在线预览的文件大小上限（MB），管理员可在系统设置里调
PREVIEW_MAX_MB_CAP = 2048
PPTX_VID_MAX_MB_DEFAULT = 300           # pptx 内嵌视频上限默认值（MB），管理员可改
PPTX_VID_MAX_MB_CAP = 2048
PPTX_IMG_MAX_MB_DEFAULT = 12            # pptx 单张图片上限默认值（MB），管理员可改
PPTX_IMG_MAX_MB_CAP = 512
# pptx 内嵌视频的常见扩展名（取媒体时按此白名单放行）
PPTX_MEDIA_VID = {'mp4', 'm4v', 'mov', 'avi', 'wmv', 'webm', 'mkv',
                  'mpg', 'mpeg', 'flv', 'ogv', '3gp'}
# 浏览器真正能解码播放的格式。PPT 里常见的 wmv / avi / mkv / flv 等
# 浏览器（尤其 iPad Safari）根本不支持，塞进 <video> 只会得到一个黑方块，
# 所以这些格式一律不给播放器，直接明说原因 + 给下载入口。
PPTX_VID_PLAYABLE = {'mp4', 'm4v', 'webm', 'ogv', 'mov'}
PPTX_MEDIA_IMG = {'png', 'jpg', 'jpeg', 'gif', 'bmp', 'webp',
                  'tif', 'tiff', 'emf', 'wmf'}


def _a_text(node):
    """提取 DrawingML 节点里的可见文字（a:t）与软换行（a:br）"""
    parts = []
    for n in node.iter():
        if n.tag == A + 't':
            parts.append(n.text or '')
        elif n.tag == A + 'br':
            parts.append('\n')
    return ''.join(parts)


def _sp_ph_type(sp):
    """形状占位符类型，如 title / body / ctrTitle，没有则返回 ''"""
    for ph in sp.iter(PML + 'ph'):
        return ph.get('type') or ''
    return ''


def _sp_paras(sp):
    """返回形状里的段落 [(缩进级别, 文本)]"""
    out = []
    body = sp.find(PML + 'txBody')
    if body is None:
        return out
    for ap in body.findall(A + 'p'):
        txt = _a_text(ap).strip()
        if not txt:
            continue
        lvl = 0
        pPr = ap.find(A + 'pPr')
        if pPr is not None:
            try:
                lvl = int(pPr.get('lvl') or 0)
            except Exception:
                lvl = 0
        out.append((max(0, min(lvl, 5)), txt))
    return out


def _shape_tbl(gf):
    """从图形框里取 DrawingML 表格。

    返回 (rows, first_row_is_header)。
    rows 里每个单元格是 (文本, colspan, rowspan)，
    合并单元格（gridSpan / rowSpan）会被读出来，
    否则 PPT 里横向合并过的列在 HTML 里会错位、挤成一团。
    """
    tbl = gf.find('.//' + A + 'tbl')
    if tbl is None:
        return [], False

    # 是否把首行当表头：以 tblPr 的 firstRow 样式标志为准，
    # 读不到就退回"首行非空且列数>=2 才当表头"，避免只有一行的表被强行加粗。
    first_row = False
    tblPr = tbl.find(A + 'tblPr')
    if tblPr is not None and (tblPr.get('firstRow') or '').lower() in ('1', 'true'):
        first_row = True

    rows = []
    for tr in tbl.findall(A + 'tr'):
        cells = []
        for tc in tr.findall(A + 'tc'):
            buf = []
            for ap in tc.iter(A + 'p'):
                t = _a_text(ap).strip()
                if t:
                    buf.append(t)
            span = 1
            rowspan = 1
            try:
                span = int(tc.get('gridSpan') or 1)
            except Exception:
                span = 1
            try:
                rowspan = int(tc.get('rowSpan') or 1)
            except Exception:
                rowspan = 1
            cells.append(('\n'.join(buf), max(1, span), max(1, rowspan)))
        if cells:
            rows.append(cells)
    if rows and not first_row:
        first_row = len(rows) > 1 and len(rows[0]) >= 2
    return rows, first_row


def _slide_media_rels(z, spath):
    """读某一页幻灯片的关系表，得到 {rId: 'ppt/media/xxx.png'}"""
    base = spath.rsplit('/', 1)[-1] if '/' in spath else spath
    rel_path = spath.rsplit('/', 1)[0] + '/_rels/' + base + '.rels'
    out = {}
    if rel_path not in z.namelist():
        return out
    try:
        rroot = ET.fromstring(z.read(rel_path))
    except Exception:
        return out
    for rel in rroot:
        rid = rel.get('Id')
        tgt = rel.get('Target') or ''
        if not rid or not tgt:
            continue
        # Target 形如 '../media/image1.png'，也可能带 'ppt/media/...' 前缀
        t = tgt.replace('\\', '/')
        if t.startswith('/'):
            t = t.lstrip('/')
        elif t.startswith('../'):
            t = 'ppt/' + t[3:]
        elif not t.startswith('ppt/'):
            t = 'ppt/' + t.lstrip('./')
        out[rid] = t
    return out


def _pic_media(z, spath, pic, cache):
    """取图片形状指向的媒体文件内部路径（ppt/media/xxx），取不到返回 None

    cache 是本次解析的局部字典（按幻灯片路径缓存关系表），
    不能用全局字典——服务端是多线程的，全局缓存在并发下会串页。
    """
    rid = None
    for blip in pic.iter(A + 'blip'):
        rid = blip.get(RID + 'embed') or blip.get(RID + 'link')
        if rid:
            break
    if not rid:
        return None
    if spath not in cache:
        cache[spath] = _slide_media_rels(z, spath)
    media = cache[spath].get(rid)
    if not media or not media.startswith('ppt/media/'):
        return None
    return media


def _vid_media(z, spath, pic, cache):
    """取形状里内嵌视频的媒体路径（ppt/media/xxx.mp4），取不到返回 None

    pptx 的视频挂在 <a:videoFile r:link="rIdN"> 上（在 pic 子树里，
    有时也在 nvPicPr/nvPr 下），这里遍历 pic 的所有节点统一找。
    """
    rid = None
    for node in pic.iter():
        tag = node.tag
        if tag == A + 'videoFile' or tag.endswith('}videoFile'):
            rid = node.get(RID + 'link') or node.get(RID + 'id')
            if rid:
                break
    if not rid:
        return None
    if spath not in cache:
        cache[spath] = _slide_media_rels(z, spath)
    media = cache[spath].get(rid)
    if not media or not media.startswith('ppt/media/'):
        return None
    return media


def _iter_shapes(container):
    """按文档顺序遍历形状，组合（grpSp）里的子形状一并展开"""
    for node in container:
        tag = node.tag
        if tag in (PML + 'sp', PML + 'pic', PML + 'graphicFrame'):
            yield node
        elif tag == PML + 'grpSp':
            for x in _iter_shapes(node):
                yield x


def _slide_paths(z):
    """按演示顺序返回 [(页号, 幻灯片路径, 备注路径或 None)]"""
    names = z.namelist()
    if 'ppt/presentation.xml' not in names:
        raise OfficeError('缺少 ppt/presentation.xml，可能不是标准 pptx')
    rels = {}
    if 'ppt/_rels/presentation.xml.rels' in names:
        try:
            rroot = ET.fromstring(z.read('ppt/_rels/presentation.xml.rels'))
            for rel in rroot:
                rels[rel.get('Id')] = rel.get('Target')
        except Exception:
            rels = {}
    order = []
    try:
        root = ET.fromstring(z.read('ppt/presentation.xml'))
        for sid in root.iter(PML + 'sldId'):
            tgt = rels.get(sid.get(RID + 'id'))
            if not tgt:
                continue
            tgt = tgt.lstrip('/')
            if not tgt.startswith('ppt/'):
                tgt = 'ppt/' + tgt
            order.append(tgt)
    except Exception:
        order = []
    if not order:
        # 回退：按 slideN.xml 的数字排序
        cand = []
        for n in names:
            m = re.match(r'ppt/slides/slide(\d+)\.xml$', n)
            if m:
                cand.append((int(m.group(1)), n))
        cand.sort()
        order = [n for _, n in cand]
    if not order:
        raise OfficeError('演示文稿里没有幻灯片')

    notes = {}
    for tgt in order:
        rp = 'ppt/slides/_rels/%s.rels' % tgt.rsplit('/', 1)[-1]
        if rp not in names:
            continue
        try:
            rr = ET.fromstring(z.read(rp))
            for rel in rr:
                t = rel.get('Target') or ''
                if 'notesSlide' in t:
                    nt = t.lstrip('/').replace('../', '')
                    if not nt.startswith('ppt/'):
                        nt = 'ppt/' + nt
                    notes[tgt] = nt
                    break
        except Exception:
            pass
    return [(i + 1, t, notes.get(t)) for i, t in enumerate(order)]


def _pptx_media_size(z, inner):
    """取 pptx 内嵌媒体的解压后体积（字节）；拿不到就返回 0（按不超限处理）"""
    if not inner:
        return 0
    try:
        return int(z.getinfo(inner).file_size)
    except Exception:
        return 0


def _note_text(z, path):
    """演讲者备注：跳过缩略图占位（slideImage），其余文字全收"""
    if not path or path not in z.namelist():
        return ''
    try:
        root = ET.fromstring(z.read(path))
    except Exception:
        return ''
    buf = []
    for sp in root.iter(PML + 'sp'):
        if _sp_ph_type(sp) == 'slideImage':
            continue
        for _lvl, txt in _sp_paras(sp):
            if txt:
                buf.append(txt)
    return '\n'.join(buf).strip()


def pptx_titles(path, max_slides=PPTX_MAX_SLIDES):
    """只扫每页的第一个文字当标题，用来生成缩略列表；不生成正文 HTML。

    按页加载时靠它拿到总页数和页码标题，避免为了建列表把整份文稿都解析一遍。
    返回 (总页数, [每页标题])
    """
    z = _safe_open(path)
    try:
        slides = _slide_paths(z)
        total = len(slides)
        titles = []
        for no, spath, _n in slides:
            if no > max_slides:
                break
            t = ''
            try:
                sroot = ET.fromstring(z.read(spath))
            except Exception:
                titles.append('第 %d 页' % no)
                continue
            tree = sroot.find(PML + 'cSld/' + PML + 'spTree')
            if tree is not None:
                for sh in _iter_shapes(tree):
                    paras = _sp_paras(sh)
                    if paras:
                        t = paras[0][1]
                        break
            titles.append((t or '第 %d 页' % no)[:40])
        return total, titles
    finally:
        z.close()


def pptx_to_html(path, max_slides=PPTX_MAX_SLIDES, max_chars=PPTX_MAX_CHARS, mid=None, page=None):
    """把 pptx 转成 HTML，返回 (html, 元信息 dict)

    mid 传了就给图片生成真实地址（/preview/pptimg/<mid>/<media>），
    由前端按需加载——默认不下载，点了「显示图片」才取，保持预览秒开。

    page 传了（0 起）就只解析那一页——翻到哪页才解析哪页，
    不再一上来把整份文稿全生成一遍。
    """
    z = _safe_open(path)
    try:
        slides = _slide_paths(z)
        total = len(slides)
        out = []
        used = 0
        truncated = False
        n_title = n_tbl = n_pic = n_note = n_vid = 0
        titles = []
        rel_cache = {}

        for no, spath, npath in slides:
            if no > max_slides:
                truncated = True
                break
            if page is not None and (no - 1) != page:
                continue          # 按页解析：不是要的这页就跳过，不生成 HTML
            try:
                sroot = ET.fromstring(z.read(spath))
            except Exception:
                continue
            tree = sroot.find(PML + 'cSld/' + PML + 'spTree')
            if tree is None:
                continue

            title = ''
            items = []      # 按文档顺序收集：('p', lvl, txt) / ('t', rows, hdr) / ('i', media)
            pics = 0
            nshape = 0

            # 背景图：很多课件把整页图放在 p:bg 里（不在 spTree 下），
            # 只遍历 spTree 会整页漏掉，表现为"这页明明有图却空白"。
            try:
                bgnode = sroot.find(PML + 'cSld/' + PML + 'bg')
                if bgnode is not None:
                    for blip in bgnode.iter(A + 'blip'):
                        rid = blip.get(RID + 'embed') or blip.get(RID + 'link')
                        if not rid:
                            continue
                        if spath not in rel_cache:
                            rel_cache[spath] = _slide_media_rels(z, spath)
                        bm = rel_cache[spath].get(rid)
                        if bm and bm.startswith('ppt/media/'):
                            items.append(('i', bm, 0))
                            pics += 1
                            break
            except Exception:
                pass

            for sh in _iter_shapes(tree):
                nshape += 1
                if nshape > PPTX_MAX_SHAPES:
                    truncated = True
                    break
                tag = sh.tag
                if tag == PML + 'pic':
                    pics += 1
                    if mid:
                        vm = _vid_media(z, spath, sh, rel_cache)
                        if vm:
                            n_vid += 1
                            items.append(('v', vm, 0))
                        else:
                            items.append(('i', _pic_media(z, spath, sh, rel_cache), 0))
                    else:
                        items.append(('i', None, 0))
                    continue
                if tag == PML + 'graphicFrame':
                    rows, hdr = _shape_tbl(sh)
                    if rows:
                        items.append(('t', rows, 1 if hdr else 0))
                    continue
                paras = _sp_paras(sh)
                if not paras:
                    continue
                ptype = _sp_ph_type(sh)
                if (not title) and ptype in ('title', 'ctrTitle'):
                    title = paras[0][1]
                    for lvl, txt in paras[1:]:
                        items.append(('p', lvl, txt))
                else:
                    for lvl, txt in paras:
                        items.append(('p', lvl, txt))

            if not title and not items and not pics:
                frag = ['<section class="pt-slide" data-i="%d">' % (no - 1),
                        '<div class="pt-num">第 %d 页 / 共 %d 页</div>' % (no, total),
                        '<p class="of-empty">（本页没有可提取的文字，可能是纯图片页）</p>',
                        '</section>']
                out.append(''.join(frag))
                titles.append('第 %d 页' % no)
                continue

            frag = ['<section class="pt-slide" data-i="%d">' % (no - 1),
                    '<div class="pt-num">第 %d 页 / 共 %d 页</div>' % (no, total)]
            if title:
                n_title += 1
                frag.append('<h3 class="pt-title">%s</h3>' % _esc(title))

            # 按形状出现顺序渲染：连续的段落合成一个列表，
            # 表格夹在文字中间时位置才对得上（原来所有表格都堆在文字后面）。
            pend = []
            def flush():
                if not pend:
                    return
                frag.append('<ul class="pt-body">')
                for lvl, txt in pend:
                    frag.append('<li class="pt-lv%d">%s</li>' % (
                        lvl, _esc(txt).replace('\n', '<br>')))
                frag.append('</ul>')
                del pend[:]

            for kind_, val, flag in items:
                if kind_ == 'p':
                    pend.append((val, flag))
                    continue
                flush()
                if kind_ == 't':
                    n_tbl += 1
                    frag.append('<div class="of-scroll"><table class="of-tbl"><tbody>')
                    for ri, row in enumerate(val[:XLSX_MAX_ROWS]):
                        ct = 'th' if (flag and ri == 0) else 'td'
                        frag.append('<tr>')
                        for txt, cs, rs in row[:XLSX_MAX_COLS]:
                            sp = ''
                            if cs > 1:
                                sp += ' colspan="%d"' % cs
                            if rs > 1:
                                sp += ' rowspan="%d"' % rs
                            frag.append('<%s%s>%s</%s>' % (
                                ct, sp, _esc(txt).replace('\n', '<br>'), ct))
                        frag.append('</tr>')
                    frag.append('</tbody></table></div>')
                elif kind_ == 'i':
                    if val:
                        _ext = val.rsplit('.', 1)[-1].lower() if '.' in val else ''
                        if _ext in ('emf', 'wmf'):
                            # 矢量图（WPS 的公式/图表/剪贴画常是这个），
                            # 浏览器一律不渲染，直接给 img 就是破图一片。
                            frag.append(
                                '<div class="pt-pic pt-pic-na">🧩 矢量图（%s 格式，'
                                '浏览器无法显示，下载后用 Office / WPS 可看）</div>'
                                % _ext.upper())
                        else:
                            _sz = _pptx_media_size(z, val)
                            _ilim = pptx_img_max_mb()
                            if _sz > _ilim * 1024 * 1024:
                                frag.append(
                                    '<div class="pt-pic pt-pic-na">🖼 图片过大（%.1f MB），'
                                    '超过单张上限（%d MB），请下载查看</div>'
                                    % (_sz / 1048576.0, _ilim))
                            else:
                                url = '/preview/pptimg/%d/%s' % (mid, val)
                                frag.append(
                                    '<div class="pt-picbox" data-i="%d">'
                                    '<div class="pt-picph">🖼 图片（点上方「显示图片」加载）</div>'
                                    '<img class="pt-img" alt="幻灯片图片" data-src="%s" style="display:none">'
                                    '</div>' % (no - 1, _esc(url)))
                    else:
                        frag.append('<div class="pt-pic">🖼 图片（预览不还原排版，下载可看原图）</div>')
                elif kind_ == 'v':
                    if val:
                        _sz = _pptx_media_size(z, val)
                        _vlim = pptx_video_max_mb()
                        if _sz > _vlim * 1024 * 1024:
                            frag.append(
                                '<div class="pt-pic pt-pic-na">🎬 视频过大（%.1f MB），'
                                '超过预览上限（%d MB），请下载查看</div>'
                                % (_sz / 1048576.0, _vlim))
                        else:
                            # VID_FMT_TRY_V1：不再按扩展名预判"浏览器播不了"而只给下载提示；
                            # 所有 PPTX_MEDIA_VID 内的格式都交 <video> 尝试播放，
                            # 能否解码由浏览器决定，失败时前端 bindVid 的 error 兜底会提示下载。
                            url = '/preview/pptmedia/%d/%s' % (mid, val)
                            frag.append(
                                '<div class="pt-vidbox" data-i="%d">'
                                '<div class="pt-vidph">🎬 视频（点上方「显示视频」加载，'
                                '已优化为边播边缓冲；若无法播放会提示下载）</div>'
                                '<video class="pt-vid" controls preload="auto" '
                                'playsinline x-webkit-airplay="allow" '
                                'data-src="%s" style="display:none"></video>'
                                '</div>' % (no - 1, _esc(url)))
                    else:
                        frag.append('<div class="pt-pic">🎬 视频（下载可看原视频）</div>')
            flush()

            if pics:
                n_pic += pics
            note = _note_text(z, npath)
            if note:
                n_note += 1
                frag.append('<details class="pt-note"><summary>💬 演讲者备注</summary><div>%s</div></details>'
                            % _esc(note).replace('\n', '<br>'))
            frag.append('</section>')
            piece = ''.join(frag)
            used += len(piece)
            if used > max_chars:
                truncated = True
                break
            out.append(piece)
            titles.append(title or '第 %d 页' % no)
    finally:
        z.close()

    if not out:
        out.append('<section class="pt-slide" data-i="0"><p class="of-empty">'
                   '（没有提取到内容，可能是纯图片演示文稿或文件已损坏）</p></section>')
        titles = ['第 1 页']
    meta = {'slides': len(out), 'total': total, 'titles': titles,
            'tables': n_tbl, 'pictures': n_pic, 'notes': n_note, 'videos': n_vid,
            'truncated': truncated}
    return ''.join(out), meta


# ==================== Office 文档预览（docx / xlsx / pptx，零依赖） ====================
# 说明：.doc/.xls 是老二进制格式，无法用标准库解析，只能下载；
#       .ppt 同理。.pptx 已支持：提取每页文字、表格与备注，不还原排版。
OFFICE_DOCX = {'docx'}
OFFICE_XLSX = {'xlsx'}
OFFICE_PPTX = {'pptx'}
OFFICE_DOWNLOAD = {'doc', 'xls', 'ppt'}


def preview_kind2(name):
    """细分 office 类型，返回 docx / xlsx / office(只能下载) / None"""
    ext = name.rsplit('.', 1)[-1].lower() if name and '.' in name else ''
    if ext in OFFICE_DOCX:
        return 'docx'
    if ext in OFFICE_XLSX:
        return 'xlsx'
    if ext in OFFICE_PPTX:
        return 'pptx'
    if ext in OFFICE_DOWNLOAD:
        return 'office'
    return None


app.jinja_env.globals['preview_kind2'] = preview_kind2


@app.route('/preview/office/<int:mid>')
@login_required
def preview_office(mid):
    """把 docx / xlsx 解析成 HTML 片段返回（JSON）。
    解析在服务端做，浏览器只收结果，不装任何组件。"""
    conn = get_db()
    m = conn.execute("SELECT * FROM materials WHERE id=?", (mid,)).fetchone()
    if not m:
        conn.close()
        return jsonify({'ok': False, 'msg': '资料不存在'}), 404
    if not _can_access_material(conn, m, current_user.id,
                                bool(getattr(current_user, 'is_admin', False))):
        conn.close()
        return jsonify({'ok': False, 'msg': '没有权限'}), 403
    conn.close()

    show = m['orig_name'] or m['filename']
    ext = show.rsplit('.', 1)[-1].lower() if '.' in show else ''
    path = os.path.join(app.config['UPLOAD_FOLDER'], m['filename'])
    if not os.path.isfile(path):
        return jsonify({'ok': False, 'msg': '文件已丢失'}), 404

    kind = preview_kind2(show)
    if kind not in ('docx', 'xlsx', 'pptx'):
        return jsonify({'ok': False, 'msg': '该格式不支持在线预览'}), 400

    # 预览大小上限（主管理员可设）：超了就不解析，明确提示下载
    try:
        fsize = os.path.getsize(path)
    except Exception:
        fsize = 0
    cap = preview_max_mb()
    if fsize > cap * 1024 * 1024:
        return jsonify({'ok': False,
                        'msg': '文件过大（%.1f MB），超过预览上限（%d MB），请下载查看'
                               % (fsize / 1048576.0, cap)}), 200

    try:
        if kind == 'docx':
            html, meta = docx_to_html(path)
        elif kind == 'pptx':
            # 按页解析：page 从 0 起。没带 page 就只解析第 1 页，
            # 再用轻量扫描把总页数和各页标题带回去，供前端建缩略列表。
            pg = request.args.get('page')
            try:
                pg = int(pg) if pg is not None else 0
            except Exception:
                pg = 0
            if pg < 0:
                pg = 0
            html, meta = pptx_to_html(path, mid=mid, page=pg)
            if pg == 0:
                try:
                    _tt, _ts = pptx_titles(path)
                    meta['total'] = _tt
                    meta['all_titles'] = _ts
                except Exception:
                    pass
        else:
            try:
                sheet = request.args.get('sheet', '0')
            except Exception:
                sheet = '0'
            html, meta = xlsx_to_html(path, sheet=sheet)
    except OfficeError as e:
        return jsonify({'ok': False, 'msg': str(e)}), 200
    except Exception:
        # 解析意外失败也不能崩，提示用户下载查看
        return jsonify({'ok': False, 'msg': '解析失败，文档可能过旧或已损坏，请下载后用 Office / WPS 打开'}), 200

    resp = jsonify({'ok': True, 'html': html, 'meta': meta, 'kind': kind})
    resp.headers['Cache-Control'] = 'private, max-age=300'
    return resp


@app.route('/preview/pptimg/<int:mid>/<path:media>')
@login_required
def preview_pptimg(mid, media):
    """取出 pptx 里的一张幻灯片图片，供预览页按需显示。

    权限与正文预览一致（团队私有资料外人取不到）。
    media 必须是 ppt/media/ 下的条目，杜绝用 '../' 去读别的文件。
    """
    conn = get_db()
    m = conn.execute("SELECT * FROM materials WHERE id=?", (mid,)).fetchone()
    if not m:
        conn.close()
        abort(404)
    if not _can_access_material(conn, m, current_user.id,
                                bool(getattr(current_user, 'is_admin', False))):
        conn.close()
        abort(403)
    conn.close()

    inner = (media or '').replace('\\', '/')
    while inner.startswith('/'):
        inner = inner[1:]
    # 归一化后必须落在 ppt/media/ 内，且不能含 '..'
    norm = os.path.normpath(inner).replace('\\', '/')
    if '..' in norm.split('/') or not norm.startswith('ppt/media/'):
        abort(400)

    path = os.path.join(app.config['UPLOAD_FOLDER'], m['filename'])
    if not os.path.isfile(path):
        abort(404)
    try:
        z = _safe_open(path)
    except OfficeError:
        abort(404)
    try:
        names = set(z.namelist())
        info = z.getinfo(norm) if norm in names else None
    except Exception:
        z.close()
        abort(404)
    if info is None:
        z.close()
        abort(404)
    # 超限判定放在 try 外：abort 抛的 HTTPException 不能被下面的 except 吞成 404
    if info.file_size > pptx_img_max_mb() * 1024 * 1024:
        z.close()
        abort(413)
    try:
        data = z.read(norm)
    except Exception:
        abort(404)
    finally:
        z.close()

    ext = norm.rsplit('.', 1)[-1].lower() if '.' in norm else ''
    ctype = {'png': 'image/png', 'jpg': 'image/jpeg', 'jpeg': 'image/jpeg',
             'gif': 'image/gif', 'bmp': 'image/bmp', 'webp': 'image/webp',
             'tif': 'image/tiff', 'tiff': 'image/tiff',
             'emf': 'image/x-emf', 'wmf': 'image/x-wmf'}.get(ext, 'image/png')
    resp = make_response(data)
    resp.headers['Content-Type'] = ctype
    resp.headers['Content-Length'] = str(len(data))
    resp.headers['Cache-Control'] = 'private, max-age=3600'
    return resp


@app.route('/preview/pptmedia/<int:mid>/<path:media>')
@login_required
def preview_pptmedia(mid, media):
    """取 pptx 里的内嵌视频（也兼容图片），支持 HTTP Range——拖到哪秒只取那一小段

    路径校验与权限校验跟 pptimg 完全一致：只能取 ppt/media/ 下的白名单扩展名。
    """
    conn = get_db()
    m = conn.execute("SELECT * FROM materials WHERE id=?", (mid,)).fetchone()
    if not m:
        conn.close()
        abort(404)
    if not _can_access_material(conn, m, current_user.id,
                                bool(getattr(current_user, 'is_admin', False))):
        conn.close()
        abort(403)
    conn.close()

    inner = (media or '').replace('\\', '/')
    while inner.startswith('/'):
        inner = inner[1:]
    norm = os.path.normpath(inner).replace('\\', '/')
    if '..' in norm.split('/') or not norm.startswith('ppt/media/'):
        abort(400)
    ext = norm.rsplit('.', 1)[-1].lower() if '.' in norm else ''
    is_vid = ext in PPTX_MEDIA_VID
    if not is_vid and ext not in PPTX_MEDIA_IMG:
        abort(400)

    path = os.path.join(app.config['UPLOAD_FOLDER'], m['filename'])
    if not os.path.isfile(path):
        abort(404)
    try:
        z = _safe_open(path)
    except OfficeError:
        abort(404)
    try:
        names = set(z.namelist())
        info = z.getinfo(norm)
    except Exception:
        z.close()
        abort(404)
    lim = (pptx_video_max_mb() if is_vid else pptx_img_max_mb()) * 1024 * 1024
    if norm not in names or info.file_size > lim:
        z.close()
        abort(404 if norm not in names else 413)
    # VIDEO_BUFFER_V1：用 info.file_size 作为体积（不再先 z.read 整段解压到内存）。
    # HTTP Range：只从 zip 流里 seek 到起点、读取所需字节，拖动一次只解压一小段，
    # 避免原来「每次 Range 都把整个视频解压一遍」造成的 cpolar 卡顿。
    n = info.file_size
    start, end, status = 0, n - 1, 200
    rng = request.headers.get('Range')
    if rng and rng.lower().startswith('bytes='):
        try:
            spec = rng[6:].split(',')[0].strip()
            if '-' in spec:
                a, b = spec.split('-', 1)
                if a:
                    start = int(a)
                    end = int(b) if b else n - 1
                elif b:
                    start = max(0, n - int(b))
                    end = n - 1
        except Exception:
            start, end = 0, n - 1
    start = max(0, min(start, max(0, n - 1)))
    end = max(start, min(end, n - 1))
    if start > 0 or end < n - 1:
        status = 206
    length = max(0, end - start + 1)

    _read_block = 512 * 1024 if is_vid else 64 * 1024

    def _gen():
        try:
            zf = z.open(norm)          # 流式解压，不整段落内存
        except Exception:
            return
        try:
            if start:
                zf.seek(start)
            left = length
            while left > 0:
                buf = zf.read(min(_read_block, left))
                if not buf:
                    break
                left -= len(buf)
                yield buf
        finally:
            try: zf.close()
            except Exception: pass
            try: z.close()
            except Exception: pass

    # 非 Range 的图片等小文件仍走整段读取（简单可靠，体积受 pptx_img_max_mb 限制）
    if not is_vid and status == 200:
        try:
            raw = z.read(norm)
        except Exception:
            abort(404)
        finally:
            z.close()
        part = raw[start:end + 1]
        resp = make_response(part)
    else:
        resp = Response(_gen(), status=status, mimetype='application/octet-stream')

    ctype = {'mp4': 'video/mp4', 'm4v': 'video/mp4', 'mov': 'video/quicktime',
             'avi': 'video/x-msvideo', 'wmv': 'video/x-ms-wmv', 'webm': 'video/webm',
             'mkv': 'video/x-matroska', 'mpg': 'video/mpeg', 'mpeg': 'video/mpeg',
             'flv': 'video/x-flv', 'ogv': 'video/ogg', '3gp': 'video/3gpp',
             'png': 'image/png', 'jpg': 'image/jpeg', 'jpeg': 'image/jpeg',
             'gif': 'image/gif', 'bmp': 'image/bmp', 'webp': 'image/webp',
             'tif': 'image/tiff', 'tiff': 'image/tiff',
             'emf': 'image/x-emf', 'wmf': 'image/x-wmf'}.get(ext, 'application/octet-stream')
    resp.headers['Content-Type'] = ctype
    resp.headers['Content-Length'] = str(length)
    resp.headers['Accept-Ranges'] = 'bytes'
    resp.headers['Cache-Control'] = 'private, max-age=%d' % (86400 if is_vid else 3600)
    if status == 206:
        resp.headers['Content-Range'] = 'bytes %d-%d/%d' % (start, end, n)
    return resp, status


# ==================== PDF_PAGES_V1：精确页数（翻页条要用） ====================
# 原先只用「扫文件头尾各 256KB 找 /Count」，遇到 PDF 1.5+ 的压缩对象流就会算错：
#  77MB 的《挑战北京初中数学压轴题》实际 158 页，却被判成「共 1 页」，
#  前端于是显示「1 / 1」，用户以为只有一页、也翻不动。
# 现在优先用 pypdf 读 xref 与页树（不解压正文，158 页 / 77MB 实测 0.14s），
# 解析失败才退回旧的启发式。结果按 (路径, 大小, mtime) 缓存在进程内。
_PDF_META_CACHE = {}


def _pdf_linearized(path):
    """线性化（Fast Web View）：文件头 8KB 内带 /Linearized。"""
    try:
        with open(path, 'rb') as f:
            return b'/Linearized' in f.read(8192)
    except Exception:
        return False


def _pdf_pages_guess(path, size):
    """兜底：只扫头尾各 256KB 找 /Count。压缩对象流下不可靠，仅用于 pypdf 不可用时。"""
    try:
        with open(path, 'rb') as f:
            head = f.read(262144)
            if size > 262144:
                f.seek(max(0, size - 262144))
                tail = f.read()
            else:
                tail = head
        blob = head + tail
        m2 = re.search(rb'/Type\s*/Pages[^>]*?/Count\s+(\d+)', blob, re.S)
        if m2:
            return int(m2.group(1))
        m3 = re.search(rb'/Count\s+(\d+)', blob)
        if m3:
            return int(m3.group(1))
        m4 = re.findall(rb'/Type\s*/Page[^s]', blob)
        if m4:
            return len(m4)
    except Exception:
        pass
    return None


def _pdf_pages(path, size=None):
    """返回 (页数, 来源)。来源 'pypdf' 为精确值，'guess' 为估算。"""
    try:
        st = os.stat(path)
        key = (path, st.st_size, int(st.st_mtime))
    except OSError:
        key = (path, 0, 0)
    if size is None:
        size = key[1]
    hit = _PDF_META_CACHE.get(key)
    if hit:
        return hit
    pages = None
    try:
        # pypdf 默认会把「Irregular object offset」之类的告警打到 stderr，
        # 正式服务日志里会刷屏，这里压到 ERROR。
        logging.getLogger('pypdf').setLevel(logging.ERROR)
        from pypdf import PdfReader
        reader = PdfReader(path, strict=False)
        if getattr(reader, 'is_encrypted', False):
            try:
                if not reader.decrypt(''):
                    reader = None
            except Exception:
                reader = None
        if reader is not None:
            n = len(reader.pages)
            if n > 0:
                pages = n
    except Exception:
        pages = None
    src = 'pypdf' if pages else 'guess'
    if not pages:
        pages = _pdf_pages_guess(path, size)
    if len(_PDF_META_CACHE) > 512:
        _PDF_META_CACHE.clear()
    _PDF_META_CACHE[key] = (pages, src)
    return pages, src


@app.route('/preview/pdfinfo/<int:mid>')
@login_required
def preview_pdfinfo(mid):
    """快速读 PDF 元信息：页数 / 大小 / 是否做过网络优化（线性化）。
    PDF_PAGES_V1 起页数走 pypdf 精确解析，供前端翻页条使用。"""
    conn = get_db()
    m = conn.execute("SELECT * FROM materials WHERE id=?", (mid,)).fetchone()
    if not m:
        conn.close()
        return jsonify({'ok': False, 'msg': '资料不存在'}), 404
    if not _can_access_material(conn, m, current_user.id,
                                bool(getattr(current_user, 'is_admin', False))):
        conn.close()
        return jsonify({'ok': False, 'msg': '没有权限'}), 403
    conn.close()

    path = os.path.join(app.config['UPLOAD_FOLDER'], m['filename'])
    if not os.path.isfile(path):
        return jsonify({'ok': False, 'msg': '文件已丢失'}), 404

    size = os.path.getsize(path)
    pages, pages_src = _pdf_pages(path, size)
    linearized = _pdf_linearized(path)

    return jsonify({'ok': True, 'size': size, 'pages': pages,
                    'pages_src': pages_src, 'linearized': linearized})


@app.route('/preview/text/<int:mid>')
@login_required
def preview_text(mid):
    """文本分片读取：一次只取一小段，滚到底再取下一段。"""
    conn = get_db()
    m = conn.execute("SELECT * FROM materials WHERE id=?", (mid,)).fetchone()
    if not m:
        conn.close()
        return jsonify({'ok': False, 'msg': '资料不存在'}), 404
    if not _can_access_material(conn, m, current_user.id,
                                bool(getattr(current_user, 'is_admin', False))):
        conn.close()
        return jsonify({'ok': False, 'msg': '没有权限'}), 403
    conn.close()

    path = os.path.join(app.config['UPLOAD_FOLDER'], m['filename'])
    if not os.path.isfile(path):
        return jsonify({'ok': False, 'msg': '文件已丢失'}), 404

    try:
        offset = max(0, int(request.args.get('offset', 0)))
    except Exception:
        offset = 0
    try:
        limit = int(request.args.get('limit', 0)) or 49152
    except Exception:
        limit = 49152
    limit = max(1024, min(limit, 262144))

    size = os.path.getsize(path)
    if offset >= size:
        return jsonify({'ok': True, 'text': '', 'offset': offset, 'size': size, 'eof': True})

    with open(path, 'rb') as f:
        f.seek(offset)
        raw = f.read(limit)
    text, used = _decode_chunk(raw)
    new_off = offset + used
    return jsonify({'ok': True, 'text': text, 'offset': new_off,
                    'size': size, 'eof': new_off >= size})


# ---------- 排行榜 ----------
@app.route('/rank')
@login_required
def rank():
    """估值排行榜（不再按正确率排名）"""
    conn = get_db()
    ratings = calc_all_ratings(conn)
    users = conn.execute("""
        SELECT id, COALESCE(NULLIF(name,''),student_id) AS display_name,
        student_id, banned FROM users
        WHERE COALESCE(user_type,'normal') <> 'guest'""").fetchall()
    # 提交总数（仅作展示）
    submits = {r['user_id']: r['c'] for r in conn.execute(
        "SELECT user_id, COUNT(*) c FROM records GROUP BY user_id")}
    conn.close()

    rows = []
    for u in users:
        d = ratings.get(u['id'], {})
        rows.append({
            'uid': u['id'], 'display_name': u['display_name'],
            'student_id': u['student_id'], 'banned': u['banned'],
            'rating': d.get('rating', BASE_RATING),
            'practice': d.get('practice', 0),
            'contest': d.get('contest', 0),
            'contrib': d.get('contrib', 0),
            'contrib_raw': d.get('contrib_raw', 0),
            'paper': d.get('paper', 0),
            'paper_cnt': d.get('paper_cnt', 0),
            'penalty': d.get('penalty', 0),
            'ac': d.get('ac', 0),
            'ct_cnt': d.get('ct_cnt', 0),
            'submits': submits.get(u['id'], 0),
        })
    rows.sort(key=lambda x: (-x['rating'], -x['ac'], -x['contrib'], x['display_name']))

    # 名次（同分同名次）
    prev = None
    for i, r in enumerate(rows):
        if r['rating'] != prev:
            r['rank'] = i + 1
            prev = r['rating']
        else:
            r['rank'] = rows[i - 1]['rank']
    return render_template('rank.html', ranks=rows,
                           base_rating=BASE_RATING, diff_score=DIFF_SCORE)


@app.route('/rating_help')
@login_required
def rating_help():
    """估值计算规则说明"""
    return render_template('rating_help.html',
                           base_rating=BASE_RATING, diff_score=DIFF_SCORE,
                           eff_step=EFF_STEP, eff_min=EFF_MIN,
                           ct_part=CT_PART_BASE, ct_rank=CT_RANK_MAX,
                           ct_acc=CT_ACC_MAX,
                           cb_upload=CB_UPLOAD_RATE, cb_inset=CB_IN_SET,
                           cb_decay=CB_DECAY_PER_DAY, cb_floor=CB_DECAY_FLOOR,
                           practice_divisor=PRACTICE_DIVISOR,
                           paper_mult=PAPER_RATE_MULT)





# ==========================================================
#              估 值（Rating）体系
# ==========================================================
# Rating = 基础分 + 刷题分 + 比赛分
#
# 【刷题分】—— 关键：同一题重复提交不增加估值
#   只有「首次 AC」那一刻计分，之后无论对错、提交多少次都不再加分。
#   每题得分 = 难度基础分 × 效率系数
#   效率系数随「首次 AC 之前的错误次数」递减（防止乱蒙刷分），
#   下限 0.3，保证认真做对的题始终有收益。
#
# 【比赛分】
#   每场 = 参与分 + 名次分 + 得分率分
#   参与分固定，名次越高得分越高，得分率越高得分越高。
#
# 【保底】Rating 不低于基础分，不会出现负增长。
# ==========================================================

BASE_RATING = 1000          # 初始估值

# 各难度首次 AC 的基础分
DIFF_SCORE = {
    '入门': 10,
    '普及−': 20,
    '普及/提高−': 35,
    '普及+/提高': 55,
    '提高+/省选−': 80,
    '省选/NOI−': 110,
    'NOI/NOI+/CTSC': 150,
}

# 效率系数参数
EFF_STEP = 0.15     # 每次错误扣减
EFF_MIN = 0.30      # 系数下限

# 比赛分参数
CT_PART_BASE = 20       # 参与分
CT_RANK_MAX = 150       # 名次分上限
CT_ACC_MAX = 80         # 得分率分上限

# 反作弊参数
ANTI_CHEAT_ON       = 1     # 1=开启（仅对限时比赛生效）
CHEAT_MAX_SWITCH    = 3     # 切出次数达到即判作弊
CHEAT_MAX_AWAY_SEC  = 5     # 单次切出超过该秒数即判作弊
CHEAT_PENALTY       = 100   # 作弊倒扣基础分
CHEAT_RECOVER_DAY   = 10    # 每天恢复分数
CHEAT_RANK_SCORE    = -1    # 作弊者在排名中显示的分数


def calc_penalty(conn, uid):
    """作弊惩罚剩余分：每笔扣分按天数恢复，扣完为止"""
    total = 0
    detail = []
    for r in conn.execute("SELECT * FROM user_penalties WHERE user_id=?", (uid,)).fetchall():
        days = 0
        d = _parse_dt(r['created_at'])
        if d:
            days = int((datetime.now() - d).total_seconds() // 86400)
        remain = max(0, int(r['points']) - days * CHEAT_RECOVER_DAY)
        if remain > 0:
            total += remain
            detail.append({'contest_id': r['contest_id'], 'reason': r['reason'],
                           'points': int(r['points']), 'remain': remain,
                           'days': days, 'created_at': r['created_at']})
        # 过期惩罚记录不在此清理：/rank 是 GET 读请求，绝不能在读路径 DELETE + commit
    return total, detail


def cheat_cfg(c):
    """读取某场比赛的反作弊配置，返回 (allow_resume, max_switch, max_away)
    allow_resume=0（默认，禁止中途退出）：学员主动离开答题页即锁定答卷，
        不可再次作答；已填内容保留，不扣分，比赛截止时自动提交，可被发布者豁免。
    allow_resume=1（放宽）：允许中途退出后继续作答（答案自动保存）。
    两种模式下，被反作弊检测到并达到阈值都会判定违规（锁定 + 扣分）。
    未单独配置的字段回落全局常量。"""
    allow_resume = 0
    try:
        if c['allow_resume'] is not None:
            allow_resume = int(c['allow_resume'])
        elif c['no_exit'] is not None:
            allow_resume = 0 if int(c['no_exit']) else 1
    except Exception:
        allow_resume = 0
    allow_resume = 1 if allow_resume else 0
    try:
        ms = int(c['cheat_max_switch']) if c['cheat_max_switch'] is not None else CHEAT_MAX_SWITCH
    except Exception:
        ms = CHEAT_MAX_SWITCH
    try:
        ma = int(c['cheat_max_away']) if c['cheat_max_away'] is not None else CHEAT_MAX_AWAY_SEC
    except Exception:
        ma = CHEAT_MAX_AWAY_SEC
    ms = max(1, min(100, ms))
    ma = max(1, min(600, ma))
    return allow_resume, ms, ma


def mark_cheat(conn, cid, uid, reason):
    """标记作弊：锁定答卷 + 记惩罚分（同一场比赛只记一次）"""
    part = conn.execute("SELECT * FROM contest_participants WHERE contest_id=? AND user_id=?",
                        (cid, uid)).fetchone()
    if not part:
        return False
    if part['cheated']:
        return False   # 已处理过，不重复扣分
    conn.execute("""UPDATE contest_participants
        SET cheated=1, locked=1, lock_kind='cheat', cheat_reason=?, cheat_at=? WHERE id=?""",
                 (reason, now_str(), part['id']))
    conn.execute("""INSERT INTO user_penalties (user_id, contest_id, points, reason, created_at)
        VALUES (?,?,?,?,?)""", (uid, cid, CHEAT_PENALTY, reason, now_str()))
    conn.commit()
    return True


def lock_paper(conn, cid, uid, reason):
    """只锁定答卷、不扣分（用于「主动中途退出」）。
    与 mark_cheat 的区别：不设 cheated、不写 user_penalties。
    已填答案保留在 contest_answers 中，比赛截止时自动提交，可被发布者豁免。"""
    part = conn.execute("SELECT * FROM contest_participants WHERE contest_id=? AND user_id=?",
                        (cid, uid)).fetchone()
    if not part:
        return False
    if int(part['locked'] or 0):
        return False      # 已锁定（含已判违规），不重复处理、不降级
    conn.execute("""UPDATE contest_participants
        SET locked=1, lock_kind='exit', cheat_reason=?, cheat_at=? WHERE id=?""",
                 (reason, now_str(), part['id']))
    conn.commit()
    return True


def auto_submit_ended(conn, cid):
    """比赛已结束时自动交卷：把尚未提交的参赛者（含被锁定的）标记为已提交。
    答案本来就实时保存在 contest_answers 里，这里只补 submitted 标记，
    保证「退出被锁」的选手在截止时也能正常出成绩。"""
    c = conn.execute("SELECT * FROM contests WHERE id=?", (cid,)).fetchone()
    if not c:
        return 0
    try:
        if contest_state(c) != 'ended':
            return 0
    except Exception:
        return 0
    rows = conn.execute(
        "SELECT id FROM contest_participants WHERE contest_id=? AND COALESCE(submitted,0)=0",
        (cid,)).fetchall()
    for r in rows:
        conn.execute("UPDATE contest_participants SET submitted=1, auto_submitted=1 WHERE id=?", (r['id'],))
    if rows:
        conn.commit()
    return len(rows)


# 贡献分参数
CB_UPLOAD_RATE  = 0.6   # 题目被选入主题库：难度基础分 × 该系数
CB_IN_SET       = 15    # 题目入选一个官方题单的加分
CB_PAPER = 20.0  # 高级团队出卷审核通过的作者贡献分（原始分，受衰减）
CB_DECAY_PER_DAY = 0.015  # 每日衰减比例（1.5%/天）
CB_DECAY_FLOOR  = 0.0   # 衰减下限：0 表示可以完全衰减到 0

# 刷题分缩放：原始分 ÷ 该系数 后计入估值
PRACTICE_DIVISOR = 10.0

# 刷卷分：每套卷按「得分率 × 该系数」计入（86% -> 86 分）
PAPER_RATE_MULT = 100.0


def diff_score(d):
    return DIFF_SCORE.get(d or '', 10)


def efficiency(wrong_before):
    """首次 AC 前的错误次数 → 效率系数"""
    return max(EFF_MIN, 1.0 - EFF_STEP * max(0, int(wrong_before or 0)))


def norm_dt(txt):
    """把时间字符串归一化为 'YYYY-MM-DD HH:MM'
    重点：HTML <input type="datetime-local"> 提交的是 'YYYY-MM-DDTHH:MM'，
    其中的字母 T 若与 'YYYY-MM-DD HH:MM' 做字符串比较会出错
    （'T'(84) > ' '(32)），导致比赛永远显示"未开始"。
    """
    if not txt:
        return ''
    t = str(txt).strip()
    if len(t) > 10 and t[10] in ('T', 't'):
        t = t[:10] + ' ' + t[11:]
    return t[:16]


def _parse_dt(txt):
    """把 'YYYY-MM-DD HH:MM' / 'YYYY-MM-DDTHH:MM' 解析成 datetime，失败返回 None"""
    if not txt:
        return None
    t = norm_dt(txt)
    for fmt in ('%Y-%m-%d %H:%M:%S', '%Y-%m-%d %H:%M', '%Y-%m-%d'):
        try:
            return datetime.strptime(t[:19], fmt)
        except Exception:
            continue
    return None


def decay_factor(when, rate=None, floor=None):
    """按距离获得时间的天数衰减；未知时间按不衰减处理
    rate  : 每天衰减比例，默认 CB_DECAY_PER_DAY
    floor : 衰减下限，默认 CB_DECAY_FLOOR（0 = 可衰减到 0）"""
    rate = CB_DECAY_PER_DAY if rate is None else rate
    floor = CB_DECAY_FLOOR if floor is None else floor
    d = _parse_dt(when)
    if not d:
        return 1.0
    days = (datetime.now() - d).total_seconds() / 86400.0
    if days <= 0:
        return 1.0
    return max(floor, 1.0 - rate * days)


def contest_decay_base(conn, cid, c_row=None, joined_at=None):
    """比赛分的衰减起算时间：
    优先用比赛结束时间；比赛尚未结束则不衰减（返回 None）。"""
    c = c_row
    if c is None:
        c = conn.execute("SELECT * FROM contests WHERE id=?", (cid,)).fetchone()
    if not c:
        return joined_at
    try:
        end = c['end_time']
    except Exception:
        end = None
    if end:
        d = _parse_dt(end)
        if d is not None:
            # 还没结束 -> 不衰减
            if d > datetime.now():
                return None
            return end
    try:
        st = c['start_time']
    except Exception:
        st = None
    if st:
        d = _parse_dt(st)
        if d is not None and d <= datetime.now():
            return st
    return joined_at or c['created_at']


def calc_paper_scores(conn):
    """刷卷分：每套已提交的试卷，按「得分率 × PAPER_RATE_MULT」计入
    同一套卷允许多轮作答，取【最高得分率】那一轮（不重复累加）。
    返回 {uid: {'score': 总分, 'cnt': 卷数, 'items': [...]}}"""
    result = {}

    def slot(uid):
        return result.setdefault(uid, {'score': 0.0, 'cnt': 0, 'items': []})

    pmap = {}
    _normal_tids = normal_team_ids(conn)
    try:
        for r in conn.execute("SELECT id, title, team_id FROM papers"):
            # TEAM_TIER_V1：普通团队内的试卷不增加刷卷估值
            try:
                if (r['team_id'] or 0) in _normal_tids:
                    continue
            except Exception:
                pass
            pmap[r['id']] = (r['title'] or ('试卷 #' + str(r['id'])))
    except Exception:
        return result

    try:
        rows = conn.execute("""
            SELECT paper_id, user_id, attempt, total_score, full_score, submitted_at
            FROM paper_sessions
            WHERE submitted_at IS NOT NULL AND submitted_at <> ''""").fetchall()
    except Exception:
        return result

    # 同一 (用户,试卷) 取最高得分率
    best = {}
    for r in rows:
        uid = r['user_id']
        pid = r['paper_id']
        full = float(r['full_score'] or 0)
        got = float(r['total_score'] or 0)
        if full <= 0:
            continue
        rate = got / full
        if rate > 1.0:        # 附加题可能超满分，封顶 100%
            rate = 1.0
        if rate < 0:
            rate = 0.0
        key = (uid, pid)
        cur = best.get(key)
        if cur is None or rate > cur['rate']:
            best[key] = {'rate': rate, 'got': got, 'full': full,
                         'attempt': r['attempt'], 'when': r['submitted_at']}

    for (uid, pid), v in best.items():
        if pid not in pmap:
            continue
        gain = round(v['rate'] * PAPER_RATE_MULT, 1)
        d = slot(uid)
        d['score'] += gain
        d['cnt'] += 1
        d['items'].append({
            'pid': pid, 'title': pmap.get(pid, '试卷 #' + str(pid)),
            'rate': round(v['rate'] * 100, 1),
            'got': round(v['got'], 1), 'full': round(v['full'], 1),
            'attempt': v['attempt'], 'gain': gain, 'when': v['when'],
        })

    for uid in result:
        result[uid]['items'].sort(key=lambda x: -x['gain'])
        result[uid]['score'] = round(result[uid]['score'], 1)
    return result


def calc_contributions(conn):
    """计算所有用户的贡献分（含每日衰减）
    返回 {uid: {'score': 衰减后总分, 'raw': 原始总分,
                'upload': 出题部分, 'inset': 入选题单部分, 'items': [...]}}"""
    result = {}

    def slot(uid):
        return result.setdefault(uid, {'score': 0.0, 'raw': 0.0,
                                       'upload': 0.0, 'inset': 0.0, 'items': []})

    # ---------- 1. 出题「被选进主题库」才加分 ----------
    # 说明：出题并通过审核本身不再加分；只有管理员把该题选入主题库
    #      （in_main_bank=1，对所有人可见）才给作者记贡献分。
    try:
        qrows = conn.execute("""
            SELECT id, title, difficulty, uploader_id, verified_at, upload_time,
                   in_main_bank, team_id
            FROM questions WHERE verified=1 AND COALESCE(in_main_bank,0)=1""").fetchall()
    except Exception:
        qrows = []
    _normal_tids = normal_team_ids(conn)
    for q in qrows:
        uid = q['uploader_id']
        if not uid:
            continue
        # TEAM_TIER_V1：普通团队内的题目不增加估值
        try:
            if (q['team_id'] or 0) in _normal_tids:
                continue
        except Exception:
            pass
        base = diff_score(q['difficulty']) * CB_UPLOAD_RATE
        when = q['verified_at'] or q['upload_time']
        f = decay_factor(when)
        got = base * f
        d = slot(uid)
        d['score'] += got
        d['raw'] += base
        d['upload'] += got
        d['items'].append({
            'type': '选入题库', 'title': q['title'] or ('#' + str(q['id'])),
            'difficulty': q['difficulty'], 'base': round(base, 1),
            'factor': round(f, 3), 'got': round(got, 1), 'when': when,
        })

    # ---------- 2. 入选官方题单 ----------
    srows = conn.execute("""
        SELECT psi.question_id, ps.created_at AS when_at, q.uploader_id,
               q.title, ps.name AS set_name
        FROM problem_set_items psi
        JOIN problem_sets ps ON ps.id = psi.set_id
        JOIN questions q ON q.id = psi.question_id
        WHERE ps.is_official=1 AND q.verified=1""").fetchall()
    for r in srows:
        uid = r['uploader_id']
        if not uid:
            continue
        base = CB_IN_SET
        when = r['when_at']
        f = decay_factor(when)
        got = base * f
        d = slot(uid)
        d['score'] += got
        d['raw'] += base
        d['inset'] += got
        d['items'].append({
            'type': '入选题单', 'title': (r['title'] or '') + ' → ' + (r['set_name'] or ''),
            'difficulty': '', 'base': round(base, 1),
            'factor': round(f, 3), 'got': round(got, 1), 'when': when,
        })

    # ---------- 3. 出试卷贡献分：仅高级团队 + 审核通过 ----------
    # 团队内部题库/普通团队不加；只有高级团队且出卷审核通过的卷才给作者记贡献分
    _adv_tids = set(r['id'] for r in conn.execute(
        "SELECT id FROM teams WHERE COALESCE(level,'normal')='advanced'"))
    try:
        _prows = conn.execute("""SELECT id, title, owner_id, created_at, team_id, review_state
            FROM papers WHERE COALESCE(review_state,'approved')='approved'""").fetchall()
    except Exception:
        _prows = []
    for p in _prows:
        uid = p['owner_id']
        if not uid or (p['team_id'] or 0) not in _adv_tids:
            continue
        base = CB_PAPER
        f = decay_factor(p['created_at'])
        got = base * f
        d = slot(uid)
        d['score'] += got
        d['raw'] += base
        d['upload'] += got
        d['items'].append({
            'type': '高级团队出卷', 'title': p['title'] or ('试卷 #' + str(p['id'])),
            'difficulty': '', 'base': round(base, 1),
            'factor': round(f, 3), 'got': round(got, 1), 'when': p['created_at'],
        })

    # ---------- 4. 比赛贡献分：主管理员审核时裁定的分数 ----------
    # 非主管理员出比赛需主管理员审核题目、裁定贡献分；主管理员本人不参与估值排名
    try:
        _crows = conn.execute("""SELECT id, title, owner_id, created_at, award_cb, review_state
            FROM contests WHERE COALESCE(review_state,'approved')='approved'
            AND COALESCE(award_cb,0) > 0""").fetchall()
    except Exception:
        _crows = []
    for c in _crows:
        uid = c['owner_id']
        if not uid:
            continue
        try:
            base = float(c['award_cb'] or 0)
        except Exception:
            continue
        f = decay_factor(c['created_at'])
        got = base * f
        d = slot(uid)
        d['score'] += got
        d['raw'] += base
        d['upload'] += got
        d['items'].append({
            'type': '比赛裁定', 'title': c['title'] or ('比赛 #' + str(c['id'])),
            'difficulty': '', 'base': round(base, 1),
            'factor': round(f, 3), 'got': round(got, 1), 'when': c['created_at'],
        })

    # 主管理员完全不参与贡献分/估值（个人主页也不显示）
    try:
        _admin_ids = set(r['id'] for r in conn.execute(
            "SELECT id FROM users WHERE student_id='admin'"))
        for _aid in _admin_ids:
            result.pop(_aid, None)
    except Exception:
        pass

    for uid in result:
        result[uid]['items'].sort(key=lambda x: -x['got'])
    return result


def calc_contest_items(conn, uid=None):
    """比赛分明细（含衰减），uid 为空则返回全部"""
    cmeta = {r['id']: r for r in conn.execute("SELECT * FROM contests")}
    pnum = {r['contest_id']: r['c'] for r in conn.execute(
        "SELECT contest_id, COUNT(*) c FROM contest_participants GROUP BY contest_id")}
    full = {r['contest_id']: (r['s'] or 0) for r in conn.execute(
        "SELECT contest_id, SUM(score) s FROM contest_problems GROUP BY contest_id")}
    pjoin = {(r['contest_id'], r['user_id']): r['joined_at'] for r in conn.execute(
        "SELECT contest_id, user_id, joined_at FROM contest_participants")}

    _sql = ("SELECT contest_id, user_id, "
            "SUM(COALESCE(judge_score, auto_score, 0)) t "
            "FROM contest_answers GROUP BY contest_id, user_id")
    scores = {}
    for r in conn.execute(_sql):
        scores.setdefault(r['contest_id'], []).append((r['user_id'], r['t'] or 0))

    cheaters = set()
    for r in conn.execute("SELECT contest_id, user_id FROM contest_participants WHERE cheated=1"):
        cheaters.add((r['contest_id'], r['user_id']))
    for cid in list(scores.keys()):
        scores[cid] = [(u, t) for (u, t) in scores[cid] if (cid, u) not in cheaters]

    out = {}
    for cid, lst in scores.items():
        n = max(1, pnum.get(cid, len(lst)))
        fmax = full.get(cid, 0)
        lst.sort(key=lambda x: -x[1])
        rank = 0
        prev = None
        for i, (u, tot) in enumerate(lst):
            if tot != prev:
                rank = i + 1
                prev = tot
            raw = (CT_PART_BASE
                   + (n - rank + 1) / float(n) * CT_RANK_MAX
                   + min(1.0, (tot / float(fmax)) if fmax > 0 else 0.0) * CT_ACC_MAX)
            when = contest_decay_base(conn, cid, cmeta.get(cid), pjoin.get((cid, u)))
            f = decay_factor(when)
            cc = cmeta.get(cid)
            title = ''
            if cc is not None:
                try:
                    title = cc['title'] or ''
                except Exception:
                    title = ''
            out.setdefault(u, []).append({
                'cid': cid, 'title': title or ('比赛 #' + str(cid)),
                'rank': rank, 'people': n,
                'raw': round(raw, 1), 'factor': round(f, 3),
                'got': round(raw * f, 1), 'when': when,
            })
    if uid is None:
        return out
    return out.get(uid, [])


def calc_one_contribution(conn, uid):
    d = calc_contributions(conn)
    return d.get(uid, {'score': 0.0, 'raw': 0.0, 'upload': 0.0,
                       'inset': 0.0, 'items': []})


_RATING_CACHE = {'ts': 0.0, 'data': None}
_RATING_LOCK = threading.Lock()
RATING_CACHE_TTL = _env_int('CLASS_WEB_RATING_TTL', 10, 0, 600)


def invalidate_rating_cache():
    with _RATING_LOCK:
        _RATING_CACHE['ts'] = 0.0
        _RATING_CACHE['data'] = None


def calc_all_ratings(conn):
    """批量计算所有未被封禁用户的估值（短 TTL 缓存，避免每请求全表聚合）"""
    _now = time.time()
    if RATING_CACHE_TTL > 0:
        with _RATING_LOCK:
            if _RATING_CACHE['data'] is not None and _now - _RATING_CACHE['ts'] < RATING_CACHE_TTL:
                return _RATING_CACHE['data']
    # ---------- 1. 刷题分：仅统计「首次 AC」 ----------
    # TEAM_TIER_V1：普通团队内的题目不增加刷题估值
    _normal_tids = normal_team_ids(conn)
    if _normal_tids:
        _ph = ','.join('?' * len(_normal_tids))
        _skip_qids = set(r['id'] for r in conn.execute(
            "SELECT id FROM questions WHERE team_id IN (%s)" % _ph,
            tuple(_normal_tids)))
    else:
        _skip_qids = set()
    # 每个 (用户,题目) 组合第一次 AC 的记录 id
    first_ac = conn.execute("""
        SELECT user_id, question_id, MIN(id) AS fid
        FROM records WHERE correct=1
        GROUP BY user_id, question_id""").fetchall()
    if _skip_qids:
        first_ac = [r for r in first_ac if r['question_id'] not in _skip_qids]

    # 首次 AC 之前的错误次数（id 更小的必然都是 correct=0）
    wrong_map = {}
    for r in conn.execute("""
        SELECT r.user_id, r.question_id, COUNT(*) AS w
        FROM records r
        JOIN (SELECT user_id, question_id, MIN(id) f
              FROM records WHERE correct=1 GROUP BY user_id, question_id) f
          ON f.user_id=r.user_id AND f.question_id=r.question_id
        WHERE r.id < f.f
        GROUP BY r.user_id, r.question_id"""):
        wrong_map[(r['user_id'], r['question_id'])] = r['w']

    # 题目难度
    qdiff = {r['id']: r['difficulty'] for r in conn.execute("SELECT id,difficulty FROM questions")}

    practice = {}   # uid -> [分数, AC题数]
    for r in first_ac:
        uid, qid = r['user_id'], r['question_id']
        w = wrong_map.get((uid, qid), 0)
        sc = diff_score(qdiff.get(qid)) * efficiency(w)
        p = practice.setdefault(uid, [0.0, 0])
        p[0] += sc
        p[1] += 1

    # ---------- 2. 比赛分 ----------
    contest = {}    # uid -> [分数, 参赛场数]
    contest_items = {}   # uid -> [明细...]
    # 每场参赛人数
    pnum = {}
    for r in conn.execute("""SELECT contest_id, COUNT(*) c FROM contest_participants
                             GROUP BY contest_id"""):
        pnum[r['contest_id']] = r['c']
    # 每场满分
    full = {}
    for r in conn.execute("""SELECT contest_id, SUM(score) s FROM contest_problems
                             GROUP BY contest_id"""):
        full[r['contest_id']] = r['s'] or 0
    # 每场元信息（用于衰减起算）
    cmeta = {}
    for r in conn.execute("SELECT * FROM contests"):
        cmeta[r['id']] = r
    # 参赛时间
    pjoin = {}
    for r in conn.execute("SELECT contest_id, user_id, joined_at FROM contest_participants"):
        pjoin[(r['contest_id'], r['user_id'])] = r['joined_at']

    # 每场每人总分
    scores = {}     # cid -> [(uid, total)]
    _sql = ("SELECT contest_id, user_id, "
            "SUM(COALESCE(judge_score, auto_score, 0)) t "
            "FROM contest_answers GROUP BY contest_id, user_id")
    for r in conn.execute(_sql):
        scores.setdefault(r['contest_id'], []).append((r['user_id'], r['t'] or 0))

    # 作弊者不参与比赛分计算与排名
    cheaters = set()
    for r in conn.execute("SELECT contest_id, user_id FROM contest_participants WHERE cheated=1"):
        cheaters.add((r['contest_id'], r['user_id']))
    for cid in list(scores.keys()):
        scores[cid] = [(u, t) for (u, t) in scores[cid] if (cid, u) not in cheaters]

    for cid, lst in scores.items():
        n = max(1, pnum.get(cid, len(lst)))
        fmax = full.get(cid, 0)
        # 按总分降序排名（同分同名次）
        lst.sort(key=lambda x: -x[1])
        rank = 0
        prev = None
        for i, (uid, tot) in enumerate(lst):
            if tot != prev:
                rank = i + 1
                prev = tot
            rank_score = (n - rank + 1) / float(n) * CT_RANK_MAX
            acc = (tot / float(fmax)) if fmax > 0 else 0.0
            acc_score = min(1.0, acc) * CT_ACC_MAX
            raw_gain = CT_PART_BASE + rank_score + acc_score

            # 比赛分衰减：以比赛结束时间为起算，未结束则不衰减
            base_when = contest_decay_base(conn, cid, cmeta.get(cid),
                                           pjoin.get((cid, uid)))
            f = decay_factor(base_when)
            gain = raw_gain * f

            c = contest.setdefault(uid, [0.0, 0])
            c[0] += gain
            c[1] += 1

            ct_name = ''
            cc = cmeta.get(cid)
            if cc is not None:
                try:
                    ct_name = cc['title'] or ''
                except Exception:
                    ct_name = ''
            contest_items.setdefault(uid, []).append({
                'cid': cid, 'title': ct_name or ('比赛 #' + str(cid)),
                'rank': rank, 'people': n,
                'raw': round(raw_gain, 1), 'factor': round(f, 3),
                'got': round(gain, 1), 'when': base_when,
            })

    # ---------- 3. 刷卷分 ----------
    pap = calc_paper_scores(conn)

    # ---------- 4. 汇总（含贡献分） ----------
    contrib = calc_contributions(conn)
    users = conn.execute("""SELECT id, student_id, banned FROM users
        WHERE COALESCE(user_type,'normal') <> 'guest'""").fetchall()
    out = {}
    for u in users:
        uid = u['id']
        # TEAM_TIER_V1：主管理员完全不参与估值排名
        try:
            _is_main_admin = (u['student_id'] == 'admin')
        except Exception:
            _is_main_admin = False
        if _is_main_admin:
            continue
        ps = practice.get(uid, [0.0, 0])
        cs = contest.get(uid, [0.0, 0])
        cb = contrib.get(uid, {'score': 0.0, 'raw': 0.0, 'items': []})
        pm = pap.get(uid, {'score': 0.0, 'cnt': 0, 'items': []})
        # 刷题分：原始分 ÷ PRACTICE_DIVISOR 后计入
        p_score = round(ps[0] / PRACTICE_DIVISOR, 1)
        p_raw = round(ps[0], 1)
        c_score = round(cs[0], 1)
        b_score = round(cb['score'], 1)
        m_score = round(pm['score'], 1)
        pen = calc_penalty(conn, uid)[0]
        total = BASE_RATING + p_score + c_score + b_score + m_score - pen
        out[uid] = {
            'rating': int(round(total)),
            'penalty': pen,
            'practice': p_score,
            'practice_raw': p_raw,
            'contest': c_score,
            'contrib': b_score,
            'contrib_raw': round(cb['raw'], 1),
            'contrib_items': len(cb['items']),
            'paper': m_score,
            'paper_cnt': pm['cnt'],
            'paper_items': pm['items'],
            'contest_raw': round(sum(i['raw'] for i in contest_items.get(uid, [])), 1),
            'ac': ps[1],
            'ct_cnt': cs[1],
            'banned': u['banned'],
        }
    with _RATING_LOCK:
        _RATING_CACHE['ts'] = _now
        _RATING_CACHE['data'] = out
    return out


def calc_one_rating(conn, uid):
    d = calc_all_ratings(conn)
    return d.get(uid, {'rating': BASE_RATING, 'practice': 0, 'practice_raw': 0,
                       'contest': 0,
                       'contrib': 0, 'contrib_raw': 0, 'contrib_items': 0,
                       'paper': 0, 'paper_cnt': 0, 'paper_items': [],
                       'penalty': 0, 'ac': 0, 'ct_cnt': 0, 'banned': 0})


def rating_breakdown(conn, uid):
    """个人主页用：返回刷题分的逐题构成"""
    rows = conn.execute("""
        SELECT r.question_id, MIN(r.id) AS fid
        FROM records r WHERE r.user_id=? AND r.correct=1
        GROUP BY r.question_id""", (uid,)).fetchall()
    qmap = {q['id']: q for q in conn.execute("SELECT id,title,difficulty FROM questions")}
    out = []
    for r in rows:
        qid = r['question_id']
        w = conn.execute("""SELECT COUNT(*) c FROM records
            WHERE user_id=? AND question_id=? AND id<?""", (uid, qid, r['fid'])).fetchone()['c']
        q = qmap.get(qid)
        if not q:
            continue
        out.append({
            'qid': qid, 'title': q['title'], 'difficulty': q['difficulty'],
            'wrong': w, 'eff': efficiency(w),
            'score': round(diff_score(q['difficulty']) * efficiency(w), 1),
        })
    out.sort(key=lambda x: -x['score'])
    return out


# ==========================================================
#                    比 赛 模 块
# ==========================================================

def is_reviewer():
    """是否具备审核权限（主管理员 or 副管理员）"""
    return current_user.is_authenticated and (current_user.is_admin or getattr(current_user, 'is_subadmin', False))


def is_main_admin():
    return current_user.is_authenticated and current_user.is_admin


app.jinja_env.globals['is_reviewer'] = is_reviewer


def can_publish_contest():
    return current_user.is_authenticated and (current_user.is_admin or _user_can_publish(current_user.id))


def _user_can_publish(uid):
    conn = get_db()
    row = conn.execute("SELECT can_publish FROM users WHERE id=?", (uid,)).fetchone()
    conn.close()
    return bool(row and row['can_publish'])


def is_contest_judge(contest_id, uid=None):
    uid = uid or current_user.id
    conn = get_db()
    row = conn.execute("SELECT * FROM contest_judges WHERE contest_id=? AND user_id=?", (contest_id, uid)).fetchone()
    conn.close()
    return bool(row)


def contest_state(c):
    """pending 未开始 / running 进行中 / ended 已结束 / open 练习随时
    注意：必须用 datetime 对象比较，不能直接比字符串——
    datetime-local 存进来是 'YYYY-MM-DDTHH:MM'，与 now 的空格格式无法正确排序。
    """
    if c['ctype'] != 'timed':
        return 'open'
    now = datetime.now()
    st = _parse_dt(c['start_time'])
    et = _parse_dt(c['end_time'])
    if st and now < st:
        return 'pending'
    if et and now > et:
        return 'ended'
    return 'running'


app.jinja_env.globals['contest_state'] = contest_state



# ==================== UNIFY_IMPORT_V1 统一导入引擎 ====================
import re as _unify_re
import json as _json

UNIFY_HELP = r"""你是一个平台的题目转换助手：
请一定写完整简单易懂的题目解析，且在用户无特殊说明时禁止擅自更改或不写解析。
请回答前先问用户要出到网站上的哪里（题库 / 文本快速录题 / 校本资源批量导入 / 比赛或试卷出题 / 试卷），各处要求不同。
不要猜不懂的地方：第一遍先给出你识别/已知的题目信息让用户浏览纠错，仅在用户明确同意后才开始转换。
把配图给用户；解析要写出「为什么这么做」和完整过程，不要只给结论；仔细检查答案、不要盲信原题答案，发现错误及时提出。
一道题有多个空请出成多小题，不要滥用 special judge。
【统一导入格式 · 全平台通用】

一、基本规则
1. 每行一道题，# 开头的行是注释，会被跳过。
2. 字段之间用两个冒号 :: 分隔，单冒号 : 无效；不要用中文冒号 ：。
3. 每行固定 5 个必填字段，顺序：类型::题名::题干::答案::分值。
4. 题名不能为空，建议 10 字以内。
5. 题干可写 $...$ 行内公式、$$...$$ 独立公式；题干内换行写成 \n，不要真的换行。
6. 分值是数字，可带小数，如 10、2.5。

二、七种题型的答案写法
【C 选择题】
格式：C::题名::题干::答案::分值::A选项::B选项::C选项::D选项
答案只写 A、B、C、D 中的一个字母，不写「B选项」「答案B」。
例：C::有理数加法::计算 $(-12)+7$::A::10::-5::-19::19::A

【F 填空题·精确匹配】
格式：F::题名::题干::答案::分值
多个等价答案用分号 ; 分隔，命中任意一个即判对。
例：F::科学记数法::用科学记数法表示 $0.000308$::3.08×10^-4;3.08e-4::10

【F2 填空题·数值区间】
格式：F2::题名::题干::规则::分值
规则写法：-1<x<0、0<=x<=100、>=60、x<=-3、-1~0。
例：F2::负有理数::写出一个大于-1且小于0的负有理数::-1<x<0::10

【F3 填空题·关键词组】
格式：F3::题名::题干::规则::分值
规则写法：&& 分隔多个要点组，组内用 | 分隔同义词，每组都要命中一个。
例：F3::负数意义::-30g 表示什么::少|不足|低于&&30::10

【J 解答题·关键串】
格式：J::题名::题干::关键串::分值
学生作答中包含任意一个关键串即判对；多个关键串用分号 ; 分隔。
例：J::分数加法::计算 $\frac{1}{2}+\frac{1}{3}$ 等于多少::5/6;六分之五::10

【J2 解答题·给分点】
格式：J2::题名::题干::给分点::分值
给分点写法：关键串@分值；多个给分点用 § 分隔（也可用 ;;），不要用单竖线 | —— 绝对值 |x| 里的竖线会被误判。
全部给分点命中（拿满分）才算 AC、才计入估值。
例：J2::古诗默写::默写《静夜思》前两句::床前明月光@5§疑是地上霜@5::10

【S 主观题·学生自评】
格式：S::题名::题干::::分值
答案段留空：题名、题干、分值之间连写两个 ::，答案段不写任何内容。
学生提交后看解析和评分标准自己打分；未判完下次可继续判。
例：S::证明题::证明三角形内角和180度，写出完整过程::::20

三、多小问（一题多问）怎么写
1. 在题干里用 [1][2][3] 标出每一问。
2. 在答案段用双竖线 || 按顺序写出每一问的答案。
3. 在分值段用逗号 , 按顺序写出每一问的分值；不写逗号则平均分配。
4. 小问答案必须用双竖线 ||；给分点之间只用 §（或 ;;），单竖线 | 仅用于绝对值 |x| 这类数学写法。
5. 选择题也能多小问：在 4 个选项字段里各写一组，每组内部用 || 按小问顺序拆开，段数必须等于小问数。
   格式：C::题名::题干::答案1||答案2::分值1,分值2::A组1||A组2::B组1||B组2::C组1||C组2::D组1||D组2
   例：C::阅读三问::...[1]问一[2]问二::D||C::2,3::甲1||甲2::乙1||乙2::丙1||丙2::丁1||丁2
例：J::二次函数::$[1]$求对称轴[2]$求顶点::x=1||(1,-4)::5,5

三之二、答案必须写进「答案段」（最严重错误，务必遵守）
- 选择题、填空题（F/F2/F3）、解答题（J/J2）必须有非空答案段，按上面格式写。
- 有多个空/多小问时，每一问的答案都要写进答案段并用 || 分隔；禁止把答案只写在 ::#解析 里。
- 只有真正无法机器判定的题（如要求写出完整证明过程）才用 S；S 的答案段才留空，并用 ::@评分标准 写明给分点。
- 答案段为空而题型不是 S，会导致系统把答对的题判成 0 分——绝对禁止。
- 等价答案写进答案段用分号 ; 分隔（如 ④ 与 4、10 与 -4），不要依赖解析兜底。

四、行尾可选标记（写在行尾，多个标记顺序随意）
::#解析内容   本题解析，报告页开启「显示解析」后可见；必须写完整、简单易懂、含推导过程
::@评分标准   主观题自评标准，学生作答完成后才显示
::%科目       题库用，如 ::%数学；不写默认「未分类」
::^难度       题库用，如 ::^入门；不写默认「入门」
难度可填：入门、普及−、普及/提高−、普及+/提高、提高+/省选−、省选/NOI−、NOI/NOI+/CTSC

五、引用题库已有题
格式：T题号 分值
例：T00007 10
只能引用题库中已审核通过的选择题、填空题、解答题。

六、最容易写错的 7 处
1. 用单冒号 : 或中文冒号 ：分隔 → 必须双冒号 ::
2. 选择题答案写「B选项」→ 只写字母 B
3. 小问答案用单竖线 | → 必须双竖线 ||；给分点分隔符改用 §
4. 主观题答案段写「无」或 0 → 必须留空，连写两个 ::
5. 题干里真的换行 → 改写成 \n
6. 多小问选择题只写一组选项 → 必须写 4 组，每组用 || 拆成和小问数一样多的段
7. 把答案只写进 ::#解析、答案段留空（非 S 题）→ 必须把答案写进答案段，解析里也要写完整过程
"""

_UNIFY_TAGS = (('::#', 'explanation'), ('::@', 'grading'),
               ('::%', 'subject'), ('::^', 'difficulty'))


def _unify_peel(line):
    """按「最靠右」的标记逐个剥离：::# 的值里可能还跟着 ::@ / ::% / ::^"""
    tags = {'explanation': '', 'grading': '', 'subject': '', 'difficulty': ''}
    while True:
        found = [(line.rfind(m), m, k) for m, k in _UNIFY_TAGS if line.rfind(m) >= 0]
        if not found:
            break
        pos, mark, key = max(found)
        val = line[pos + len(mark):].strip()
        line = line[:pos].strip()
        tags[key] = val + ('\n' + tags[key] if tags[key] else '')
    return line, tags


def _unify_parts(stem, answer, score_str):
    """解析 [1][2] 小问 -> (纯题干, parts_json, 主答案, 总分)"""
    marks = list(_unify_re.finditer(r'\[(\d+)\]', stem))
    if not marks:
        # SCORE_IMPORT_V1：无小问的分值也走统一规范化，避免负数/科学计数法静默回退 10
        return stem, '', answer, _score2(score_str, 10.0)
    pieces = []
    for i, m in enumerate(marks):
        end = marks[i + 1].start() if i + 1 < len(marks) else len(stem)
        pieces.append(stem[m.end():end].strip())
    ans_list = [x.strip() for x in answer.split('||')]
    if ',' in score_str:
        sc_list = [x.strip() for x in score_str.split(',')]
    else:
        try:
            total_sc = round(float(score_str), 2)
        except Exception:
            total_sc = 10.0
        avg = round(total_sc / len(pieces), 2)
        sc_list = [avg] * len(pieces)
        # SCORE_IMPORT_V1：最后一问补余数，保证各问之和精确等于题总分
        # （原来 10 分÷3 问 = 3.33×3 = 9.99，凭空少 0.01 分）
        sc_list[-1] = round(total_sc - round(avg * (len(pieces) - 1), 2), 2)
    # 逗号显式写分值的情况也要规范化为 2 位小数
    sc_list = [_score2(x, 10) for x in sc_list]
    parts = []
    for i, piece in enumerate(pieces):
        parts.append({'stem': piece or ('第%d问' % (i + 1)),
                      'ans': ans_list[i] if i < len(ans_list) else '',
                      'score': sc_list[i] if i < len(sc_list) else sc_list[-1],
                      'type': 'fill'})
    pure = _unify_re.sub(r'\[\d+\]', '', stem).strip()
    try:
        total = round(sum(float(x) for x in sc_list), 2)
    except Exception:
        total = _score2(score_str or 10)
    return pure, _json.dumps(parts, ensure_ascii=False), (ans_list[0] if ans_list else ''), total


def _unify_old_bank(line):
    raw = [x.strip() for x in line.split('::')]
    if len(raw) < 6 or raw[0].upper() not in ('C', 'F', 'F2', 'F3', 'S', 'S2'):
        return line
    if raw[3] not in DIFFICULTIES:
        return line
    kind, subj, title, diff = raw[:4]
    rest = raw[4:]
    n = 6 if kind.upper() == 'C' else 2
    if len(rest) < n:
        return line
    tail = rest[-n:]
    body = '::'.join(rest[:-n])
    tag = {'S': 'J', 'S2': 'J2'}.get(kind.upper(), kind.upper())
    if tag == 'C':
        a, b, c, d, ans, exp = tail
        return '::'.join([tag, title, body, ans, '10', a, b, c, d,
                          '#' + exp, '%' + subj, '^' + diff])
    ans, exp = tail
    return '::'.join([tag, title, body, ans, '10', '#' + exp, '%' + subj, '^' + diff])


def _unify_old_choice(line):
    raw = [x.strip() for x in line.split('::')]
    # 新格式选择题第 4 段就是答案 A/B/C/D，不能当旧格式重排
    if (len(raw) == 9 and raw[0].upper() == 'C'
            and raw[7].upper() in ('A', 'B', 'C', 'D')
            and _unify_re.match(r'^\d+(\.\d+)?$', raw[8])):
        _, title, body, a, b, c, d, ans, sc = raw
        return '::'.join(['C', title, body, ans, sc, a, b, c, d])
    return line


def parse_unified(text, sep='::', mode='config'):
    """统一解析：返回 (problems, errors)，问题 dict 字段兼容题库/试卷/比赛/校本。"""
    problems, errors = [], []
    conn = get_db()
    for idx, raw_line in enumerate((text or '').splitlines()):
        line = raw_line.strip()
        mref = _unify_re.match(r'^#?T(\d{1,6})[\s,，]+(\d+)$', line)
        if mref:
            qid, sc = int(mref.group(1)), int(mref.group(2))
            q = conn.execute("SELECT * FROM questions WHERE id=? AND verified=1 "
                             "AND qtype IN ('choice','fill','special')", (qid,)).fetchone()
            if not q:
                errors.append('第%d行：题库无 #T%05d（或为主观题/未审核）' % (idx + 1, qid))
                continue
            problems.append({'qtype': q['qtype'], 'title': q['title'], 'content': q['question'],
                             'option_a': q['option_a'] or '', 'option_b': q['option_b'] or '',
                             'option_c': q['option_c'] or '', 'option_d': q['option_d'] or '',
                             'answer': q['answer'] or '', 'score': sc, 'ref_qid': qid,
                             'alt_answers': q['alt_answers'] or '', 'judge_mode': q['judge_mode'] or 1,
                             'rubric': q['rubric'] or '', 'explanation': q['explanation'] or '',
                             'grading': '', 'parts': q['parts'] or '',
                             'subject': q['subject'] or '', 'difficulty': q['difficulty'] or ''})
            continue
        if not line or line.startswith('#'):
            continue
        # 先迁移旧格式，再剥离尾部标记（迁移会新增 ::% / ::^ / ::#）
        line = _unify_old_choice(_unify_old_bank(line))
        line, tags = _unify_peel(line)
        raw = [x.strip() for x in line.split('::')]
        if len(raw) < 5:
            errors.append('第%d行：字段不足，最少 类型::题名::题干::答案::分值（当前%d段）'
                          % (idx + 1, len(raw)))
            continue
        tag, title, stem, ans, score_s = raw[0].upper(), raw[1], raw[2], raw[3], raw[4]
        extra = [unescape_import_nl(x) for x in raw[5:]]  # NL_IMPORT_V1: 选项内字面 \n 也还原
        if not title:
            errors.append('第%d行：题名不能为空' % (idx + 1))
            continue
        stem = unescape_import_nl(stem)  # NL_IMPORT_V1: 字面 \n -> 真换行（LaTeX 命令不误伤）
        stem, parts_json, ans, score = _unify_parts(stem, ans, score_s)  # NO_AUTO_WRAP_V1: keep text as-is
        d = {'title': title, 'content': stem, 'score': score,
             'explanation': unescape_import_nl(tags['explanation']),
             'grading': unescape_import_nl(tags['grading']),
             'subject': tags['subject'] or '未分类', 'difficulty': tags['difficulty'] or '入门',
             'parts': parts_json, 'ref_qid': None,
             'option_a': '', 'option_b': '', 'option_c': '', 'option_d': '',
             'answer': '', 'alt_answers': '', 'judge_mode': 1, 'rubric': ''}
        try:
            if tag == 'C':
                if len(extra) < 4:
                    errors.append('第%d行：选择题需在分值后写 4 个选项（A::B::C::D）' % (idx + 1))
                    continue
                d.update({'qtype': 'choice', 'option_a': extra[0], 'option_b': extra[1],
                          'option_c': extra[2], 'option_d': extra[3], 'answer': ans.upper()})
                if d['answer'] not in ('A', 'B', 'C', 'D'):
                    errors.append('第%d行：选择题答案必须是 A/B/C/D，当前「%s」' % (idx + 1, d['answer']))
                    continue
                # SUBQ_OPT_V1：题干带 [1][2][3] 且 4 个选项字段各含同样多的 || 段时，
                # 视为「每一小问各自一组 A/B/C/D」，把每问选项写进 parts[i]['opts']。
                # 例：... ::A甲||A乙||A丙 ::B甲||B乙||B丙 ::C甲||C乙||C丙 ::D甲||D乙||D丙
                try:
                    _sopt = [[v.strip() for v in str(extra[_k]).split('||')] for _k in range(4)]
                except Exception:
                    _sopt = []
                try:
                    _sparts = _json.loads(d.get('parts') or '[]')
                except Exception:
                    _sparts = []
                if (isinstance(_sparts, list) and len(_sparts) >= 2
                        and len(_sopt) == 4 and all(len(x) == len(_sparts) for x in _sopt)):
                    for _i, _p in enumerate(_sparts):
                        if not isinstance(_p, dict):
                            continue
                        _p['opts'] = [_sopt[0][_i], _sopt[1][_i], _sopt[2][_i], _sopt[3][_i]]
                        _p['type'] = 'choice'
                    d['parts'] = _json.dumps(_sparts, ensure_ascii=False)
                    # 题目级选项回退成第 1 问，保证旧渲染路径也有选项可显示
                    d.update({'option_a': _sopt[0][0], 'option_b': _sopt[1][0],
                              'option_c': _sopt[2][0], 'option_d': _sopt[3][0]})
            elif tag in ('F', 'F2', 'F3'):
                alt = normalize_alt(ans) if tag == 'F' else ans
                if not alt:
                    errors.append('第%d行：%s 的答案/规则不能为空' % (idx + 1, tag))
                    continue
                if tag == 'F2' and parse_num_range(alt) is None:
                    errors.append('第%d行：区间无效「%s」，应如 -1<x<0 或 >=60' % (idx + 1, alt))
                    continue
                d.update({'qtype': 'fill', 'answer': alt.split('||')[0], 'alt_answers': alt,
                          'judge_mode': {'F': 1, 'F2': 2, 'F3': 3}[tag]})
            elif tag in ('J', 'J2'):
                if tag == 'J2':
                    if not parse_rubric(ans):
                        errors.append('第%d行：给分点无效「%s」，应写 关键串@分值|关键串@分值'
                                      % (idx + 1, ans[:30]))
                        continue
                    d.update({'qtype': 'special', 'answer': parse_rubric(ans)[0][0][0],
                              'judge_mode': 2, 'rubric': ans})
                else:
                    alt = normalize_alt(ans)
                    if not alt:
                        errors.append('第%d行：解答题关键串不能为空' % (idx + 1))
                        continue
                    d.update({'qtype': 'special', 'answer': alt.split('||')[0],
                              'alt_answers': alt, 'judge_mode': 1})
            elif tag == 'S':
                d.update({'qtype': 'subjective', 'answer': ''})
            else:
                errors.append('第%d行：未知题型「%s」，只能是 C/F/F2/F3/J/J2/S' % (idx + 1, raw[0]))
                continue
        except Exception as e:
            errors.append('第%d行：解析失败 %s' % (idx + 1, str(e)[:60]))
            continue
        if mode == 'bank' and d['difficulty'] not in DIFFICULTIES:
            errors.append('第%d行：难度「%s」不合法，已改为「入门」' % (idx + 1, d['difficulty']))
            d['difficulty'] = '入门'
        problems.append(d)
    conn.close()
    return problems, errors


# ==================== 统一导入引擎结束 ====================


def norm_answer(txt):
    """填空题答案规范化：去空格、统一大小写、中文标点"""
    if txt is None:
        return ''
    t = str(txt).strip().lower()
    t = t.replace('，', ',').replace('。', '.').replace('（', '(').replace('）', ')')
    t = t.replace(' ', '').replace('\t', '').replace('\n', '')
    return t


def parse_config_text(text, sep='::'):
    # UNIFY_IMPORT_V1：新格式走统一引擎；sep=| ;; 旧调用保持原逻辑
    if sep == '::':
        return parse_unified(text, sep, 'config')
    """解析比赛题目文本配置
    默认分隔符为双冒号 :: —— 题干里可放心书写绝对值竖线 |a| 与 LaTeX 公式。
    为兼容旧数据，sep='|' 时启用【末尾定位】策略还原题干。

    支持：
      T00001 10                 引用题库题 + 分值
      #T00012,10
      S::标题::内容::分值         自建主观题（人工判分）
      F::标题::内容::答案::分值    自建填空题
      C::标题::内容::A::B::C::D::答案::分值   自建选择题
      J::标题::内容::关键串1;关键串2::分值     解答题（special judge，机器判分）
    返回 (problems, errors)
    """
    problems, errors = [], []
    conn = get_db()

    def tail_split(line, n_tail):
        """从行尾固定取 n_tail 个字段，中间多余部分按原分隔符拼回题干"""
        raw = line.split(sep)
        if len(raw) < 2 + n_tail:
            return None, None, None
        head = raw[:2]                       # 类型、标题
        tail = [x.strip() for x in raw[-n_tail:]]
        body = sep.join(raw[2:-n_tail])
        return head, tail, body

    def peel(line):
        """剥离行尾的可选字段：
            ::#解析内容    -> explanation
            ::@评分标准    -> grading（主观题专用）
        老配置没有这些标记，行为完全不变。
        """
        exp, grading = '', ''
        changed = True
        while changed:
            changed = False
            for mark, key in (('::#', 'exp'), ('::@', 'grading')):
                pos = line.rfind(mark)
                if pos >= 0:
                    val = line[pos + len(mark):].strip()
                    line = line[:pos].strip()
                    if key == 'exp':
                        exp = val + ('\n' + exp if exp else '')
                    else:
                        grading = val + ('\n' + grading if grading else '')
                    changed = True
        return line, exp, grading

    for idx, raw_line in enumerate((text or '').splitlines()):
        line = raw_line.strip()
        if not line or line.startswith('#'):
            continue
        line, _line_exp, _line_grading = peel(line)
        # 引用题库题
        m = __import__('re').match(r'^#?T(\d{1,6})[\s,，]+(\d+)$', line)
        if m:
            qid, score = int(m.group(1)), int(m.group(2))
            q = conn.execute("SELECT * FROM questions WHERE id=? AND verified=1 AND qtype IN ('choice','fill','special')", (qid,)).fetchone()
            if not q:
                errors.append('第%d行：题库中无 #T%05d（或为主观题/未审核）' % (idx + 1, qid))
                continue
            problems.append({'qtype': q['qtype'], 'title': q['title'], 'content': q['question'],
                             'option_a': q['option_a'], 'option_b': q['option_b'],
                             'option_c': q['option_c'], 'option_d': q['option_d'],
                             'answer': q['answer'], 'score': score, 'ref_qid': qid,
                             'alt_answers': q['alt_answers'] or ''})
            continue

        head, tail, body = tail_split(line, 0) if False else (None, None, None)
        raw = line.split(sep)
        tag = raw[0].strip().upper()

        try:
            if tag in ('J', 'J2'):
                # J ::标题::内容::关键串::分值        关键串模式（命中即满分）
                # J2::标题::内容::关键串1@5|关键串2@3::分值   给分点模式
                h, t, content = tail_split(line, 2)
                if h is None:
                    errors.append('第%d行：解答题字段不足，需 J::标题::内容::关键串::分值' % (idx + 1))
                    continue
                _, title = h
                keys, sc = t
                try:
                    sc = int(sc)
                except Exception:
                    sc = 10
                if tag == 'J2':
                    rub = keys
                    if not parse_rubric(rub):
                        errors.append('第%d行：给分点格式无效，应为「关键串@分值」，多个用 | 分隔' % (idx + 1))
                        continue
                    problems.append({'qtype': 'special', 'title': title, 'content': content,
                                     'option_a': '', 'option_b': '', 'option_c': '', 'option_d': '',
                                     'answer': parse_rubric(rub)[0][0][0], 'score': sc, 'ref_qid': None,
                                     'alt_answers': '', 'judge_mode': 2, 'rubric': rub,
                                     'explanation': _line_exp, 'grading': ''})
                    continue
                alt = normalize_alt(keys)
                if not alt:
                    errors.append('第%d行：解答题关键串不能为空' % (idx + 1))
                    continue
                problems.append({'qtype': 'special', 'title': title, 'content': content,
                                 'option_a': '', 'option_b': '', 'option_c': '', 'option_d': '',
                                 'answer': alt.split('||')[0], 'score': sc, 'ref_qid': None,
                                 'alt_answers': alt, 'judge_mode': 1, 'rubric': '',
                                 'explanation': _line_exp, 'grading': ''})
            elif tag == 'S':
                h, t, content = tail_split(line, 1)
                if h is None:
                    errors.append('第%d行：主观题字段不足，需 S::标题::内容::分值' % (idx + 1))
                    continue
                _, title = h
                problems.append({'qtype': 'subjective', 'title': title, 'content': content,
                                 'option_a': '', 'option_b': '', 'option_c': '', 'option_d': '',
                                 'answer': '', 'score': _score2(t[0], 10),
                                 'ref_qid': None, 'explanation': _line_exp,
                                 'grading': _line_grading})
            elif tag in ('F', 'F2', 'F3'):
                # F  = 精确匹配（多答案用 ; 隔开）
                # F2 = 数值区间，答案写 -1<x<0
                # F3 = 关键词组，答案写 少|不足|低&&30
                h, t, content = tail_split(line, 2)
                if h is None:
                    errors.append('第%d行：填空题字段不足，需 F::标题::内容::答案::分值' % (idx + 1))
                    continue
                _, title = h
                ans, sc = t
                try:
                    sc = int(sc)
                except Exception:
                    sc = 10
                fmode = {'F': 1, 'F2': 2, 'F3': 3}[tag]
                if fmode == 1:
                    alt = normalize_alt(ans) or ans.strip()
                else:
                    # 区间/关键词组不做多答案拆分，整串就是规则
                    alt = (ans or '').strip()
                    if not alt:
                        errors.append('第%d行：%s 的判定规则不能为空' % (idx + 1, tag))
                        continue
                    if fmode == 2 and parse_num_range(alt) is None:
                        errors.append('第%d行：区间格式无效「%s」，应如 -1<x<0 或 >=60' % (idx + 1, alt))
                        continue
                problems.append({'qtype': 'fill', 'title': title, 'content': content,
                                 'option_a': '', 'option_b': '', 'option_c': '', 'option_d': '',
                                 'answer': alt.split('||')[0], 'score': sc, 'ref_qid': None,
                                 'alt_answers': alt, 'judge_mode': fmode, 'rubric': '',
                                 'explanation': _line_exp, 'grading': ''})
            elif tag == 'C':
                h, t, content = tail_split(line, 6)
                if h is None:
                    errors.append('第%d行：选择题字段不足，需 C::标题::内容::A::B::C::D::答案::分值' % (idx + 1))
                    continue
                _, title = h
                a, b, c, d, ans, sc = t
                try:
                    sc = int(sc)
                except Exception:
                    sc = 10
                problems.append({'qtype': 'choice', 'title': title, 'content': content,
                                 'option_a': a, 'option_b': b, 'option_c': c, 'option_d': d,
                                 'answer': ans.upper(), 'score': sc, 'ref_qid': None,
                                 'explanation': _line_exp, 'grading': ''})
            else:
                errors.append('第%d行格式无法识别：%s' % (idx + 1, line[:30]))
        except Exception as e:
            errors.append('第%d行解析失败：%s' % (idx + 1, str(e)[:40]))
    conn.close()
    return problems, errors


def save_contest_problems(contest_id, problems):
    """保存比赛题目。
    比赛题目只写入 contest_problems，绝不写入公共题库 questions。
    引用题库的题（ref_qid）在服务端强制回填题干/选项/答案，
    避免前端只提交 ref_qid 导致内容为空、判分全错。
    """
    conn = get_db()
    conn.execute("DELETE FROM contest_problems WHERE contest_id=?", (contest_id,))
    for i, p in enumerate(problems):
        title = (p.get('title') or '').strip()
        content = (p.get('content') or '').strip()
        opt = [str(p.get('option_a') or '').strip(),
               str(p.get('option_b') or '').strip(),
               str(p.get('option_c') or '').strip(),
               str(p.get('option_d') or '').strip()]
        answer = str(p.get('answer') or '').strip()
        qtype = p.get('qtype', 'choice')
        ref_qid = p.get('ref_qid')

        # 引用题库题 → 从题库回填（仅选择题/填空题可被引用，主观题不在题库中）
        if ref_qid:
            q = conn.execute(
                "SELECT * FROM questions WHERE id=? AND verified=1 AND qtype IN ('choice','fill','special')",
                (ref_qid,)).fetchone()
            if q:
                qtype = q['qtype']
                if not title:
                    title = q['title']
                content = q['question']
                opt = [q['option_a'] or '', q['option_b'] or '',
                       q['option_c'] or '', q['option_d'] or '']
                answer = (q['answer'] or '').strip()
                # 解答题的判分模式与给分点随题库同步
                if qtype == 'special':
                    try:
                        judge_mode = int(q['judge_mode'] or 1)
                    except Exception:
                        judge_mode = 1
                    rubric = (q['rubric'] or '').strip()
                    if judge_mode == 2 and not parse_rubric(rubric):
                        judge_mode = 1; rubric = ''
            else:
                ref_qid = None  # 题库里没有或为主观题，改为纯自建题

        if qtype != 'choice':
            opt = ['', '', '', '']      # 填空/解答/主观题无选项
        else:
            answer = answer.upper()

        alt = p.get('alt_answers') or ''
        judge_mode = int(p.get('judge_mode') or 1)
        rubric = (p.get('rubric') or '').strip()
        # 注意：填空题也用 judge_mode（1精确 / 2区间 / 3关键词组），
        # 只有解答题(special)的 mode2 才需要给分点 rubric，别把填空题的区间模式误判成无效。
        if qtype == 'special' and judge_mode == 2 and not parse_rubric(rubric):
            judge_mode = 1
            rubric = ''
        if qtype == 'fill' and judge_mode == 2 and parse_num_range(answer) is None:
            judge_mode = 1      # 区间写错就退回精确匹配，避免整题判不了
        if qtype == 'fill' and judge_mode not in (1, 2, 3):
            judge_mode = 1
        # 图形化配置的解答题只填了关键串（alt_answers），answer 为空，
        # 这里从关键串里取第一个作为主答案，保证判分有依据
        if qtype in ('fill', 'special') and alt and not answer:
            answer = alt.split('||')[0].strip()
        if qtype in ('fill', 'special') and not alt and ref_qid:
            try:
                alt = conn.execute("SELECT alt_answers FROM questions WHERE id=?", (ref_qid,)).fetchone()['alt_answers'] or ''
            except Exception:
                alt = ''
        img = None
        src_team = None
        if ref_qid:
            try:
                _rq = conn.execute("SELECT image, team_id FROM questions WHERE id=?", (ref_qid,)).fetchone()
                if _rq:
                    img = _rq['image']
                    src_team = _row_team_id(_rq) or None
            except Exception:
                try:
                    img = conn.execute("SELECT image FROM questions WHERE id=?", (ref_qid,)).fetchone()['image']
                except Exception:
                    img = None

        conn.execute("""INSERT INTO contest_problems
            (contest_id,ref_qid,qtype,title,content,option_a,option_b,option_c,option_d,answer,score,order_index,alt_answers,image,judge_mode,rubric,src_team_id,explanation,parts)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (contest_id, ref_qid, qtype, title, content,
             opt[0], opt[1], opt[2], opt[3], answer,
             _score2(p.get('score', 10)), i, alt, img, judge_mode, rubric, src_team,
             str(p.get('explanation') or ''), (p.get('parts') or None)))
    conn.commit()
    conn.close()


# ---------- 比赛列表 ----------
# ---------- 批量导入题库 ----------
BANK_IMPORT_HELP = """批量导入格式（每行一题，# 开头为注释）
分隔符为双冒号 :: （数学题干里几乎不会出现，可放心书写绝对值竖线）

【选择题】
C::科目::题名::难度::题干::A选项::B选项::C选项::D选项::正确答案::解析

【填空题】可给多个可接受答案，用 ; 分隔
F::科目::题名::难度::题干::答案1;答案2;答案3::解析

【解答题】special judge，作答中包含指定关键串即算对，多个用 ; 分隔
S::科目::题名::难度::题干::关键串1;关键串2::解析        关键串模式：命中任一即满分
S2::科目::题名::难度::题干::关键串A@6|关键串B@4::解析   给分点模式：逐点给分，满分才算 AC

给分点格式：@ 前是该点的若干等价写法（分号分隔），后面是分值，
多个给分点用 | 分隔（或写在多行）。命中即给该点分数。
注意：只有全部给分点都命中（拿满分）才算 AC，才计入估值。

难度必须是以下之一：
入门 / 普及− / 普及/提高− / 普及+/提高 / 提高+/省选− / 省选/NOI− / NOI/NOI+/CTSC

【LaTeX 数学公式】
题干、选项、解析中都可以写 LaTeX，用 $...$ 包裹即可自动渲染：
  $x^2$            → x的平方
  $\\frac{a}{b}$   → 分数
  $\\sqrt{2}$      → 根号
  $|a-1|$          → 绝对值（用 :: 分隔，竖线不再冲突）

示例：
C::数学::两数之和::入门::计算 $1+1$ 等于几？::1::2::3::4::B::基础加法
F::数学::圆的面积::入门::半径为1的圆面积是多少（保留 $\\pi$）::π;3.14;3.14159::圆的面积公式 $\\pi r^2$
S::语文::默写::入门::请默写《静夜思》全文::床前明月光;疑是地上霜::李白名篇
"""

LATEX_GUIDE = r"""数学公式一律用 LaTeX，写在 $...$ 中，页面会自动渲染。
常用写法：
  上标/下标   $x^{2}$   $a_{n}$   $2^{10}$
  分数        $\frac{1}{2}$   $\frac{a+b}{c}$
  根号        $\sqrt{3}$   $\sqrt[3]{x}$
  科学记数法  $3.08\times10^{-4}$
  希腊字母    $\pi$  $\alpha$  $\theta$
  绝对值      $|x-2|$      （分隔符是 ::，竖线可直接写）
  角度        $38^\circ25^\prime$
  角          $\angle AOB$  $\angle\alpha$
  不等式      $a<0<b$   $x\geq2$
  单位        $\mathrm{km/h}$
  符号        $\times$  $\div$  $\pm$  $\cdots$  $\neq$  $\approx$
  独立成行公式 $$...$$

注意：填空题的下划线占位 __ 要写在数学模式【外面】
  正确：$(-12)+7=$ __
  错误：$(-12)+7=\$__
"""

BANK_AI_PROMPT = r"""你是一个平台的题目转换助手：
请一定写完整简单易懂的题目解析，且在用户无特殊说明时禁止擅自更改或不写解析。
请回答前先问用户要出到网站上的哪里（题库 / 文本快速录题 / 校本资源批量导入 / 比赛或试卷出题 / 试卷），各处要求不同。
不要猜不懂的地方：第一遍先给出你识别/已知的题目信息让用户浏览纠错，仅在用户明确同意后才开始转换。
把配图给用户；解析要写出「为什么这么做」和完整过程，不要只给结论；仔细检查答案、不要盲信原题答案，发现错误及时提出。
一道题有多个空请出成多小题，不要滥用 special judge。
你是题库录入助手。请把用户提供的题目转换成下面的统一导入格式。

【题库页专有要求】
- 只输出题目行，每行一道题；不输出解释、标题、Markdown 代码块标记。
- 保持原题的数学内容，公式用 $...$ 包裹。
- 每道题都要写 ::%科目 和 ::^难度 两个标记。
- 科目用简短词：数学、语文、英语、物理、化学、Python 等。
- 必须写 ::#解析 且解析完整；用户无特殊说明时禁止不写解析，也不要写「无解析」「暂无」。

【统一导入格式 · 全平台通用】

一、基本规则
1. 每行一道题，# 开头的行是注释，会被跳过。
2. 字段之间用两个冒号 :: 分隔，单冒号 : 无效；不要用中文冒号 ：。
3. 每行固定 5 个必填字段，顺序：类型::题名::题干::答案::分值。
4. 题名不能为空，建议 10 字以内。
5. 题干可写 $...$ 行内公式、$$...$$ 独立公式；题干内换行写成 \n，不要真的换行。
6. 分值是数字，可带小数，如 10、2.5。

二、七种题型的答案写法
【C 选择题】
格式：C::题名::题干::答案::分值::A选项::B选项::C选项::D选项
答案只写 A、B、C、D 中的一个字母，不写「B选项」「答案B」。
例：C::有理数加法::计算 $(-12)+7$::A::10::-5::-19::19::A

【F 填空题·精确匹配】
格式：F::题名::题干::答案::分值
多个等价答案用分号 ; 分隔，命中任意一个即判对。
例：F::科学记数法::用科学记数法表示 $0.000308$::3.08×10^-4;3.08e-4::10

【F2 填空题·数值区间】
格式：F2::题名::题干::规则::分值
规则写法：-1<x<0、0<=x<=100、>=60、x<=-3、-1~0。
例：F2::负有理数::写出一个大于-1且小于0的负有理数::-1<x<0::10

【F3 填空题·关键词组】
格式：F3::题名::题干::规则::分值
规则写法：&& 分隔多个要点组，组内用 | 分隔同义词，每组都要命中一个。
例：F3::负数意义::-30g 表示什么::少|不足|低于&&30::10

【J 解答题·关键串】
格式：J::题名::题干::关键串::分值
学生作答中包含任意一个关键串即判对；多个关键串用分号 ; 分隔。
例：J::分数加法::计算 $\frac{1}{2}+\frac{1}{3}$ 等于多少::5/6;六分之五::10

【J2 解答题·给分点】
格式：J2::题名::题干::给分点::分值
给分点写法：关键串@分值；多个给分点用 § 分隔（也可用 ;;），不要用单竖线 | —— 绝对值 |x| 里的竖线会被误判。
全部给分点命中（拿满分）才算 AC、才计入估值。
例：J2::古诗默写::默写《静夜思》前两句::床前明月光@5§疑是地上霜@5::10

【S 主观题·学生自评】
格式：S::题名::题干::::分值
答案段留空：题名、题干、分值之间连写两个 ::，答案段不写任何内容。
学生提交后看解析和评分标准自己打分；未判完下次可继续判。
例：S::证明题::证明三角形内角和180度，写出完整过程::::20

三、多小问（一题多问）怎么写
1. 在题干里用 [1][2][3] 标出每一问。
2. 在答案段用双竖线 || 按顺序写出每一问的答案。
3. 在分值段用逗号 , 按顺序写出每一问的分值；不写逗号则平均分配。
4. 小问答案必须用双竖线 ||；给分点之间只用 §（或 ;;），单竖线 | 仅用于绝对值 |x| 这类数学写法。
5. 选择题也能多小问：在 4 个选项字段里各写一组，每组内部用 || 按小问顺序拆开，段数必须等于小问数。
   格式：C::题名::题干::答案1||答案2::分值1,分值2::A组1||A组2::B组1||B组2::C组1||C组2::D组1||D组2
   例：C::阅读三问::...[1]问一[2]问二::D||C::2,3::甲1||甲2::乙1||乙2::丙1||丙2::丁1||丁2
例：J::二次函数::$[1]$求对称轴[2]$求顶点::x=1||(1,-4)::5,5

三之二、答案必须写进「答案段」（最严重错误，务必遵守）
- 选择题、填空题（F/F2/F3）、解答题（J/J2）必须有非空答案段，按上面格式写。
- 有多个空/多小问时，每一问的答案都要写进答案段并用 || 分隔；禁止把答案只写在 ::#解析 里。
- 只有真正无法机器判定的题（如要求写出完整证明过程）才用 S；S 的答案段才留空，并用 ::@评分标准 写明给分点。
- 答案段为空而题型不是 S，会导致系统把答对的题判成 0 分——绝对禁止。
- 等价答案写进答案段用分号 ; 分隔（如 ④ 与 4、10 与 -4），不要依赖解析兜底。

四、行尾可选标记（写在行尾，多个标记顺序随意）
::#解析内容   本题解析，报告页开启「显示解析」后可见；必须写完整、简单易懂、含推导过程
::@评分标准   主观题自评标准，学生作答完成后才显示
::%科目       题库用，如 ::%数学；不写默认「未分类」
::^难度       题库用，如 ::^入门；不写默认「入门」
难度可填：入门、普及−、普及/提高−、普及+/提高、提高+/省选−、省选/NOI−、NOI/NOI+/CTSC

五、引用题库已有题
格式：T题号 分值
例：T00007 10
只能引用题库中已审核通过的选择题、填空题、解答题。

六、最容易写错的 7 处
1. 用单冒号 : 或中文冒号 ：分隔 → 必须双冒号 ::
2. 选择题答案写「B选项」→ 只写字母 B
3. 小问答案用单竖线 | → 必须双竖线 ||；给分点分隔符改用 §
4. 主观题答案段写「无」或 0 → 必须留空，连写两个 ::
5. 题干里真的换行 → 改写成 \n
6. 多小问选择题只写一组选项 → 必须写 4 组，每组用 || 拆成和小问数一样多的段
7. 把答案只写进 ::#解析、答案段留空（非 S 题）→ 必须把答案写进答案段，解析里也要写完整过程

【输出示例】
C::有理数加法::计算 $(-12)+7$::A::10::-5::-19::19::A::#异号相加取绝对值较大者的符号::%数学::^入门
F::科学记数法::用科学记数法表示 $0.000308$::3.08×10^-4;3.08e-4::10::#小数点右移4位::%数学::^入门
J2::古诗默写::默写《静夜思》前两句::床前明月光@5§疑是地上霜@5::10::#李白名篇::%语文::^入门
S::证明题::证明三角形内角和180度，写出完整过程::::20::@每步推理4分，结论4分::%数学::^入门

【待转换的题目】
（把题目粘贴在下面）
"""

CONTEST_AI_PROMPT = r"""你是一个平台的题目转换助手：
请一定写完整简单易懂的题目解析，且在用户无特殊说明时禁止擅自更改或不写解析。
请回答前先问用户要出到网站上的哪里（题库 / 文本快速录题 / 校本资源批量导入 / 比赛或试卷出题 / 试卷），各处要求不同。
不要猜不懂的地方：第一遍先给出你识别/已知的题目信息让用户浏览纠错，仅在用户明确同意后才开始转换。
把配图给用户；解析要写出「为什么这么做」和完整过程，不要只给结论；仔细检查答案、不要盲信原题答案，发现错误及时提出。
一道题有多个空请出成多小题，不要滥用 special judge。
你是比赛或试卷出题助手。请把用户提供的比赛/试卷题目转换成下面的统一导入格式。

【比赛 / 试卷出题专有要求】
- 只输出题目行，每行一道题；不输出解释、标题、Markdown 代码块标记。
- 每道题必须写分值，不能省略。
- 引用题库已有题用「T题号 分值」，例如 T00007 10。
- 比赛题不需要写 ::%科目 和 ::^难度 标记。
- 必须写 ::#解析，写完整推导过程；用户无特殊说明时禁止省略解析。

【统一导入格式 · 全平台通用】

一、基本规则
1. 每行一道题，# 开头的行是注释，会被跳过。
2. 字段之间用两个冒号 :: 分隔，单冒号 : 无效；不要用中文冒号 ：。
3. 每行固定 5 个必填字段，顺序：类型::题名::题干::答案::分值。
4. 题名不能为空，建议 10 字以内。
5. 题干可写 $...$ 行内公式、$$...$$ 独立公式；题干内换行写成 \n，不要真的换行。
6. 分值是数字，可带小数，如 10、2.5。

二、七种题型的答案写法
【C 选择题】
格式：C::题名::题干::答案::分值::A选项::B选项::C选项::D选项
答案只写 A、B、C、D 中的一个字母，不写「B选项」「答案B」。
例：C::有理数加法::计算 $(-12)+7$::A::10::-5::-19::19::A

【F 填空题·精确匹配】
格式：F::题名::题干::答案::分值
多个等价答案用分号 ; 分隔，命中任意一个即判对。
例：F::科学记数法::用科学记数法表示 $0.000308$::3.08×10^-4;3.08e-4::10

【F2 填空题·数值区间】
格式：F2::题名::题干::规则::分值
规则写法：-1<x<0、0<=x<=100、>=60、x<=-3、-1~0。
例：F2::负有理数::写出一个大于-1且小于0的负有理数::-1<x<0::10

【F3 填空题·关键词组】
格式：F3::题名::题干::规则::分值
规则写法：&& 分隔多个要点组，组内用 | 分隔同义词，每组都要命中一个。
例：F3::负数意义::-30g 表示什么::少|不足|低于&&30::10

【J 解答题·关键串】
格式：J::题名::题干::关键串::分值
学生作答中包含任意一个关键串即判对；多个关键串用分号 ; 分隔。
例：J::分数加法::计算 $\frac{1}{2}+\frac{1}{3}$ 等于多少::5/6;六分之五::10

【J2 解答题·给分点】
格式：J2::题名::题干::给分点::分值
给分点写法：关键串@分值；多个给分点用 § 分隔（也可用 ;;），不要用单竖线 | —— 绝对值 |x| 里的竖线会被误判。
全部给分点命中（拿满分）才算 AC、才计入估值。
例：J2::古诗默写::默写《静夜思》前两句::床前明月光@5§疑是地上霜@5::10

【S 主观题·学生自评】
格式：S::题名::题干::::分值
答案段留空：题名、题干、分值之间连写两个 ::，答案段不写任何内容。
学生提交后看解析和评分标准自己打分；未判完下次可继续判。
例：S::证明题::证明三角形内角和180度，写出完整过程::::20

三、多小问（一题多问）怎么写
1. 在题干里用 [1][2][3] 标出每一问。
2. 在答案段用双竖线 || 按顺序写出每一问的答案。
3. 在分值段用逗号 , 按顺序写出每一问的分值；不写逗号则平均分配。
4. 小问答案必须用双竖线 ||；给分点之间只用 §（或 ;;），单竖线 | 仅用于绝对值 |x| 这类数学写法。
5. 选择题也能多小问：在 4 个选项字段里各写一组，每组内部用 || 按小问顺序拆开，段数必须等于小问数。
   格式：C::题名::题干::答案1||答案2::分值1,分值2::A组1||A组2::B组1||B组2::C组1||C组2::D组1||D组2
   例：C::阅读三问::...[1]问一[2]问二::D||C::2,3::甲1||甲2::乙1||乙2::丙1||丙2::丁1||丁2
例：J::二次函数::$[1]$求对称轴[2]$求顶点::x=1||(1,-4)::5,5

三之二、答案必须写进「答案段」（最严重错误，务必遵守）
- 选择题、填空题（F/F2/F3）、解答题（J/J2）必须有非空答案段，按上面格式写。
- 有多个空/多小问时，每一问的答案都要写进答案段并用 || 分隔；禁止把答案只写在 ::#解析 里。
- 只有真正无法机器判定的题（如要求写出完整证明过程）才用 S；S 的答案段才留空，并用 ::@评分标准 写明给分点。
- 答案段为空而题型不是 S，会导致系统把答对的题判成 0 分——绝对禁止。
- 等价答案写进答案段用分号 ; 分隔（如 ④ 与 4、10 与 -4），不要依赖解析兜底。

四、行尾可选标记（写在行尾，多个标记顺序随意）
::#解析内容   本题解析，报告页开启「显示解析」后可见；必须写完整、简单易懂、含推导过程
::@评分标准   主观题自评标准，学生作答完成后才显示
::%科目       题库用，如 ::%数学；不写默认「未分类」
::^难度       题库用，如 ::^入门；不写默认「入门」
难度可填：入门、普及−、普及/提高−、普及+/提高、提高+/省选−、省选/NOI−、NOI/NOI+/CTSC

五、引用题库已有题
格式：T题号 分值
例：T00007 10
只能引用题库中已审核通过的选择题、填空题、解答题。

六、最容易写错的 7 处
1. 用单冒号 : 或中文冒号 ：分隔 → 必须双冒号 ::
2. 选择题答案写「B选项」→ 只写字母 B
3. 小问答案用单竖线 | → 必须双竖线 ||；给分点分隔符改用 §
4. 主观题答案段写「无」或 0 → 必须留空，连写两个 ::
5. 题干里真的换行 → 改写成 \n
6. 多小问选择题只写一组选项 → 必须写 4 组，每组用 || 拆成和小问数一样多的段
7. 把答案只写进 ::#解析、答案段留空（非 S 题）→ 必须把答案写进答案段，解析里也要写完整过程

【输出示例】
# 下面第 1 行表示引用题库中第 7 题（仅当题库里确实有这道题时才写这一行）
T00007 10
J::相遇时间::A、B两地相距360千米，甲车每小时行60千米，乙车每小时行40千米，相向而行，几小时后相遇？::3.6;3.6小时::20
C::乘方运算::计算 $-2^{4}$ 的结果是::A::10::-16::16::-8::8
S::证明题::请证明三角形内角和等于180度，写出完整过程::::20

【待转换的比赛 / 试卷题目】
（把题目粘贴在下面）
"""


def split_bank_line(line, sep):
    """按分隔符切分一行，返回 (head, tail, body)
    head = [类型, 科目, 题名, 难度]
    tail = 末尾固定字段
    body = 题干原文（中间多余部分按原分隔符拼回）
    """
    raw = line.split(sep)
    parts = [x.strip() for x in raw]
    kind = parts[0].upper()
    n_tail = 6 if kind == 'C' else 2
    if len(raw) < 4 + n_tail:
        return None, None, None
    head = parts[:4]
    tail = parts[-n_tail:]
    body = sep.join(raw[4:-n_tail])     # 题干按原文拼回，保留空格
    return head, tail, body


def parse_bank_text(text, sep='::'):
    # UNIFY_IMPORT_V1：新格式走统一引擎；sep=| ;; 旧调用保持原逻辑
    if sep == '::':
        return parse_unified(text, sep, 'bank')
    """解析题库批量导入文本，返回 (items, errors)

    默认分隔符为双冒号 :: —— 数学题干里几乎不可能出现，
    因此可以放心书写绝对值 |a|、范数 ||x||、LaTeX 公式等内容。

    为兼容旧数据，若传入 sep='|' 则启用【末尾定位】策略：
    从行尾固定取字段，中间的竖线全部归回题干。
    """
    items, errors = [], []
    for idx, raw_line in enumerate((text or '').splitlines()):
        line = raw_line.strip()
        if not line or line.startswith('#'):
            continue
        try:
            head, tail, qtext = split_bank_line(line, sep)
            if head is None:
                errors.append('第%d行：字段不足（分隔符「%s」）' % (idx + 1, sep))
                continue
            kind, subj, title, diff = head
            kind = kind.upper()
            qtext = qtext  # NO_AUTO_WRAP_V1: keep text as-is

            if kind == 'C':
                a, b, c, d, ans, exp = tail
                ans = ans.upper()
                if ans not in ('A', 'B', 'C', 'D'):
                    errors.append('第%d行：答案必须是 A/B/C/D，当前为「%s」' % (idx + 1, ans))
                    continue
                items.append({'qtype': 'choice', 'subject': subj, 'title': title, 'difficulty': diff,
                              'question': qtext, 'option_a': a, 'option_b': b,
                              'option_c': c, 'option_d': d, 'answer': ans, 'explanation': exp,
                              'alt': ''})
            elif kind in ('F', 'F2', 'F3'):
                # F  = 精确匹配（多答案用 ; 隔开）
                # F2 = 数值区间：答案写 -1<x<0 / >=60
                # F3 = 关键词组：答案写 少|不足|低&&30
                ans, exp = tail
                fmode = {'F': 1, 'F2': 2, 'F3': 3}[kind]
                if fmode == 1:
                    alt = normalize_alt(ans)
                    if not alt:
                        errors.append('第%d行：填空题答案不能为空' % (idx + 1))
                        continue
                else:
                    alt = (ans or '').strip()
                    if not alt:
                        errors.append('第%d行：%s 的判定规则不能为空' % (idx + 1, kind))
                        continue
                    if fmode == 2 and parse_num_range(alt) is None:
                        errors.append('第%d行：区间格式无效「%s」，应如 -1<x<0 或 >=60' % (idx + 1, alt))
                        continue
                items.append({'qtype': 'fill', 'subject': subj, 'title': title, 'difficulty': diff,
                              'question': qtext, 'option_a': '', 'option_b': '',
                              'option_c': '', 'option_d': '', 'answer': alt.split('||')[0],
                              'explanation': exp, 'alt': alt,
                              'judge_mode': fmode, 'rubric': ''})
            elif kind in ('S', 'S2'):
                ans, exp = tail
                if kind == 'S2':
                    # 给分点模式：答案字段形如  关键串1;关键串2@5|关键串3@3
                    rub = ans
                    if not parse_rubric(rub):
                        errors.append('第%d行：给分点格式无效，应为「关键串@分值」，多个用 | 分隔' % (idx + 1))
                        continue
                    items.append({'qtype': 'special', 'subject': subj, 'title': title, 'difficulty': diff,
                                  'question': qtext, 'option_a': '', 'option_b': '',
                                  'option_c': '', 'option_d': '',
                                  'answer': parse_rubric(rub)[0][0][0],
                                  'explanation': exp, 'alt': '',
                                  'judge_mode': 2, 'rubric': rub})
                    continue
                alt = normalize_alt(ans)
                if not alt:
                    errors.append('第%d行：解答题关键串不能为空' % (idx + 1))
                    continue
                items.append({'qtype': 'special', 'subject': subj, 'title': title, 'difficulty': diff,
                              'question': qtext, 'option_a': '', 'option_b': '',
                              'option_c': '', 'option_d': '', 'answer': alt.split('||')[0],
                              'explanation': exp, 'alt': alt,
                              'judge_mode': 1, 'rubric': ''})
            else:
                errors.append('第%d行：未知题型「%s」，必须是 C / F / S' % (idx + 1, head[0]))
        except Exception as e:
            errors.append('第%d行解析失败：%s' % (idx + 1, e))
    # 校验难度
    for i, it in enumerate(items):
        if it['difficulty'] not in DIFFICULTIES:
            errors.append('第%d题：难度「%s」不合法，已改为「入门」' % (i + 1, it['difficulty']))
            it['difficulty'] = '入门'
        if not it['subject']:
            it['subject'] = '未分类'
        if not it['title']:
            it['title'] = (it['question'] or '')[:20] or '未命名'
    return items, errors


@app.route('/batch_import', methods=['GET', 'POST'])
@login_required
def batch_import():
    """批量导入题库"""
    if request.method == 'POST':
        text = request.form.get('batch_text', '')
        sep = request.form.get('sep', '::')
        if sep not in ('::', '|', ';;'):
            sep = '::'
        items, errors = parse_bank_text(text, sep)
        if not items:
            for e in errors[:10]:
                flash(e)
            return redirect(url_for('batch_import'))
        auto = 1 if getattr(current_user, 'can_review', False) else 0
        # 归属团队：必须是该团队成员（主管理员不受限）
        tid = 0
        if getattr(current_user, 'is_guest', False):
            tid = int(getattr(current_user, 'belong_team', 0) or 0)
        else:
            _t = (request.form.get('team_id') or '').strip()
            if _t.isdigit():
                tid = int(_t)
        conn = get_db()
        if tid:
            if not can_see_team(conn, tid, current_user.id, bool(getattr(current_user, 'is_admin', False))):
                conn.close()
                flash('你不是该团队成员，不能导入题目到该团队')
                return redirect(url_for('batch_import'))
        # 团队内部题目：不进主题库；高级团队若开启「发题需审核」则先待团队管理员审核
        in_bank = 0 if tid else auto
        verified = auto if not tid else (0 if team_need_review(conn, tid) else 1)
        added = []
        for it in items:
            # IMPORT_KEY_FIX：parse_unified 返回 content/alt_answers，旧解析器返回 question/alt。
            # 两种键都兼容，避免带 ::# ::% ::^ 尾部标记的新格式导入时 KeyError 500。
            _question = it.get('question') if it.get('question') is not None else it.get('content', '')
            _alt = it.get('alt') if it.get('alt') is not None else it.get('alt_answers', '')
            cur = conn.execute("""INSERT INTO questions
                (subject,title,question,option_a,option_b,option_c,option_d,answer,explanation,
                 difficulty,qtype,uploader,upload_time,verified,uploader_id,verified_at,alt_answers,
                 judge_mode,rubric,in_main_bank,team_id,parts)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (it.get('subject') or '未分类', it.get('title') or '', _question,
                 it.get('option_a') or '', it.get('option_b') or '',
                 it.get('option_c') or '', it.get('option_d') or '', it.get('answer') or '',
                 it.get('explanation') or '', it.get('difficulty') or '入门',
                 it.get('qtype') or 'choice', current_user.name or current_user.student_id,
                 now_str(), verified, current_user.id, now_str() if verified else None, _alt,
                 it.get('judge_mode', 1), it.get('rubric', ''), in_bank, (tid or None),
                 (it.get('parts') or None)))
            added.append(cur.lastrowid)
        conn.commit(); conn.close()
        if tid:
            flash('成功导入 %d 道题到团队' % len(added))
            session['last_import'] = added
            return redirect(url_for('team_questions', tid=tid))
        session['last_import'] = added
        for e in errors[:10]:
            flash(e)
        flash('成功导入 %d 道题' % len(added))
        # 询问是否继续加图片
        if request.form.get('want_image') == '1':
            return redirect(url_for('batch_images'))
        return redirect(url_for('questions'))
    conn = get_db()
    my_teams = my_teams_of(conn, current_user.id)
    conn.close()
    return render_template('batch_import.html', help_text=BANK_IMPORT_HELP,
                           ai_prompt=BANK_AI_PROMPT, my_teams=my_teams)


@app.route('/batch_images', methods=['GET', 'POST'])
@login_required
def batch_images():
    """导入后逐题配图"""
    ids = session.get('last_import') or []
    if not ids:
        flash('没有待配图的题目'); return redirect(url_for('questions'))
    conn = get_db()
    qs = []
    for i in ids:
        r = conn.execute("SELECT id,title,qtype,subject,image FROM questions WHERE id=?", (i,)).fetchone()
        if r:
            qs.append(r)
    if request.method == 'POST':
        saved = 0
        for key in request.files:
            if not key.startswith('img_'):
                continue
            qid = key[4:]
            f = request.files[key]
            if f and f.filename:
                name = save_question_image(f)
                if name:
                    conn.execute("UPDATE questions SET image=? WHERE id=? AND uploader_id=?",
                                 (name, qid, current_user.id))
                    saved += 1
        conn.commit(); conn.close()
        session.pop('last_import', None)
        flash('已为 %d 道题配置图片' % saved)
        return redirect(url_for('questions'))
    conn.close()
    return render_template('batch_images.html', questions=qs, qtypes=QTYPE)


@app.route('/upload_qimg', methods=['POST'])
@login_required
def upload_qimg():
    """AJAX 上传题干图片，返回文件名。
    供「还没保存的题目」使用：编辑页先上传拿到文件名，随表单一起提交。"""
    f = request.files.get('image') or request.files.get('file')
    if not f or not f.filename:
        return {'ok': False, 'msg': '未选择文件'}, 400
    name = save_question_image(f)
    if not name:
        return {'ok': False, 'msg': '保存失败'}, 500
    return {'ok': True, 'name': name, 'url': '/qimg/' + name}


@app.route('/question/<int:qid>/image', methods=['POST'])
@login_required
def question_image(qid):
    """单题配图"""
    conn = get_db()
    q = conn.execute("SELECT * FROM questions WHERE id=?", (qid,)).fetchone()
    if not q:
        conn.close(); flash('题目不存在'); return redirect(url_for('questions'))
    if not (current_user.is_admin or getattr(current_user, 'can_review', False)
            or q['uploader_id'] == current_user.id):
        conn.close(); flash('无权限'); return redirect(url_for('questions'))
    f = request.files.get('image')
    if f and f.filename:
        name = save_question_image(f)
        if name:
            conn.execute("UPDATE questions SET image=? WHERE id=?", (name, qid))
            conn.commit()
            flash('图片已更新')
    conn.close()
    return redirect(url_for('question_detail', qid=qid))


@app.route('/contests')
@login_required
def contests():
    conn = get_db()
    rows = conn.execute("SELECT c.*, COALESCE(NULLIF(u.name,''),u.student_id) owner_name "
                        "FROM contests c LEFT JOIN users u ON c.owner_id=u.id ORDER BY c.id DESC").fetchall()
    out = []
    for c in rows:
        d = dict(c)
        d['state'] = contest_state(c)
        d['pcount'] = conn.execute("SELECT COUNT(*) c FROM contest_problems WHERE contest_id=?", (c['id'],)).fetchone()['c']
        d['joined'] = conn.execute("SELECT COUNT(*) c FROM contest_participants WHERE contest_id=? AND user_id=?",
                                   (c['id'], current_user.id)).fetchone()['c']
        out.append(d)
    conn.close()
    return render_template('contests.html', contests=out, can_publish=can_publish_contest())


# ---------- 新建比赛 ----------
@app.route('/contest/new', methods=['GET', 'POST'])
@login_required
def contest_new():
    if not can_publish_contest():
        flash('你没有发布比赛的权限，请联系管理员开通')
        return redirect(url_for('contests'))

    if request.method == 'POST':
        title = request.form.get('title', '').strip()
        desc = request.form.get('description', '').strip()
        ctype = request.form.get('ctype', 'practice')
        invite = request.form.get('invite_code', '').strip()
        try:
            duration = max(0, int(request.form.get('duration', 0) or 0))
        except Exception:
            duration = 0
        # 归一化：datetime-local 提交的是 'YYYY-MM-DDTHH:MM'，统一改成空格分隔
        start_time = norm_dt(request.form.get('start_time', ''))
        end_time = norm_dt(request.form.get('end_time', ''))
        config_text = request.form.get('config_text', '').strip()
        judges = request.form.getlist('judges')
        # 反作弊设置（发布者可调）
        # 默认允许中途退出后继续作答；勾选「退出即结束」则严格锁定
        allow_resume = 0 if request.form.get('strict_exit') else 1
        try:
            cheat_ms = int(request.form.get('cheat_max_switch', CHEAT_MAX_SWITCH) or CHEAT_MAX_SWITCH)
        except Exception:
            cheat_ms = CHEAT_MAX_SWITCH
        try:
            cheat_ma = int(request.form.get('cheat_max_away', CHEAT_MAX_AWAY_SEC) or CHEAT_MAX_AWAY_SEC)
        except Exception:
            cheat_ma = CHEAT_MAX_AWAY_SEC
        cheat_ms = max(1, min(100, cheat_ms)); cheat_ma = max(1, min(600, cheat_ma))

        if not title:
            flash('比赛名称不能为空'); return redirect(url_for('contest_new'))
        if ctype == 'timed' and not (start_time and end_time):
            flash('限时比赛必须填写开始与结束时间'); return redirect(url_for('contest_new'))
        if start_time and end_time and start_time >= end_time:
            flash('结束时间必须晚于开始时间'); return redirect(url_for('contest_new'))

        # 图形化配置的题目（前端以 JSON 隐藏字段提交）
        gui = request.form.get('gui_problems', '').strip()
        mode = request.form.get('config_mode', 'gui')
        problems, errors = [], []

        # 明确按用户当前所在的标签页取配置，避免两个标签互相覆盖
        if mode == 'text' and config_text:
            problems, errors = parse_config_text(config_text, request.form.get('config_sep', '::'))
        elif gui:
            try:
                import json
                raw = json.loads(gui)
                if not isinstance(raw, list):
                    raise ValueError('格式不是列表')
                for idx, p in enumerate(raw):
                    if not isinstance(p, dict):
                        errors.append('第%d题数据异常' % (idx + 1)); continue
                    if p.get('qtype') not in PROBLEM_TYPES:
                        errors.append('第%d题题型非法：%s' % (idx + 1, p.get('qtype'))); continue
                    try:
                        score = _score2(p.get('score', 10))
                    except:
                        score = 10.0
                    # 关键：解答题(special)的关键串存在 alt_answers，必须一并提供，
                    # 否则保存后既无 answer 也无 alt_answers，判分全部失效。
                    alt = normalize_alt((p.get('alt_answers') or '').strip())
                    ans = (p.get('answer') or '').strip()
                    if p['qtype'] == 'special' and alt and not ans:
                        ans = alt.split('||')[0].strip()
                    elif p['qtype'] == 'fill' and alt and not ans:
                        ans = alt.split('||')[0].strip()
                    item = {
                        'qtype': p['qtype'],
                        'title': (p.get('title') or '').strip(),
                        'content': (p.get('content') or '').strip(),
                        'option_a': (p.get('option_a') or '').strip(),
                        'option_b': (p.get('option_b') or '').strip(),
                        'option_c': (p.get('option_c') or '').strip(),
                        'option_d': (p.get('option_d') or '').strip(),
                        'answer': ans,
                        'score': score,
                        'ref_qid': p.get('ref_qid'),
                        'alt_answers': alt,
                        'judge_mode': int(p.get('judge_mode') or 1),
                        'rubric': (p.get('rubric') or '').strip(),
                    }
                    # 校验：引用题库的题允许内容留空（服务端回填）；自建题必须完整
                    if not item['ref_qid']:
                        if not item['title']:
                            errors.append('第%d题：未填写题目标题' % (idx + 1)); continue
                        if item['qtype'] == 'choice' and not all([item['option_a'], item['option_b'],
                                                                  item['option_c'], item['option_d']]):
                            errors.append('第%d题「%s」：选择题四个选项必须填全' % (idx + 1, item['title'])); continue
                        if item['qtype'] == 'choice' and item['answer'].upper() not in ('A', 'B', 'C', 'D'):
                            errors.append('第%d题「%s」：答案必须是 A/B/C/D' % (idx + 1, item['title'])); continue
                        if item['qtype'] == 'special' and item.get('judge_mode') == 2:
                            if not parse_rubric(item.get('rubric')):
                                errors.append('第%d题「%s」：给分点模式需填写有效给分点（关键串@分值）'
                                              % (idx + 1, item['title'])); continue
                        elif item['qtype'] in ('fill', 'special') and not (item['answer'] or item['alt_answers']):
                            errors.append('第%d题「%s」：未填写答案或关键串' % (idx + 1, item['title'])); continue
                    problems.append(item)
            except Exception as e:
                errors.append('图形化配置解析失败：%s' % e)
        elif config_text:
            problems, errors = parse_config_text(config_text, request.form.get('config_sep', '::'))

        # 兜底：引用题库却拿不到内容时，降级为按标题自建（不会存成空题）
        if problems and not errors:
            conn0 = get_db()
            for p in problems:
                if p['ref_qid']:
                    ok = conn0.execute("SELECT id FROM questions WHERE id=? AND verified=1 "
                                       "AND qtype IN ('choice','fill','special')", (p['ref_qid'],)).fetchone()
                    if not ok:
                        p['ref_qid'] = None
                        if not p['content']:
                            errors.append('题「%s」引用的题库题不可用，请改手动填写内容' % (p['title'] or '?'))
            conn0.close()

        if errors:
            for e in errors[:5]:
                flash(e)
            return redirect(url_for('contest_new'))

        now = now_str()
        conn = get_db()
        _c_state = 'approved' if current_user.is_admin else 'pending'
        cur = conn.execute("""INSERT INTO contests
            (title,description,ctype,start_time,end_time,duration,invite_code,owner_id,created_at,config_text,show_answer,
             allow_resume,cheat_max_switch,cheat_max_away,review_state)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (title, desc, ctype, start_time or None, end_time or None, duration,
             invite or None, current_user.id, now, config_text, 1,
             allow_resume, cheat_ms, cheat_ma, _c_state))
        cid = cur.lastrowid
        conn.execute("INSERT OR IGNORE INTO contest_judges (contest_id,user_id) VALUES (?,?)", (cid, current_user.id))
        for j in judges:
            if j.isdigit():
                conn.execute("INSERT OR IGNORE INTO contest_judges (contest_id,user_id) VALUES (?,?)", (cid, int(j)))
        conn.commit(); conn.close()
        save_contest_problems(cid, problems)
        flash('比赛已创建：%s（共 %d 题）' % (title, len(problems)))
        return redirect(url_for('contest_detail', cid=cid))

    conn = get_db()
    users = conn.execute("SELECT id,student_id,name FROM users WHERE student_id!='admin' OR id=1 ORDER BY id").fetchall()
    bank = conn.execute("SELECT id,title,subject,difficulty,qtype FROM questions WHERE verified=1 AND qtype IN ('choice','fill','special') ORDER BY id").fetchall()
    conn.close()
    return render_template('contest_new.html', users=users, bank=bank,
                           qtypes=QTYPE, can_publish=can_publish_contest(),
                           ai_prompt=CONTEST_AI_PROMPT, latex_guide=LATEX_GUIDE,
                           def_strict_exit=1, def_max_switch=CHEAT_MAX_SWITCH, def_max_away=CHEAT_MAX_AWAY_SEC)


# ---------- 比赛详情 / 参加 ----------
@app.route('/contest/<int:cid>', methods=['GET', 'POST'])
@login_required
def contest_detail(cid):
    conn = get_db()
    c = conn.execute("SELECT c.*, COALESCE(NULLIF(u.name,''),u.student_id) owner_name "
                     "FROM contests c LEFT JOIN users u ON c.owner_id=u.id WHERE c.id=?", (cid,)).fetchone()
    if not c:
        conn.close(); flash('比赛不存在'); return redirect(url_for('contests'))
    state = contest_state(c)
    is_owner = (c['owner_id'] == current_user.id) or current_user.is_admin
    is_judge = is_contest_judge(cid)
    # 比赛已结束 → 按名次结算学币（幂等，每人每场只发一次）
    if state == 'ended':
        try:
            settle_contest_coins(cid)
        except Exception:
            pass

    if request.method == 'POST':
        action = request.form.get('action')
        if action == 'join':
            # 未开始也允许报名（但答题页会拦住，开始后才能作答）
            if state == 'ended':
                flash('比赛已结束，无法报名'); return redirect(url_for('contest_detail', cid=cid))
            code = request.form.get('invite_code', '').strip()
            if c['invite_code'] and code != c['invite_code']:
                flash('邀请码不正确'); return redirect(url_for('contest_detail', cid=cid))
            exists = conn.execute("SELECT * FROM contest_participants WHERE contest_id=? AND user_id=?",
                                  (cid, current_user.id)).fetchone()
            if not exists:
                # 报名不开始计时：started_at/deadline 留空，等第一次进入答题页时才起算
                conn.execute("INSERT INTO contest_participants (contest_id,user_id,joined_at,started_at,deadline) VALUES (?,?,?,?,?)",
                             (cid, current_user.id, now_str(), None, None))
                conn.commit()
                if c['duration']:
                    flash('报名成功，限时 %d 分钟。点下方「开始答题」进入答题页后才开始计时' % c['duration'])
                else:
                    flash('报名成功。点下方「开始答题」进入答题页')
            conn.close()
            # 报名后停留在比赛详情页，由选手自行点按钮进入答题页；
            # 这样也保证限时不会在报名这一瞬间就起算（计时只在首次进入答题页时开始）
            return redirect(url_for('contest_detail', cid=cid))
        elif action == 'delete' and is_owner:
            # 统计受影响的作弊扣分，删除比赛时一并取消
            try:
                _pens = conn.execute("SELECT COUNT(*) c FROM user_penalties WHERE contest_id=?", (cid,)).fetchone()['c']
            except Exception:
                _pens = 0
            for t in ['contest_answers', 'contest_participants', 'contest_problems', 'contest_judges']:
                conn.execute("DELETE FROM %s WHERE contest_id=?" % t, (cid,))
            conn.execute("DELETE FROM contests WHERE id=?", (cid,))
            try:
                conn.execute("DELETE FROM user_penalties WHERE contest_id=?", (cid,))
            except Exception:
                pass
            conn.commit(); conn.close()
            flash('比赛已删除' + ('，同时取消 %d 条相关作弊扣分' % _pens if _pens else ''))
            return redirect(url_for('contests'))

    part = conn.execute("SELECT * FROM contest_participants WHERE contest_id=? AND user_id=?",
                        (cid, current_user.id)).fetchone()
    problems = conn.execute("SELECT * FROM contest_problems WHERE contest_id=? ORDER BY order_index", (cid,)).fetchall()
    pcount = conn.execute("SELECT COUNT(*) c FROM contest_participants WHERE contest_id=?", (cid,)).fetchone()['c']
    judges = conn.execute("""SELECT u.id, COALESCE(NULLIF(u.name,''),u.student_id) nm
        FROM contest_judges j JOIN users u ON j.user_id=u.id WHERE j.contest_id=?""", (cid,)).fetchall()
    my_score = None
    if part:
        my_score = conn.execute("""SELECT SUM(COALESCE(judge_score, auto_score, 0)) s,
            SUM(CASE WHEN judge_score IS NULL AND auto_score IS NULL THEN 1 ELSE 0 END) pend
            FROM contest_answers WHERE contest_id=? AND user_id=?""", (cid, current_user.id)).fetchone()
    total_score = conn.execute("SELECT SUM(score) s FROM contest_problems WHERE contest_id=?", (cid,)).fetchone()['s'] or 0
    all_users = conn.execute("SELECT id,student_id,name FROM users ORDER BY id").fetchall()
    # 比赛内公告：已报名的参赛者取未读的；出题者/判题者取全部（必须在 conn.close() 之前）
    my_anns = []
    if part:
        my_anns = _contest_unread_anns(conn, cid, current_user.id)
    all_anns = []
    if is_owner or is_judge:
        all_anns = conn.execute("""SELECT a.*, COALESCE(NULLIF(u.name,''),u.student_id) author_name
            FROM contest_announcements a LEFT JOIN users u ON u.id=a.author_id
            WHERE a.contest_id=? ORDER BY a.id DESC""", (cid,)).fetchall()
    # 违规/豁免名单（仅发布者与判题者可见）
    cheaters = []
    if is_owner or is_judge:
        cheaters = conn.execute("""SELECT p.*, COALESCE(NULLIF(u.name,''),u.student_id) uname, u.student_id sid
            FROM contest_participants p JOIN users u ON u.id=p.user_id
            WHERE p.contest_id=? AND (p.cheated=1 OR p.locked=1 OR p.exempted=1)
            ORDER BY p.exempted, p.cheat_at DESC""", (cid,)).fetchall()
    # 参赛者名单（仅发布者可见）：用于补时
    roster = []
    if is_owner:
        roster = conn.execute("""SELECT p.*, COALESCE(NULLIF(u.name,''),u.student_id) uname, u.student_id sid
            FROM contest_participants p JOIN users u ON u.id=p.user_id
            WHERE p.contest_id=? ORDER BY p.id""", (cid,)).fetchall()
    auto_submit_ended(conn, cid)      # 已结束则自动交卷（含被锁定的答卷）
    conn.close()
    # 题目可见性：未开始前对普通用户隐藏题名与题面（防泄题）；
    # 结束后所有人可查看原题。发布者与判题者始终可见。
    if is_owner or is_judge:
        can_see_problems = True
    elif state == 'pending':
        can_see_problems = False
    else:
        can_see_problems = True
    # 题数/满分这类元信息在未开始时也隐藏
    if can_see_problems:
        shown_problems = problems
        shown_total = total_score
        shown_count = len(problems)
    else:
        shown_problems = []
        shown_total = 0
        shown_count = 0
    _allow_resume, _max_sw, _max_away = cheat_cfg(c)
    return render_template('contest_detail.html', c=c, state=state, part=part,
                           problems=shown_problems, pcount=pcount, judges=judges,
                           is_owner=is_owner, is_judge=is_judge, all_users=all_users,
                           my_score=my_score, total_score=shown_total,
                           qtypes=QTYPE, can_see_problems=can_see_problems,
                           real_count=len(problems),
                           my_anns=my_anns, all_anns=all_anns,
                           cheaters=cheaters, cheat_allow_resume=_allow_resume,
                           cheat_max_switch=_max_sw, cheat_max_away=_max_away,
                           roster=roster, now_str=now_str())


# ---------- 参加比赛 / 答题 ----------
@app.route('/contest/<int:cid>/take', methods=['GET', 'POST'])
@login_required
def contest_take(cid):
    conn = get_db()
    c = conn.execute("SELECT * FROM contests WHERE id=?", (cid,)).fetchone()
    if not c:
        conn.close(); flash('比赛不存在'); return redirect(url_for('contests'))
    if has_forbidden_snapshot(conn, 'contest_problems', 'contest_id', cid,
                              current_user.id, current_user.is_admin):
        conn.close(); flash('该比赛包含你无权查看的团队内部题目，请联系创建者调整')
        return redirect(url_for('contests'))
    state = contest_state(c)
    part = conn.execute("SELECT * FROM contest_participants WHERE contest_id=? AND user_id=?",
                        (cid, current_user.id)).fetchone()
    if not part:
        conn.close(); flash('请先报名'); return redirect(url_for('contest_detail', cid=cid))
    if state == 'ended':
        auto_submit_ended(conn, cid)      # 截止：未交卷的（含被锁定的）自动提交
        conn.close(); flash('比赛已结束'); return redirect(url_for('contest_detail', cid=cid))
    # 未开始：只允许报名，不允许作答
    if state == 'pending':
        conn.close(); flash('比赛尚未开始，请等待开始时间后再作答'); return redirect(url_for('contest_detail', cid=cid))
    # 已提交：不允许再次进入作答
    try:
        _submitted = int(part['submitted'] or 0)
    except Exception:
        _submitted = 0
    if _submitted:
        conn.close(); flash('你已提交本场答卷，不能再次作答'); return redirect(url_for('contest_detail', cid=cid))

    # 反作弊 / 退出锁定：已锁定者禁止继续作答
    if part['cheated'] or part['locked']:
        conn.close()
        if part['cheated']:
            flash('你已因违规（%s）被取消本场成绩，答卷已锁定。' % (part['cheat_reason'] or '切出页面'))
        else:
            flash('你已中途离开过答题页，本场答卷已锁定，不能继续作答。' +
                  '已填内容已保留，比赛结束时将自动提交（不扣分）。如属误判请联系发布者豁免。')
        return redirect(url_for('contest_detail', cid=cid))

    # 禁止中途退出（allow_resume=0，默认）：退出过再进入即补锁（关浏览器没来得及上报也躲不掉）
    _allow_resume = cheat_cfg(c)[0]
    if _allow_resume == 0 and int(part['leave_count'] or 0) >= 1 and not int(part['exempted'] or 0):
        if not (part['cheated'] or part['locked']):
            lock_paper(conn, cid, current_user.id,
                       '中途离开答题页后重新进入（本场禁止中途退出）')
        conn.close()
        flash('本场禁止中途退出，你已离开过答题页，答卷已锁定，不能继续作答。' +
              '已填内容已保留，比赛结束时将自动提交（不扣分）。如属误判请联系发布者豁免。')
        return redirect(url_for('contest_detail', cid=cid))

    # 限时：从「第一次进入答题页」开始计时（报名时不计时）
    try:
        _dur = int(c['duration'] or 0)
    except Exception:
        _dur = 0
    if _dur > 0 and not (part['deadline'] or '').strip():
        try:
            _extra = int(part['extra_minutes'] or 0)
        except Exception:
            _extra = 0
        _dl = (datetime.now() + timedelta(minutes=_dur + _extra)).strftime('%Y-%m-%d %H:%M')
        # 不超过比赛整体结束时间
        try:
            _et = _parse_dt(c['end_time'])
            if _et and _et.strftime('%Y-%m-%d %H:%M') < _dl:
                _dl = _et.strftime('%Y-%m-%d %H:%M')
        except Exception:
            pass
        conn.execute("UPDATE contest_participants SET started_at=?, deadline=? WHERE id=?",
                     (now_str(), _dl, part['id']))
        conn.commit()
        part = conn.execute("SELECT * FROM contest_participants WHERE id=?", (part['id'],)).fetchone()

    # 限时检查
    overtime = False
    if part['deadline'] and datetime.now().strftime('%Y-%m-%d %H:%M') > part['deadline']:
        overtime = True

    if request.method == 'POST' and not overtime:
        # 二次校验：已判定作弊者不允许提交
        _chk = conn.execute("SELECT cheated, locked FROM contest_participants WHERE id=?", (part['id'],)).fetchone()
        if _chk and (_chk['cheated'] or _chk['locked']):
            conn.close()
            flash('你的答卷已锁定，无法提交。')
            return redirect(url_for('contest_detail', cid=cid))
        problems = conn.execute("SELECT * FROM contest_problems WHERE contest_id=? ORDER BY order_index", (cid,)).fetchall()
        for p in problems:
            key = 'p%d' % p['id']
            txt = request.form.get(key, '').strip()
            img_file = request.files.get(key + '_img')
            img_name = None
            if img_file and img_file.filename:
                img_name = 'c%d_u%d_p%d_' % (cid, current_user.id, p['id']) + secure_filename(img_file.filename)
                img_file.save(os.path.join(app.config['UPLOAD_FOLDER'], img_name))

            if not txt and not img_name:
                continue

            auto = None
            if p['qtype'] == 'choice':
                auto = p['score'] if txt.upper() == (p['answer'] or '').upper() else 0
            elif p['qtype'] == 'special':
                _sc, _ok, _u = judge_scored(p, txt, p['score'])
                auto = _sc          # mode2 按给分点给部分分
            elif p['qtype'] == 'fill':
                ok, _u = judge_one(p, txt)
                auto = p['score'] if ok else 0
            # subjective: auto 保持 None，等待判题者

            exist = conn.execute("SELECT id FROM contest_answers WHERE contest_id=? AND problem_id=? AND user_id=?",
                                 (cid, p['id'], current_user.id)).fetchone()
            if exist:
                if img_name:
                    conn.execute("""UPDATE contest_answers SET answer_text=?, answer_image=?, auto_score=?, submitted_at=?
                        WHERE id=?""", (txt, img_name, auto, now_str(), exist['id']))
                else:
                    conn.execute("""UPDATE contest_answers SET answer_text=?, auto_score=?, submitted_at=?
                        WHERE id=?""", (txt, auto, now_str(), exist['id']))
            else:
                conn.execute("""INSERT INTO contest_answers
                    (contest_id,problem_id,user_id,answer_text,answer_image,auto_score,submitted_at)
                    VALUES (?,?,?,?,?,?,?)""", (cid, p['id'], current_user.id, txt, img_name, auto, now_str()))
            # 客观题答错 → 自动进错题本
            if auto is not None and p['qtype'] in ('choice', 'fill', 'special') and float(auto or 0) <= 0:
                add_wrong(conn, current_user.id, p, txt, 'contest', ref_qid=p['id'])
        # 标记已提交，之后不能再进入作答页
        conn.execute("UPDATE contest_participants SET submitted=1 WHERE contest_id=? AND user_id=?",
                     (cid, current_user.id))
        conn.commit(); conn.close()
        flash('已提交！主观题等待判题者评分（提交后不可再次作答）')
        return redirect(url_for('contest_detail', cid=cid))

    problems = conn.execute("SELECT * FROM contest_problems WHERE contest_id=? ORDER BY order_index", (cid,)).fetchall()
    saved = {}
    for a in conn.execute("SELECT * FROM contest_answers WHERE contest_id=? AND user_id=?", (cid, current_user.id)).fetchall():
        saved[a['problem_id']] = a
    my_anns = _contest_unread_anns(conn, cid, current_user.id)
    _edit_notices = _pb_notices_take(conn, 'contest', cid, current_user.id)
    conn.close()
    allow_resume, max_switch, max_away = cheat_cfg(c)
    # 反作弊检测对所有比赛生效（严格模式/限时赛均开启）
    anti = ANTI_CHEAT_ON and (c['ctype'] == 'timed' or allow_resume == 0)
    return render_template('contest_take.html', c=c, state=state, part=part,
                           problems=problems, saved=saved, overtime=overtime, qtypes=QTYPE,
                           anti=anti, cheat_allow_resume=allow_resume,
                           cheat_max_switch=max_switch,
                           cheat_max_away=max_away, cheat_penalty=CHEAT_PENALTY,
                           my_anns=my_anns, edit_notices=_edit_notices)


# ---------- 反作弊：前端上报切出行为 ----------
@app.route('/contest/<int:cid>/cheat', methods=['POST'])
@login_required
def contest_cheat(cid):
    try:
        data = request.get_json(force=True) or {}
    except Exception:
        data = request.form
    kind = str(data.get('kind', '') or '')
    away = 0
    try:
        away = int(float(data.get('away', 0) or 0))
    except Exception:
        away = 0

    conn = get_db()
    c = conn.execute("SELECT * FROM contests WHERE id=?", (cid,)).fetchone()
    part = conn.execute("SELECT * FROM contest_participants WHERE contest_id=? AND user_id=?",
                        (cid, current_user.id)).fetchone()
    if not c or not part:
        conn.close()
        return {'ok': False, 'locked': False, 'msg': '未报名'}

    if part['cheated']:
        conn.close()
        return {'ok': True, 'locked': True, 'cheated': True,
                'msg': '你已因违规被取消本场成绩'}

    allow_resume, max_switch, max_away = cheat_cfg(c)

    # ---- 主动退出（退到首页 / 关浏览器）：不算违规，只记次数 ----
    if kind == 'leave':
        try:
            lv = int(part['leave_count'] or 0) + 1
        except Exception:
            lv = 1
        conn.execute("UPDATE contest_participants SET leave_count=? WHERE id=?", (lv, part['id']))
        conn.commit()
        if allow_resume == 0 and ANTI_CHEAT_ON:
            # 禁止中途退出：离开即锁定，但不按违规扣分
            lock_paper(conn, cid, current_user.id,
                       '中途离开答题页（本场禁止中途退出，已离开 %d 次）' % lv)
            conn.close()
            return {'ok': True, 'locked': True, 'cheated': False, 'lock_kind': 'exit',
                    'count': 0, 'left': 0,
                    'allow_resume': 0, 'saved': True,
                    'msg': '你已中途离开答题页，本场答卷已锁定，不能继续作答。' +
                           '已填内容已保存，比赛结束时将自动提交（不扣分）。' +
                           '如属误判请联系比赛发布者豁免。'}
        conn.close()
        return {'ok': True, 'locked': False, 'cheated': False, 'saved': True,
                'count': part['switch_count'] or 0, 'left': max(0, max_switch - (part['switch_count'] or 0)),
                'allow_resume': 1,
                'msg': '答案已保存，可以再次进入继续作答。'}

    # ---- 反作弊检测（切出标签页/窗口）----
    cnt = (part['switch_count'] or 0) + 1
    conn.execute("UPDATE contest_participants SET switch_count=? WHERE id=?", (cnt, part['id']))
    conn.commit()

    trigger = False
    reason = ''
    if away > max_away:
        trigger = True
        reason = '单次切出页面 %d 秒（上限 %d 秒）' % (away, max_away)
    elif cnt >= max_switch:
        trigger = True
        reason = '累计切出页面 %d 次（上限 %d 次）' % (cnt, max_switch)

    if trigger and ANTI_CHEAT_ON:
        mark_cheat(conn, cid, current_user.id, reason)
        conn.close()
        return {'ok': True, 'locked': True, 'cheated': True, 'count': cnt,
                'allow_resume': allow_resume,
                'msg': '检测到违规：%s。本场答卷已锁定（已填内容已保存），成绩作废并扣除 %d 基础分。' % (reason, CHEAT_PENALTY)}

    conn.close()
    return {'ok': True, 'locked': False, 'cheated': False, 'count': cnt,
            'allow_resume': allow_resume, 'left': max(0, max_switch - cnt)}


# ---------- 答卷暂存：中途退出/定时自动保存，保证内容不丢 ----------
@app.route('/contest/<int:cid>/draft', methods=['POST'])
@login_required
def contest_draft(cid):
    """保存已填答案（不提交）。锁定的答卷只读，不能再改。"""
    try:
        data = request.get_json(force=True) or {}
    except Exception:
        data = request.form
    answers = data.get('answers') or {}
    if not isinstance(answers, dict):
        return {'ok': False, 'msg': '参数错误'}

    conn = get_db()
    c = conn.execute("SELECT * FROM contests WHERE id=?", (cid,)).fetchone()
    part = conn.execute("SELECT * FROM contest_participants WHERE contest_id=? AND user_id=?",
                        (cid, current_user.id)).fetchone()
    if not c or not part:
        conn.close()
        return {'ok': False, 'msg': '未报名'}
    if int(part['submitted'] or 0):
        conn.close()
        return {'ok': False, 'msg': '已提交'}
    if int(part['cheated'] or 0) or int(part['locked'] or 0):
        conn.close()
        return {'ok': False, 'msg': '答卷已锁定，内容已保留，无法修改'}

    probs = {}
    for p in conn.execute("SELECT * FROM contest_problems WHERE contest_id=?", (cid,)).fetchall():
        probs[str(p['id'])] = p

    n = 0
    for pid, txt in answers.items():
        p = probs.get(str(pid))
        if not p:
            continue
        txt = '' if txt is None else str(txt)
        exist = conn.execute(
            "SELECT id FROM contest_answers WHERE contest_id=? AND problem_id=? AND user_id=?",
            (cid, p['id'], current_user.id)).fetchone()
        if not txt.strip():
            # 清空作答：删除暂存记录，避免空答案占位
            if exist:
                conn.execute("DELETE FROM contest_answers WHERE id=?", (exist['id'],))
            continue
        auto = None
        if p['qtype'] == 'choice':
            auto = p['score'] if txt.upper() == (p['answer'] or '').upper() else 0
        elif p['qtype'] == 'special':
            _sc, _ok, _u = judge_scored(p, txt, p['score'])
            auto = _sc
        elif p['qtype'] == 'fill':
            ok, _u = judge_one(p, txt)
            auto = p['score'] if ok else 0
        if exist:
            conn.execute("UPDATE contest_answers SET answer_text=?, auto_score=?, submitted_at=? WHERE id=?",
                         (txt, auto, now_str(), exist['id']))
        else:
            conn.execute("""INSERT INTO contest_answers
                (contest_id,problem_id,user_id,answer_text,auto_score,submitted_at)
                VALUES (?,?,?,?,?,?)""", (cid, p['id'], current_user.id, txt, auto, now_str()))
        n += 1
    conn.commit()
    conn.close()
    return {'ok': True, 'saved': n}


# ---------- 反作弊豁免（发布者/主管理员处理误判） ----------
@app.route('/contest/<int:cid>/exempt', methods=['POST'])
@login_required
def contest_exempt(cid):
    """豁免被误判的选手：清除违规标记、撤消扣分、恢复成绩与排名"""
    conn = get_db()
    c = conn.execute("SELECT * FROM contests WHERE id=?", (cid,)).fetchone()
    if not c:
        conn.close(); flash('比赛不存在'); return redirect(url_for('contests'))
    is_owner = (c['owner_id'] == current_user.id) or current_user.is_admin
    if not is_owner:
        conn.close(); flash('只有比赛发布者或主管理员可以豁免'); return redirect(url_for('contest_detail', cid=cid))

    try:
        uid = int(request.form.get('uid', 0))
    except Exception:
        uid = 0
    note = (request.form.get('note', '') or '').strip()
    if not uid:
        conn.close(); flash('未指定选手'); return redirect(url_for('contest_detail', cid=cid))

    part = conn.execute("SELECT * FROM contest_participants WHERE contest_id=? AND user_id=?",
                        (cid, uid)).fetchone()
    if not part:
        conn.close(); flash('该选手未参加本场'); return redirect(url_for('contest_detail', cid=cid))

    # 若该选手的答卷是「比赛截止时系统自动交卷」的，豁免后要撤销提交状态，
    # 否则他仍会被 submitted=1 挡在答题页外，等于豁免了个寂寞。
    _auto = 0
    try:
        _auto = int(part['auto_submitted'] or 0)
    except Exception:
        _auto = 0
    if _auto:
        conn.execute("""UPDATE contest_participants
            SET cheated=0, locked=0, exempted=1, exempt_at=?, exempt_by=?, exempt_note=?,
                switch_count=0, leave_count=0, submitted=0, auto_submitted=0,
                cheat_reason=NULL, cheat_at=NULL, lock_kind=NULL
            WHERE id=?""", (now_str(), current_user.id, note, part['id']))
    else:
        conn.execute("""UPDATE contest_participants
            SET cheated=0, locked=0, exempted=1, exempt_at=?, exempt_by=?, exempt_note=?,
                switch_count=0, leave_count=0,
                cheat_reason=NULL, cheat_at=NULL, lock_kind=NULL
            WHERE id=?""", (now_str(), current_user.id, note, part['id']))
    # 撤消本场因作弊产生的扣分
    conn.execute("DELETE FROM user_penalties WHERE user_id=? AND contest_id=?", (uid, cid))
    conn.commit()
    conn.close()
    try:
        settle_contest_coins(cid)      # 已结束时重新结算，补发学币
    except Exception:
        pass
    flash('已豁免该选手：违规记录清除、扣分撤销、成绩与排名恢复，可继续作答')
    return redirect(url_for('contest_detail', cid=cid))


@app.route('/contest/<int:cid>/extend', methods=['POST'])
@login_required
def contest_extend(cid):
    """发布者给指定选手补时：延长该选手的作答截止时间"""
    conn = get_db()
    c = conn.execute("SELECT * FROM contests WHERE id=?", (cid,)).fetchone()
    if not c:
        conn.close(); flash('比赛不存在'); return redirect(url_for('contests'))
    is_owner = (c['owner_id'] == current_user.id) or current_user.is_admin
    if not is_owner:
        conn.close(); flash('只有比赛发布者或主管理员可以补时'); return redirect(url_for('contest_detail', cid=cid))
    try:
        uid = int(request.form.get('uid', 0))
    except Exception:
        uid = 0
    try:
        minutes = int(float(request.form.get('minutes', 0) or 0))
    except Exception:
        minutes = 0
    if not uid or minutes == 0:
        conn.close(); flash('请指定选手并填写补时分钟数'); return redirect(url_for('contest_detail', cid=cid))
    if abs(minutes) > 600:
        conn.close(); flash('单次补时不能超过 600 分钟'); return redirect(url_for('contest_detail', cid=cid))
    part = conn.execute("SELECT * FROM contest_participants WHERE contest_id=? AND user_id=?",
                        (cid, uid)).fetchone()
    if not part:
        conn.close(); flash('该选手未参加本场'); return redirect(url_for('contest_detail', cid=cid))

    try:
        extra = int(part['extra_minutes'] or 0)
    except Exception:
        extra = 0
    _now = datetime.now()
    try:
        _dl = datetime.strptime((part['deadline'] or '').strip(), '%Y-%m-%d %H:%M')
    except Exception:
        _dl = None
    if _dl and _dl > _now:
        new_dl = _dl + timedelta(minutes=minutes)      # 计时中：顺延
    else:
        # 还没开始计时，或已超时：从现在起给 minutes 分钟
        new_dl = _now + timedelta(minutes=max(1, minutes) if minutes > 0 else minutes)
        if _dl is None:
            # 尚未进入答题页：记为补时额度，首次进入时一并计入总时长
            conn.execute("UPDATE contest_participants SET extra_minutes=? WHERE id=?",
                         (max(0, extra + minutes), part['id']))
            conn.commit()
            conn.close()
            flash('已记录补时 %d 分钟，该选手进入答题页后按「%d + %d」分钟计时'
                  % (minutes, int(c['duration'] or 0), max(0, extra + minutes)))
            return redirect(url_for('contest_detail', cid=cid))
    # 不超过比赛整体结束时间
    try:
        _et = _parse_dt(c['end_time'])
        if _et and _et < new_dl:
            new_dl = _et
    except Exception:
        pass
    conn.execute("UPDATE contest_participants SET deadline=?, extra_minutes=? WHERE id=?",
                 (new_dl.strftime('%Y-%m-%d %H:%M'), max(0, extra + minutes), part['id']))
    conn.commit()
    conn.close()
    flash('已为该选手%s %d 分钟，新的截止时间为 %s'
          % ('补时' if minutes > 0 else '扣减', abs(minutes), new_dl.strftime('%Y-%m-%d %H:%M')))
    return redirect(url_for('contest_detail', cid=cid))


@app.route('/contest/<int:cid>/unexempt', methods=['POST'])
@login_required
def contest_unexempt(cid):
    """撤销豁免，恢复违规判定"""
    conn = get_db()
    c = conn.execute("SELECT * FROM contests WHERE id=?", (cid,)).fetchone()
    if not c:
        conn.close(); flash('比赛不存在'); return redirect(url_for('contests'))
    is_owner = (c['owner_id'] == current_user.id) or current_user.is_admin
    if not is_owner:
        conn.close(); flash('只有比赛发布者或主管理员可以操作'); return redirect(url_for('contest_detail', cid=cid))
    try:
        uid = int(request.form.get('uid', 0))
    except Exception:
        uid = 0
    part = conn.execute("SELECT * FROM contest_participants WHERE contest_id=? AND user_id=?",
                        (cid, uid)).fetchone()
    if not part:
        conn.close(); flash('该选手未参加本场'); return redirect(url_for('contest_detail', cid=cid))
    reason = (part['cheat_reason'] or '切出页面')
    _kind = ''
    try:
        _kind = part['lock_kind'] or ''
    except Exception:
        _kind = ''
    if _kind == 'exit':
        # 原本只是「中途退出」锁定：撤销豁免只恢复锁定，不按违规扣分
        conn.execute("""UPDATE contest_participants
            SET locked=1, cheated=0, lock_kind='exit', exempted=0, exempt_at=NULL,
                exempt_by=NULL, exempt_note=NULL
            WHERE id=?""", (part['id'],))
        conn.commit(); conn.close()
        flash('已撤销豁免，该选手重新按「中途退出锁定」处理（不扣分）')
        return redirect(url_for('contest_detail', cid=cid))
    conn.execute("""UPDATE contest_participants
        SET cheated=1, locked=1, lock_kind='cheat', exempted=0, exempt_at=NULL, exempt_by=NULL, exempt_note=NULL
        WHERE id=?""", (part['id'],))
    # 补回扣分（同一场只记一次）
    exists = conn.execute("SELECT id FROM user_penalties WHERE user_id=? AND contest_id=?", (uid, cid)).fetchone()
    if not exists:
        conn.execute("""INSERT INTO user_penalties (user_id, contest_id, points, reason, created_at)
            VALUES (?,?,?,?,?)""", (uid, cid, CHEAT_PENALTY, reason, now_str()))
    conn.commit(); conn.close()
    flash('已撤销豁免，该选手重新按违规处理')
    return redirect(url_for('contest_detail', cid=cid))


# ---------- 判题（判题者） ----------
@app.route('/contest/<int:cid>/judge')
@login_required
def contest_judge_list(cid):
    conn = get_db()
    c = conn.execute("SELECT * FROM contests WHERE id=?", (cid,)).fetchone()
    if not c:
        conn.close(); flash('比赛不存在'); return redirect(url_for('contests'))
    is_owner = (c['owner_id'] == current_user.id) or current_user.is_admin
    if not (is_owner or is_contest_judge(cid)):
        conn.close(); flash('你不是本场判题者'); return redirect(url_for('contest_detail', cid=cid))

    subs = conn.execute("""SELECT p.qtype, p.title, p.content, p.answer AS ref_answer, p.score AS full_score,
        a.id AS aid, a.answer_text, a.answer_image, a.judge_score, a.judge_comment, a.auto_score,
        COALESCE(NULLIF(u.name,''),u.student_id) uname, p.order_index
        FROM contest_answers a
        JOIN contest_problems p ON a.problem_id=p.id
        JOIN users u ON a.user_id=u.id
        WHERE a.contest_id=? ORDER BY p.order_index, a.id""", (cid,)).fetchall()
    pending = conn.execute("""SELECT COUNT(*) c FROM contest_answers a JOIN contest_problems p ON a.problem_id=p.id
        WHERE a.contest_id=? AND p.qtype='subjective' AND a.judge_score IS NULL""", (cid,)).fetchone()['c']
    conn.close()
    return render_template('contest_judge.html', c=c, subs=subs, pending=pending, qtypes=QTYPE)


@app.route('/contest/judge/<int:aid>', methods=['POST'])
@login_required
def contest_judge_submit(aid):
    conn = get_db()
    a = conn.execute("SELECT * FROM contest_answers WHERE id=?", (aid,)).fetchone()
    if not a:
        conn.close(); flash('记录不存在'); return redirect(url_for('contests'))
    cid = a['contest_id']
    c = conn.execute("SELECT * FROM contests WHERE id=?", (cid,)).fetchone()
    is_owner = (c['owner_id'] == current_user.id) or current_user.is_admin
    if not (is_owner or is_contest_judge(cid)):
        conn.close(); flash('无权限'); return redirect(url_for('contests'))

    try:
        score = float(request.form.get('score', 0))
    except Exception:
        score = 0
    if not _math.isfinite(score):
        score = 0
    # 只允许给主观题打分，且分数必须落在题目满分范围内
    _full = conn.execute("""SELECT p.score, p.qtype FROM contest_problems p
        JOIN contest_answers a ON a.problem_id=p.id WHERE a.id=?""", (aid,)).fetchone()
    if not _full or (_full['qtype'] or '') != 'subjective':
        conn.close(); flash('该记录不允许人工判分')
        return redirect(url_for('contest_judge_list', cid=cid))
    try:
        _fm = float(_full['score'] or 0)
    except Exception:
        _fm = 0
    score = max(0.0, min(score, _fm))
    comment = request.form.get('comment', '').strip()
    conn.execute("UPDATE contest_answers SET judge_score=?, judged_by=?, judged_at=?, judge_comment=? WHERE id=?",
                 (score, current_user.id, now_str(), comment, aid))
    conn.commit(); conn.close()
    flash('评分已保存')
    return redirect(url_for('contest_judge_list', cid=cid))


@app.route('/contest/<int:cid>/problems')
@login_required
def contest_problems_view(cid):
    """赛后查看原题：仅比赛结束后（或发布者/判题者）可见"""
    conn = get_db()
    c = conn.execute("SELECT * FROM contests WHERE id=?", (cid,)).fetchone()
    if not c:
        conn.close(); flash('比赛不存在'); return redirect(url_for('contests'))
    state = contest_state(c)
    is_owner = (c['owner_id'] == current_user.id) or current_user.is_admin
    is_judge = is_contest_judge(cid)
    if state != 'ended' and not (is_owner or is_judge):
        conn.close()
        flash('比赛尚未结束，原题暂不公开')
        return redirect(url_for('contest_detail', cid=cid))
    problems = conn.execute("SELECT * FROM contest_problems WHERE contest_id=? ORDER BY order_index",
                            (cid,)).fetchall()
    conn.close()
    return render_template('contest_problems.html', c=c, problems=problems,
                           state=state, qtypes=QTYPE)


# ---------- 比赛内公告（出题者/判题者发布，参赛者弹出可见） ----------
def _contest_unread_anns(conn, cid, uid):
    """当前用户在该比赛中未读的公告"""
    rows = conn.execute("""SELECT a.*, COALESCE(NULLIF(u.name,''),u.student_id) author_name
        FROM contest_announcements a LEFT JOIN users u ON u.id=a.author_id
        WHERE a.contest_id=? ORDER BY a.id""", (cid,)).fetchall()
    out = []
    for r in rows:
        rd = conn.execute("SELECT id FROM contest_ann_reads WHERE user_id=? AND ca_id=?",
                          (uid, r['id'])).fetchone()
        if not rd:
            out.append(r)
    return out


@app.route('/contest/<int:cid>/announce', methods=['POST'])
@login_required
def contest_announce(cid):
    """发布比赛内公告：仅出题者（发布者）与判题者"""
    conn = get_db()
    c = conn.execute("SELECT * FROM contests WHERE id=?", (cid,)).fetchone()
    if not c:
        conn.close(); flash('比赛不存在'); return redirect(url_for('contests'))
    is_owner = (c['owner_id'] == current_user.id) or current_user.is_admin
    is_judge = is_contest_judge(cid)
    if not (is_owner or is_judge):
        conn.close(); flash('仅出题者或判题者可发布比赛公告')
        return redirect(url_for('contest_detail', cid=cid))
    title = (request.form.get('title') or '').strip()
    content = (request.form.get('content') or '').strip()
    if not content:
        conn.close(); flash('公告内容不能为空'); return redirect(url_for('contest_detail', cid=cid))
    conn.execute("""INSERT INTO contest_announcements (contest_id,title,content,author_id,created_at)
        VALUES (?,?,?,?,?)""", (cid, title or '比赛公告', content, current_user.id, now_str()))
    conn.commit(); conn.close()
    flash('公告已发布，参赛者进入比赛时会看到')
    return redirect(url_for('contest_detail', cid=cid))


@app.route('/contest/announcement/<int:aid>/read', methods=['POST'])
@login_required
def contest_ann_read(aid):
    conn = get_db()
    conn.execute("INSERT OR IGNORE INTO contest_ann_reads (user_id,ca_id,read_at) VALUES (?,?,?)",
                 (current_user.id, aid, now_str()))
    conn.commit(); conn.close()
    return ('', 204)


@app.route('/contest/announcement/<int:aid>/delete', methods=['POST'])
@login_required
def contest_ann_delete(aid):
    conn = get_db()
    a = conn.execute("SELECT * FROM contest_announcements WHERE id=?", (aid,)).fetchone()
    if a:
        c = conn.execute("SELECT * FROM contests WHERE id=?", (a['contest_id'],)).fetchone()
        is_owner = c and ((c['owner_id'] == current_user.id) or current_user.is_admin)
        if is_owner or a['author_id'] == current_user.id:
            conn.execute("DELETE FROM contest_announcements WHERE id=?", (aid,))
            conn.execute("DELETE FROM contest_ann_reads WHERE ca_id=?", (aid,))
            conn.commit()
            flash('公告已删除')
        else:
            flash('无权删除该公告')
    conn.close()
    return redirect(request.referrer or url_for('contests'))




# ==========================================================
#        全局归属上下文（主页不换页，切换即改显示归属）
# ==========================================================
# ctx_team = 0 表示"公共区"，>0 表示某个团队。
# 切换后，主页/题库/题单/试卷/讨论/HTML 等主站页面显示的内容归属随之改变，
# 页面本身不变（仍是主站页面），只是数据过滤条件换了一层。
CTX_KEY = 'ctx_team'
# CTX_MERGE_V1：混合模式哨兵。ctx_team_id() 返回 -1 表示「不使用归属切换器，
# 混合显示本人加入的所有团队 + 公共区」。下游 ctx_sql 据此生成 IN 过滤；
# 其余 `if ctx_team_id():` 分支因 -1 为真自动走「团队模式」（不再限定主题库）。
CTX_ALL = -1


def ctx_merge_on(uid=None):
    """是否开启归属混合模式（装扮页开关，按账号保存）。游客恒 False。"""
    if uid is None:
        try:
            uid = current_user.id if (current_user and current_user.is_authenticated) else 0
        except Exception:
            uid = 0
    if not uid:
        return False
    # PERF_V1：同一请求内按账号缓存，避免 ctx_team_id()/context_processor 每处重复 get_db()+close()
    _ck = '_ctx_merge_on_%s' % uid
    try:
        _cv = getattr(g, _ck, None)
        if _cv is not None:
            return _cv
    except Exception:
        pass
    try:
        conn = get_db()
        r = conn.execute("SELECT ctx_merge FROM users WHERE id=?", (uid,)).fetchone()
        conn.close()
        _val = bool(int((r['ctx_merge'] if r else 0) or 0))
    except Exception:
        _val = False
    try:
        setattr(g, _ck, _val)
    except Exception:
        pass
    return _val


def nav_layout_of(uid=None):
    """NAV_LAYOUT_V1：导航栏布局偏好。'horizontal'=顶部横栏，'vertical'=左侧竖栏。"""
    if uid is None:
        try:
            uid = current_user.id if (current_user and current_user.is_authenticated) else 0
        except Exception:
            uid = 0
    if not uid:
        return 'horizontal'
    # PERF_V1：同一请求内按账号缓存，避免全站模板渲染每处重复 get_db()+close()
    _ck = '_nav_layout_%s' % uid
    try:
        _cv = getattr(g, _ck, None)
        if _cv is not None:
            return _cv
    except Exception:
        pass
    try:
        conn = get_db()
        r = conn.execute("SELECT nav_layout FROM users WHERE id=?", (uid,)).fetchone()
        conn.close()
        v = (r['nav_layout'] if r else '') or ''
        _val = 'vertical' if v == 'vertical' else 'horizontal'
    except Exception:
        _val = 'horizontal'
    try:
        setattr(g, _ck, _val)
    except Exception:
        pass
    return _val


def my_teams_earliest_first(conn, uid):
    """用户所属团队，按「加入时间从早到晚」排序。

    team_members 是自增表，id 越小加入越早；joined_at 可能为空（老数据），
    所以先按 id 兜底，保证顺序稳定可预期。
    """
    try:
        return conn.execute("""SELECT t.id, t.name FROM teams t
            JOIN team_members tm ON tm.team_id=t.id
            WHERE tm.user_id=? ORDER BY tm.id ASC""", (uid,)).fetchall()
    except Exception:
        return []


def _auto_default_team():
    """进入时的默认归属：用户指定的团队 > 最早加入的团队 > 公共区(0)。

    无账号成员不走这里（ctx_team_id 已提前返回其所属团队）。
    """
    try:
        uid = current_user.id
    except Exception:
        return 0
    conn = None
    try:
        conn = get_db()
        # 1) 用户在切换器里显式指定的默认团队
        want = None
        try:
            _r = conn.execute(
                "SELECT default_team_id FROM users WHERE id=?", (uid,)).fetchone()
            want = _r['default_team_id'] if _r else None
        except Exception:
            want = None
        teams = my_teams_earliest_first(conn, uid)
        if want is not None:
            want = int(want or 0)
            if want == 0:
                conn.close()
                return 0            # 显式选了公共区
            if any(t['id'] == want for t in teams):
                conn.close()
                return want
        # 2) 没指定、或指定失效（退出了那个队）→ 最早加入的那个
        if teams:
            tid = int(teams[0]['id'])
            conn.close()
            return tid
    except Exception:
        pass
    finally:
        try:
            if conn is not None:
                conn.close()
        except Exception:
            pass
    return 0


def ctx_team_id():
    """当前归属上下文团队 id；0 = 公共区

    安全要点：从 session 读出后必须再校验「当前登录者是否仍是该团队成员」。
    否则在公共设备上，甲切到自己的团队后退出、乙再登录，会继承甲的团队上下文
    直接看到甲团队的内部内容（越权）。这里校验不通过就清掉 session 并回落到公共区。
    """
    try:
        if not current_user or not current_user.is_authenticated:
            return 0
    except Exception:
        return 0
    # 无账号成员没有"公共区"概念，永远锁在自己团队（混合模式对游客不生效）
    if getattr(current_user, 'is_guest', False):
        return int(getattr(current_user, 'belong_team', 0) or 0)
    # CTX_MERGE_V1：开了混合模式 → 用哨兵 -1 表示"所有加入团队+公共区"
    if ctx_merge_on(current_user.id):
        return CTX_ALL
    # 本次登录还没选过归属 → 自动落到该账号的默认团队（最早加入的那个，
    # 或用户在切换器里自己指定的）。注意用「键是否存在」判断，不能用值是否为 0：
    # 值为 0 表示用户主动切到了公共区，这是有效选择，不能被自动默认值覆盖。
    if CTX_KEY not in session:
        _t = _auto_default_team()
        try:
            session[CTX_KEY] = _t
        except Exception:
            pass
        try:
            g._ctx_team_ok = (_t, _t)
        except Exception:
            pass
        return _t
    try:
        raw = int(session.get(CTX_KEY, 0) or 0)
    except Exception:
        raw = 0
    if not raw:
        return 0
    # 同一请求内只校验一次，结果缓存到 flask.g，避免每个页面重复查库
    cached = getattr(g, '_ctx_team_ok', None)
    if cached is not None and cached[0] == raw:
        return cached[1]
    tid = raw
    try:
        conn = get_db()
        ok = can_see_team(conn, tid, current_user.id,
                          bool(getattr(current_user, 'is_admin', False)))
        conn.close()
    except Exception:
        ok = False
    if not ok:
        try:
            session.pop(CTX_KEY, None)
        except Exception:
            pass
        tid = 0
    try:
        g._ctx_team_ok = (raw, tid)
    except Exception:
        pass
    return tid


def ctx_team_ids(uid=None):
    """混合模式下本人加入的所有团队 id（请求内缓存）。uid 省略时取当前用户。"""
    if uid is None:
        try:
            uid = current_user.id if (current_user and current_user.is_authenticated) else 0
        except Exception:
            uid = 0
    if not uid:
        return []
    _ck = '_ctx_team_ids_%s' % uid
    try:
        _cv = getattr(g, _ck, None)
        if _cv is not None:
            return list(_cv)
    except Exception:
        pass
    try:
        _c = get_db()
        _ids = [int(t['id']) for t in my_teams_of(_c, uid)]
        _c.close()
    except Exception:
        _ids = []
    try:
        setattr(g, _ck, _ids)
    except Exception:
        pass
    return list(_ids)


def ctx_sql(col):
    """按当前上下文生成 SQL 过滤片段（返回 sql, params）"""
    tid = ctx_team_id()
    if tid == CTX_ALL:
        # 混合模式：本人加入的所有团队 + 公共区。参数化防注入。
        # PERF_V1：团队 id 请求内缓存，同一页面多处 ctx_sql 不再各自 get_db()+close()
        _ids = ctx_team_ids(current_user.id)
        if not _ids:
            return " AND (%s IS NULL OR %s=0)" % (col, col), []
        _ph = ','.join('?' for _ in _ids)
        return " AND (%s IN (%s) OR %s IS NULL OR %s=0)" % (col, _ph, col, col), list(_ids)
    if tid:
        return " AND %s=?" % col, [tid]
    return " AND (%s IS NULL OR %s=0)" % (col, col), []


def ctx_options():
    """当前用户可切换的归属列表：[{'id':0,'name':'🌐 公共区'}, ...]"""
    opts = []
    try:
        if not current_user or not current_user.is_authenticated:
            return opts
    except Exception:
        return opts
    try:
        conn = get_db()
        if getattr(current_user, 'is_guest', False):
            tid = int(getattr(current_user, 'belong_team', 0) or 0)
            if tid:
                t = conn.execute("SELECT id,name FROM teams WHERE id=?", (tid,)).fetchone()
                if t:
                    opts = [{'id': t['id'], 'name': t['name']}]
        else:
            opts = [dict(x) for x in my_teams_of(conn, current_user.id)]
            if current_user.is_admin:
                # 主管理员可切到任意团队
                for r in conn.execute("SELECT id,name FROM teams ORDER BY id DESC").fetchall():
                    if not any(o['id'] == r['id'] for o in opts):
                        opts.append({'id': r['id'], 'name': r['name']})
        conn.close()
    except Exception:
        pass
    return opts


def ctx_name(tid=None):
    if tid is None:
        tid = ctx_team_id()
    if tid == CTX_ALL:
        return '我的全部团队'
    if not tid:
        return '公共区'
    try:
        conn = get_db()
        t = conn.execute("SELECT name FROM teams WHERE id=?", (tid,)).fetchone()
        conn.close()
        return t['name'] if t else ('团队%d' % tid)
    except Exception:
        return '团队%d' % tid


@app.context_processor
def inject_hint():
    """登录页是否显示管理员默认账号提示：仅局域网/本机访问时显示"""
    try:
        return dict(show_admin_hint=is_local_access())
    except Exception:
        return dict(show_admin_hint=False)


@app.context_processor
def inject_ctx():
    """所有模板都能拿到当前归属上下文"""
    try:
        authed = bool(current_user and current_user.is_authenticated)
    except Exception:
        authed = False
    if not authed:
        return dict(ctx_team=0, ctx_teams=[], ctx_name='公共区',
                    ctx_locked=False, ctx_is_public=True, owner_teams=[],
                    ctx_merge=False,
                    default_team_id=0, default_team_set=False,
                    active_theme='default', theme_egg=False, owned_themes=[],
                    theme_motion=True, coins=0, weather_override='',
                    nav_layout='horizontal',
                    nav_hidden=[], nav_hidden_style='',
                    nav_items=NAV_ITEMS, nav_groups=NAV_GROUPS,
                    wb_pending=[], wb_books=[], xmas_active=False, msg_unread=0)
    tid = ctx_team_id()
    uid = current_user.id
    _owned = owned_themes(uid)
    # 改归属弹窗里的可选团队：管理员不限（能看到全部团队），普通用户只能选自己加入的
    _oteams = []
    _deft = 0
    _deft_set = False
    try:
        _c = get_db()
        _oteams = _ctx_target_choices(_c)
        try:
            _r = _c.execute("SELECT default_team_id FROM users WHERE id=?", (uid,)).fetchone()
            _raw = _r['default_team_id'] if _r else None
            _deft_set = (_raw is not None)
            _deft = int(_raw or 0)
        except Exception:
            _deft = 0
        _c.close()
    except Exception:
        _oteams = []
    # 彩蛋：期内登录、且还没领过冬日主题才显示信封
    # GUEST_POLICY_V2：临时成员同样可见并可领取（领取后 winter 入库，自然不再弹）
    _egg = theme_egg_active() and ('winter' not in _owned)
    _nh = nav_hidden_of(uid)
    try:
        _pend = [int(x) for x in (session.get('wb_pending') or [])][:60]
    except Exception:
        _pend = []
    try:
        _cw = get_db()
        _wbb = _wb_list(_cw, uid)
        _cw.close()
    except Exception:
        _wbb = []
    # NAV_DOT_V1：导航栏「✉️ 消息」红点。视图已把当前会话标记已读，故此处拿到的是「其他未读」
    try:
        _cm = get_db()
        _mu = _unread_total(_cm, uid)
        _cm.close()
    except Exception:
        _mu = 0
    return dict(ctx_team=tid, ctx_teams=ctx_options(), ctx_name=ctx_name(tid),
                owner_teams=_oteams,
                ctx_locked=bool(getattr(current_user, 'is_guest', False)),
                ctx_merge=ctx_merge_on(uid),
                ctx_is_public=(tid == 0),
                default_team_id=_deft, default_team_set=_deft_set,
                active_theme=active_theme_of(uid), theme_egg=_egg,
                owned_themes=_owned,
                theme_motion=theme_motion_of(uid), coins=coins_of(uid),
                weather_override=weather_override_of(uid),
                nav_layout=nav_layout_of(uid),
                 nav_hidden=_nh, nav_hidden_style=nav_hidden_css(_nh),
                 unify_help=UNIFY_HELP,
                 nav_items=NAV_ITEMS, nav_groups=NAV_GROUPS,
                  wb_pending=_pend, wb_books=_wbb,
                  xmas_active=event_enabled('xmas'), msg_unread=_mu)


@app.route('/set_ctx', methods=['GET', 'POST'])
@login_required
def set_ctx():
    """切换归属上下文；切完回到原页面（不跳转独立团队页）"""
    if getattr(current_user, 'is_guest', False):
        flash('无账号成员固定在所属团队，不能切换')
        return redirect(request.args.get('next') or url_for('index'))
    try:
        tid = int(request.values.get('team', 0) or 0)
    except Exception:
        tid = 0
    _saved_default = False
    if tid:
        conn = get_db()
        t = conn.execute("SELECT id FROM teams WHERE id=?", (tid,)).fetchone()
        ok = bool(t) and can_see_team(conn, tid, current_user.id, current_user.is_admin)
        if ok and request.values.get('save_default'):
            # 同时把它设成「进入时默认」。只保存本人已加入的团队，
            # 管理员靠权限临时切进的团队不落库（避免记下不属于自己的默认值）。
            mine = [x['id'] for x in my_teams_earliest_first(conn, current_user.id)]
            if tid in mine:
                try:
                    conn.execute("UPDATE users SET default_team_id=? WHERE id=?",
                                 (tid, current_user.id))
                    conn.commit()
                    _saved_default = True
                except Exception:
                    pass
        conn.close()
        if not ok:
            flash('你没有加入该团队，无法切换到它的归属')
            tid = 0
    elif request.values.get('save_default'):
        # 勾了默认、选的是公共区 → 记住"每次进都直接开公共"
        try:
            _c = get_db()
            _c.execute("UPDATE users SET default_team_id=0 WHERE id=?", (current_user.id,))
            _c.commit()
            _c.close()
            _saved_default = True
        except Exception:
            pass
    if request.values.get('save_default') and _saved_default:
        flash('已设为进入默认：下次登录直接进「%s」' % (
            '公共区' if tid == 0 else ctx_name(tid)))
    session[CTX_KEY] = tid
    # 切换归属后，旧的筛选/分页参数可能不再适用，回到目标页首页
    nxt = request.values.get('next') or ''
    if not nxt.startswith('/') or nxt.startswith('//'):
        nxt = url_for('index')
    return redirect(nxt)


def _ctx_target_choices(conn):
    """改归属时可选的团队（作者限自己加入的；管理员不限）"""
    if current_user.is_admin:
        return [dict(x) for x in conn.execute(
            "SELECT id,name FROM teams ORDER BY id DESC").fetchall()]
    return [dict(x) for x in my_teams_of(conn, current_user.id)]


# 改归属支持的对象：表名 / 主键 / 归属列 / 作者列 / 展示名 / 改完跳哪里
OWNER_TARGETS = {
    'material': dict(table='materials',     pk='id', owner='uploader_id', label='资料',
                     ep='index'),
    'question': dict(table='questions',     pk='id', owner='uploader_id', label='题目',
                     ep='question_detail', pkarg='qid'),
    'post':     dict(table='posts',         pk='id', owner='author_id',   label='帖子',
                     ep='post_detail', pkarg='pid'),
    'set':      dict(table='problem_sets',  pk='id', owner='owner_id',    label='题单',
                     ep='set_detail', pkarg='sid'),
    'paper':    dict(table='papers',        pk='id', owner='owner_id',    label='试卷',
                     ep='paper_detail', pkarg='pid'),
    'html':     dict(table='html_pages',    pk='id', owner='owner_id',    label='HTML作品',
                     ep='html_view', pkarg='hid'),
}


@app.route('/set_owner', methods=['POST'])
@login_required
def set_owner():
    """改归属：作者可改自己发的东西（无账号成员除外），管理员可改任意"""
    if getattr(current_user, 'is_guest', False):
        flash('无账号成员不能修改归属'); return redirect(request.referrer or url_for('index'))
    kind = (request.form.get('kind') or '').strip()
    try:
        oid = int(request.form.get('id', 0))
    except Exception:
        flash('参数错误'); return redirect(request.referrer or url_for('index'))
    try:
        tid = int(request.form.get('team_id', 0) or 0)
    except Exception:
        tid = 0
    cfg = OWNER_TARGETS.get(kind)
    if not cfg or oid <= 0:
        flash('参数错误'); return redirect(request.referrer or url_for('index'))

    conn = get_db()
    row = conn.execute("SELECT * FROM %s WHERE %s=?" % (cfg['table'], cfg['pk']), (oid,)).fetchone()
    if not row:
        conn.close(); flash('内容不存在'); return redirect(request.referrer or url_for('index'))
    is_author = (row[cfg['owner']] == current_user.id) if cfg['owner'] in row.keys() else False
    if not (is_author or current_user.is_admin):
        conn.close()
        flash('只有作者本人或管理员可以修改归属')
        return redirect(request.referrer or url_for('index'))
    # 容器改归属：内部若有别的团队的题，移走后会造成越权泄露，先拦下
    _ref = container_ref_teams(conn, cfg['table'], oid)
    if _ref and (set(_ref) - {tid}):
        conn.close()
        flash('该%s里含 %d 道团队内部题目，移动后会绕过题目本身的可见性；'
              '请先把这些题目单独改归属' % (cfg['label'], len(_ref)))
        return redirect(request.referrer or url_for('index'))
    if tid:
        if not current_user.is_admin:
            mine = [x['id'] for x in my_teams_of(conn, current_user.id)]
            if tid not in mine:
                conn.close()
                flash('你只能把内容移到自己加入的团队')
                return redirect(request.referrer or url_for('index'))
        if not conn.execute("SELECT id FROM teams WHERE id=?", (tid,)).fetchone():
            conn.close(); flash('团队不存在'); return redirect(request.referrer or url_for('index'))
        # 移入团队：团队内部免审，且不进主题库
        extra = ""
        if cfg['table'] in ('questions',):
            extra = ", in_main_bank=0, verified=1"
        elif cfg['table'] == 'html_pages':  # OWNER_POSTS_FIX_V1: posts 表无 verified 列，不能拼审核字段
            extra = ", verified=1"
        conn.execute("UPDATE %s SET team_id=?%s WHERE %s=?" % (cfg['table'], extra, cfg['pk']),
                     (tid, oid))
        conn.commit()
        # 必须在 conn.close() 之前取团队名，否则连接已关闭取不到
        _nm = ctx_name_of(conn, tid)
        conn.close()
        flash('已把该%s移动到「%s」' % (cfg['label'], _nm))
    else:
        # 移回公共区：题目/作品恢复为待审核，且不再算主题库，由管理员重新决定
        extra = ""
        if cfg['table'] in ('questions',):
            extra = ", in_main_bank=0, verified=0"
        elif cfg['table'] == 'html_pages':  # OWNER_POSTS_FIX_V1: posts 表无 verified 列，不能拼审核字段
            extra = ", verified=0"
        conn.execute("UPDATE %s SET team_id=NULL%s WHERE %s=?" % (cfg['table'], extra, cfg['pk']),
                     (oid,))
        conn.commit(); conn.close()
        flash('已把该%s移回公共区（需重新审核）' % cfg['label'])
    try:
        if cfg.get('pkarg'):
            return redirect(url_for(cfg['ep'], **{cfg['pkarg']: oid}))
        return redirect(url_for(cfg['ep']))
    except Exception:
        return redirect(request.referrer or url_for('index'))


@app.route('/set_owner_batch', methods=['POST'])
@login_required
def set_owner_batch():
    """批量改归属：勾选多条内容一次性移动。
    作者只能移动自己发的（且只能移入自己加入的团队）；管理员可移动任意内容到任意团队。
    无账号成员不可改归属。
    """
    if getattr(current_user, 'is_guest', False):
        flash('无账号成员不能修改归属'); return redirect(request.referrer or url_for('index'))
    kind = (request.form.get('kind') or '').strip()
    cfg = OWNER_TARGETS.get(kind)
    if not cfg:
        flash('参数错误'); return redirect(request.referrer or url_for('index'))
    ids = []
    for v in request.form.getlist('ids'):
        try:
            n = int(v)
        except Exception:
            continue
        if n > 0 and n not in ids:
            ids.append(n)
    if not ids:
        flash('请先勾选要移动的内容'); return redirect(request.referrer or url_for('index'))
    try:
        tid = int(request.form.get('team_id', 0) or 0)
    except Exception:
        tid = 0

    conn = get_db()
    # 目标团队合法性
    if tid:
        if not conn.execute("SELECT id FROM teams WHERE id=?", (tid,)).fetchone():
            conn.close(); flash('团队不存在'); return redirect(request.referrer or url_for('index'))
        if not (current_user.is_admin or getattr(current_user, 'can_review', False)):
            mine = [x['id'] for x in my_teams_of(conn, current_user.id)]
            if tid not in mine:
                conn.close()
                flash('你只能把内容移到自己加入的团队')
                return redirect(request.referrer or url_for('index'))

    ok_ids, skip_noauth, skip_owner, skip_ref = [], 0, 0, 0
    for oid in ids:
        row = conn.execute("SELECT * FROM %s WHERE %s=?" % (cfg['table'], cfg['pk']), (oid,)).fetchone()
        if not row:
            continue
        is_author = (row[cfg['owner']] == current_user.id) if cfg['owner'] in row.keys() else False
        if not (is_author or current_user.is_admin):
            skip_noauth += 1
            continue
        # 容器改归属：内部含别的团队的题则跳过，避免移动后越权泄露
        _ref = container_ref_teams(conn, cfg['table'], oid)
        if _ref and (set(_ref) - {tid}):
            skip_ref += 1
            continue
        # 普通作者只能把内容移入自己加入的团队
        if tid and not (current_user.is_admin or getattr(current_user, 'can_review', False)):
            mine = [x['id'] for x in my_teams_of(conn, current_user.id)]
            if tid not in mine:
                skip_owner += 1
                continue
        ok_ids.append(oid)

    _tail = ''
    if skip_noauth: _tail += '（%d 个不是你发的被跳过）' % skip_noauth
    if skip_owner: _tail += '（%d 个因团队不符被跳过）' % skip_owner
    if skip_ref: _tail += '（%d 个因内含团队内部题被跳过）' % skip_ref

    if not ok_ids:
        conn.close()
        flash('没有可移动的内容（仅能移动自己发的，或需要管理员权限）%s' % _tail)
        return redirect(request.referrer or url_for('index'))

    if tid:
        extra = ""
        if cfg['table'] in ('questions',):
            extra = ", in_main_bank=0, verified=1"
        elif cfg['table'] == 'html_pages':  # OWNER_POSTS_FIX_V1: posts 表无 verified 列，不能拼审核字段
            extra = ", verified=1"
        ph = ','.join('?' * len(ok_ids))
        conn.execute("UPDATE %s SET team_id=?%s WHERE %s IN (%s)" % (cfg['table'], extra, cfg['pk'], ph),
                     [tid] + ok_ids)
        conn.commit()
        _nm = ctx_name_of(conn, tid)
        conn.close()
        flash('已把 %d 个%s移动到「%s」%s' % (
            len(ok_ids), cfg['label'], _nm, _tail))
    else:
        extra = ""
        if cfg['table'] in ('questions',):
            extra = ", in_main_bank=0, verified=0"
        elif cfg['table'] == 'html_pages':  # OWNER_POSTS_FIX_V1: posts 表无 verified 列，不能拼审核字段
            extra = ", verified=0"
        ph = ','.join('?' * len(ok_ids))
        conn.execute("UPDATE %s SET team_id=NULL%s WHERE %s IN (%s)" % (cfg['table'], extra, cfg['pk'], ph),
                     ok_ids)
        conn.commit(); conn.close()
        flash('已把 %d 个%s移回公共区（需重新审核）%s' % (
            len(ok_ids), cfg['label'], _tail))
    return redirect(request.referrer or url_for('index'))


def ctx_name_of(conn, tid):
    """给定连接取团队名（避免重复开连接）"""
    try:
        r = conn.execute("SELECT name FROM teams WHERE id=?", (tid,)).fetchone()
        return r['name'] if r else ('团队%d' % tid)
    except Exception:
        return '团队%d' % tid


def my_teams_of(conn, uid):
    """用户所属团队列表（用于上传/出题时选择归属）"""
    try:
        return conn.execute("""SELECT t.id, t.name FROM teams t
            JOIN team_members tm ON tm.team_id=t.id
            WHERE tm.user_id=? ORDER BY t.id DESC""", (uid,)).fetchall()
    except Exception:
        return []


def _resolve_team_id(raw, use_ctx=True):
    """把表单里的 team_id 转成合法归属：
    必须是本人所属团队的成员，否则忽略（退回公开）。
    主管理员可指定任意团队。
    无账号成员：一律强制归属其所在团队，不允许发到公开区或别的团队。

    新增：表单未显式给出 team_id 时，跟随当前归属上下文（use_ctx=True）。
    这样在团队上下文下发布内容会自动进该团队，不用每次手选。"""
    if getattr(current_user, 'is_guest', False):
        return getattr(current_user, 'belong_team', None)
    if raw is None or str(raw).strip() == '':
        if use_ctx:
            try:
                _c = ctx_team_id()
            except Exception:
                _c = 0
            if _c == CTX_ALL:
                # 混合模式没有单一归属：新内容落到最早加入的团队（与默认归属一致）
                try:
                    _c = _auto_default_team()
                except Exception:
                    _c = 0
            return _c or None
        return None
    try:
        tid = int(raw or 0)
    except Exception:
        return None
    if tid <= 0:
        return None
    try:
        conn = get_db()
        t = conn.execute("SELECT id FROM teams WHERE id=?", (tid,)).fetchone()
        ok = False
        if t:
            ok = can_see_team(conn, tid, current_user.id, current_user.is_admin)
        conn.close()
        return tid if ok else None
    except Exception:
        return None


# ==========================================================
#                    团队（小组）
# ==========================================================
# 规则：
#   - 每人最多创建 1 个团队（主管理员除外）
#   - 团队内资料/题目/测试/讨论仅成员可见
#   - 主管理员可见并管理所有团队
#   - 创建者可管理成员、删除团队内容、解散团队

def team_row(conn, tid):
    return conn.execute("SELECT * FROM teams WHERE id=?", (tid,)).fetchone()


# ===== TEAM_TIER_V1：团队分级 / 配额 / 估值隔离 =====
TEAM_LEVEL_NORMAL = 'normal'
TEAM_LEVEL_ADVANCED = 'advanced'
NORMAL_TEAM_STORAGE_MB = 512
NORMAL_TEAM_MEMBER_MAX = 15


def team_level(conn, tid):
    # 团队级别：advanced / normal（缺省 normal）
    try:
        r = conn.execute("SELECT level FROM teams WHERE id=?", (tid,)).fetchone()
        if r and (r['level'] or '') == TEAM_LEVEL_ADVANCED:
            return TEAM_LEVEL_ADVANCED
    except Exception:
        pass
    return TEAM_LEVEL_NORMAL


def is_advanced_team(conn, tid):
    return bool(tid) and team_level(conn, tid) == TEAM_LEVEL_ADVANCED


def team_storage_used(conn, tid):
    # 团队资料已用字节数
    try:
        r = conn.execute("SELECT COALESCE(SUM(size),0) s FROM materials WHERE team_id=?",
                         (tid,)).fetchone()
        return int(r['s'] or 0)
    except Exception:
        return 0


def team_storage_limit_mb(conn, tid):
    # 返回团队资料限额 MB：主管理员显式设定优先；否则普通团队用默认 512，高级团队返回 0 表示不受限
    try:
        r = conn.execute("SELECT storage_limit_mb FROM teams WHERE id=?", (tid,)).fetchone()
        if r and r['storage_limit_mb'] is not None:
            return max(1, int(r['storage_limit_mb']))
    except Exception:
        pass
    if is_advanced_team(conn, tid):
        return 0
    return NORMAL_TEAM_STORAGE_MB


def team_member_count(conn, tid):
    try:
        return int(conn.execute("SELECT COUNT(*) c FROM team_members WHERE team_id=?",
                                (tid,)).fetchone()['c'])
    except Exception:
        return 0


def team_quota_msg(conn, tid, add_bytes=0, add_members=0):
    # 团队配额校验，返回错误提示串；None 表示通过。
    # 高级团队默认不受限；但主管理员可为任意团队显式设定限额，设定后按限额执行。
    # 超限时仅拒绝本次上传，不删除任何已有资料。
    if not tid:
        return None
    limit_mb = team_storage_limit_mb(conn, tid)
    if add_bytes and limit_mb > 0:
        used = team_storage_used(conn, tid)
        cap = limit_mb * 1024 * 1024
        if used + add_bytes > cap:
            remain = max(0, cap - used)
            return ('资料空间不足：本团队上限 %s，已用 %s，剩余 %s，本次要上传 %s。'
                    '已有资料不会被删除，仅禁止继续上传；请清理后重试或联系主管理员调整团队资料限额。'
                    % (fmt_size(cap), fmt_size(used), fmt_size(remain), fmt_size(add_bytes)))
    if add_members and not is_advanced_team(conn, tid):
        if team_member_count(conn, tid) + add_members > NORMAL_TEAM_MEMBER_MAX:
            return '普通团队人数上限为 %d 人，团队人数已满，请联系主管理员升级为高级团队' % NORMAL_TEAM_MEMBER_MAX
    return None


def team_need_review(conn, tid):
    # 高级团队是否开启「发题需团队管理员审核」
    if not is_advanced_team(conn, tid):
        return False
    try:
        r = conn.execute("SELECT need_review FROM teams WHERE id=?", (tid,)).fetchone()
        return bool(r and r['need_review'])
    except Exception:
        return False


def is_team_admin_or_owner(conn, tid, uid, is_admin=False):
    return bool(is_admin) or team_role(conn, tid, uid) in ('owner', 'admin')


def normal_team_ids(conn):
    # 所有普通团队 id 集合
    try:
        return set(r['id'] for r in conn.execute(
            "SELECT id FROM teams WHERE COALESCE(level,'normal')<>'advanced'"))
    except Exception:
        return set()


def is_team_member(conn, tid, uid):
    """是否为该团队成员"""
    try:
        r = conn.execute("SELECT id FROM team_members WHERE team_id=? AND user_id=?",
                         (tid, uid)).fetchone()
        return r is not None
    except Exception as e:
        # "Cannot operate on a closed database" 这类是调用方把 conn 提前关了，
        # 属于代码 bug，不能再静默吞成 False（会把成员本人也判成无权限）。
        if 'closed' in str(e).lower():
            raise
        return False


def team_role(conn, tid, uid):
    """在团队中的角色：owner(创建者) / admin(团队管理员) / member / None"""
    try:
        r = conn.execute("SELECT role FROM team_members WHERE team_id=? AND user_id=?",
                         (tid, uid)).fetchone()
        return r['role'] if r else None
    except Exception:
        return None


def can_see_team(conn, tid, uid, is_admin=False):
    """能否看到该团队的内部内容：成员 或 主管理员"""
    return bool(is_admin) or is_team_member(conn, tid, uid)


def can_manage_team(conn, tid, uid, is_admin=False):
    """团队内容管理权（删资料/题目/测试/帖子、处理加入申请）：
    创建者、团队管理员、主管理员"""
    if is_admin:
        return True
    return team_role(conn, tid, uid) in ('owner', 'admin')


def is_team_owner(conn, tid, uid, is_admin=False):
    """是否创建者（或主管理员代行）—— 用于设/撤管理员、解散团队"""
    return bool(is_admin) or (team_role(conn, tid, uid) == 'owner')


def team_allows_guest(conn, tid):
    """该团队是否允许创建「无账号临时成员」。
    规则：只有 主管理员 / 副管理员 创建的团队才可以。
    学生自建的团队一律不行（避免随便拉人绕过注册与审核）。"""
    try:
        # 注意：users 表没有 is_admin 列，主管理员是靠 student_id='admin' 判定的
        r = conn.execute("""SELECT (u.student_id = 'admin') AS isadm,
            COALESCE(u.is_subadmin,0) AS vice
            FROM teams t JOIN users u ON u.id = t.owner_id
            WHERE t.id=?""", (tid,)).fetchone()
    except Exception:
        return False
    if not r:
        return False
    try:
        return bool(r['isadm']) or bool(r['vice'])
    except Exception:
        return False


def team_admin_count(conn, tid):
    """团队管理员数量（不含创建者）"""
    try:
        return conn.execute("SELECT COUNT(*) c FROM team_members WHERE team_id=? AND role='admin'",
                            (tid,)).fetchone()['c']
    except Exception:
        return 0


MAX_TEAM_ADMINS = 3


def can_kick(conn, tid, actor_uid, target_uid, is_admin=False):
    """踢人规则：
    - 主管理员：可踢除创建者外的任何人（含团队管理员）
    - 创建者：可踢团队管理员和普通成员
    - 团队管理员：只能踢普通成员，不能踢创建者，不能踢其他团队管理员
    - 任何人不能踢创建者；不能踢自己
    """
    if actor_uid == target_uid:
        return False, '不能移除自己'
    actor = team_role(conn, tid, actor_uid)
    target = team_role(conn, tid, target_uid)
    if not actor and not is_admin:
        return False, '你不在该团队'
    if not target:
        return False, '该用户不在团队中'
    if target == 'owner':
        return False, '创建者不能被移除'
    if is_admin:
        return True, ''
    if actor == 'owner':
        return True, ''
    if actor == 'admin':
        if target == 'admin':
            return False, '团队管理员之间不能互相移除'
        return True, ''
    return False, '只有创建者或团队管理员可以移除成员'


# 团队功能模块：团队主页以「标签页」形式呈现，关闭的模块标签对所有人隐藏
TEAM_MODULE_DEFS = [
    ('files',     '📁 资料'),
    ('questions', '📝 题目'),
    ('papers',    '🧪 测试'),
    ('sets',      '📚 题单'),
    ('forum',     '💬 讨论'),
    ('htmls',     '🧩 作品'),
    ('chat',      '🗨️ 群聊'),   # SOCIAL_V1：团队公共消息区
]
TEAM_MODULE_KEYS = [k for k, _ in TEAM_MODULE_DEFS]


def team_modules_of(conn, tid):
    """团队已启用的模块 key 列表。
    老团队（modules 为空）默认全部开启，升级后行为不变。"""
    try:
        r = conn.execute("SELECT modules FROM teams WHERE id=?", (tid,)).fetchone()
        raw = (r['modules'] if r and 'modules' in r.keys() else '') or ''
    except Exception:
        raw = ''
    keys = [x.strip() for x in raw.split(',') if x.strip()]
    if not keys:
        return list(TEAM_MODULE_KEYS)
    return [k for k in TEAM_MODULE_KEYS if k in keys]


def my_teams(conn, uid):
    """我加入/创建的团队"""
    try:
        return conn.execute("""SELECT t.*, tm.role,
            (SELECT COUNT(*) FROM team_members x WHERE x.team_id=t.id) mcnt
            FROM teams t JOIN team_members tm ON tm.team_id=t.id
            WHERE tm.user_id=? ORDER BY t.id DESC""", (uid,)).fetchall()
    except Exception:
        return []


def user_created_team_count(conn, uid):
    try:
        return conn.execute("SELECT COUNT(*) c FROM teams WHERE owner_id=?", (uid,)).fetchone()['c']
    except Exception:
        return 0


def guard_team(tid, need_manage=False):
    """统一权限校验，返回 (conn, team, err_redirect)"""
    conn = get_db()
    t = team_row(conn, tid)
    if not t:
        conn.close(); flash('团队不存在'); return None, None, redirect(url_for('teams'))
    if not can_see_team(conn, tid, current_user.id, current_user.is_admin):
        conn.close(); flash('你没有权限访问该团队'); return None, None, redirect(url_for('teams'))
    if need_manage and not can_manage_team(conn, tid, current_user.id, current_user.is_admin):
        conn.close(); flash('只有团队创建者或主管理员可以执行此操作'); return None, None, redirect(url_for('team_home', tid=tid))
    return conn, t, None



# ==========================================================
#                 HTML 作品（可渲染的页面）
# ==========================================================
# 规则：
#  - 公开区：非管理员发布需审核，审核通过后所有人可见
#  - 团队区：团队内部作品，仅成员可见，团队内直接可用（仍需创建者/管理员把关）
#  - 渲染一律放进 sandbox iframe，避免他人脚本影响本站

def _html_can_view(conn, row, uid, is_admin):
    if not row:
        return False
    tid = row['team_id'] if 'team_id' in row.keys() else None
    if tid:
        return can_see_team(conn, tid, uid, is_admin)
    if row['verified']:
        return True
    return bool(is_admin) or row['owner_id'] == uid


@app.route('/htmls')
@login_required
def htmls():
    """公开 HTML 作品列表（已审核）+ 我的待审"""
    conn = get_db()
    uid, is_admin = current_user.id, current_user.is_admin
    _hf0, _hp0 = ctx_sql('h.team_id')  # PERF_V1：单次计算复用（rows/pend 共用）
    rows = conn.execute("""SELECT h.*, COALESCE(NULLIF(u.name,''),u.student_id) uname
        FROM html_pages h LEFT JOIN users u ON u.id=h.owner_id
        WHERE h.verified=1""" + _hf0 + """ ORDER BY h.id DESC""",
        tuple(_hp0)).fetchall()
    _hf, _hp = ctx_sql('team_id')
    mine = conn.execute("""SELECT * FROM html_pages WHERE owner_id=?""" + _hf + """
        ORDER BY id DESC""", tuple([uid] + _hp)).fetchall()
    # 管理员/副管理员：待审清单
    pend = []
    if current_user.can_review:
        pend = conn.execute("""SELECT h.*, COALESCE(NULLIF(u.name,''),u.student_id) uname
            FROM html_pages h LEFT JOIN users u ON u.id=h.owner_id
            WHERE COALESCE(h.verified,0)=0""" + _hf0 + """ ORDER BY h.id DESC""",
            tuple(_hp0)).fetchall()
    # PLATFORM_V1：主管理员的平台待审清单 + 全部已上线平台（含配额/并发配置）
    plat_pend, plat_live = [], []
    if current_user.is_admin:
        plat_pend = conn.execute("""SELECT h.*, COALESCE(NULLIF(u.name,''),u.student_id) uname
            FROM html_pages h LEFT JOIN users u ON u.id=h.owner_id
            WHERE h.platform_state='pending' ORDER BY h.id DESC""").fetchall()
        plat_live = conn.execute("""SELECT h.*, COALESCE(NULLIF(u.name,''),u.student_id) uname
            FROM html_pages h LEFT JOIN users u ON u.id=h.owner_id
            WHERE h.platform_state='active' ORDER BY h.id DESC""").fetchall()
    conn.close()
    return render_template('htmls.html', rows=rows, mine=mine, pend=pend,
                           plat_pend=plat_pend, plat_live=plat_live)


@app.route('/html/new', methods=['GET', 'POST'])
@login_required
def html_new():
    # 无账号成员：只允许往自己团队发，直接跳团队发布页
    if getattr(current_user, 'is_guest', False):
        return redirect(url_for('team_html_new', tid=getattr(current_user, 'belong_team', 0)))
    if request.method == 'POST':
        title = (request.form.get('title') or '').strip()
        content = request.form.get('content') or ''
        if not title:
            flash('请填写作品标题'); return redirect(url_for('html_new'))
        if not content.strip():
            flash('内容不能为空'); return redirect(url_for('html_new'))
        tid = _resolve_team_id(request.form.get('team_id'))
        auto = 1 if current_user.can_review else 0
        conn = get_db()
        cur = conn.execute("""INSERT INTO html_pages
            (title,content,owner_id,owner_name,team_id,verified,verified_by,verified_at,created_at,views,shared_store,live_sync)
            VALUES (?,?,?,?,?,?,?,?,?,0,?,?)""",
            (title, content, current_user.id, current_user.name or current_user.student_id,
             tid, auto, current_user.id if auto else None,
             now_str() if auto else None, now_str(),
             1 if request.form.get('shared_store') else 0,
             1 if request.form.get('live_sync') else 0))
        hid = cur.lastrowid
        conn.commit(); conn.close()
        if tid:
            flash('团队作品已发布（仅成员可见）')
            return redirect(url_for('team_htmls', tid=tid))
        flash('已发布，等待管理员审核' if not auto else '已发布')
        return redirect(url_for('html_view', hid=hid))
    return render_template('html_new.html')


@app.route('/html/<int:hid>')
@login_required
def html_view(hid):
    conn = get_db()
    row = conn.execute("SELECT * FROM html_pages WHERE id=?", (hid,)).fetchone()
    if not _html_can_view(conn, row, current_user.id, current_user.is_admin):
        conn.close(); flash('无权查看该作品'); return redirect(url_for('htmls'))
    conn.execute("UPDATE html_pages SET views=COALESCE(views,0)+1 WHERE id=?", (hid,))
    conn.commit()
    owner = None
    if row['owner_id']:
        owner = conn.execute("SELECT id,name,student_id FROM users WHERE id=?", (row['owner_id'],)).fetchone()
    conn.close()
    return render_template('html_view.html', h=row, owner=owner,
                           pending=(not row['verified'] and not row['team_id']))



__BRIDGE__ = r'''
<!-- ===== 站内存储桥接（自动注入） ===== -->
<script>
(function(){
  var HID = __HID__;

  /* ===== 作品内主动请求全屏 =====
     沙盒 iframe 里直接调 Fullscreen API 常被浏览器拦下；交给平台父页切换最稳。
     作品内可写：htmlFullscreen() 切换 / htmlFullscreen(true) 进入 / htmlFullscreen(false) 退出 */
  window.htmlFullscreen = function(on){
    try{
      parent.postMessage({__hs:1, hid:HID, type:'fs',
        on: (on === false ? false : (on === true ? true : null))}, '*');
    }catch(e){}
  };

  /* ===== WORK_BACKEND_V1：站内异步严格接口 window.ds =====
     对齐公开平台桥接的接口签名；站内作品（如 cs1）启用后端服务后，
     通过父页面转发到 /api/work_backend/<hid>/call，身份取当前登录账号。
     未启用后端服务的作品，父页面会回传 {ok:false, msg:'该作品未启用后端服务'}。
     ds.get/set/remove/clear/length/call 全部返回 Promise。 */
  var _dsWaiters = {};
  function _dsRequest(op, payload){
    return new Promise(function(resolve){
      var id = 'd' + Math.random().toString(36).slice(2);
      _dsWaiters[id] = resolve;
      try{
        parent.postMessage({__hs:1, hid:HID, type:'ds', rid:id, op:op, payload:payload||{}}, '*');
      }catch(e){
        delete _dsWaiters[id];
        resolve({ok:false, msg:'后端服务不可用'});
      }
    });
  }
  window.ds = {
    get:function(k){ return _dsRequest('get', {key:String(k)}); },
    set:function(k,v){ return _dsRequest('set', {key:String(k), value:v}); },
    remove:function(k){ return _dsRequest('remove', {key:String(k)}); },
    clear:function(){ return _dsRequest('clear', {}); },
    length:function(){ return _dsRequest('length', {}); },
    call:function(action, payload){ return _dsRequest('call', {action:String(action||''), args:payload||{}}); }
  };

  function memStore(){
    var m = {};
    return {
      getItem:function(k){ return Object.prototype.hasOwnProperty.call(m,k)?m[k]:null; },
      setItem:function(k,v){ m[k]=String(v); },
      removeItem:function(k){ delete m[k]; },
      clear:function(){ m={}; },
      key:function(i){ var a=Object.keys(m); return i<a.length?a[i]:null; },
      get length(){ return Object.keys(m).length; }
    };
  }
  // 检测原生存储是否可用（沙盒下会抛 SecurityError）
  var ok = false;
  try { window.localStorage.setItem('__t','1'); window.localStorage.removeItem('__t'); ok = true; } catch(e){ ok = false; }
  if(!ok){
    var L = memStore(), S = memStore();
    try { Object.defineProperty(window,'localStorage',{value:L,configurable:true}); } catch(e){ window.localStorage = L; }
    try { Object.defineProperty(window,'sessionStorage',{value:S,configurable:true}); } catch(e){ window.sessionStorage = S; }
  }

  /* ============ 两个独立命名空间 ============
     ns=0 localStorage  → 作品数据：开了「共享存档」则全班共用一份
     ns=1 sessionStorage→ 会话/登录态：永远按账号独立，绝不跨账号共享
  */
  function makeStore(ns, nativeObj){
    var _cache = {};
    var _dirty = false, _timer = null;
    var _rev = 0, _ready = false;

    function _all(){
      var o = {};
      if(nativeObj){ try{ for(var i=0;i<nativeObj.length;i++){ var k=nativeObj.key(i); o[k]=nativeObj.getItem(k);} }catch(e){} }
      for(var k in _cache){ o[k]=_cache[k]; }
      return o;
    }
    function _flush(){
      try{ parent.postMessage({__hs:1, type:'save', hid:HID, ns:ns, data:_all(), rev:_rev}, '*'); }catch(e){}
    }
    function _put(k,v){
      _cache[k]=String(v);
      try{ if(nativeObj) nativeObj.setItem(k,String(v)); }catch(e){}
      _dirty = true;
      if(!_ready) return;
      if(_timer) clearTimeout(_timer);
      _timer = setTimeout(function(){ _timer=null; _flush(); }, 400);
    }
    var api = {
      __ns: ns,
      getItem:function(k){
        if(Object.prototype.hasOwnProperty.call(_cache,k)) return _cache[k];
        try{ var v = nativeObj ? nativeObj.getItem(k) : null; return v===null?null:v; }catch(e){ return null; }
      },
      setItem:function(k,v){ _put(k,v); },
      removeItem:function(k){ delete _cache[k]; try{ if(nativeObj) nativeObj.removeItem(k);}catch(e){}
                              _dirty=true; try{parent.postMessage({__hs:1,type:'save',hid:HID,ns:ns,data:_all(),rev:_rev},'*');}catch(e){} },
      clear:function(){ _cache={}; try{ if(nativeObj) nativeObj.clear();}catch(e){}
                        try{parent.postMessage({__hs:1,type:'save',hid:HID,ns:ns,data:{},rev:_rev},'*');}catch(e){} },
      key:function(i){ var a=Object.keys(_all()); return i<a.length?a[i]:null; },
      get length(){ return Object.keys(_all()).length; },
      /* 内部用：注入服务端快照 / 接收远程更新 */
      _prime:function(data, rev){
        if(data){ for(var k in data){ _cache[k]=data[k];
          try{ if(nativeObj && nativeObj.getItem(k)===null) nativeObj.setItem(k,data[k]); }catch(e){} } }
        if(rev !== undefined) _rev = rev;
        _ready = true; _dirty = false;
      },
      _merge:function(o){
        for(var k in o){ _cache[k]=o[k];
          try{ if(nativeObj && nativeObj.getItem(k)===null) nativeObj.setItem(k,o[k]); }catch(e){} }
      },
      _isReady:function(){ return _ready; },
      _takeDirty:function(){ var d=_dirty; _dirty=false; return d; },
      _setRev:function(v){ _rev=v; },
      _getRev:function(){ return _rev; },
      _flushNow:_flush,
      /* 紧急落盘：关页面/切后台时跳过 400ms 防抖，立刻通知父页面写库 */
      _flushUrgent:function(){
        try{ if(_timer){ clearTimeout(_timer); _timer=null; } }catch(e){}
        try{ parent.postMessage({__hs:1, type:'save', hid:HID, ns:ns, data:_all(), rev:_rev, urgent:1}, '*'); }catch(e){}
      }
    };
    return api;
  }

  var _nativeL = ok ? window.localStorage : null;
  var _nativeS = null;
  try{ _nativeS = ok ? window.sessionStorage : null; }catch(e){ _nativeS = null; }

  var LS = makeStore(0, _nativeL);
  var SS = makeStore(1, _nativeS);

  // ---- 服务端内联快照：让 getItem 从第一帧就是真实数据 ----
  // 避免作品启动时读到 null → 误判"首次运行" → 用演示数据覆盖真实存档
  try{
    var B = window.__HS_BOOT__;
    if(B){
      if(B.local)  LS._prime(B.local.data  || {}, B.local.rev);
      if(B.session) SS._prime(B.session.data|| {}, B.session.rev);
    }
  }catch(e){}

  try{ Object.defineProperty(window,'localStorage',{value:LS,configurable:true}); }catch(e){ window.localStorage=LS; }
  try{ Object.defineProperty(window,'sessionStorage',{value:SS,configurable:true}); }catch(e){ window.sessionStorage=SS; }

  /* 导出下载兜底：沙盒内 blob: 下载可能被浏览器拦截，
     检测到带 download 的 blob 链接时，把内容交给父页面（本站）代为下载 */
  try{
    var _aClick = HTMLAnchorElement.prototype.click;
    HTMLAnchorElement.prototype.click = function(){
      try{
        var dl = this.getAttribute && this.getAttribute('download');
        var hr = this.href || '';
        if(dl && hr.indexOf('blob:') === 0){
          var name = dl;
          var xhr = new XMLHttpRequest();
          xhr.open('GET', hr, true);
          xhr.onload = function(){
            try{
              parent.postMessage({__hs:1, type:'download', filename:name, text:xhr.responseText}, '*');
            }catch(e){}
          };
          var this_a = this;
          xhr.onerror = function(){
            try{ _aClick.call(this_a); }catch(e){}
          };
          xhr.send();
          return;   /* 先走代下载；失败则由 onerror 回退原生 */
        }
      }catch(e){}
      return _aClick.apply(this, arguments);
    };
  }catch(e){}

  // 启动时向父页面要一次数据（内联快照已就绪，这里主要用于 SSE 实时更新对账）
  function ask(){
    try{ parent.postMessage({__hs:1, type:'load', hid:HID, ns:0}, '*'); }catch(e){}
    try{ parent.postMessage({__hs:1, type:'load', hid:HID, ns:1}, '*'); }catch(e){}
  }
  window.addEventListener('message', function(e){
    var d = e.data;
    if(!d || d.__hs !== 1 || d.hid !== HID) return;
    var store = (d.ns === 1) ? SS : LS;
    if(d.type === 'data'){
      var wasReady = store._isReady();
      store._merge(d.data || {});
      if(d.rev !== undefined) store._setRev(d.rev);
      store._prime({}, undefined);   // 标记就绪
      // 仅当"之前没就绪"（无内联快照）时才补发攒下的改动
      if(!wasReady && store._takeDirty()){ store._flushNow(); }
      // 远程更新只通知 localStorage（会话数据不跨账号同步）
      if(d.ns !== 1) _notifyRemote(store, d.data || {}, !!d.remote);
    } else if(d.type === 'dsresult'){
      var sf = d.rid && _dsWaiters[d.rid];
      if(sf){ delete _dsWaiters[d.rid]; sf(d.result || {ok:false, msg:'后端服务无响应'}); }
    }
  });
  function _notifyRemote(store, d, remote){
    try{
      window.dispatchEvent(new CustomEvent('storage:remote', {detail:{data:d, rev:store._getRev(), remote:!!remote}}));
    }catch(e){}
    try{ if(typeof window.onRemoteStore === 'function') window.onRemoteStore(d, store._getRev(), !!remote); }catch(e){}
  }
  if(document.readyState === 'complete') ask(); else window.addEventListener('load', ask);
  ask();

  /* 关页面 / 切后台前把攒下的改动立刻发出去，
     否则防抖窗口（400ms）内的最后几次写入会随页面一起消失 */
  function _panic(){ try{ LS._flushUrgent(); SS._flushUrgent(); }catch(e){} }
  window.addEventListener('beforeunload', _panic);
  window.addEventListener('pagehide', _panic);
  try{
    document.addEventListener('visibilitychange', function(){
      if(document.visibilityState === 'hidden') _panic();
    });
  }catch(e){}

  // 错误可视化（手机上看不到控制台）
  window.addEventListener('error', function(ev){
    try{ parent.postMessage({__hs:1, type:'error', hid:HID, msg:String(ev.message||'脚本错误')}, '*'); }catch(e){}
  });
})();
</script>
'''

# PLATFORM_V1：平台专用桥接。运行在 sandbox iframe 内（opaque origin，无法直接 fetch 本站 API）。
# - sessionStorage：用浏览器 cookie 实现，数据只留访客浏览器，绝不上传网站、不占存档配额。
# - localStorage：通过 postMessage 交给父页面调用 /api/platform/store（共享存档，占配额）。
# - 一键登录：作品可调 window.platformAuth() 拿到当前网站登录身份（父页面代查 /api/platform/auth）。
_PLATFORM_BRIDGE = r'''
<!-- ===== 平台桥接（自动注入）PLATFORM_V1 ===== -->
<script>
(function(){
  var KEY = '__KEY__';
  function post(m){ try{ parent.postMessage(m, '*'); }catch(e){} }

  /* ---------- sessionStorage：cookie 实现，仅存浏览器，不上传 ---------- */
  function cookieGet(name){
    try{
      var parts = document.cookie ? document.cookie.split('; ') : [];
      for(var i=0;i<parts.length;i++){
        var p = parts[i], eq = p.indexOf('=');
        var k = eq < 0 ? p : p.substring(0, eq);
        if(k === name) return eq < 0 ? '' : decodeURIComponent(p.substring(eq+1));
      }
    }catch(e){}
    return null;
  }
  function cookieSet(name, val){
    try{ document.cookie = name + '=' + encodeURIComponent(val) + '; path=/; max-age=86400; SameSite=Lax'; }
    catch(e){}
  }
  var SS_PREFIX = 'cw_pl_ss_' + KEY + '_';
  function ssKey(k){ return SS_PREFIX + encodeURIComponent(k); }
  var sessionStore = {
    getItem:function(k){ var v = cookieGet(ssKey(k)); return v === null ? null : v; },
    setItem:function(k,v){ cookieSet(ssKey(k), String(v)); },
    removeItem:function(k){ try{ document.cookie = ssKey(k) + '=; path=/; max-age=0'; }catch(e){} },
    clear:function(){
      try{
        var parts = document.cookie ? document.cookie.split('; ') : [];
        for(var i=0;i<parts.length;i++){
          var eq = parts[i].indexOf('=');
          var k = eq < 0 ? parts[i] : parts[i].substring(0, eq);
          if(k.indexOf(SS_PREFIX) === 0) document.cookie = k + '=; path=/; max-age=0';
        }
      }catch(e){}
    },
    key:function(i){ var a = ssKeys(); return i < a.length ? a[i] : null; },
    get length(){ return ssKeys().length; }
  };
  function ssKeys(){
    var out = [];
    try{
      var parts = document.cookie ? document.cookie.split('; ') : [];
      for(var i=0;i<parts.length;i++){
        var eq = parts[i].indexOf('=');
        var k = eq < 0 ? parts[i] : parts[i].substring(0, eq);
        if(k.indexOf(SS_PREFIX) === 0) out.push(decodeURIComponent(k.substring(SS_PREFIX.length)));
      }
    }catch(e){}
    return out;
  }

  /* ---------- localStorage：走共享存档（父页面代调 API） ----------
     WORK_BACKEND_V1：作品启用后端服务时，写操作提交给 handler.js 裁决，
     读仍走首帧快照（同步语义），处理器回推的新快照会覆盖本地缓存。 */
  var _cache = {}, _rev = 0, _ready = false, _timer = null, _dirty = false;
  var _BACKEND = false;
  try{ var _BOOT0 = window.__PLAT_BOOT__; if(_BOOT0 && _BOOT0.backend) _BACKEND = true; }catch(e){}
  function _all(){ var o = {}; for(var k in _cache) o[k] = _cache[k]; return o; }
  function _flush(){
    _dirty = false;
    if(_BACKEND) post({__plat:1, type:'backend_save', key:KEY, data:_all(), rev:_rev});
    else post({__plat:1, type:'save', key:KEY, data:_all(), rev:_rev});
  }
  function _put(k, v){
    _cache[k] = String(v); _dirty = true;
    if(!_ready) return;
    if(_timer) clearTimeout(_timer);
    _timer = setTimeout(function(){ _timer = null; _flush(); }, 400);
  }
  var localStore = {
    getItem:function(k){ return Object.prototype.hasOwnProperty.call(_cache, k) ? _cache[k] : null; },
    setItem:function(k,v){ _put(k, String(v)); },
    removeItem:function(k){ delete _cache[k]; _dirty = true; _flush(); },
    clear:function(){ _cache = {}; _dirty = true; _flush(); },
    key:function(i){ var a = Object.keys(_cache); return i < a.length ? a[i] : null; },
    get length(){ return Object.keys(_cache).length; },
    _prime:function(data, rev){
      if(data) for(var k in data) _cache[k] = data[k];
      if(rev !== undefined) _rev = rev;
      _ready = true;
      // 首帧快照就绪后，把就绪前攒下的写入补发出去
      if(_dirty) _flush();
    },
    _merge:function(o){ for(var k in o) _cache[k] = o[k]; }
  };
  // 内联快照：首帧即真实数据
  try{
    var B = window.__PLAT_BOOT__;
    if(B) localStore._prime(B.data || {}, B.rev);
  }catch(e){ localStore._prime({}, 0); }

  try{ Object.defineProperty(window, 'localStorage', {value: localStore, configurable:true}); }
  catch(e){ window.localStorage = localStore; }
  try{ Object.defineProperty(window, 'sessionStorage', {value: sessionStore, configurable:true}); }
  catch(e){ window.sessionStorage = sessionStore; }

  /* ---------- 一键登录：作品内调 window.platformAuth() ---------- */
  var _authWaiters = [];
  window.platformAuth = function(){
    return new Promise(function(resolve){
      var id = 'a' + Math.random().toString(36).slice(2);
      _authWaiters[id] = resolve;
      post({__plat:1, type:'auth', key:KEY, rid:id});
    });
  };
  // 作品也可只查不弹登录：window.platformIdentity (Promise)
  window.platformIdentity = window.platformAuth;

  /* ---------- WORK_BACKEND_V1：异步严格接口 window.ds ----------
     每次读写都必须等后端 handler.js 返回（新作品用，权威语义最干净）。
     未启用后端服务的作品调用会返回 {ok:false, msg:'该作品未启用后端服务'}。
     ds.get/set/remove/clear/length/call 全部返回 Promise。 */
  var _dsWaiters = {};
  function _dsRequest(op, payload){
    return new Promise(function(resolve){
      var id = 'd' + Math.random().toString(36).slice(2);
      _dsWaiters[id] = resolve;
      post({__plat:1, type:'ds', rid:id, op:op, payload:payload||{}});
    });
  }
  window.ds = {
    get:function(k){ return _dsRequest('get', {key:String(k)}); },
    set:function(k,v){ return _dsRequest('set', {key:String(k), value:v}); },
    remove:function(k){ return _dsRequest('remove', {key:String(k)}); },
    clear:function(){ return _dsRequest('clear', {}); },
    length:function(){ return _dsRequest('length', {}); },
    call:function(action, payload){ return _dsRequest('call', {action:String(action||''), args:payload||{}}); }
  };

  /* ---------- 接收父页面回传 ---------- */
  window.addEventListener('message', function(e){
    var d = e.data;
    if(!d || d.__plat !== 1) return;
    if(d.type === 'data'){
      var wasReady = _ready;
      localStore._merge(d.data || {});
      if(d.rev !== undefined) _rev = d.rev;
      _ready = true;
      if(!wasReady && _dirty) _flush();
      try{
        window.dispatchEvent(new CustomEvent('storage:remote', {detail:{data:d.data||{}, rev:_rev, remote:!!d.remote}}));
        if(typeof window.onRemoteStore === 'function') window.onRemoteStore(d.data||{}, _rev, !!d.remote);
      }catch(e){}
    } else if(d.type === 'authresult'){
      var fn = d.rid && _authWaiters[d.rid];
      if(fn){ delete _authWaiters[d.rid]; fn(d.auth || {ok:false, logged_in:false}); }
    } else if(d.type === 'dsresult'){
      var sf = d.rid && _dsWaiters[d.rid];
      if(sf){ delete _dsWaiters[d.rid]; sf(d.result || {ok:false, msg:'后端服务无响应'}); }
    } else if(d.type === 'full'){
      // 并发满员：父页面会遮罩，这里仅通知作品
      try{ window.dispatchEvent(new CustomEvent('platform:full', {detail:d})); }catch(e){}
    }
  });

  /* ---------- 启动时向父页面请求存档对账 ---------- */
  function ask(){ post({__plat:1, type:'load', key:KEY}); }
  if(document.readyState === 'complete') ask();
  else window.addEventListener('load', ask);
  ask();

  /* ---------- 错误可视化 ---------- */
  window.addEventListener('error', function(ev){
    post({__plat:1, type:'error', key:KEY, msg:String(ev.message||'脚本错误')});
  });

  /* ---------- 全屏：交给平台父页面 ---------- */
  window.platformFullscreen = function(on){
    post({__plat:1, type:'fs', key:KEY, on:(on === false ? false : (on === true ? true : null))});
  };
  window.htmlFullscreen = window.platformFullscreen;
})();
</script>
'''

@app.route('/html/<int:hid>/raw')
@login_required


def html_raw(hid):
    """sandbox iframe 取用的原始内容（自动注入存储桥接 + 错误上报）"""
    conn = get_db()
    row = conn.execute("SELECT * FROM html_pages WHERE id=?", (hid,)).fetchone()
    if not _html_can_view(conn, row, current_user.id, current_user.is_admin):
        conn.close(); return 'forbidden', 403
    import json as _bootjson
    body = row['content'] or ''
    # ---- 关键：把存档快照直接内联进页面 ----
    # 作品脚本常在一启动就 localStorage.getItem() 判断"是否首次运行"，
    # 若此时异步快照还没到，会读到 null → 误判首次 → 用演示数据覆盖真实存档。
    # 服务端内联后 getItem 从第一帧就是真实数据，彻底消除这个竞态。
    boot = ''
    try:
        def _slot(ns):
            return _store_slot(row, ns, current_user.id)
        def _load(ns):
            try:
                rr = conn.execute("SELECT data, rev FROM html_storage WHERE hid=? AND user_id=?",
                                  (hid, _slot(ns))).fetchone()
                dd = (rr['data'] if rr else '') or ''
                rv = (rr['rev'] if rr else 0) or 0
                oo = {}
                try:
                    pp = _bootjson.loads(dd) if dd else {}
                    if isinstance(pp, dict): oo = pp
                except Exception:
                    oo = {}
                return {'data': oo, 'rev': rv}
            except Exception:
                return {'data': {}, 'rev': 0}
        _js = _bootjson.dumps({'local': _load(0), 'session': _load(1)}, ensure_ascii=False)
        # 防止 </script> 提前闭合造成 XSS / 解析错乱
        _js = _js.replace('<', '\\u003c').replace('>', '\\u003e').replace('&', '\\u0026')
        boot = ('<script>window.__HS_BOOT__=' + _js + ';</script>')
    except Exception:
        boot = ''
    bridge = boot + (__BRIDGE__).replace('__HID__', str(hid))
    conn.close()
    # 插到 <head> 之后；没有 head 就放最前面
    import re as _re
    m = _re.search(r'<head[^>]*>', body, _re.I)
    if m:
        body = body[:m.end()] + bridge + body[m.end():]
    else:
        body = bridge + body
    r = make_response(body)
    r.headers['Content-Type'] = 'text/html; charset=utf-8'
    r.headers['X-Frame-Options'] = 'SAMEORIGIN'
    # 不含 allow-same-origin：直接访问 /raw 时脚本处于 opaque origin，
    # 无法读取主站 cookie / 发起带凭证的同源请求（存储型 XSS 根治）
    r.headers['Content-Security-Policy'] = HTML_SANDBOX_CSP
    r.headers['X-Content-Type-Options'] = 'nosniff'
    return r


def _store_slot(row, ns, uid_real):
    """存档槽位：
      ns=0 (localStorage)  → 共享存档时落到 user_id=0 公共槽，否则个人槽
      ns=1 (sessionStorage)→ 永远按真实用户独立（负数编码），绝不共享
                             （登录态/会话数据不能跨账号共用）
    """
    def _col(name, default=0):
        try:
            return row[name]
        except Exception:
            return default
    if ns == 1:
        return -(int(uid_real) + 1)
    return 0 if (_col('shared_store') or 0) else int(uid_real)


@app.route('/api/html_store/<int:hid>', methods=['GET', 'POST'])
@login_required
def html_store(hid):
    """HTML 作品的站内持久化存储（按 作品+用户 隔离）"""
    conn = get_db()
    row = conn.execute("SELECT * FROM html_pages WHERE id=?", (hid,)).fetchone()
    if not _html_can_view(conn, row, current_user.id, current_user.is_admin):
        conn.close(); return jsonify({'ok': False, 'msg': 'forbidden'}), 403
    # 无账号成员：只能存/取本团队作品的存档
    if getattr(current_user, 'is_guest', False):
        _tid = row['team_id'] if 'team_id' in row.keys() else None
        if _tid != getattr(current_user, 'belong_team', None):
            conn.close(); return jsonify({'ok': False, 'msg': 'forbidden'}), 403
    # 共享存档：开了「所有人共用一份」则统一落到 user_id=0 的公共槽
    try:
        ns = 1 if int(request.args.get('ns') or request.args.get('_ns') or 0) == 1 else 0
    except Exception:
        ns = 0
    if request.method == 'POST':
        try:
            _b = request.get_json(force=True, silent=True) or {}
            if int(_b.get('ns') or 0) == 1: ns = 1
        except Exception:
            pass
    uid = _store_slot(row, ns, current_user.id)
    shared = (ns == 0 and uid == 0)
    if request.method == 'GET':
        r = conn.execute("SELECT data, rev FROM html_storage WHERE hid=? AND user_id=?", (hid, uid)).fetchone()
        conn.close()
        import json as _j
        try:
            data = _j.loads(r['data']) if r and r['data'] else {}
        except Exception:
            data = {}
        rev = 0
        try:
            rev = int(r['rev'] or 0)
        except Exception:
            rev = 0
        return jsonify({'ok': True, 'data': data, 'rev': rev, 'shared': shared})
    import json as _j
    try:
        body = request.get_json(force=True, silent=True) or {}
    except Exception:
        body = {}
    client_data = body.get('data') or {}
    try:
        base_rev = int(body.get('rev'))
    except Exception:
        base_rev = None

    # ---- 读当前存档（含版本号）----
    r = conn.execute("SELECT data, rev FROM html_storage WHERE hid=? AND user_id=?", (hid, uid)).fetchone()
    cur_data, cur_rev = {}, 0
    if r:
        try:
            cur_data = _j.loads(r['data']) if r['data'] else {}
            if not isinstance(cur_data, dict):
                cur_data = {}
        except Exception:
            cur_data = {}
        try:
            cur_rev = int(r['rev'] or 0)
        except Exception:
            cur_rev = 0

    # ---- 冲突处理：按 key 合并 ----
    # 客户端带了 base_rev 且服务端版本已变（说明期间有人改过），
    # 则服务端现有数据 + 客户端提交的 key（后写为准）合并，避免整块覆盖丢数据。
    merged = False
    if base_rev is not None and cur_rev and base_rev != cur_rev:
        new_data = dict(cur_data)
        new_data.update(client_data)
        merged = True
    else:
        new_data = client_data

    payload = _j.dumps(new_data, ensure_ascii=False)
    # 上限由主管理员设置（默认 1MB，最高 68MB），防止塞爆库
    if len(payload) > html_store_max_mb() * 1024 * 1024:
        conn.close(); return jsonify({'ok': False, 'msg': '存储超出 %dMB 上限' % html_store_max_mb()}), 413
    new_rev = cur_rev + 1
    conn.execute("""INSERT INTO html_storage (hid,user_id,data,updated_at,rev) VALUES (?,?,?,?,?)
                    ON CONFLICT(hid,user_id) DO UPDATE SET data=excluded.data,
                    updated_at=excluded.updated_at, rev=excluded.rev""",
                 (hid, uid, payload, now_str(), new_rev))
    conn.commit(); conn.close()

    # ---- 广播给同槽的其他在线连接（仅开启了实时联机的作品）----
    broadcast = 0
    try:
        # session 槽是私有会话数据，不广播给他人
        _live = 0
        try: _live = row['live_sync'] or 0
        except Exception: _live = 0
        if _live and ns == 0:
            broadcast = _hub_publish(hid, uid, {'hid': hid, 'slot': uid, 'ns': ns, 'rev': new_rev,
                                                'data': new_data, 'from': current_user.id,
                                                'merged': merged, 'ts': now_str()})
    except Exception:
        pass
    return jsonify({'ok': True, 'shared': shared, 'rev': new_rev,
                    'merged': merged, 'live': bool(broadcast)})


@app.route('/api/html_stream/<int:hid>')
@login_required
def html_stream(hid):
    """HTML 作品实时同步流（SSE）
    - 连接时立刻下发当前快照 + 版本号
    - 之后有人写入即推送（事件驱动，不轮询）
    - 每 20 秒发一行心跳注释保活（不含业务数据）
    - 断线由浏览器 EventSource 自动重连
    """
    import json as _j
    conn = get_db()
    row = conn.execute("SELECT * FROM html_pages WHERE id=?", (hid,)).fetchone()
    if not _html_can_view(conn, row, current_user.id, current_user.is_admin):
        conn.close(); return jsonify({'ok': False, 'msg': 'forbidden'}), 403
    if getattr(current_user, 'is_guest', False):
        _tid = row['team_id'] if 'team_id' in row.keys() else None
        if _tid != getattr(current_user, 'belong_team', None):
            conn.close(); return jsonify({'ok': False, 'msg': 'forbidden'}), 403

    def _col(name, default=0):
        try:
            return row[name]
        except Exception:
            return default
    # 未开启「实时联机」的作品不建立长连接，避免白占线程
    if not (_col('live_sync') or 0):
        conn.close()
        return jsonify({'ok': False, 'msg': '该作品未开启实时联机'}), 403
    slot = 0 if (_col('shared_store') or 0) else current_user.id

    r = conn.execute("SELECT data, rev FROM html_storage WHERE hid=? AND user_id=?", (hid, slot)).fetchone()
    raw = r['data'] if r else '{}'
    try:
        rev = int((r['rev'] if r else 0) or 0)
    except Exception:
        rev = 0
    conn.close()
    try:
        init_data = _j.loads(raw) if raw else {}
        if not isinstance(init_data, dict):
            init_data = {}
    except Exception:
        init_data = {}

    q = _hub_subscribe(hid, slot)
    me = current_user.id
    hb = int(_HTML_HB_SEC)

    def gen():
        try:
            yield 'retry: 3000\n\n'
            yield 'event: init\ndata: %s\n\n' % _j.dumps(
                {'hid': hid, 'slot': slot, 'rev': rev, 'data': init_data}, ensure_ascii=False)
            while True:
                try:
                    msg = q.get(timeout=hb)
                except Exception:
                    # 空闲：发心跳保活，避免代理把连接掐了
                    yield ': ping\n\n'
                    continue
                if msg is None:
                    break
                try:
                    yield 'data: %s\n\n' % _j.dumps(msg, ensure_ascii=False)
                except Exception:
                    break
        except GeneratorExit:
            pass
        finally:
            _hub_unsubscribe(hid, slot, q)

    resp = Response(stream_with_context(gen()), mimetype='text/event-stream')
    resp.headers['Cache-Control'] = 'no-cache, no-transform'
    resp.headers['X-Accel-Buffering'] = 'no'      # 关掉反代缓冲
    # 注意：不要设 Connection 头 —— 它是 hop-by-hop 头，WSGI 应用设置会让 waitress 直接抛 AssertionError
    return resp


@app.route('/html/<int:hid>/storage_clear', methods=['POST'])
@login_required
def html_storage_clear(hid):
    conn = get_db()
    row = conn.execute("SELECT * FROM html_pages WHERE id=?", (hid,)).fetchone()
    shared = False
    try:
        shared = bool(row['shared_store'])
    except Exception:
        shared = False
    uid = 0 if shared else current_user.id
    # 共享档：只有能编辑作品的人（作者/团队管理/管理员）能清
    if shared:
        tid = row['team_id'] if 'team_id' in row.keys() else None
        can = (row['owner_id'] == current_user.id or current_user.is_admin or
               (tid and team_role(conn, tid, current_user.id) in ('owner', 'admin')))
        if not can:
            conn.close(); flash('共享存档只有作品发布者或团队管理员可清空')
            return redirect(url_for('html_view', hid=hid))
    conn.execute("DELETE FROM html_storage WHERE hid=? AND user_id=?", (hid, uid))
    conn.commit(); conn.close()
    flash('已清空该作品的' + ('共享存档（所有人）' if shared else '存档'))
    return redirect(url_for('html_view', hid=hid))


@app.route('/html/<int:hid>/edit', methods=['GET', 'POST'])
@login_required
def html_edit(hid):
    conn = get_db()
    row = conn.execute("SELECT * FROM html_pages WHERE id=?", (hid,)).fetchone()
    if not row:
        conn.close(); flash('作品不存在'); return redirect(url_for('htmls'))
    tid = row['team_id'] if 'team_id' in row.keys() else None
    if row['owner_id'] != current_user.id and not current_user.is_admin and not (
            tid and team_role(conn, tid, current_user.id) in ('owner', 'admin')):
        conn.close(); flash('无权编辑'); return redirect(url_for('htmls'))
    if request.method == 'POST':
        title = (request.form.get('title') or '').strip()
        content = request.form.get('content') or ''
        if not title or not content.strip():
            conn.close(); flash('标题和内容不能为空'); return redirect(url_for('html_edit', hid=hid))
        # 修改后：非管理员需重新审核（团队内部作品除外）
        need = 0 if (current_user.can_review or tid) else 0
        try:
            conn.execute("""UPDATE html_pages SET title=?,content=?,shared_store=?,
                            live_sync=CASE WHEN ?=1 THEN 1 ELSE 0 END WHERE id=?""",
                         (title, content, 1 if request.form.get('shared_store') else 0,
                          1 if request.form.get('live_sync') else 0, hid))
        except Exception:
            try:
                conn.execute("UPDATE html_pages SET title=?,content=?,shared_store=? WHERE id=?",
                             (title, content, 1 if request.form.get('shared_store') else 0, hid))
            except Exception:
                conn.execute("UPDATE html_pages SET title=?,content=? WHERE id=?", (title, content, hid))
        conn.commit(); conn.close()
        flash('已保存')
        return redirect(url_for('html_view', hid=hid))
    _backend_allowed = _wb_admin_owned(conn, hid) and bool(current_user.is_admin)
    conn.close()
    _wb_meta_d = _wb_meta(hid)
    try:
        with open(_wb_handler_path(hid), 'r', encoding='utf-8') as f:
            _wb_js = f.read()
    except Exception:
        _wb_js = ''
    return render_template('html_edit.html', h=row,
                           backend_js=_wb_js,
                           backend_enabled=bool(_wb_meta_d.get('enabled')),
                           backend_allowed=_backend_allowed)


@app.route('/html/<int:hid>/delete', methods=['POST'])
@login_required
def html_delete(hid):
    conn = get_db()
    row = conn.execute("SELECT * FROM html_pages WHERE id=?", (hid,)).fetchone()
    if not row:
        conn.close(); flash('作品不存在'); return redirect(url_for('htmls'))
    tid = row['team_id'] if 'team_id' in row.keys() else None
    ok = (row['owner_id'] == current_user.id or current_user.is_admin or
          (tid and team_role(conn, tid, current_user.id) in ('owner', 'admin')))
    if not ok:
        conn.close(); flash('无权删除'); return redirect(url_for('htmls'))
    conn.execute("DELETE FROM html_pages WHERE id=?", (hid,))
    conn.commit(); conn.close()
    flash('已删除')
    return redirect(url_for('team_htmls', tid=tid) if tid else url_for('htmls'))


@app.route('/html/<int:hid>/verify/<action>')
@login_required
def html_verify(hid, action):
    if not current_user.can_review:
        flash('无权限'); return redirect(url_for('htmls'))
    conn = get_db()
    if action == 'pass':
        conn.execute("UPDATE html_pages SET verified=1,verified_by=?,verified_at=? WHERE id=?",
                     (current_user.id, now_str(), hid))
        flash('已通过')
    elif action == 'reject':
        conn.execute("DELETE FROM html_pages WHERE id=?", (hid,))
        flash('已驳回并删除')
    conn.commit(); conn.close()
    return redirect(url_for('htmls'))


# ==================== PLATFORM_V1：HTML 作品发布为公开平台 ====================
# 设计要点：
# - 作者「发布为平台」→ 提交审核（pending），提交即占用名额；主管理员审核通过后 active。
# - 每个非主管理员用户最多一个平台（pending 或 active 都算占用）。
# - 强制共享单一存档：所有访客共用 user_id=0 那份 localStorage，配额按整份算。
# - sessionStorage 不上传服务器，改用 cookie 存在访客浏览器（平台桥接里实现）。
# - 并发人数：匿名访客用 cookie 里的匿名 token 计会话，站内登录访问不计名额；
#   超过 max_concurrent 则拒绝（拒绝期间只读也不允许）。
PLATFORM_SESSION_TTL = 90          # 会话多少秒没心跳视为离线
PLATFORM_ANON_COOKIE = 'cw_plat_anon'   # 匿名访客身份 cookie


def _platform_norm(row):
    """把行的平台字段规整成可用值。"""
    def g(name, default=None):
        try:
            return row[name]
        except Exception:
            return default
    return {
        'state': g('platform_state', 'none') or 'none',
        'key': g('platform_key'),
        'quota': g('store_quota_mb'),
        'maxc': g('max_concurrent'),
        'shared': bool(g('shared_store', 0)),
    }


def _platform_token():
    return _secrets.token_urlsafe(18)


def _platform_is_authenticated():
    """站内正式登录（仅此类访问平台免并发名额）。

    GUEST_POLICY_V1：无账号临时成员虽然 is_authenticated=True，但按匿名访客对待——
    占并发名额、走 token 会话；其身份只通过 platform_auth 的 is_guest 标注给作品。
    """
    try:
        if not current_user or not current_user.is_authenticated:
            return False
        if getattr(current_user, 'is_guest', False):
            return False
        return True
    except Exception:
        return False


def _platform_anon_token():
    """取/发匿名访客 token（存在 cookie，仅 httpOnly=False 以便前端心跳带上）。"""
    tok = request.cookies.get(PLATFORM_ANON_COOKIE) or ''
    if not tok or len(tok) < 8:
        tok = _platform_token()
    return tok


def _platform_prune(conn, hid):
    """清理过期会话。"""
    try:
        cutoff = time.time() - PLATFORM_SESSION_TTL
        conn.execute("DELETE FROM html_platform_sessions WHERE hid=? AND last_seen_ts<?",
                     (hid, cutoff))
    except Exception:
        pass


def _platform_online(conn, hid):
    _platform_prune(conn, hid)
    try:
        r = conn.execute("SELECT COUNT(*) c FROM html_platform_sessions WHERE hid=?", (hid,)).fetchone()
        return int(r['c'] if r else 0)
    except Exception:
        return 0


def _platform_can_join(conn, row):
    """匿名访客是否还能加入（并发校验）。站内登录用户永远放行、不计数。"""
    if _platform_is_authenticated():
        return True, _platform_online(conn, row['id'])
    p = _platform_norm(row)
    maxc = p['maxc']
    if not maxc or maxc <= 0:
        return True, _platform_online(conn, row['id'])   # 0/NULL = 不限
    online = _platform_online(conn, row['id'])
    return online < int(maxc), online


def _platform_touch(conn, hid, tok):
    """登记/续期匿名会话。"""
    ts = now_str()
    try:
        conn.execute("""INSERT INTO html_platform_sessions(token,hid,created_at,last_seen,last_seen_ts)
                        VALUES(?,?,?,?,?) ON CONFLICT(token) DO UPDATE SET
                        last_seen=excluded.last_seen, last_seen_ts=excluded.last_seen_ts""",
                     (tok, hid, ts, ts, time.time()))
        conn.commit()
    except Exception:
        pass


def _platform_leave(conn, hid, tok):
    try:
        conn.execute("DELETE FROM html_platform_sessions WHERE token=? AND hid=?", (tok, hid))
        conn.commit()
    except Exception:
        pass


@app.route('/api/platform/auth')
def platform_auth():
    """平台 HTML 一键登录：返回当前网站登录身份；未登录返回 logged_in=false。
    供平台页内 JS 调用（同源带 cookie），作品据此识别「是谁在用」。"""
    authed = _platform_is_authenticated()
    try:
        signed_in = bool(current_user and current_user.is_authenticated)
    except Exception:
        signed_in = False
    data = {'ok': True, 'logged_in': signed_in}
    if signed_in:
        is_guest = bool(getattr(current_user, 'is_guest', False))
        data.update({'id': current_user.id,
                     'name': current_user.name or current_user.student_id,
                     'student_id': current_user.student_id,
                     'is_admin': bool(current_user.is_admin),
                     # GUEST_POLICY_V1：标注临时账户，作品据此自行决定是否区别对待。
                     # 临时成员虽已登录，但按匿名访客占并发名额（见 _platform_is_authenticated）。
                     'is_guest': is_guest,
                     'account_type': 'guest' if is_guest else 'member'})
    return jsonify(data)


@app.route('/api/platform/ping', methods=['POST', 'GET', 'DELETE'])
def platform_ping():
    """访客心跳：POST 续期并检查并发；GET 仅查在线数（所有页面都用它刷新，含站内登录）。
    DELETE 保留兼容但不再主动删会话——避免多标签页共享同一 cookie token 时互相误删，
    会话统一靠 90 秒无心跳自然淘汰。"""
    tok = request.values.get('tok') or ''
    key = request.values.get('key') or ''
    conn = get_db()
    row = conn.execute("SELECT * FROM html_pages WHERE platform_key=? AND platform_state='active'",
                       (key,)).fetchone()
    if not row:
        conn.close(); return jsonify({'ok': False, 'msg': '平台不存在或未发布'}), 404
    hid = row['id']
    # GET：只查在线数，不登记、不续期——给所有页面（含站内登录）刷新显示用
    if request.method == 'GET':
        online = _platform_online(conn, row['id'])
        p = _platform_norm(row)
        conn.close()
        return jsonify({'ok': True, 'online': online,
                        'maxc': (int(p['maxc']) if p['maxc'] else 0)})
    if request.method == 'DELETE':
        # 不再删除会话，只回当前在线数（前端保留调用以兼容旧缓存）
        online = _platform_online(conn, row['id'])
        conn.close()
        return jsonify({'ok': True, 'online': online})
    # POST
    if _platform_is_authenticated():
        online = _platform_online(conn, row['id'])
        conn.close()
        return jsonify({'ok': True, 'allowed': True, 'exempt': True, 'online': online})
    if not tok or len(tok) < 8:
        conn.close(); return jsonify({'ok': False, 'msg': '缺少访客标识'}), 400
    # 已是有效会话（正常使用中的访客）→ 直接续期、永远放行，不受满员影响。
    # 只有「新访客」才需要判断并发名额；满员时后来的新访客排队等待，绝不踢掉已在的人。
    sess = conn.execute("SELECT last_seen_ts FROM html_platform_sessions WHERE token=? AND hid=?",
                        (tok, hid)).fetchone()
    try:
        fresh = bool(sess) and (time.time() - float(sess['last_seen_ts'] or 0)) <= PLATFORM_SESSION_TTL
    except Exception:
        fresh = False
    if fresh:
        _platform_touch(conn, hid, tok)
        online = _platform_online(conn, row['id'])
        conn.close()
        return jsonify({'ok': True, 'allowed': True, 'online': online, 'returning': True})
    # 新访客：判断能否加入；满员则拒绝（前端排队重试），不占用名额
    allowed, online = _platform_can_join(conn, row)
    if not allowed:
        conn.close()
        return jsonify({'ok': True, 'allowed': False, 'online': online,
                        'msg': '当前使用人数已满，请稍后再试'})
    _platform_touch(conn, hid, tok)
    online = _platform_online(conn, row['id'])
    conn.close()
    return jsonify({'ok': True, 'allowed': True, 'online': online})


@app.route('/api/platform/store', methods=['GET', 'POST'])
def platform_store():
    """平台共享存档：强制 user_id=0 单一槽（localStorage）。
    - 仅 active 平台可读写；
    - 匿名访客写之前校验并发会话仍有效（被踢后不能再写）；
    - 配额按整份存档大小校验（store_quota_mb，未设则用全局默认）。"""
    key = request.values.get('key') or ''
    conn = get_db()
    row = conn.execute("SELECT * FROM html_pages WHERE platform_key=? AND platform_state='active'",
                       (key,)).fetchone()
    if not row:
        conn.close(); return jsonify({'ok': False, 'msg': '平台不存在或未发布'}), 404
    hid = row['id']
    # 匿名访客写入：会话若已过期（TTL 到/被清理），自动尝试重建而非直接 403。
    # 这样后台标签页心跳被节流导致会话过期时，写存档不会丢数据；满员才拒绝。
    if request.method == 'POST' and not _platform_is_authenticated():
        tok = request.values.get('tok') or ''
        sess = conn.execute("SELECT last_seen_ts FROM html_platform_sessions WHERE token=? AND hid=?",
                            (tok, hid)).fetchone()
        # 会话存在且未超时才算有效；超时（后台标签页心跳被节流）则视为失效，走下面的自愈
        try:
            fresh = bool(sess) and (time.time() - float(sess['last_seen_ts'] or 0)) <= PLATFORM_SESSION_TTL
        except Exception:
            fresh = False
        if not fresh and tok and len(tok) >= 8:
            allowed, _ = _platform_can_join(conn, row)
            if allowed:
                _platform_touch(conn, hid, tok)   # 重建/续期
            else:
                conn.close()
                return jsonify({'ok': False, 'msg': '当前使用人数已满，请稍后再试'}), 403
        elif not fresh:
            conn.close()
            return jsonify({'ok': False, 'msg': '缺少访客标识，请刷新页面重试'}), 403
        else:
            _platform_touch(conn, hid, tok)       # 有效会话顺手续期，保证时间戳新鲜
    slot = 0    # 强制共享槽
    if request.method == 'GET':
        r = conn.execute("SELECT data, rev FROM html_storage WHERE hid=? AND user_id=0", (hid,)).fetchone()
        conn.close()
        import json as _j
        try:
            data = _j.loads(r['data']) if r and r['data'] else {}
        except Exception:
            data = {}
        try:
            rev = int(r['rev'] or 0) if r else 0
        except Exception:
            rev = 0
        return jsonify({'ok': True, 'data': data, 'rev': rev, 'shared': True})
    # POST
    import json as _j
    try:
        body = request.get_json(force=True, silent=True) or {}
    except Exception:
        body = {}
    client_data = body.get('data') or {}
    if not isinstance(client_data, dict):
        conn.close(); return jsonify({'ok': False, 'msg': '数据格式错误'}), 400
    r = conn.execute("SELECT data, rev FROM html_storage WHERE hid=? AND user_id=0", (hid,)).fetchone()
    cur_data, cur_rev = {}, 0
    if r:
        try:
            cur_data = _j.loads(r['data']) if r['data'] else {}
            if not isinstance(cur_data, dict): cur_data = {}
        except Exception:
            cur_data = {}
        try:
            cur_rev = int(r['rev'] or 0)
        except Exception:
            cur_rev = 0
    # 冲突合并：按 key（后写为准），避免多人同时写丢数据
    try:
        base_rev = int(body.get('rev'))
    except Exception:
        base_rev = None
    merged = False
    if base_rev is not None and cur_rev and base_rev != cur_rev:
        new_data = dict(cur_data); new_data.update(client_data); merged = True
    else:
        new_data = client_data
    payload = _j.dumps(new_data, ensure_ascii=False)
    # 配额：按整份存档算（管理员单独设置，未设则用全局默认）
    p = _platform_norm(row)
    try:
        quota_mb = int(p['quota']) if p['quota'] else html_store_max_mb()
    except Exception:
        quota_mb = html_store_max_mb()
    if quota_mb < 1: quota_mb = 1
    if len(payload) > quota_mb * 1024 * 1024:
        conn.close()
        return jsonify({'ok': False, 'msg': '存档已超出 %dMB 配额' % quota_mb}), 413
    new_rev = cur_rev + 1
    conn.execute("""INSERT INTO html_storage (hid,user_id,data,updated_at,rev) VALUES (?,0,?,?,?)
                    ON CONFLICT(hid,user_id) DO UPDATE SET data=excluded.data,
                    updated_at=excluded.updated_at, rev=excluded.rev""",
                 (hid, payload, now_str(), new_rev))
    conn.commit(); conn.close()
    return jsonify({'ok': True, 'rev': new_rev, 'merged': merged, 'shared': True})


@app.route('/platform/<key>')
def platform_view(key):
    """公开平台入口：无需登录网站即可使用。站内登录访问不占并发名额。"""
    conn = get_db()
    row = conn.execute("SELECT * FROM html_pages WHERE platform_key=?", (key,)).fetchone()
    if not row or _platform_norm(row)['state'] != 'active':
        conn.close()
        return render_template('platform_closed.html'), 404
    hid = row['id']
    p = _platform_norm(row)
    authed = _platform_is_authenticated()
    tok = '' if authed else _platform_anon_token()
    # 老访客（已有未过期会话，例如正在用的人刷新页面）→ 直接续期放行，不受满员影响；
    # 只有新访客才判断名额，满员则显示排队页，绝不踢掉已经在用的人。
    returning = False
    if not authed and tok and len(tok) >= 8:
        _sess = conn.execute("SELECT last_seen_ts FROM html_platform_sessions WHERE token=? AND hid=?",
                             (tok, hid)).fetchone()
        try:
            returning = bool(_sess) and (time.time() - float(_sess['last_seen_ts'] or 0)) <= PLATFORM_SESSION_TTL
        except Exception:
            returning = False
    if not returning:
        allowed, online_before = _platform_can_join(conn, row)
        if not allowed:
            conn.close()
            return render_template('platform_full.html', h=row, online=online_before,
                                   maxc=int(p['maxc'] or 0)), 200
    # 放行后登记/续期自己；在线数用登记后的值，与别人端看到的口径一致
    if not authed:
        _platform_touch(conn, hid, tok)
    online = _platform_online(conn, row['id'])
    # 读共享存档做内联快照（消除首帧竞态）
    boot = ''
    try:
        r = conn.execute("SELECT data, rev FROM html_storage WHERE hid=? AND user_id=0", (hid,)).fetchone()
        import json as _bootjson
        dd = (r['data'] if r else '') or ''
        rv = (r['rev'] if r else 0) or 0
        try:
            obj = _bootjson.loads(dd) if dd else {}
            if not isinstance(obj, dict): obj = {}
        except Exception:
            obj = {}
        # WORK_BACKEND_V1：启用后端服务的作品，首帧快照改读该作品 storage.json（权威副本）
        _be_on = _wb_enabled(hid)
        if _be_on:
            obj = _wb_read_storage(hid)
            rv = int(_wb_meta(hid).get('rev') or 0)
        js = _bootjson.dumps({'data': obj, 'rev': rv, 'backend': _be_on}, ensure_ascii=False)
        js = js.replace('<', '\\u003c').replace('>', '\\u003e').replace('&', '\\u0026')
        boot = '<script>window.__PLAT_BOOT__=' + js + ';</script>'
    except Exception:
        pass
    conn.close()
    resp = make_response(render_template(
        'platform_view.html', h=row, key=key, tok=tok, authed=authed,
        online=online, maxc=(int(p['maxc']) if p['maxc'] else 0), boot=boot,
        backend_enabled=_wb_enabled(hid)))
    if tok and not authed:
        resp.set_cookie(PLATFORM_ANON_COOKIE, tok, max_age=86400 * 30,
                        httponly=False, samesite='Lax')
    return resp


@app.route('/platform/<key>/raw')
def platform_raw(key):
    """平台作品原始 HTML + 平台专用桥接（sessionStorage→cookie，localStorage→共享存档 API）。"""
    conn = get_db()
    row = conn.execute("SELECT * FROM html_pages WHERE platform_key=? AND platform_state='active'",
                       (key,)).fetchone()
    if not row:
        conn.close(); return '平台不存在', 404
    body = row['content'] or ''
    hid = row['id']
    # 首帧快照必须内联进「本 iframe 文档」：桥接脚本跑在 sandbox iframe（opaque origin），
    # 读不到父页面的 window.__PLAT_BOOT__。若只注入父页面，首帧 localStorage 为空 →
    # 作品误判"首次运行"→ 用默认数据覆盖服务器真实存档（公开链接存档读不出的根因）。
    boot = ''
    try:
        import json as _bootjson
        r = conn.execute("SELECT data, rev FROM html_storage WHERE hid=? AND user_id=0", (hid,)).fetchone()
        dd = (r['data'] if r else '') or ''
        rv = (r['rev'] if r else 0) or 0
        try:
            obj = _bootjson.loads(dd) if dd else {}
            if not isinstance(obj, dict): obj = {}
        except Exception:
            obj = {}
        _be_on = _wb_enabled(hid)
        if _be_on:
            obj = _wb_read_storage(hid)
            rv = int(_wb_meta(hid).get('rev') or 0)
        js = _bootjson.dumps({'data': obj, 'rev': rv, 'backend': _be_on}, ensure_ascii=False)
        js = js.replace('<', '\\u003c').replace('>', '\\u003e').replace('&', '\\u0026')
        boot = '<script>window.__PLAT_BOOT__=' + js + ';</script>'
    except Exception:
        boot = ''
    conn.close()
    bridge = boot + (_PLATFORM_BRIDGE.replace('__KEY__', key))
    import re as _re
    m = _re.search(r'<head[^>]*>', body, _re.I)
    if m:
        body = body[:m.end()] + bridge + body[m.end():]
    else:
        body = bridge + body
    r = make_response(body)
    r.headers['Content-Type'] = 'text/html; charset=utf-8'
    r.headers['Content-Security-Policy'] = HTML_SANDBOX_CSP
    r.headers['X-Content-Type-Options'] = 'nosniff'
    return r


# ==================== WORK_BACKEND_V1：作品后端小目录 ====================
# 每个启用后端服务的作品独占一个小目录 work_backends/<hid>/：
#   handler.js   管理员上传的后端处理代码（Node vm 沙箱执行）
#   storage.json 该作品 localStorage 的权威副本（处理器读写此文件）
#   meta.json    启用状态 / 版本号 / 上传者（仅供服务端使用，作品不可见）
#
# 通信：sandbox iframe --postMessage--> 父页面（同源 cookie）--fetch--> 服务端。
# 两种存储接口：
#   ① 同步 shim（旧作品零改动）：localStorage 照常用；写操作先改本地缓存，
#      再由父页面异步提交给处理器，处理器可校验/改写/拒绝，结果回推覆盖本地（拒绝即回滚）。
#   ② 异步严格接口 window.ds：每次读写都必须等处理器返回（新作品用，权威语义最干净）。
# 沙箱限制：Node vm 禁 require/process/网络/文件；处理器只能看到 ctx.storage（localStorage 快照），
# 文件 I/O 全由宿主代理且只针对本作品 storage.json，物理上无法读写别的文件。
_WB_ROOT = os.path.join(BASE_DIR, 'work_backends')
_WB_RUNTIME = os.path.join(BASE_DIR, 'work_backend_runtime.js')
_WB_TIMEOUT = _env_int('CLASS_WEB_WB_TIMEOUT', 2, 1, 10)
_WB_MAX_HANDLER = 200 * 1024        # handler.js 上限 200KB
_WB_MAX_STORAGE = 2 * 1024 * 1024   # storage.json 上限 2MB
_WB_MAX_PAYLOAD = 64 * 1024
_WB_RATE_MAX = 30                   # 每用户每作品每秒最多 30 次（localStorage 写较频繁）
_WB_RATE = {}
_WB_RATE_LOCK = threading.Lock()
_WB_FILE_LOCKS = {}
_WB_FILE_LOCKS_GUARD = threading.Lock()


def _wb_dir(hid):
    return os.path.join(_WB_ROOT, str(int(hid)))


def _wb_handler_path(hid):
    return os.path.join(_wb_dir(hid), 'handler.js')


def _wb_storage_path(hid):
    return os.path.join(_wb_dir(hid), 'storage.json')


def _wb_meta_path(hid):
    return os.path.join(_wb_dir(hid), 'meta.json')


def _wb_file_lock(hid):
    h = int(hid)
    with _WB_FILE_LOCKS_GUARD:
        lk = _WB_FILE_LOCKS.get(h)
        if lk is None:
            lk = threading.RLock(); _WB_FILE_LOCKS[h] = lk
        return lk


def _wb_load_json(path, default):
    try:
        with open(path, 'r', encoding='utf-8') as f:
            return json.load(f)
    except Exception:
        return default


def _wb_meta(hid):
    m = _wb_load_json(_wb_meta_path(hid), {})
    return m if isinstance(m, dict) else {}


def _wb_enabled(hid):
    return bool(_wb_meta(hid).get('enabled'))


def _wb_read_storage(hid):
    s = _wb_load_json(_wb_storage_path(hid), {})
    return s if isinstance(s, dict) else {}


def _wb_write_storage(hid, storage):
    os.makedirs(_wb_dir(hid), exist_ok=True)
    tmp = _wb_storage_path(hid) + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump(storage, f, ensure_ascii=False)
    os.replace(tmp, _wb_storage_path(hid))


def _wb_write_meta(hid, meta):
    os.makedirs(_wb_dir(hid), exist_ok=True)
    tmp = _wb_meta_path(hid) + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump(meta, f, ensure_ascii=False)
    os.replace(tmp, _wb_meta_path(hid))


def _wb_admin_owned(conn, hid):
    """只有网站主管理员（student_id=='admin'）发布的作品可启用后端服务。
    作品内的「管理员」概念与此完全无关，由 handler.js 自行定义。"""
    try:
        r = conn.execute("""SELECT u.student_id FROM html_pages h
                            JOIN users u ON u.id=h.owner_id WHERE h.id=?""", (hid,)).fetchone()
        return bool(r and r['student_id'] == 'admin')
    except Exception:
        return False


def _wb_rate_ok(hid, uid):
    key = (int(hid), str(uid))
    now = time.time()
    with _WB_RATE_LOCK:
        arr = [t for t in _WB_RATE.get(key, ()) if now - t < 1.0]
        if len(arr) >= _WB_RATE_MAX:
            _WB_RATE[key] = arr
            return False
        arr.append(now)
        _WB_RATE[key] = arr
        if len(_WB_RATE) > 3000:
            for k in list(_WB_RATE.keys()):
                v = _WB_RATE.get(k) or ()
                if not v or now - max(v) > 60:
                    _WB_RATE.pop(k, None)
        return True


def _wb_identity():
    """服务端注入身份：登录用户取 current_user；匿名访客由平台 token 派生稳定 uid。
    绝不含网站 is_admin —— 作品内特权由 handler.js 自行定义。"""
    try:
        signed_in = bool(current_user and current_user.is_authenticated)
    except Exception:
        signed_in = False
    if signed_in:
        is_guest = bool(getattr(current_user, 'is_guest', False))
        return {'id': 'u%d' % int(current_user.id),
                'name': str(current_user.name or current_user.student_id or ('用户%d' % current_user.id)),
                'logged_in': True, 'is_guest': is_guest}
    tok = (request.values.get('tok') or '').strip()
    if len(tok) >= 8:
        h = _un_hashlib.sha256(tok.encode('utf-8')).hexdigest()[:16]
        return {'id': 'g' + h, 'name': '访客-' + h[:6],
                'logged_in': False, 'is_guest': True}
    return {'id': 'anon', 'name': '访客', 'logged_in': False, 'is_guest': True}


def _wb_node_bin():
    """稳健定位 node.exe：服务进程 PATH 常不含 node（WorkBuddy 私有 bin 等）。
    依次尝试 PATH、环境变量覆盖、用户目录下常见安装位置，找不到才回退 'node'。"""
    found = shutil.which('node') or shutil.which('node.exe')
    if found:
        return found
    for p in (os.environ.get('CLASSWEB_NODE_BIN', ''),
              os.path.join(os.path.expanduser('~'), '.workbuddy', 'binaries', 'node', 'versions', '24.14.0', 'node.exe'),
              os.path.join(os.path.expanduser('~'), '.workbuddy', 'binaries', 'node', 'versions', '22.23.4-6', 'node.exe'),
              os.path.join(os.path.expanduser('~'), '.workbuddy', 'binaries', 'node', 'versions', '22.12.0', 'node.exe'),
              r'C:\Program Files\nodejs\node.exe',
              r'C:\Program Files (x86)\nodejs\node.exe'):
        if p and os.path.isfile(p):
            return p
    return 'node'


def _wb_run(js, op, storage, me, payload, now):
    """独立 Node 进程执行 handler.js；返回 (ok, out_dict, error_msg)。"""
    if not os.path.isfile(_WB_RUNTIME):
        return False, None, '后端运行时缺失（work_backend_runtime.js）'
    inp = {'js': js, 'op': str(op or 'get'), 'storage': storage,
           'me': me, 'payload': payload, 'now': str(now)}
    try:
        p = subprocess.run(
            [_wb_node_bin(), _WB_RUNTIME],
            input=json.dumps(inp, ensure_ascii=False),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=_WB_TIMEOUT, text=True, encoding='utf-8',
            creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    except subprocess.TimeoutExpired:
        return False, None, '后端处理超时（%d 秒）' % _WB_TIMEOUT
    except Exception as e:
        return False, None, '无法启动后端运行时：%s' % e
    try:
        out = json.loads(p.stdout or '{}')
    except Exception:
        return False, None, ('后端返回非法结果：' + (p.stderr or '')[:200])
    if not isinstance(out, dict):
        return False, None, '后端返回类型错误'
    if out.get('error'):
        return False, None, str(out['error'])[:300]
    return True, out, ''


@app.route('/api/work_backend/<int:hid>/call', methods=['POST'])
def api_work_backend_call(hid):
    """localStorage 统一处理器入口。op: get/set/remove/clear/key/length/call/boot。
    hid 来自 URL（父页面按当前作品拼装），iframe 无法伪造。"""
    me = _wb_identity()
    if not _wb_rate_ok(hid, me['id']):
        return jsonify({'ok': False, 'msg': '操作太频繁，请稍后再试'}), 429
    conn = get_db()
    if not _wb_admin_owned(conn, hid):
        conn.close()
        return jsonify({'ok': False, 'msg': '只有网站管理员发布的作品可使用后端服务'}), 403
    conn.close()
    if not _wb_enabled(hid):
        return jsonify({'ok': False, 'msg': '该作品未启用后端服务'}), 404
    op = (request.values.get('op') or 'get').strip()[:20]
    try:
        payload = json.loads(request.values.get('payload') or '{}')
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    if len(json.dumps(payload, ensure_ascii=False)) > _WB_MAX_PAYLOAD:
        return jsonify({'ok': False, 'msg': '参数过大'}), 413
    key = str(payload.get('key') or '')[:256]
    value = payload.get('value')
    with _wb_file_lock(hid):
        # 服务器权威快照：ctx.storage 永远给它，供处理器对比真实状态；
        # 客户端乐观副本只在 payload.data 里，处理器可据此裁决。绝不污染权威快照，
        # 否则处理器拒绝时就拿不到正确的值回滚。
        storage = _wb_read_storage(hid)
        client_data = payload.get('data') if isinstance(payload.get('data'), dict) else None
        meta = _wb_meta(hid)
        rev = int(meta.get('rev') or 0)
        try:
            with open(_wb_handler_path(hid), 'r', encoding='utf-8') as f:
                handler_js = f.read()
        except Exception:
            return jsonify({'ok': False, 'msg': '处理器代码缺失'}), 404
        ok, out, err = _wb_run(handler_js, op, storage, me, payload,
                               datetime.now().isoformat(timespec='seconds'))
        if not ok:
            return jsonify({'ok': False, 'msg': err}), 500
        if out.get('ok') is False:
            # 拒绝也要回传服务器当前权威快照，前端同步 shim 据此回滚本地乐观写入
            return jsonify({'ok': False, 'msg': str(out.get('msg') or '处理器拒绝操作')[:300],
                            'value': out.get('value'), 'data': storage, 'rev': rev})
        new_storage = out.get('storage')
        if not isinstance(new_storage, dict):
            new_storage = storage
        if not out.get('storage_explicit') and op == 'sync' and client_data is not None:
            # 处理器未显式返回新 storage、只做了裁决：sync 采用客户端乐观副本（已被接受）
            new_storage = client_data
        blob = json.dumps(new_storage, ensure_ascii=False)
        if len(blob.encode('utf-8')) > _WB_MAX_STORAGE:
            return jsonify({'ok': False, 'msg': '存储超出 2MB 上限'}), 413
        if op not in ('get', 'key', 'length'):
            _wb_write_storage(hid, new_storage)
            rev += 1
            meta['rev'] = rev
            meta['updated_at'] = datetime.now().isoformat(timespec='seconds')
            _wb_write_meta(hid, meta)
        else:
            new_storage = storage
    return jsonify({'ok': True, 'value': out.get('value'), 'data': new_storage, 'rev': rev})


@app.route('/html/<int:hid>/backend', methods=['POST'])
@login_required
def html_backend_save(hid):
    """仅主管理员可为「自己（admin）发布的作品」上传/启用后端处理器。"""
    if not current_user.is_admin:
        flash('只有主管理员可以管理作品后端服务'); return redirect(url_for('html_view', hid=hid))
    conn = get_db()
    if not _wb_admin_owned(conn, hid):
        conn.close(); flash('只有网站管理员发布的作品可启用后端服务'); return redirect(url_for('html_edit', hid=hid))
    conn.close()
    js = request.form.get('handler_js') or ''
    if len(js.encode('utf-8')) > _WB_MAX_HANDLER:
        flash('处理器代码过大（上限 200KB）'); return redirect(url_for('html_edit', hid=hid))
    enabled = 1 if request.form.get('backend_enabled') else 0
    if enabled and not js.strip():
        flash('启用后端服务前必须填写处理器代码'); return redirect(url_for('html_edit', hid=hid))
    with _wb_file_lock(hid):
        os.makedirs(_wb_dir(hid), exist_ok=True)
        if js.strip():
            tmp = _wb_handler_path(hid) + '.tmp'
            with open(tmp, 'w', encoding='utf-8') as f:
                f.write(js)
            os.replace(tmp, _wb_handler_path(hid))
        meta = _wb_meta(hid)
        meta['enabled'] = enabled
        meta['uploader_id'] = current_user.id
        meta['updated_at'] = datetime.now().isoformat(timespec='seconds')
        _wb_write_meta(hid, meta)
        if not os.path.exists(_wb_storage_path(hid)):
            _wb_write_storage(hid, {})
    flash('后端处理器已保存' + ('并启用' if enabled else '（未启用）'))
    return redirect(url_for('html_edit', hid=hid))


@app.route('/html/<int:hid>/publish', methods=['POST'])
@login_required
def html_publish(hid):
    """发布为公开平台：提交审核（普通用户提交即占用名额）。作者本人；团队作品同样支持。"""
    if getattr(current_user, 'is_guest', False):
        flash('访客账号不支持发布平台'); return redirect(url_for('html_view', hid=hid))
    conn = get_db()
    row = conn.execute("SELECT * FROM html_pages WHERE id=?", (hid,)).fetchone()
    if not row or (row['owner_id'] != current_user.id and not current_user.is_admin):
        conn.close(); flash('无权限'); return redirect(url_for('htmls'))
    st = _platform_norm(row)['state']
    # 提交即占用：本作品已是 pending/active 则提示
    if st != 'none':
        conn.close(); flash('该作品已在平台发布流程中'); return redirect(url_for('html_view', hid=hid))
    # 普通用户限一个（pending/active 都算）；主管理员不受此限
    if not current_user.is_admin:
        occupied = conn.execute("""SELECT COUNT(*) c FROM html_pages
            WHERE owner_id=? AND platform_state IN ('pending','active')""", (current_user.id,)).fetchone()
        if occupied and int(occupied['c']) > 0:
            conn.close(); flash('每个账号只能发布一个平台，请先下架已有的平台'); return redirect(url_for('html_view', hid=hid))
    # 强制共享单一存档
    conn.execute("""UPDATE html_pages SET platform_state='pending', shared_store=1,
                    platform_key=? WHERE id=?""", (_platform_token(), hid))
    conn.commit(); conn.close()
    flash('已提交，等待主管理员审核（提交后平台名额即被占用）')
    if row['team_id']:
        return redirect(url_for('team_home', tid=row['team_id'], tab='htmls'))
    return redirect(url_for('html_view', hid=hid))


@app.route('/html/<int:hid>/unpublish', methods=['POST'])
@login_required
def html_unpublish(hid):
    """下架平台：释放名额。作者本人或主管理员。"""
    conn = get_db()
    row = conn.execute("SELECT * FROM html_pages WHERE id=?", (hid,)).fetchone()
    if not row:
        conn.close(); flash('无权限'); return redirect(url_for('htmls'))
    if row['owner_id'] != current_user.id and not current_user.is_admin:
        conn.close(); flash('无权限'); return redirect(url_for('html_view', hid=hid))
    conn.execute("""UPDATE html_pages SET platform_state='none', platform_key=NULL
                    WHERE id=?""", (hid,))
    conn.execute("DELETE FROM html_platform_sessions WHERE hid=?", (hid,))
    conn.commit(); conn.close()
    flash('平台已下架，名额已释放')
    if current_user.is_admin and row['owner_id'] != current_user.id:
        return redirect(url_for('htmls'))
    return redirect(url_for('html_view', hid=hid))


@app.route('/html/<int:hid>/platform_review', methods=['POST'])
@login_required
def html_platform_review(hid):
    """主管理员审核平台：通过 / 驳回。通过后 active，可设配额与并发上限。"""
    if not current_user.is_admin:
        flash('仅主管理员可审核平台'); return redirect(url_for('htmls'))
    action = request.form.get('action') or ''
    conn = get_db()
    row = conn.execute("SELECT * FROM html_pages WHERE id=?", (hid,)).fetchone()
    if not row:
        conn.close(); flash('作品不存在'); return redirect(url_for('htmls'))
    if action == 'pass':
        try:
            quota = int(request.form.get('quota'))
        except Exception:
            quota = None
        try:
            maxc = int(request.form.get('maxc'))
        except Exception:
            maxc = None
        if quota is not None:
            quota = max(1, min(quota, HTML_STORE_MAX_MB))
        if maxc is not None:
            maxc = max(1, min(maxc, 10000))
        key = row['platform_key'] or _platform_token()
        conn.execute("""UPDATE html_pages SET platform_state='active', platform_key=?,
                        shared_store=1, store_quota_mb=?, max_concurrent=? WHERE id=?""",
                     (key, quota, maxc, hid))
        flash('平台已发布')
    elif action == 'reject':
        conn.execute("""UPDATE html_pages SET platform_state='none', platform_key=NULL
                        WHERE id=?""", (hid,))
        flash('已驳回平台申请（名额已释放）')
    elif action == 'config':
        # 已上线平台：调整配额/并发
        try:
            quota = int(request.form.get('quota'))
        except Exception:
            quota = None
        try:
            maxc = int(request.form.get('maxc'))
        except Exception:
            maxc = None
        if quota is not None:
            quota = max(1, min(quota, HTML_STORE_MAX_MB))
        if maxc is not None:
            maxc = max(1, min(maxc, 10000))
        conn.execute("UPDATE html_pages SET store_quota_mb=?, max_concurrent=? WHERE id=?",
                     (quota, maxc, hid))
        flash('平台配置已更新')
    conn.commit(); conn.close()
    return redirect(url_for('htmls'))


# ==================== FEEDBACK_V1：问题反馈（文字 + 截图） ====================
# 所有登录用户可提交；截图存 uploads/feedback/，文字/状态存 feedbacks 表。
# 自动化任务每晚读 pending 列表；处理后删除记录（连同截图），避免重复修。
FEEDBACK_DIR = os.path.join(app.config['UPLOAD_FOLDER'], 'feedback')
os.makedirs(FEEDBACK_DIR, exist_ok=True)
FB_ALLOWED_EXT = {'.png', '.jpg', '.jpeg', '.gif', '.webp', '.bmp'}
FB_MAX_IMAGES = 5
FB_MAX_EACH_MB = 5
FB_MAX_CHARS = 2000          # 文字上限：防止超长文本塞进自动化上下文
FB_DAILY_LIMIT = 2           # 同一用户每天最多提交 2 条，防刷屏/洪水


def _fb_row_public(row, conn):
    """把反馈行转成模板可用 dict，附带截图路径列表。"""
    imgs = []
    try:
        for r in conn.execute("SELECT filename FROM feedback_images WHERE feedback_id=? ORDER BY id",
                              (row['id'],)).fetchall():
            imgs.append('/feedback/img/' + r['filename'])
    except Exception:
        pass
    return {
        'id': row['id'], 'username': row['username'] or '',
        'content': row['content'] or '', 'status': row['status'] or 'pending',
        'created_at': row['created_at'] or '', 'updated_at': row['updated_at'] or '',
        'images': imgs,
    }


@app.route('/feedback/img/<fn>')
@login_required
def feedback_img(fn):
    """反馈截图：仅登录用户可看，文件名白名单校验防目录穿越。"""
    safe = secure_filename(fn or '')
    if not safe or safe != fn:
        abort(404)
    return send_from_directory(FEEDBACK_DIR, safe)


@app.route('/feedback', methods=['GET', 'POST'])
@login_required
def feedback():
    """提交问题反馈：文字必填，可附最多 5 张截图（每张 ≤5MB）。"""
    if request.method == 'POST':
        content = (request.form.get('content') or '').strip()
        if not content:
            flash('请填写问题描述'); return redirect(url_for('feedback'))
        if len(content) > FB_MAX_CHARS:
            flash('问题描述不能超过 %d 字' % FB_MAX_CHARS); return redirect(url_for('feedback'))
        # 每天限制：同一用户当天（按 created_at 日期）最多 FB_DAILY_LIMIT 条
        try:
            _conn_chk = get_db()
            _today = today_str()
            _cnt = _conn_chk.execute("""SELECT COUNT(*) c FROM feedbacks
                WHERE user_id=? AND created_at LIKE ?""",
                (current_user.id, _today + '%')).fetchone()['c']
            _conn_chk.close()
            if int(_cnt or 0) >= FB_DAILY_LIMIT:
                flash('今天提交已达到上限（每天最多 %d 条），请明天再试' % FB_DAILY_LIMIT)
                return redirect(url_for('feedback'))
        except Exception:
            pass
        files = [f for f in request.files.getlist('images') if f and f.filename]
        if len(files) > FB_MAX_IMAGES:
            flash('最多附带 %d 张截图' % FB_MAX_IMAGES); return redirect(url_for('feedback'))
        saved = []
        try:
            for f in files:
                ext = os.path.splitext(f.filename)[1].lower()
                if ext not in FB_ALLOWED_EXT:
                    raise ValueError('仅支持 png/jpg/gif/webp/bmp 图片')
                f.seek(0, os.SEEK_END); size = f.tell(); f.seek(0)
                if size == 0:
                    continue
                if size > FB_MAX_EACH_MB * 1024 * 1024:
                    raise ValueError('单张截图不能超过 %dMB' % FB_MAX_EACH_MB)
                name = 'fb%s_%s%s' % (uuid.uuid4().hex[:16], uuid.uuid4().hex[:6], ext)
                f.save(os.path.join(FEEDBACK_DIR, name), buffer_size=1024 * 1024)
                saved.append(name)
        except Exception as e:
            for n in saved:
                try: os.remove(os.path.join(FEEDBACK_DIR, n))
                except Exception: pass
            flash('截图上传失败：%s' % e); return redirect(url_for('feedback'))
        conn = get_db()
        cur = conn.execute("""INSERT INTO feedbacks(user_id,username,content,status,created_at,updated_at)
            VALUES(?,?,?,'pending',?,?)""",
            (current_user.id, current_user.name or current_user.student_id,
             content, now_str(), now_str()))
        fid = cur.lastrowid
        for n in saved:
            conn.execute("INSERT INTO feedback_images(feedback_id,filename) VALUES(?,?)", (fid, n))
        conn.commit(); conn.close()
        flash('反馈已提交，我们会尽快处理')
        return redirect(url_for('feedback'))
    # GET：显示我自己提交的反馈
    conn = get_db()
    mine = conn.execute("SELECT * FROM feedbacks WHERE user_id=? ORDER BY id DESC",
                        (current_user.id,)).fetchall()
    items = [_fb_row_public(r, conn) for r in mine]
    conn.close()
    return render_template('feedback.html', items=items,
                           max_images=FB_MAX_IMAGES, max_each=FB_MAX_EACH_MB)


@app.route('/feedback/list')
@login_required
def feedback_list():
    """管理员查看所有反馈；自动化任务也可通过脚本直接读库。"""
    if not current_user.is_admin:
        flash('仅主管理员可查看'); return redirect(url_for('index'))
    conn = get_db()
    rows = conn.execute("SELECT * FROM feedbacks ORDER BY status,id DESC").fetchall()
    items = [_fb_row_public(r, conn) for r in rows]
    pending_n = sum(1 for x in items if x['status'] == 'pending')
    conn.close()
    return render_template('feedback_list.html', items=items, pending_n=pending_n)


@app.route('/feedback/<int:fid>/status', methods=['POST'])
@login_required
def feedback_status(fid):
    if not current_user.is_admin:
        flash('仅主管理员可操作'); return redirect(url_for('index'))
    action = request.form.get('action') or ''
    conn = get_db()
    row = conn.execute("SELECT * FROM feedbacks WHERE id=?", (fid,)).fetchone()
    if not row:
        conn.close(); flash('反馈不存在'); return redirect(url_for('feedback_list'))
    if action == 'delete':
        # 处理完成：删除反馈与截图，防止自动化重复提示
        try:
            for r in conn.execute("SELECT filename FROM feedback_images WHERE feedback_id=?",
                                  (fid,)).fetchall():
                try: os.remove(os.path.join(FEEDBACK_DIR, r['filename']))
                except Exception: pass
        except Exception:
            pass
        conn.execute("DELETE FROM feedback_images WHERE feedback_id=?", (fid,))
        conn.execute("DELETE FROM feedbacks WHERE id=?", (fid,))
        flash('已删除该反馈（截图一并清理）')
    elif action == 'done':
        conn.execute("UPDATE feedbacks SET status='done', updated_at=? WHERE id=?",
                     (now_str(), fid))
        flash('已标记为处理完成')
    elif action == 'pending':
        conn.execute("UPDATE feedbacks SET status='pending', updated_at=? WHERE id=?",
                     (now_str(), fid))
        flash('已重新标为待处理')
    conn.commit(); conn.close()
    return redirect(url_for('feedback_list'))


@app.route('/team/<int:tid>/htmls')
@login_required
def team_htmls(tid):
    """已并入团队主页的「作品」标签，保留旧地址做跳转"""
    return redirect(url_for('team_home', tid=tid, tab='htmls'))


@app.route('/team/<int:tid>/html/new', methods=['GET', 'POST'])
@login_required
def team_html_new(tid):
    conn = get_db()
    if not can_see_team(conn, tid, current_user.id, current_user.is_admin):
        conn.close(); flash('无权访问该团队'); return redirect(url_for('teams'))
    conn.close()
    if request.method == 'POST':
        title = (request.form.get('title') or '').strip()
        content = request.form.get('content') or ''
        if not title or not content.strip():
            flash('标题和内容不能为空'); return redirect(url_for('team_html_new', tid=tid))
        # 团队内部作品：团队内直接可用（不进公开审核流）
        auto = 1
        conn = get_db()
        cur = conn.execute("""INSERT INTO html_pages
            (title,content,owner_id,owner_name,team_id,verified,verified_by,verified_at,created_at,views,shared_store,live_sync)
            VALUES (?,?,?,?,?,?,?,?,?,0,?,?)""",
            (title, content, current_user.id, current_user.name or current_user.student_id,
             tid, auto, current_user.id if auto else None, now_str() if auto else None, now_str(),
             1 if request.form.get('shared_store') else 0,
             1 if request.form.get('live_sync') else 0))
        hid = cur.lastrowid
        conn.commit(); conn.close()
        flash('团队作品已发布（仅成员可见）')
        return redirect(url_for('html_view', hid=hid))
    return render_template('html_new.html', fixed_team=tid)


@app.route('/teams')
@login_required
def teams():
    conn = get_db()
    mine = my_teams(conn, current_user.id)
    mine_ids = [t['id'] for t in mine]
    others = []
    if mine_ids:
        ph = ','.join('?' * len(mine_ids))
        others = conn.execute("""SELECT t.*,
            (SELECT COUNT(*) FROM team_members x WHERE x.team_id=t.id) mcnt
            FROM teams t WHERE t.id NOT IN (%s) ORDER BY t.id DESC""" % ph, mine_ids).fetchall()
    else:
        others = conn.execute("""SELECT t.*,
            (SELECT COUNT(*) FROM team_members x WHERE x.team_id=t.id) mcnt
            FROM teams t ORDER BY t.id DESC""").fetchall()
    created = user_created_team_count(conn, current_user.id)
    can_create = bool(current_user.is_admin) or created == 0
    conn.close()
    return render_template('teams.html', mine=mine, others=others,
                           can_create=can_create, created=created)


@app.route('/team/create', methods=['GET', 'POST'])
@login_required
def team_create():
    conn = get_db()
    created = user_created_team_count(conn, current_user.id)
    conn.close()
    if not current_user.is_admin and created >= 1:
        flash('每人最多创建 1 个团队')
        return redirect(url_for('teams'))
    if request.method == 'POST':
        name = (request.form.get('name') or '').strip()
        desc = (request.form.get('description') or '').strip()
        if not name:
            flash('团队名称不能为空'); return redirect(url_for('team_create'))
        conn = get_db()
        dup = conn.execute("SELECT id FROM teams WHERE name=?", (name,)).fetchone()
        if dup:
            conn.close(); flash('该团队名已存在'); return redirect(url_for('team_create'))
        _lvl = 'advanced' if current_user.is_admin else 'normal'
        cur = conn.execute("""INSERT INTO teams (name,description,notice,owner_id,created_at,join_mode,level)
            VALUES (?,?,?,?,?,?,?)""", (name, desc, '', current_user.id, now_str(), 'open', _lvl))
        tid = cur.lastrowid
        conn.execute("""INSERT INTO team_members (team_id,user_id,role,joined_at)
            VALUES (?,?,?,?)""", (tid, current_user.id, 'owner', now_str()))
        conn.commit(); conn.close()
        flash('团队已创建：%s' % name)
        return redirect(url_for('team_home', tid=tid))
    return render_template('team_create.html')


@app.route('/team/<int:tid>')
@login_required
def team_home(tid):
    """团队工作台：把团队功能直接嵌进主页面形态里。
    顶部是和主站一致的导航栏 + 团队切换，下面是模块标签页；
    团队没开启的模块，标签自动隐藏；管理者额外看到「团队管理」标签。"""
    conn, t, err = guard_team(tid)
    if err:
        return err
    uid = current_user.id
    role = team_role(conn, tid, uid)
    is_admin = bool(current_user.is_admin)
    can_manage = can_manage_team(conn, tid, uid, is_admin)
    is_owner = is_team_owner(conn, tid, uid, is_admin)

    modules = team_modules_of(conn, tid)
    tab = (request.args.get('tab') or 'home').strip()
    if tab not in ('home', 'manage') and tab not in modules:
        conn.close()
        flash('该团队未开启「%s」模块' %
              dict(TEAM_MODULE_DEFS).get(tab, tab))
        return redirect(url_for('team_home', tid=tid, tab='home'))
    if tab == 'manage' and not can_manage:
        conn.close()
        flash('只有团队创建者或团队管理员可以使用团队管理')
        return redirect(url_for('team_home', tid=tid, tab='home'))

    # 各模块数量（用于标签上的角标；无论当前哪个标签都算，成本很低）
    f_cnt = conn.execute("SELECT COUNT(*) c FROM materials WHERE team_id=?", (tid,)).fetchone()['c']
    q_cnt = conn.execute("SELECT COUNT(*) c FROM questions WHERE team_id=?", (tid,)).fetchone()['c']
    p_cnt = conn.execute("SELECT COUNT(*) c FROM papers WHERE team_id=?", (tid,)).fetchone()['c']
    s_cnt = conn.execute("SELECT COUNT(*) c FROM problem_sets WHERE team_id=?", (tid,)).fetchone()['c']
    post_cnt = conn.execute("SELECT COUNT(*) c FROM posts WHERE team_id=?", (tid,)).fetchone()['c']
    try:
        h_cnt = conn.execute("SELECT COUNT(*) c FROM html_pages WHERE team_id=?", (tid,)).fetchone()['c']
    except Exception:
        h_cnt = 0
    pend_cnt = conn.execute("""SELECT COUNT(*) c FROM team_join_requests
        WHERE team_id=? AND status=0""", (tid,)).fetchone()['c']
    admin_cnt = team_admin_count(conn, tid)
    # TEAM_TIER_V1：团队分级信息 + 发题审核
    t_level = team_level(conn, tid)
    t_adv = (t_level == TEAM_LEVEL_ADVANCED)
    t_need_review = team_need_review(conn, tid)
    review_qs = []
    review_ps = []
    if tab == 'manage' and t_adv:
        # TEAM_REVIEW_UI_V1：补全字段以复用主题库审核页同款卡片（题干/选项/答案/解析/科目/难度/题型）
        review_qs = [dict(x) for x in conn.execute(
            """SELECT q.*, COALESCE(NULLIF(u.name,''),u.student_id) uname
               FROM questions q LEFT JOIN users u ON q.uploader_id=u.id
               WHERE q.team_id=? AND COALESCE(q.verified,0)=0 ORDER BY q.id DESC""", (tid,)).fetchall()]
        review_ps = [dict(x) for x in conn.execute(
            """SELECT p.*, COALESCE(NULLIF(u.name,''),u.student_id) uname,
                      (SELECT COUNT(*) FROM paper_problems pp WHERE pp.paper_id=p.id) pcnt
               FROM papers p LEFT JOIN users u ON p.owner_id=u.id
               WHERE p.team_id=? AND COALESCE(p.review_state,'approved')='pending' ORDER BY p.id DESC""",
            (tid,)).fetchall()]

    # ---- 只加载当前标签需要的数据 ----
    rows = []
    subjects = []
    posts = []
    folders = []
    folder_path = []
    all_tags = []
    cur_folder = 0
    search_q = ''
    cur_tag = ''
    members = []
    requests_ = []
    guests = []
    kickable = {}
    recent_posts = []
    allow_guest = False
    chats = []

    if tab == 'home':
        recent_posts = conn.execute("""SELECT p.*, COALESCE(NULLIF(u.name,''),u.student_id) author_name
            FROM posts p JOIN users u ON p.author_id=u.id
            WHERE p.team_id=? ORDER BY p.id DESC LIMIT 5""", (tid,)).fetchall()
        members = conn.execute("""SELECT tm.*, COALESCE(NULLIF(u.name,''),u.student_id) uname
            FROM team_members tm JOIN users u ON tm.user_id=u.id
            WHERE tm.team_id=? ORDER BY
              CASE tm.role WHEN 'owner' THEN 0 WHEN 'admin' THEN 1 ELSE 2 END, tm.id ASC""", (tid,)).fetchall()
    elif tab == 'files':
        _f = 0
        try:
            _f = int(request.args.get('folder') or 0)
        except Exception:
            _f = 0
        _q = (request.args.get('q') or '').strip()
        _tag = (request.args.get('tag') or '').strip()
        _sql = "SELECT * FROM materials WHERE team_id=?"
        _args = [tid]
        if _q:
            # 搜索时跨文件夹（全局），只看当前团队
            _sql += " AND (COALESCE(orig_name,filename) LIKE ? OR COALESCE(tags,'') LIKE ?)"
            _args += ['%' + _q + '%', '%' + _q + '%']
        elif _f:
            _sql += " AND COALESCE(folder_id,0)=?"
            _args.append(_f)
        if _tag:
            _sql += " AND COALESCE(tags,'') LIKE ?"
            _args.append('%' + ',' + _tag + ',' + '%')
        _sql += " ORDER BY COALESCE(is_pinned,0) DESC, id DESC"
        rows = conn.execute(_sql, _args).fetchall()
        folders = [dict(x) for x in conn.execute(
            "SELECT * FROM team_folders WHERE team_id=? ORDER BY id DESC", (tid,)).fetchall()]
        folder_path = _folder_path(conn, tid, _f)
        cur_folder = _f
        search_q = _q
        cur_tag = _tag
        _cnt = {}
        for _r in conn.execute("SELECT tags FROM materials WHERE team_id=?", (tid,)).fetchall():
            try:
                _raw = _r['tags']
            except Exception:
                _raw = ''
            for tg in _tag_list(_raw):
                _cnt[tg] = _cnt.get(tg, 0) + 1
        all_tags = sorted(_cnt.items(), key=lambda kv: (-kv[1], kv[0]))
        subjects = conn.execute("SELECT DISTINCT subject FROM questions ORDER BY subject").fetchall()
    elif tab == 'questions':
        rows = conn.execute("SELECT * FROM questions WHERE team_id=? ORDER BY id DESC", (tid,)).fetchall()
    elif tab == 'papers':
        rows = conn.execute("SELECT * FROM papers WHERE team_id=? ORDER BY id DESC", (tid,)).fetchall()
    elif tab == 'sets':
        rows = conn.execute("SELECT * FROM problem_sets WHERE team_id=? ORDER BY id DESC", (tid,)).fetchall()
    elif tab == 'forum':
        posts = conn.execute("""SELECT p.*, COALESCE(NULLIF(u.name,''),u.student_id) author_name,
            (SELECT COUNT(*) FROM comments c WHERE c.post_id=p.id) comment_count
            FROM posts p JOIN users u ON p.author_id=u.id
            WHERE p.team_id=? ORDER BY p.pinned DESC, p.id DESC""", (tid,)).fetchall()
    elif tab == 'htmls':
        try:
            rows = conn.execute("""SELECT h.*, COALESCE(NULLIF(u.name,''),u.student_id) uname
                FROM html_pages h LEFT JOIN users u ON h.owner_id=u.id
                WHERE h.team_id=? ORDER BY h.id DESC""", (tid,)).fetchall()
        except Exception:
            rows = []
    elif tab == 'chat':
        _ts_cleanup(conn)
        chats = conn.execute("""SELECT c.*, COALESCE(NULLIF(u.name,''),u.student_id) uname
            FROM team_chats c JOIN users u ON c.user_id=u.id
            WHERE c.team_id=? ORDER BY c.id DESC LIMIT 200""", (tid,)).fetchall()
    elif tab == 'manage':
        members = conn.execute("""SELECT tm.*, COALESCE(NULLIF(u.name,''),u.student_id) uname,
            u.student_id sid
            FROM team_members tm JOIN users u ON tm.user_id=u.id
            WHERE tm.team_id=? ORDER BY
              CASE tm.role WHEN 'owner' THEN 0 WHEN 'admin' THEN 1 ELSE 2 END, tm.id ASC""", (tid,)).fetchall()
        for m in members:
            okk, _ = can_kick(conn, tid, uid, m['user_id'], is_admin)
            kickable[m['user_id']] = okk
        requests_ = conn.execute("""SELECT r.*, COALESCE(NULLIF(u.name,''),u.student_id) uname,
            u.student_id sid
            FROM team_join_requests r JOIN users u ON r.user_id=u.id
            WHERE r.team_id=? AND r.status=0 ORDER BY r.id DESC""", (tid,)).fetchall()
        guests = conn.execute("""SELECT u.id, u.student_id, u.name, u.banned, u.created_by,
            COALESCE(NULLIF(cu.name,''),cu.student_id) creator_name
            FROM users u LEFT JOIN users cu ON u.created_by=cu.id
            WHERE u.user_type='guest' AND u.belong_team=?
            ORDER BY u.id DESC""", (tid,)).fetchall()
        allow_guest = team_allows_guest(conn, tid)

    # 团队切换器：我加入的所有团队（无账号成员只有所属团队）
    if getattr(current_user, 'is_guest', False):
        switcher = [{'id': tid, 'name': t['name']}]
    else:
        switcher = [dict(x) for x in my_teams_of(conn, uid)]
        if not any(x['id'] == tid for x in switcher):
            switcher.append({'id': tid, 'name': t['name']})
    # TEAM_STORAGE_QUOTA_V1：容量必须在 close 前实时计算，否则连接已关闭返回 0
    storage_used_bytes = team_storage_used(conn, tid)
    storage_limit_mb = team_storage_limit_mb(conn, tid)
    conn.close()

    return render_template('team_workspace.html', t=t, tid=tid, role=role,
                           can_manage=can_manage, is_owner=is_owner,
                           tab=tab, modules=modules, module_defs=TEAM_MODULE_DEFS,
                           chats=chats, chat_keep_days=CHAT_KEEP_DAYS, chat_revoke_sec=CHAT_REVOKE_SEC,
                           now_ts=time.time(),
                           rows=rows, subjects=subjects, posts=posts,
                           members=members, requests=requests_, guests=guests,
                           kickable=kickable, recent_posts=recent_posts,
                           allow_guest=allow_guest,
                           t_level=t_level, t_adv=t_adv, t_need_review=t_need_review,
                           review_qs=review_qs, review_ps=review_ps,
                           storage_used_mb=round(storage_used_bytes/1048576.0, 1),
                           storage_used_bytes=storage_used_bytes,
                           storage_limit_mb=storage_limit_mb,
                           normal_storage_mb=NORMAL_TEAM_STORAGE_MB,
                           normal_member_max=NORMAL_TEAM_MEMBER_MAX,
                           folders=folders, folder_path=folder_path, all_tags=all_tags,
                           cur_folder=cur_folder, search_q=search_q, cur_tag=cur_tag,
                           f_cnt=f_cnt, q_cnt=q_cnt, p_cnt=p_cnt,
                           s_cnt=s_cnt, post_cnt=post_cnt, pend_cnt=pend_cnt, h_cnt=h_cnt,
                           admin_cnt=admin_cnt, max_admins=MAX_TEAM_ADMINS,
                           switcher=switcher, qtypes=QTYPE,
                           fixed_team_id=tid, fixed_team_name=t['name'],
                           upload_btn_text='上传到团队')


@app.route('/team/<int:tid>/chat/send', methods=['POST'])
@login_required
def team_chat_send(tid):
    """团队群聊：发送消息。仅团队成员可见。"""
    conn, t, err = guard_team(tid)
    if err:
        return err
    content = (request.form.get('content') or '').strip()
    if not content:
        conn.close(); flash('消息不能为空')
    elif len(content) > CHAT_MAX_CHARS:
        conn.close(); flash('消息不能超过 %d 字' % CHAT_MAX_CHARS)
    else:
        _ts_cleanup(conn)
        conn.execute("""INSERT INTO team_chats(team_id,user_id,content,created_at,created_ts,revoked)
            VALUES (?,?,?,?,?,0)""", (tid, current_user.id, content, now_str_sec(), time.time()))
        conn.commit(); conn.close()
        flash('消息已发送')
        return redirect(url_for('team_home', tid=tid, tab='chat'))
    return redirect(url_for('team_home', tid=tid, tab='chat'))


@app.route('/team_chat/<int:mid>/revoke', methods=['POST'])
@login_required
def team_chat_revoke(mid):
    """撤回群聊消息：仅本人、且发送后 1 分钟内。"""
    conn = get_db()
    m = conn.execute("SELECT * FROM team_chats WHERE id=?", (mid,)).fetchone()
    if not m:
        conn.close(); flash('消息不存在'); return redirect(url_for('index'))
    if m['user_id'] != current_user.id and not current_user.is_admin:
        conn.close(); flash('只能撤回自己的消息'); return redirect(url_for('team_home', tid=m['team_id'], tab='chat'))
    age = time.time() - float(m['created_ts'] or 0)
    if m['created_ts'] and age > CHAT_REVOKE_SEC:
        conn.close(); flash('超过 1 分钟，无法撤回'); return redirect(url_for('team_home', tid=m['team_id'], tab='chat'))
    if not m['created_ts']:
        conn.close(); flash('消息时间未知，无法撤回'); return redirect(url_for('team_home', tid=m['team_id'], tab='chat'))
    conn.execute("UPDATE team_chats SET revoked=1, revoked_at=?, content='[已撤回]' WHERE id=?",
                 (now_str_sec(), mid))
    conn.commit(); conn.close()
    flash('消息已撤回')
    return redirect(url_for('team_home', tid=m['team_id'], tab='chat'))


@app.route('/team_chat/<int:mid>/report', methods=['POST'])
@login_required
def team_chat_report(mid):
    """举报团队群聊消息。"""
    reason = (request.form.get('reason') or '').strip()
    if not reason:
        flash('请填写举报原因'); return redirect(url_for('index'))
    conn = get_db()
    m = conn.execute("SELECT * FROM team_chats WHERE id=?", (mid,)).fetchone()
    if not m:
        conn.close(); flash('消息不存在'); return redirect(url_for('index'))
    if m['user_id'] == current_user.id:
        conn.close(); flash('不能举报自己发送的消息')
        return redirect(url_for('team_home', tid=m['team_id'], tab='chat'))
    dup = conn.execute("""SELECT id FROM reports
        WHERE target_type='chat' AND target_id=? AND reporter_id=? AND status=0""",
        (mid, current_user.id)).fetchone()
    if not dup:
        conn.execute("""INSERT INTO reports(target_type,target_id,reporter_id,reason,created_at)
            VALUES('chat',?,?,?,?)""", (mid, current_user.id, reason, now_str()))
        conn.commit()
    conn.close()
    flash('举报已提交，管理员会尽快处理')
    return redirect(url_for('team_home', tid=m['team_id'], tab='chat'))


# ==========================================================
#   INBOX_V1：公共区群聊（team_id=0，全员可见）
# ==========================================================

@app.route('/chat/public/send', methods=['POST'])
@login_required
def public_chat_send():
    """公共区群聊发送消息（所有非临时用户可见）。"""
    if _guest_denied():
        flash('临时成员不能使用公共区群聊'); return redirect(url_for('index'))
    content = (request.form.get('content') or '').strip()
    if not content:
        flash('消息不能为空')
    elif len(content) > CHAT_MAX_CHARS:
        flash('消息不能超过 %d 字' % CHAT_MAX_CHARS)
    else:
        conn = get_db()
        _ts_cleanup(conn)
        conn.execute("""INSERT INTO team_chats(team_id,user_id,content,created_at,created_ts,revoked)
            VALUES(0,?,?,?,?,0)""", (current_user.id, content, now_str_sec(), time.time()))
        conn.commit(); conn.close()
        flash('消息已发送到公共区')
    return redirect(url_for('inbox', type='chat', id=0))


@app.route('/public_chat/<int:mid>/revoke', methods=['POST'])
@login_required
def public_chat_revoke(mid):
    """撤回公共区消息：仅本人，1分钟内。"""
    conn = get_db()
    m = conn.execute("SELECT * FROM team_chats WHERE id=? AND team_id=0", (mid,)).fetchone()
    if not m:
        conn.close(); flash('消息不存在'); return redirect(url_for('inbox', type='chat', id=0))
    if m['user_id'] != current_user.id and not current_user.is_admin:
        conn.close(); flash('只能撤回自己的消息'); return redirect(url_for('inbox', type='chat', id=0))
    age = time.time() - float(m['created_ts'] or 0)
    if not m['created_ts'] or age > CHAT_REVOKE_SEC:
        conn.close(); flash('超过 1 分钟，无法撤回'); return redirect(url_for('inbox', type='chat', id=0))
    conn.execute("UPDATE team_chats SET revoked=1, revoked_at=?, content='[已撤回]' WHERE id=?",
                 (now_str_sec(), mid))
    conn.commit(); conn.close()
    flash('消息已撤回')
    return redirect(url_for('inbox', type='chat', id=0))


@app.route('/public_chat/<int:mid>/report', methods=['POST'])
@login_required
def public_chat_report(mid):
    """举报公共区消息。"""
    reason = (request.form.get('reason') or '').strip()
    if not reason:
        flash('请填写举报原因'); return redirect(url_for('inbox', type='chat', id=0))
    conn = get_db()
    m = conn.execute("SELECT * FROM team_chats WHERE id=? AND team_id=0", (mid,)).fetchone()
    if not m:
        conn.close(); flash('消息不存在'); return redirect(url_for('inbox', type='chat', id=0))
    if m['user_id'] == current_user.id:
        conn.close(); flash('不能举报自己发送的消息'); return redirect(url_for('inbox', type='chat', id=0))
    dup = conn.execute("""SELECT id FROM reports
        WHERE target_type='chat' AND target_id=? AND reporter_id=? AND status=0""",
        (mid, current_user.id)).fetchone()
    if not dup:
        conn.execute("""INSERT INTO reports(target_type,target_id,reporter_id,reason,created_at)
            VALUES('chat',?,?,?,?)""", (mid, current_user.id, reason, now_str()))
        conn.commit()
    conn.close()
    flash('举报已提交，管理员会尽快处理')
    return redirect(url_for('inbox', type='chat', id=0))


@app.route('/team/<int:tid>/join', methods=['GET', 'POST'])
@login_required
def team_join(tid):
    """加入团队需提交申请，由创建者或团队管理员审核"""
    conn = get_db()
    t = team_row(conn, tid)
    if not t:
        conn.close(); flash('团队不存在'); return redirect(url_for('teams'))
    if is_team_member(conn, tid, current_user.id):
        conn.close(); flash('你已经在团队里了'); return redirect(url_for('team_home', tid=tid))
    pending = conn.execute("""SELECT id FROM team_join_requests
        WHERE team_id=? AND user_id=? AND status=0""", (tid, current_user.id)).fetchone()
    if request.method == 'POST':
        if pending:
            conn.close(); flash('你已提交过申请，请等待审核'); return redirect(url_for('teams'))
        msg = (request.form.get('message') or '').strip()
        conn.execute("""INSERT INTO team_join_requests
            (team_id,user_id,message,status,created_at) VALUES (?,?,?,0,?)""",
                     (tid, current_user.id, msg, now_str()))
        conn.commit(); conn.close()
        flash('申请已提交，等待创建者或团队管理员审核')
        return redirect(url_for('teams'))
    conn.close()
    return render_template('team_join.html', t=t, tid=tid, pending=pending is not None)


@app.route('/team/<int:tid>/requests')
@login_required
def team_requests(tid):
    """已并入团队主页的「团队管理」标签，保留旧地址做跳转"""
    return redirect(url_for('team_home', tid=tid, tab='manage'))


@app.route('/team/<int:tid>/requests/<int:rid>/<act>', methods=['POST'])
@login_required
def team_request_handle(tid, rid, act):
    """通过 / 拒绝 加入申请"""
    conn, t, err = guard_team(tid)
    if err:
        return err
    if not can_manage_team(conn, tid, current_user.id, current_user.is_admin):
        conn.close(); flash('你没有权限处理加入申请')
        return redirect(url_for('team_home', tid=tid))
    r = conn.execute("SELECT * FROM team_join_requests WHERE id=? AND team_id=? AND status=0",
                     (rid, tid)).fetchone()
    if not r:
        conn.close(); flash('申请不存在或已处理'); return redirect(url_for('team_home', tid=tid, tab='manage'))
    if act == 'approve':
        if is_team_member(conn, tid, r['user_id']):
            conn.execute("UPDATE team_join_requests SET status=1, handled_by=?, handled_at=? WHERE id=?",
                         (current_user.id, now_str(), rid))
            conn.commit(); conn.close()
            flash('该用户已在团队中，申请已关闭'); return redirect(url_for('team_home', tid=tid, tab='manage'))
        _qmsg = team_quota_msg(conn, tid, add_members=1)
        if _qmsg:
            conn.close(); flash(_qmsg)
            return redirect(url_for('team_home', tid=tid, tab='manage'))
        conn.execute("""INSERT INTO team_members (team_id,user_id,role,joined_at)
            VALUES (?,?,?,?)""", (tid, r['user_id'], 'member', now_str()))
        conn.execute("UPDATE team_join_requests SET status=1, handled_by=?, handled_at=? WHERE id=?",
                     (current_user.id, now_str(), rid))
        _sys_notify(conn, r['user_id'], '团队通知',
                    '你加入团队「%s」的申请已通过，现在可以访问该团队内容。' % (t['name'] or ''),
                    kind='team', sender_id=current_user.id)
        conn.commit(); conn.close()
        flash('已通过申请'); return redirect(url_for('team_home', tid=tid, tab='manage'))
    elif act == 'reject':
        conn.execute("UPDATE team_join_requests SET status=2, handled_by=?, handled_at=? WHERE id=?",
                     (current_user.id, now_str(), rid))
        _sys_notify(conn, r['user_id'], '团队通知',
                    '你加入团队「%s」的申请未通过。如有疑问请联系管理员。' % (t['name'] or ''),
                    kind='team', sender_id=current_user.id)
        conn.commit(); conn.close()
        flash('已拒绝申请'); return redirect(url_for('team_home', tid=tid, tab='manage'))
    conn.close()
    return redirect(url_for('team_home', tid=tid, tab='manage'))



# ===== TEAM_TIER_V1：主管理员升级团队 / 高级团队发题审核 =====
@app.route('/team/<int:tid>/set_level/<int:lvl>', methods=['POST'])
@login_required
def team_set_level(tid, lvl):
    """主管理员把普通团队升级为高级团队（lvl=1 高级 / 0 普通）。"""
    if not current_user.is_admin:
        flash('只有主管理员可以升级或降级团队'); return redirect(url_for('teams'))
    conn = get_db()
    t = team_row(conn, tid)
    if not t:
        conn.close(); flash('团队不存在'); return redirect(url_for('teams'))
    new_level = 'advanced' if lvl == 1 else 'normal'
    conn.execute("UPDATE teams SET level=?, need_review=CASE WHEN ?='advanced' THEN need_review ELSE 0 END WHERE id=?",
                 (new_level, new_level, tid))
    conn.commit(); conn.close()
    flash('团队已设为%s' % ('高级团队' if lvl == 1 else '普通团队'))
    return redirect(url_for('team_home', tid=tid, tab='manage'))


@app.route('/team/<int:tid>/set_storage_limit', methods=['POST'])
@login_required
def team_set_storage_limit(tid):
    # TEAM_STORAGE_QUOTA_V1：主管理员为任意团队设定资料限额(MB)；0/空=恢复默认
    if not current_user.is_admin:
        flash('只有主管理员可以调整团队资料限额'); return redirect(url_for('teams'))
    conn = get_db()
    t = team_row(conn, tid)
    if not t:
        conn.close(); flash('团队不存在'); return redirect(url_for('teams'))
    raw = (request.form.get('storage_limit_mb') or '').strip()
    try:
        mb = int(raw)
    except Exception:
        mb = 0
    if mb <= 0:
        conn.execute("UPDATE teams SET storage_limit_mb=NULL WHERE id=?", (tid,))
        conn.commit(); conn.close()
        flash('已恢复该团队默认资料限额')
    else:
        mb = min(mb, 1024 * 1024)  # 上限 1PB 防误填
        conn.execute("UPDATE teams SET storage_limit_mb=? WHERE id=?", (mb, tid))
        conn.commit(); conn.close()
        flash('团队资料限额已设为 %d MB' % mb)
    return redirect(url_for('team_home', tid=tid, tab='manage'))


@app.route('/team/<int:tid>/review_toggle', methods=['POST'])
@login_required
def team_review_toggle(tid):
    """高级团队的创建者/团队管理员：切换「发题需审核」。"""
    conn, t, err = guard_team(tid, need_manage=True)
    if err:
        return err
    if not is_advanced_team(conn, tid):
        conn.close(); flash('只有高级团队才能开启发题审核'); return redirect(url_for('team_home', tid=tid, tab='manage'))
    if not is_team_admin_or_owner(conn, tid, current_user.id, current_user.is_admin):
        conn.close(); flash('只有团队创建者或团队管理员可以切换'); return redirect(url_for('team_home', tid=tid, tab='manage'))
    cur = int(request.form.get('need_review', '0') or 0)
    conn.execute("UPDATE teams SET need_review=? WHERE id=?", (1 if cur else 0, tid))
    conn.commit(); conn.close()
    flash('发题审核已%s' % ('开启' if cur else '关闭'))
    return redirect(url_for('team_home', tid=tid, tab='manage'))


@app.route('/team/<int:tid>/question_review/<int:qid>/<act>', methods=['POST'])
@login_required
def team_question_review(tid, qid, act):
    """高级团队：审核本团队待审题目（pass 通过 / reject 驳回）。"""
    conn, t, err = guard_team(tid, need_manage=True)
    if err:
        return err
    if not is_advanced_team(conn, tid):
        conn.close(); flash('只有高级团队才能审核题目'); return redirect(url_for('team_home', tid=tid, tab='manage'))
    if not is_team_admin_or_owner(conn, tid, current_user.id, current_user.is_admin):
        conn.close(); flash('只有团队创建者或团队管理员可以审核题目'); return redirect(url_for('team_home', tid=tid, tab='manage'))
    q = conn.execute("SELECT id, title FROM questions WHERE id=? AND team_id=? AND COALESCE(verified,0)=0",
                     (qid, tid)).fetchone()
    if not q:
        conn.close(); flash('待审题目不存在或已处理'); return redirect(url_for('team_home', tid=tid, tab='manage'))
    if act == 'pass':
        conn.execute("UPDATE questions SET verified=1, verified_at=? WHERE id=?", (now_str(), qid))
        flash('已通过题「%s」，团队成员现在可以练习' % (q['title'] or ('#' + str(qid))))
    elif act == 'reject':
        conn.execute("DELETE FROM records WHERE question_id=?", (qid,))
        conn.execute("DELETE FROM problem_set_items WHERE question_id=?", (qid,))
        conn.execute("DELETE FROM wrong_questions WHERE question_id=?", (qid,))
        conn.execute("UPDATE paper_problems SET ref_qid=NULL WHERE ref_qid=?", (qid,))
        conn.execute("DELETE FROM questions WHERE id=?", (qid,))
        flash('已驳回并删除题「%s」' % (q['title'] or ('#' + str(qid))))
    else:
        conn.close(); return redirect(url_for('team_home', tid=tid, tab='manage'))
    conn.commit(); conn.close()
    return redirect(url_for('team_home', tid=tid, tab='manage'))



# ===== TEAM_TIER_V1：高级团队出卷审核 =====
@app.route('/team/<int:tid>/paper_review/<int:pid>/<act>', methods=['POST'])
@login_required
def team_paper_review(tid, pid, act):
    conn, t, err = guard_team(tid, need_manage=True)
    if err:
        return err
    if not is_advanced_team(conn, tid):
        conn.close(); flash('只有高级团队才能审核试卷'); return redirect(url_for('team_home', tid=tid, tab='manage'))
    if not is_team_admin_or_owner(conn, tid, current_user.id, current_user.is_admin):
        conn.close(); flash('只有团队创建者或团队管理员可以审核试卷'); return redirect(url_for('team_home', tid=tid, tab='manage'))
    p = conn.execute("SELECT id, title FROM papers WHERE id=? AND team_id=? AND COALESCE(review_state,'approved')='pending'",
                     (pid, tid)).fetchone()
    if not p:
        conn.close(); flash('待审试卷不存在或已处理'); return redirect(url_for('team_home', tid=tid, tab='manage'))
    if act == 'pass':
        conn.execute("UPDATE papers SET review_state='approved' WHERE id=?", (pid,))
        flash('试卷「%s」已通过，作者将获得出卷贡献分' % (p['title'] or ('#'+str(pid))))
    elif act == 'reject':
        conn.execute("DELETE FROM paper_sessions WHERE paper_id=?", (pid,))
        conn.execute("DELETE FROM paper_drafts WHERE paper_id=?", (pid,))
        conn.execute("DELETE FROM paper_problems WHERE paper_id=?", (pid,))
        conn.execute("DELETE FROM papers WHERE id=?", (pid,))
        flash('试卷「%s」已驳回并删除' % (p['title'] or ('#'+str(pid))))
    else:
        conn.close(); return redirect(url_for('team_home', tid=tid, tab='manage'))
    conn.commit(); conn.close()
    return redirect(url_for('team_home', tid=tid, tab='manage'))


# ===== TEAM_REVIEW_UI_V1：高级团队批量审核（对齐主题库审核页批量操作） =====
def _team_review_guard(tid):
    """高级团队审核统一校验：返回 (conn, err)；err 为 redirect 响应时表示已拒绝。"""
    conn, t, err = guard_team(tid, need_manage=True)
    if err:
        return conn, err
    if not is_advanced_team(conn, tid):
        conn.close()
        flash('只有高级团队才能审核')
        return None, redirect(url_for('team_home', tid=tid, tab='manage'))
    if not is_team_admin_or_owner(conn, tid, current_user.id, current_user.is_admin):
        conn.close()
        flash('只有团队创建者或团队管理员可以审核')
        return None, redirect(url_for('team_home', tid=tid, tab='manage'))
    return conn, None


@app.route('/team/<int:tid>/questions_review_batch', methods=['POST'])
@login_required
def team_questions_review_batch(tid):
    """批量审核本团队待审题目：pass 通过 / reject 驳回删除。"""
    conn, err = _team_review_guard(tid)
    if err:
        return err
    ids = [int(x) for x in request.form.getlist('qids') if str(x).isdigit()]
    act = request.form.get('action', 'pass')
    reason = (request.form.get('reason') or '').strip()
    if not ids:
        conn.close(); flash('请先勾选要审核的题目')
        return redirect(url_for('team_home', tid=tid, tab='manage'))
    done = 0
    titles = []
    for qid in ids:
        q = conn.execute("SELECT id, title FROM questions WHERE id=? AND team_id=? AND COALESCE(verified,0)=0",
                         (qid, tid)).fetchone()
        if not q:
            continue
        if act == 'reject':
            conn.execute("DELETE FROM records WHERE question_id=?", (qid,))
            conn.execute("DELETE FROM problem_set_items WHERE question_id=?", (qid,))
            conn.execute("DELETE FROM wrong_questions WHERE question_id=?", (qid,))
            conn.execute("UPDATE paper_problems SET ref_qid=NULL WHERE ref_qid=?", (qid,))
            conn.execute("DELETE FROM questions WHERE id=?", (qid,))
        elif act == 'pass':
            conn.execute("UPDATE questions SET verified=1, verified_at=? WHERE id=?", (now_str(), qid))
        else:
            continue
        titles.append(q['title'] or fmt_qid(qid))
        done += 1
    conn.commit(); conn.close()
    preview = '、'.join(titles[:5]) + ('等' if len(titles) > 5 else '')
    if act == 'reject':
        flash('已批量驳回并删除 %d 道题目：%s%s' % (done, preview, ('（原因：%s）' % reason) if reason else ''))
    else:
        flash('已批量通过 %d 道题目：%s' % (done, preview))
    return redirect(url_for('team_home', tid=tid, tab='manage'))


@app.route('/team/<int:tid>/papers_review_batch', methods=['POST'])
@login_required
def team_papers_review_batch(tid):
    """批量审核本团队待审试卷：pass 通过 / reject 驳回删除。"""
    conn, err = _team_review_guard(tid)
    if err:
        return err
    ids = [int(x) for x in request.form.getlist('pids') if str(x).isdigit()]
    act = request.form.get('action', 'pass')
    reason = (request.form.get('reason') or '').strip()
    if not ids:
        conn.close(); flash('请先勾选要审核的试卷')
        return redirect(url_for('team_home', tid=tid, tab='manage'))
    done = 0
    titles = []
    for pid in ids:
        p = conn.execute("SELECT id, title FROM papers WHERE id=? AND team_id=? AND COALESCE(review_state,'approved')='pending'",
                         (pid, tid)).fetchone()
        if not p:
            continue
        if act == 'reject':
            conn.execute("DELETE FROM paper_sessions WHERE paper_id=?", (pid,))
            conn.execute("DELETE FROM paper_drafts WHERE paper_id=?", (pid,))
            conn.execute("DELETE FROM paper_problems WHERE paper_id=?", (pid,))
            conn.execute("DELETE FROM papers WHERE id=?", (pid,))
        elif act == 'pass':
            conn.execute("UPDATE papers SET review_state='approved' WHERE id=?", (pid,))
        else:
            continue
        titles.append(p['title'] or ('#' + str(pid)))
        done += 1
    conn.commit(); conn.close()
    preview = '、'.join(titles[:5]) + ('等' if len(titles) > 5 else '')
    if act == 'reject':
        flash('已批量驳回并删除 %d 套试卷：%s%s' % (done, preview, ('（原因：%s）' % reason) if reason else ''))
    else:
        flash('已批量通过 %d 套试卷：%s' % (done, preview))
    return redirect(url_for('team_home', tid=tid, tab='manage'))


# ===== TEAM_TIER_V1：主管理员审核比赛 + 裁定贡献分 =====
@app.route('/admin/contest_review')
@login_required
def admin_contest_review():
    if not current_user.can_review:
        return redirect(url_for('index'))
    conn = get_db()
    pending = [dict(r) for r in conn.execute(
        """SELECT c.id, c.title, c.created_at, COALESCE(c.award_cb,0) award_cb,
                  COALESCE(NULLIF(u.name,''),u.student_id) uname, c.owner_id,
                  (SELECT COUNT(*) FROM contest_problems cp WHERE cp.contest_id=c.id) pcnt
           FROM contests c LEFT JOIN users u ON c.owner_id=u.id
           WHERE COALESCE(c.review_state,'approved')='pending' ORDER BY c.id DESC""").fetchall()]
    reviewed = [dict(r) for r in conn.execute(
        """SELECT c.id, c.title, c.created_at, COALESCE(c.award_cb,0) award_cb,
                  COALESCE(NULLIF(u.name,''),u.student_id) uname,
                  COALESCE(NULLIF(ru.name,''),ru.student_id) reviewer
           FROM contests c LEFT JOIN users u ON c.owner_id=u.id
           LEFT JOIN users ru ON c.award_by=ru.id
           WHERE COALESCE(c.review_state,'approved')='approved' AND COALESCE(c.award_cb,0)>0
           ORDER BY c.id DESC LIMIT 50""").fetchall()]
    conn.close()
    return render_template('admin_contest_review.html', pending=pending, reviewed=reviewed)


@app.route('/admin/contest_review/<int:cid>/<act>', methods=['POST'])
@login_required
def admin_contest_review_act(cid, act):
    if not current_user.can_review:
        return redirect(url_for('index'))
    conn = get_db()
    c = conn.execute("SELECT id, title FROM contests WHERE id=? AND COALESCE(review_state,'approved')='pending'",
                     (cid,)).fetchone()
    if not c:
        conn.close(); flash('比赛不存在或已审核'); return redirect(url_for('admin_contest_review'))
    if act == 'pass':
        try:
            award = max(0.0, min(1000.0, float(request.form.get('award_cb', '0') or 0)))
        except Exception:
            award = 0.0
        conn.execute("UPDATE contests SET review_state='approved', award_cb=?, award_by=? WHERE id=?",
                     (award, current_user.id, cid))
        conn.commit(); conn.close()
        flash('已通过比赛「%s」，裁定贡献分 %g' % (c['title'] or ('#'+str(cid)), award))
    elif act == 'reject':
        conn.execute("DELETE FROM contest_answers WHERE contest_id=?", (cid,))
        conn.execute("DELETE FROM contest_participants WHERE contest_id=?", (cid,))
        conn.execute("DELETE FROM contest_problems WHERE contest_id=?", (cid,))
        conn.execute("DELETE FROM contests WHERE id=?", (cid,))
        conn.commit(); conn.close()
        flash('已驳回并删除比赛「%s」' % (c['title'] or ('#'+str(cid))))
    else:
        conn.close()
    return redirect(url_for('admin_contest_review'))


@app.route('/team/<int:tid>/set_admin/<int:uid>', methods=['POST'])
@login_required
def team_set_admin(tid, uid):
    """设置团队管理员（仅创建者 / 主管理员）"""
    conn, t, err = guard_team(tid)
    if err:
        return err
    if not is_team_owner(conn, tid, current_user.id, current_user.is_admin):
        conn.close(); flash('只有团队创建者可以设置管理员')
        return redirect(url_for('team_home', tid=tid, tab='manage'))
    role = team_role(conn, tid, uid)
    if role == 'owner':
        conn.close(); flash('创建者无需设置为管理员'); return redirect(url_for('team_home', tid=tid, tab='manage'))
    if role == 'admin':
        conn.close(); flash('该用户已是团队管理员'); return redirect(url_for('team_home', tid=tid, tab='manage'))
    if not role:
        conn.close(); flash('该用户不在团队中'); return redirect(url_for('team_home', tid=tid, tab='manage'))
    if team_admin_count(conn, tid) >= MAX_TEAM_ADMINS:
        conn.close(); flash('团队管理员最多 %d 人' % MAX_TEAM_ADMINS)
        return redirect(url_for('team_home', tid=tid, tab='manage'))
    conn.execute("UPDATE team_members SET role='admin' WHERE team_id=? AND user_id=?", (tid, uid))
    _sys_notify(conn, uid, '团队权限变更', '你已被设为团队「%s」的管理员。' % (t['name'] or ''),
                kind='perm', sender_id=current_user.id)
    conn.commit(); conn.close()
    flash('已设为团队管理员'); return redirect(url_for('team_home', tid=tid, tab='manage'))


@app.route('/team/<int:tid>/unset_admin/<int:uid>', methods=['POST'])
@login_required
def team_unset_admin(tid, uid):
    """撤除团队管理员（仅创建者 / 主管理员）"""
    conn, t, err = guard_team(tid)
    if err:
        return err
    if not is_team_owner(conn, tid, current_user.id, current_user.is_admin):
        conn.close(); flash('只有团队创建者可以撤除管理员')
        return redirect(url_for('team_home', tid=tid, tab='manage'))
    if team_role(conn, tid, uid) != 'admin':
        conn.close(); flash('该用户不是团队管理员'); return redirect(url_for('team_home', tid=tid, tab='manage'))
    conn.execute("UPDATE team_members SET role='member' WHERE team_id=? AND user_id=?", (tid, uid))
    _sys_notify(conn, uid, '团队权限变更', '你已被撤除团队「%s」的管理员身份。' % (t['name'] or ''),
                kind='perm', sender_id=current_user.id)
    conn.commit(); conn.close()
    flash('已撤除团队管理员'); return redirect(url_for('team_home', tid=tid, tab='manage'))


@app.route('/team/<int:tid>/leave', methods=['POST'])
@login_required
def team_leave(tid):
    conn = get_db()
    t = team_row(conn, tid)
    if not t:
        conn.close(); flash('团队不存在'); return redirect(url_for('teams'))
    if not is_team_member(conn, tid, current_user.id):
        conn.close(); flash('你不在该团队'); return redirect(url_for('teams'))
    role = team_role(conn, tid, current_user.id)
    if role == 'owner':
        conn.close()
        flash('创建者不能退出团队，如要离开请先转让或解散团队')
        return redirect(url_for('team_home', tid=tid))
    conn.execute("DELETE FROM team_members WHERE team_id=? AND user_id=?", (tid, current_user.id))
    conn.commit(); conn.close()
    flash('已退出团队')
    return redirect(url_for('teams'))


@app.route('/team/<int:tid>/kick/<int:uid>', methods=['POST'])
@login_required
def team_kick(tid, uid):
    conn, t, err = guard_team(tid)
    if err:
        return err
    ok, why = can_kick(conn, tid, current_user.id, uid, current_user.is_admin)
    if not ok:
        conn.close(); flash(why); return redirect(url_for('team_home', tid=tid, tab='manage'))
    conn.execute("DELETE FROM team_members WHERE team_id=? AND user_id=?", (tid, uid))
    conn.execute("DELETE FROM team_join_requests WHERE team_id=? AND user_id=?", (tid, uid))
    _sys_notify(conn, uid, '团队通知', '你已被移出团队「%s」。如有疑问请联系管理员。' % (t['name'] or ''),
                kind='team', sender_id=current_user.id)
    conn.commit(); conn.close()
    flash('已移除该成员')
    return redirect(url_for('team_home', tid=tid, tab='manage'))


@app.route('/team/<int:tid>/add_member', methods=['POST'])
@login_required
def team_add_member(tid):
    conn, t, err = guard_team(tid, need_manage=True)
    if err:
        return err
    sid = (request.form.get('student_id') or '').strip()
    if not sid:
        conn.close(); flash('请输入学号'); return redirect(url_for('team_home', tid=tid, tab='manage'))
    u = conn.execute("SELECT id, name, student_id FROM users WHERE student_id=?", (sid,)).fetchone()
    if not u:
        conn.close(); flash('未找到该学号对应的用户'); return redirect(url_for('team_home', tid=tid, tab='manage'))
    if is_team_member(conn, tid, u['id']):
        conn.close(); flash('该用户已在团队中'); return redirect(url_for('team_home', tid=tid, tab='manage'))
    _qmsg = team_quota_msg(conn, tid, add_members=1)
    if _qmsg:
        conn.close(); flash(_qmsg); return redirect(url_for('team_home', tid=tid, tab='manage'))
    conn.execute("""INSERT INTO team_members (team_id,user_id,role,joined_at)
        VALUES (?,?,?,?)""", (tid, u['id'], 'member', now_str()))
    _sys_notify(conn, u['id'], '团队通知', '管理员已将你加入团队「%s」。' % (t['name'] or ''),
                kind='team', sender_id=current_user.id)
    conn.commit(); conn.close()
    flash('已添加成员：%s' % (u['name'] or u['student_id']))
    return redirect(url_for('team_home', tid=tid, tab='manage'))


@app.route('/team/<int:tid>/guests', methods=['GET', 'POST'])
@login_required
def team_guests(tid):
    """无账号团队成员：创建（POST）/ 列表已并入团队主页「团队管理」标签"""
    if request.method == 'GET':
        return redirect(url_for('team_home', tid=tid, tab='manage'))
    conn, t, err = guard_team(tid)
    if err:
        return err
    if not can_manage_team(conn, tid, current_user.id, current_user.is_admin):
        conn.close(); flash('你没有权限管理临时成员')
        return redirect(url_for('team_home', tid=tid, tab='manage'))
    # 只有主管理员 / 副管理员创建的团队才允许加临时成员
    if not team_allows_guest(conn, tid):
        conn.close()
        flash('该团队不支持创建临时成员：只有管理员或副管理员创建的团队才可以')
        return redirect(url_for('team_home', tid=tid, tab='manage'))

    if request.method == 'POST':
        uname = (request.form.get('guest_name') or '').strip()
        pwd = (request.form.get('guest_pwd') or '').strip()
        if not uname or not pwd:
            conn.close(); flash('请填写用户名和密码')
            return redirect(url_for('team_home', tid=tid, tab='manage'))
        if len(pwd) < 4:
            conn.close(); flash('密码至少 4 位')
            return redirect(url_for('team_home', tid=tid, tab='manage'))
        _qmsg = team_quota_msg(conn, tid, add_members=1)
        if _qmsg:
            conn.close(); flash(_qmsg)
            return redirect(url_for('team_home', tid=tid, tab='manage'))
        # 生成唯一登录账号：guest_<teamid>_<序号>
        n = conn.execute("SELECT COUNT(*) c FROM users WHERE user_type='guest'").fetchone()['c']
        sid = 'guest_%d_%d' % (tid, n + 1)
        while conn.execute("SELECT id FROM users WHERE student_id=?", (sid,)).fetchone():
            n += 1
            sid = 'guest_%d_%d' % (tid, n + 1)
        cur = conn.execute("""INSERT INTO users
            (student_id,password,name,banned,pwd_hash,user_type,belong_team,created_by)
            VALUES (?,?,?,0,?,?,?,?)""",
            (sid, '', uname, generate_password_hash(pwd), 'guest', tid, current_user.id))
        guid = cur.lastrowid
        conn.execute("""INSERT INTO team_members (team_id,user_id,role,joined_at)
            VALUES (?,?,?,?)""", (tid, guid, 'member', now_str()))
        conn.commit(); conn.close()
        flash('已创建临时成员「%s」，登录账号：%s' % (uname, sid))
        return redirect(url_for('team_home', tid=tid, tab='manage'))

    conn.close()
    return redirect(url_for('team_home', tid=tid, tab='manage'))


@app.route('/team/<int:tid>/guests/<int:uid>/<act>', methods=['POST'])
@login_required
def team_guest_act(tid, uid, act):
    """封禁 / 解封 / 删除 临时成员。
    权限：主管理员、团队创建者、创建该成员的团队管理员"""
    conn, t, err = guard_team(tid)
    if err:
        return err
    g = conn.execute("""SELECT * FROM users WHERE id=? AND user_type='guest'
        AND belong_team=?""", (uid, tid)).fetchone()
    if not g:
        conn.close(); flash('该临时成员不存在')
        return redirect(url_for('team_home', tid=tid, tab='manage'))
    _role = team_role(conn, tid, current_user.id)
    allowed = bool(current_user.is_admin) \
        or _role == 'owner' \
        or _role == 'admin' \
        or g['created_by'] == current_user.id
    if not allowed:
        conn.close(); flash('只有主管理员、团队创建者或团队管理员可以操作')
        return redirect(url_for('team_home', tid=tid, tab='manage'))
    if act == 'ban':
        conn.execute("UPDATE users SET banned=1 WHERE id=?", (uid,))
        conn.commit(); conn.close(); flash('已封禁该临时成员')
    elif act == 'unban':
        conn.execute("UPDATE users SET banned=0 WHERE id=?", (uid,))
        conn.commit(); conn.close(); flash('已解除封禁')
    elif act == 'del':
        conn.execute("DELETE FROM team_members WHERE team_id=? AND user_id=?", (tid, uid))
        conn.execute("DELETE FROM team_join_requests WHERE user_id=?", (uid,))
        conn.execute("DELETE FROM users WHERE id=?", (uid,))
        conn.commit(); conn.close(); flash('已删除该临时成员账号')
    return redirect(url_for('team_home', tid=tid, tab='manage'))


@app.route('/team/<int:tid>/members')
@login_required
def team_members_page(tid):
    """已并入团队主页的「团队管理」标签，保留旧地址做跳转"""
    return redirect(url_for('team_home', tid=tid, tab='manage'))


@app.route('/team/<int:tid>/notice', methods=['POST'])
@login_required
def team_notice(tid):
    conn, t, err = guard_team(tid, need_manage=True)
    if err:
        return err
    notice = (request.form.get('notice') or '').strip()
    conn.execute("UPDATE teams SET notice=? WHERE id=?", (notice, tid))
    conn.commit(); conn.close()
    flash('团队公告已更新')
    return redirect(url_for('team_home', tid=tid, tab='manage'))


@app.route('/team/<int:tid>/modules', methods=['POST'])
@login_required
def team_modules_save(tid):
    """开启/关闭团队功能模块（创建者或团队管理员）。
    关闭后该模块的标签对所有成员隐藏，内容不再在团队主页出现（数据不删除）。"""
    conn, t, err = guard_team(tid, need_manage=True)
    if err:
        return err
    picked = [k for k in TEAM_MODULE_KEYS if request.form.get('mod_' + k)]
    conn.execute("UPDATE teams SET modules=? WHERE id=?", (','.join(picked), tid))
    conn.commit(); conn.close()
    closed = [n for k, n in TEAM_MODULE_DEFS if k not in picked]
    flash('模块已保存' + ('（已隐藏：' + '、'.join(closed) + '）' if closed else '（全部开启）'))
    return redirect(url_for('team_home', tid=tid, tab='manage'))


@app.route('/team/<int:tid>/disband', methods=['POST'])
@login_required
def team_disband(tid):
    conn = get_db()
    t = team_row(conn, tid)
    if not t:
        conn.close(); flash('团队不存在'); return redirect(url_for('teams'))
    if not is_team_owner(conn, tid, current_user.id, current_user.is_admin):
        conn.close(); flash('只有团队创建者或主管理员可以解散团队（团队管理员无此权限）')
        return redirect(url_for('team_home', tid=tid))
    # 团队内容：转为公开（不删除，避免误删用户数据）
    for _t in ('materials', 'posts', 'questions', 'papers', 'problem_sets', 'html_pages'):
        try:
            conn.execute("UPDATE %s SET team_id=NULL WHERE team_id=?" % _t, (tid,))
        except Exception:
            pass
    conn.execute("DELETE FROM team_members WHERE team_id=?", (tid,))
    # GUEST_ORPHAN_FIX：无账号临时成员随团队一起删除，避免残留孤儿账号登录后白屏死循环
    _gc = 0
    try:
        _gc = conn.execute("SELECT COUNT(*) c FROM users WHERE user_type='guest' AND belong_team=?", (tid,)).fetchone()['c']
    except Exception:
        pass
    conn.execute("DELETE FROM users WHERE user_type='guest' AND belong_team=?", (tid,))
    conn.execute("DELETE FROM teams WHERE id=?", (tid,))
    conn.commit(); conn.close()
    flash('团队已解散：%s（团队内容已转为公开，未删除%s）' %
          (t['name'], '，%d 个临时成员已一并删除' % _gc if _gc else ''))
    return redirect(url_for('teams'))


# ---------- 团队资料 ----------
@app.route('/team/<int:tid>/files')
@login_required
def team_files(tid):
    """已并入团队主页的「资料」标签，保留旧地址做跳转"""
    return redirect(url_for('team_home', tid=tid, tab='files'))


@app.route('/team/<int:tid>/files/delete/<int:mid>', methods=['POST'])
@login_required
def team_file_delete(tid, mid):
    conn, t, err = guard_team(tid, need_manage=True)
    if err:
        return err
    m = conn.execute("SELECT * FROM materials WHERE id=? AND team_id=?", (mid, tid)).fetchone()
    if not m:
        conn.close(); flash('资料不存在'); return redirect(url_for('team_files', tid=tid))
    try:
        os.remove(os.path.join(app.config['UPLOAD_FOLDER'], m['filename']))
    except Exception:
        pass
    conn.execute("DELETE FROM reports WHERE material_id=?", (mid,))
    conn.execute("DELETE FROM materials WHERE id=?", (mid,))
    conn.commit(); conn.close()
    flash('资料已删除')
    return redirect(url_for('team_files', tid=tid))


# ---------- 团队资料云盘：文件夹 / 置顶 / 移动 / 标签 ----------
@app.route('/team/<int:tid>/folders/new', methods=['POST'])
@login_required
def team_folder_new(tid):
    """新建文件夹（仅团队创建者 / 管理员）"""
    conn, t, err = guard_team(tid, need_manage=True)
    if err:
        return err
    name = (request.form.get('name') or '').strip()
    parent = _norm_folder_id(conn, tid, request.form.get('parent'))
    if not name:
        conn.close(); flash('请输入文件夹名称')
        return redirect(url_for('team_home', tid=tid, tab='files', folder=parent))
    dup = conn.execute("SELECT id FROM team_folders WHERE team_id=? AND name=? AND COALESCE(parent_id,0)=?",
                       (tid, name[:40], parent)).fetchone()
    if dup:
        conn.close(); flash('同级下已有同名文件夹')
        return redirect(url_for('team_home', tid=tid, tab='files', folder=parent))
    conn.execute("""INSERT INTO team_folders (team_id,name,parent_id,created_by,created_at)
        VALUES (?,?,?,?,?)""", (tid, name[:40], parent, current_user.id, now_str()))
    conn.commit(); conn.close()
    flash('已创建文件夹：%s' % name[:40])
    return redirect(url_for('team_home', tid=tid, tab='files', folder=parent))


@app.route('/team/<int:tid>/folders/<int:fid>/delete', methods=['POST'])
@login_required
def team_folder_delete(tid, fid):
    """删除文件夹（仅团队创建者 / 管理员），其中的资料回到根目录"""
    conn, t, err = guard_team(tid, need_manage=True)
    if err:
        return err
    f = conn.execute("SELECT * FROM team_folders WHERE id=? AND team_id=?", (fid, tid)).fetchone()
    if not f:
        conn.close(); flash('文件夹不存在')
        return redirect(url_for('team_home', tid=tid, tab='files'))
    parent = int(f['parent_id'] or 0)
    # 连同子文件夹一起处理，其中的资料回到根目录
    ids, stack, guard = [fid], [fid], 0
    while stack and guard < 200:
        guard += 1
        cur = stack.pop()
        for c in conn.execute("SELECT id FROM team_folders WHERE parent_id=? AND team_id=?",
                              (cur, tid)).fetchall():
            ids.append(c['id']); stack.append(c['id'])
    for fid2 in ids:
        conn.execute("UPDATE materials SET folder_id=0 WHERE folder_id=? AND team_id=?", (fid2, tid))
        conn.execute("DELETE FROM team_folders WHERE id=? AND team_id=?", (fid2, tid))
    conn.commit(); conn.close()
    flash('文件夹已删除，其中的资料已移回根目录')
    return redirect(url_for('team_home', tid=tid, tab='files', folder=parent))


@app.route('/team/<int:tid>/files/<int:mid>/pin', methods=['POST'])
@login_required
def team_file_pin(tid, mid):
    """置顶 / 取消置顶（仅团队创建者 / 管理员）"""
    conn, t, err = guard_team(tid, need_manage=True)
    if err:
        return err
    m = conn.execute("SELECT * FROM materials WHERE id=? AND team_id=?", (mid, tid)).fetchone()
    if not m:
        conn.close(); flash('资料不存在')
        return redirect(url_for('team_home', tid=tid, tab='files'))
    nv = 0 if int(m['is_pinned'] or 0) else 1
    conn.execute("UPDATE materials SET is_pinned=? WHERE id=?", (nv, mid))
    conn.commit(); conn.close()
    flash('已置顶' if nv else '已取消置顶')
    return redirect(url_for('team_home', tid=tid, tab='files',
                            folder=int(m['folder_id'] or 0)))


@app.route('/team/<int:tid>/files/<int:mid>/move', methods=['POST'])
@login_required
def team_file_move(tid, mid):
    """移动资料到文件夹（上传者本人 / 团队创建者 / 管理员）"""
    conn, t, err = guard_team(tid)
    if err:
        return err
    m = conn.execute("SELECT * FROM materials WHERE id=? AND team_id=?", (mid, tid)).fetchone()
    if not m:
        conn.close(); flash('资料不存在')
        return redirect(url_for('team_home', tid=tid, tab='files'))
    if not (can_manage_team(conn, tid, current_user.id, current_user.is_admin)
            or int(m['uploader_id'] or 0) == current_user.id):
        conn.close(); flash('只有上传者本人或团队管理员可以移动该资料')
        return redirect(url_for('team_home', tid=tid, tab='files'))
    fid = _norm_folder_id(conn, tid, request.form.get('folder_id'))
    conn.execute("UPDATE materials SET folder_id=? WHERE id=?", (fid, mid))
    conn.commit(); conn.close()
    flash('已移动到：%s' % ('根目录' if not fid else '文件夹'))
    return redirect(url_for('team_home', tid=tid, tab='files', folder=fid))


@app.route('/team/<int:tid>/files/<int:mid>/tags', methods=['POST'])
@login_required
def team_file_tags(tid, mid):
    """修改资料标签（上传者本人 / 团队创建者 / 管理员），逗号分隔，留空则为「通用」"""
    conn, t, err = guard_team(tid)
    if err:
        return err
    m = conn.execute("SELECT * FROM materials WHERE id=? AND team_id=?", (mid, tid)).fetchone()
    if not m:
        conn.close(); flash('资料不存在')
        return redirect(url_for('team_home', tid=tid, tab='files'))
    if not (can_manage_team(conn, tid, current_user.id, current_user.is_admin)
            or int(m['uploader_id'] or 0) == current_user.id):
        conn.close(); flash('只有上传者本人或团队管理员可以修改标签')
        return redirect(url_for('team_home', tid=tid, tab='files'))
    tags = _norm_tags(request.form.get('tags'))
    conn.execute("UPDATE materials SET tags=? WHERE id=?", (tags, mid))
    conn.commit(); conn.close()
    flash('标签已更新：%s' % '、'.join(_tag_list(tags)))
    return redirect(url_for('team_home', tid=tid, tab='files',
                            folder=int(m['folder_id'] or 0)))


# ---------- 团队题目 ----------
@app.route('/team/<int:tid>/questions')
@login_required
def team_questions(tid):
    """已并入团队主页的「题目」标签，保留旧地址做跳转"""
    return redirect(url_for('team_home', tid=tid, tab='questions'))


@app.route('/team/<int:tid>/questions/delete/<int:qid>', methods=['POST'])
@login_required
def team_question_delete(tid, qid):
    conn, t, err = guard_team(tid, need_manage=True)
    if err:
        return err
    q = conn.execute("SELECT id FROM questions WHERE id=? AND team_id=?", (qid, tid)).fetchone()
    if not q:
        conn.close(); flash('题目不存在'); return redirect(url_for('team_questions', tid=tid))
    conn.execute("DELETE FROM records WHERE question_id=?", (qid,))
    conn.execute("DELETE FROM problem_set_items WHERE question_id=?", (qid,))
    conn.execute("DELETE FROM wrong_questions WHERE question_id=?", (qid,))
    conn.execute("DELETE FROM questions WHERE id=?", (qid,))
    conn.commit(); conn.close()
    flash('题目已删除')
    return redirect(url_for('team_questions', tid=tid))


# ---------- 团队测试（试卷） ----------
@app.route('/team/<int:tid>/papers')
@login_required
def team_papers(tid):
    """已并入团队主页的「测试」标签，保留旧地址做跳转"""
    return redirect(url_for('team_home', tid=tid, tab='papers'))


@app.route('/team/<int:tid>/papers/delete/<int:pid>', methods=['POST'])
@login_required
def team_paper_delete(tid, pid):
    conn, t, err = guard_team(tid, need_manage=True)
    if err:
        return err
    p = conn.execute("SELECT id FROM papers WHERE id=? AND team_id=?", (pid, tid)).fetchone()
    if not p:
        conn.close(); flash('测试不存在'); return redirect(url_for('team_papers', tid=tid))
    conn.execute("DELETE FROM paper_answers WHERE paper_id=?", (pid,))
    conn.execute("DELETE FROM paper_problems WHERE paper_id=?", (pid,))
    conn.execute("DELETE FROM paper_sessions WHERE paper_id=?", (pid,))
    conn.execute("DELETE FROM paper_drafts WHERE paper_id=?", (pid,))
    conn.execute("DELETE FROM papers WHERE id=?", (pid,))
    conn.commit(); conn.close()
    flash('测试已删除')
    return redirect(url_for('team_papers', tid=tid))


# ---------- 团队讨论 ----------
@app.route('/team/<int:tid>/forum')
@login_required
def team_forum(tid):
    """已并入团队主页的「讨论」标签，保留旧地址做跳转"""
    return redirect(url_for('team_home', tid=tid, tab='forum'))


@app.route('/team/<int:tid>/forum/new', methods=['GET', 'POST'])
@login_required
def team_forum_new(tid):
    conn, t, err = guard_team(tid)
    if err:
        return err
    if request.method == 'POST':
        title = (request.form.get('title') or '').strip()
        content = (request.form.get('content') or '').strip()
        if not title:
            flash('标题不能为空'); return redirect(url_for('team_forum_new', tid=tid))
        if not content:
            flash('正文不能为空'); return redirect(url_for('team_forum_new', tid=tid))
        cur = conn.execute("""INSERT INTO posts (title,content,author_id,created_at,updated_at,team_id)
            VALUES (?,?,?,?,?,?)""", (title, content, current_user.id, now_str(), now_str(), tid))
        pid = cur.lastrowid
        conn.commit(); conn.close()
        flash('已发布到团队讨论区')
        return redirect(url_for('post_detail', pid=pid))
    conn.close()
    return render_template('team_forum_new.html', t=t, tid=tid)


# ---------- 团队题单 ----------
@app.route('/team/<int:tid>/sets')
@login_required
def team_sets(tid):
    """已并入团队主页的「题单」标签，保留旧地址做跳转"""
    return redirect(url_for('team_home', tid=tid, tab='sets'))


@app.route('/team/<int:tid>/sets/new', methods=['GET', 'POST'])
@login_required
def team_set_new(tid):
    """团队内部题单：归属自动锁定为该团队，成员可建"""
    conn, t, err = guard_team(tid)
    if err:
        return err
    if request.method == 'POST':
        name = (request.form.get('name') or '').strip()
        desc = (request.form.get('description') or '').strip()
        if not name:
            flash('题单名称不能为空'); return redirect(url_for('team_set_new', tid=tid))
        cur = conn.execute("""INSERT INTO problem_sets (name,description,owner_id,is_official,created_at,team_id)
            VALUES (?,?,?,0,?,?)""", (name, desc, current_user.id, now_str(), tid))
        sid = cur.lastrowid
        conn.commit(); conn.close()
        flash('内部题单已创建')
        return redirect(url_for('set_detail', sid=sid))
    conn.close()
    return render_template('team_set_new.html', t=t, tid=tid)


# ---------- 比赛排名 ----------
@app.route('/contest/<int:cid>/rank')
@login_required
def contest_rank(cid):
    conn = get_db()
    c = conn.execute("SELECT * FROM contests WHERE id=?", (cid,)).fetchone()
    if not c:
        conn.close(); flash('比赛不存在'); return redirect(url_for('contests'))
    rows = conn.execute("""SELECT u.id AS uid, COALESCE(NULLIF(u.name,''),u.student_id) uname,
        SUM(COALESCE(a.judge_score, a.auto_score, 0)) total,
        SUM(CASE WHEN a.judge_score IS NULL AND a.auto_score IS NULL THEN 1 ELSE 0 END) pend,
        MAX(p.deadline) deadline,
        MAX(p.cheated) cheated, MAX(p.locked) locked,
        MAX(p.switch_count) switch_count, p.cheat_reason
        FROM contest_participants p
        JOIN users u ON p.user_id=u.id
        LEFT JOIN contest_answers a ON a.contest_id=p.contest_id AND a.user_id=p.user_id
        WHERE p.contest_id=? GROUP BY u.id ORDER BY total DESC, pend ASC""", (cid,)).fetchall()

    # 作弊者分数置为 -1 并排到最后
    out = []
    for r in rows:
        d = dict(r)
        if d['cheated']:
            d['total'] = CHEAT_RANK_SCORE
            d['cheat'] = True
        else:
            d['cheat'] = False
        out.append(d)
    out.sort(key=lambda x: (x['cheat'], -(x['total'] or 0), x['pend'] or 0))

    total_score = conn.execute("SELECT SUM(score) s FROM contest_problems WHERE contest_id=?", (cid,)).fetchone()['s'] or 0
    conn.close()
    # 名次页：顺手结算学币（幂等）
    try:
        settle_contest_coins(cid)
    except Exception:
        pass
    return render_template('contest_rank.html', c=c, ranks=out, total_score=total_score)


# ---------- 管理判题者 ----------
@app.route('/contest/<int:cid>/judges', methods=['POST'])
@login_required
def contest_judges_manage(cid):
    conn = get_db()
    c = conn.execute("SELECT * FROM contests WHERE id=?", (cid,)).fetchone()
    if not c:
        conn.close(); return redirect(url_for('contests'))
    if not ((c['owner_id'] == current_user.id) or current_user.is_admin):
        conn.close(); flash('无权限'); return redirect(url_for('contest_detail', cid=cid))
    uid = request.form.get('uid', '')
    if uid.isdigit():
        conn.execute("INSERT OR IGNORE INTO contest_judges (contest_id,user_id) VALUES (?,?)", (cid, int(uid)))
        conn.commit(); flash('已添加判题者')
    conn.close()
    return redirect(url_for('contest_detail', cid=cid))


@app.route('/contest/<int:cid>/judge_remove/<int:uid>')
@login_required
def contest_judge_remove(cid, uid):
    conn = get_db()
    c = conn.execute("SELECT * FROM contests WHERE id=?", (cid,)).fetchone()
    if c and ((c['owner_id'] == current_user.id) or current_user.is_admin):
        conn.execute("DELETE FROM contest_judges WHERE contest_id=? AND user_id=?", (cid, uid))
        conn.commit(); flash('已移除判题者')
    conn.close()
    return redirect(url_for('contest_detail', cid=cid))




# ==========================================================
#  刷试卷模式 + 电子错题本
# ==========================================================

def can_publish_paper():
    """是否有发布试卷的权限：主管理员 / 副管理员 / 被授权用户"""
    try:
        if current_user.is_admin:
            return True
        return bool(getattr(current_user, 'can_make_paper', False)
                    or getattr(current_user, 'can_paper', False)
                    or getattr(current_user, 'is_subadmin', False))
    except Exception:
        return False



# ==================== v117 纸质错题本：公共逻辑 ====================
WB_REASONS = ['概念模糊', '思路错误', '运算错误', '审题错误', '粗心大意']
WB_PLANS = ['+1', '+3', '+6', '+14', '考前']
WB_NOTE_FIELDS = {'review_plan', 'reason_flags',
                  'reason_other', 'knowledge', 'correct_solution',
                  'user_answer'}  # PARTS_SPLIT_V1：错答可手动改写
WB_STEM_FIELDS = {'title', 'content', 'user_answer', 'answer', 'explanation'}
WB_MANUAL_TAG = '未收录'


def _wb_mastery_from_stage(stage, mastered=0):
    """v118：掌握程度不再手点，完全跟随网站自带的艾宾浩斯复习进度。
    stage 0..7 -> 0..5 星；已掌握 = 满 5 星。"""
    if int(mastered or 0):
        return 5
    try:
        st = max(0, int(stage or 0))
    except Exception:
        st = 0
    return max(0, min(5, int(round(st / float(EBB_GRADUATE_STAGE) * 5))))


def _wb_parse_manual(text, default_subject='', default_source='手工录入'):
    """v118：把粘贴的文本批量解析成「未收录错题」。==== 分题，字段行 + 题干行。
    题目自动填入；正解（学生自己写的 correct_solution）一律留空，不自动填。"""
    blocks = re.split(r'^\s*={4,}\s*$', text or '', flags=re.M)
    key_map = {'科目': 'subject', '来源': 'source', '标题': 'title',
               '题干': 'content', '题目': 'content', '题型': 'qtype',
               '我的错答': 'user_answer', '错答': 'user_answer',
               '参考答案': 'answer', '答案': 'answer', '解析': 'explanation'}
    qt_map = {'选择': 'choice', '选择题': 'choice', '单选': 'choice', '多选': 'choice',
              'choice': 'choice', '填空': 'fill', '填空题': 'fill', 'fill': 'fill',
              '解答': 'special', '解答题': 'special', 'special': 'special',
              '主观': 'subjective', '主观题': 'subjective', 'subjective': 'subjective'}
    items, errs = [], []
    for blk in blocks:
        d = {'subject': default_subject, 'source': default_source, 'title': '',
             'content': '', 'qtype': '', 'option_a': '', 'option_b': '',
             'option_c': '', 'option_d': '', 'user_answer': '', 'answer': '',
             'explanation': ''}
        lines = []
        for raw in blk.split('\n'):
            st = raw.strip()
            if not st or st.startswith('#'):
                continue
            m = re.match(r'^(科目|来源|标题|题干|题目|题型|我的错答|错答|参考答案|答案|解析)\s*[:：]\s*(.*)$', st)
            if m:
                k = key_map[m.group(1)]
                v = m.group(2).strip()
                if k == 'content':
                    lines.append(v)
                elif k == 'answer' and d['answer']:
                    d['answer'] += ';' + v
                else:
                    d[k] = v
                continue
            m = re.match(r'^([A-Da-d])\s*[.．、:：]\s*(.+)$', st)
            if m:
                d['option_' + m.group(1).lower()] = m.group(2).strip()
                continue
            lines.append(st)
        if lines:
            d['content'] = ('\n'.join([d['content']] + lines)).strip() if d['content'] else '\n'.join(lines).strip()
        if not d['content']:
            continue
        qt = qt_map.get((d['qtype'] or '').strip(), '')
        if not qt:
            qt = 'choice' if any(d['option_' + k] for k in 'abcd') else 'subjective'
        d['qtype'] = qt
        d['title'] = (d['title'] or d['content'].split('\n')[0])[:200]
        src = (d['source'] or default_source).strip()[:120]
        d['source'] = WB_MANUAL_TAG + '·' + src
        d['content'] = d['content'][:8000]
        d['answer'] = d['answer'][:1000]
        d['explanation'] = d['explanation'][:4000]
        d['user_answer'] = d['user_answer'][:1000]
        d['subject'] = (d['subject'] or '')[:40]
        # SELECT_V1：未收录错题也支持多小问。题干写 [1][2][3]，
        # 「我的错答」「参考答案」各用 || 按顺序写每问，自动拆成 parts。
        d['parts'] = ''
        _qmarks = re.findall(r'\[(\d{1,2})\]', d['content'])
        _ans_seg = [x.strip() for x in d['answer'].split('||')] if '||' in d['answer'] else []
        if _qmarks and len(_ans_seg) >= 2:
            _ua_seg = [x.strip() for x in d['user_answer'].split('||')]
            _ps = []
            for _i, _a in enumerate(_ans_seg):
                _nm = re.search(r'\[' + str(_i + 1) + r'\]([^\[]*)', d['content'])
                _ps.append({'stem': (_nm.group(1).strip() if _nm else ''),
                            'ans': _a,
                            'score': 1,
                            'type': ('choice' if d['qtype'] == 'choice' and len(_a.strip()) == 1 else 'fill'),
                            'opts': []})
                if d['qtype'] == 'choice':
                    _ps[-1]['opts'] = [d.get('option_' + k, '') for k in 'abcd']
            d['parts'] = json.dumps(_ps, ensure_ascii=False)
            d['answer'] = _ans_seg[0]           # 题级答案取第 1 问，兼容旧判分路径
            d['user_answer'] = '||'.join(_ua_seg[:len(_ans_seg)])
        items.append(d)
        if len(items) >= 200:
            break
    if not items:
        errs.append('没有解析到题目（至少要有题干文字）')
    return items, errs


WB_MANUAL_TEMPLATE = """# 未收录错题 · 批量文本导入模板
# 每道题之间用 ==== 分隔；# 开头是注释。题目自动填入，正解留给自己写。
# 支持字段：科目 / 来源 / 标题 / 题干 / 题型 / A. B. C. D. / 我的错答 / 参考答案 / 解析
# 「参考答案」只用于以后重练判分，不会自动填进纸质本右下角的正解区。
# 多小问：题干里写 [1][2][3]；「我的错答」「参考答案」各用 || 按顺序写每问答案，
#         导入后自动拆成小问，可在错题卡上逐问查看、按小问重练。
====
科目: 语文
来源: 9月前测
题型: 选择
题干: 下列词语注音正确的是
A. zāo
B. zhāo
C. záo
D. zhào
我的错答: A
参考答案: C
解析: 平翘舌辨析
====
科目: 数学
来源: 错题整理
题干: 已知 x²=4，求 x 的所有值（写出过程）。
我的错答: 2
参考答案: 2或-2
====
科目: 英语
题干: 翻译：他昨天没来上学。
我的错答: He don't come to school yesterday.
====
科目: 英语
来源: 阅读专项
题型: 选择
题干: 阅读短文，回答 [1]第一问问句 [2]第二问问句
A. 甲1
B. 乙1
C. 丙1
D. 丁1
我的错答: A||B
参考答案: C||B
解析: 第1问错选A
"""


def _wb_default(conn, uid):
    """每人的默认错题本（懒创建，历史错题会自动归到这里）"""
    r = conn.execute("SELECT id FROM wrong_books WHERE user_id=? AND is_default=1 ORDER BY id LIMIT 1",
                     (uid,)).fetchone()
    if r:
        return r['id']
    conn.execute("INSERT INTO wrong_books (user_id,name,is_default,created_at) VALUES (?,?,1,?)",
                 (uid, '我的错题本', now_str()))
    conn.commit()
    return conn.execute("SELECT id FROM wrong_books WHERE user_id=? AND is_default=1 ORDER BY id LIMIT 1",
                        (uid,)).fetchone()['id']


def _wb_list(conn, uid):
    _wb_default(conn, uid)
    return [dict(r) for r in conn.execute(
        "SELECT * FROM wrong_books WHERE user_id=? ORDER BY is_default DESC, id", (uid,)).fetchall()]


def _wb_resolve(conn, uid, bid):
    books = _wb_list(conn, uid)
    try:
        bid = int(bid)
    except Exception:
        bid = 0
    for b in books:
        if b['id'] == bid:
            return bid, books
    return books[0]['id'], books


def _wb_pending_add(wid):
    """自动入口写入的错题先进「待确认」，由用户决定加入哪个本 / 不加入"""
    try:
        p = [int(x) for x in (session.get('wb_pending') or [])]
        if int(wid) not in p:
            p = (p + [int(wid)])[-60:]
            session['wb_pending'] = p
    except Exception:
        pass


def _wb_sheets(conn, uid, bid):
    """纸质本的页：按加入顺序，一题一页。
    v118：已掌握的题目不删除、不隐藏，照常占一页并显示「已掌握」；
    掌握星级跟随网站自带复习阶段自动换算，老数据在此懒同步。"""
    rows = conn.execute("""SELECT w.*,
        COALESCE(NULLIF(w.explanation,''), q.explanation) AS wb_explanation,
        COALESCE(NULLIF(w.subject,''), q.subject) AS wb_subject
        FROM wrong_questions w LEFT JOIN questions q ON q.id=w.question_id
        WHERE w.user_id=? AND w.book_id=?
        ORDER BY w.id""", (uid, bid)).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        m = _wb_mastery_from_stage(d.get('stage'), d.get('mastered'))
        if int(d.get('mastery') or 0) != m:
            conn.execute("UPDATE wrong_questions SET mastery=? WHERE id=?", (m, d['id']))
        d['mastery'] = m
        d['is_mastered'] = int(d.get('mastered') or 0)
        d['is_manual'] = str(d.get('source') or '').startswith(WB_MANUAL_TAG)
        out.append(d)
    conn.commit()
    return out


def _wb_parse_pages(s, total):
    """'1-4,7' -> [0,1,2,3,6]；空 = 全部"""
    if not (s or '').strip():
        return list(range(total))
    out = []
    for part in re.split(r'[,，\s]+', s.strip()):
        if not part:
            continue
        m = re.match(r'^(\d+)\s*[-~]\s*(\d+)$', part)
        if m:
            a, b = int(m.group(1)), int(m.group(2))
            if a > b:
                a, b = b, a
            out.extend(range(max(1, a), min(total, b) + 1))
        elif part.isdigit():
            out.append(int(part))
    return sorted(set(i - 1 for i in out if 1 <= i <= total))


# ---------- 零依赖 PDF 生成（Adobe-GB1 / STSong-Light，中文不嵌字体） ----------
def _pdf_hex(t):
    return t.encode('utf-16-be', 'replace').hex().upper()


def _pdf_safe(t):
    return re.sub(r'[^\x20-\x7e\u4e00-\u9fff\u3000-\u303f\uff01-\uffef\n]', ' ', str(t or ''))


def _pdf_wrap(text, units, maxlines):
    """units = 一行可容纳的半角单位数（中文算 2）"""
    lines, cur, u = [], '', 0
    for ch in text:
        if ch == '\n':
            lines.append(cur); cur, u = '', 0
            if len(lines) >= maxlines:
                break
            continue
        w = 2  # UniGB-UCS2-H CID 字体下 ASCII 也按全角计，原估算会让文字溢出右栏
        if u + w > units and cur:
            lines.append(cur); cur, u = '', 0
            if len(lines) >= maxlines:
                break
        cur += ch; u += w
    if cur and len(lines) < maxlines:
        lines.append(cur)
    return lines[:maxlines]


def _wb_pdf_build(sheets, book_name):
    W, H = 595.0, 842.0
    contents = []
    for sh in sheets:
        w = sh['w']; o = []
        o.append('0.75 0.80 0.88 RG 0.6 w')   # 与站内 --wb-line 对齐
        o.append('0 0 0 rg')

        def ln(x1, y1, x2, y2):
            o.append('%.2f %.2f m %.2f %.2f l S' % (x1, H - y1, x2, H - y2))

        def tx(x, y, t, size=9.5, gray=False, maxw=380, maxlines=99, leading=None, tone=None):
            ld = leading or size * 1.55
            rgb = (0.42, 0.45, 0.52) if gray else (0, 0, 0)
            if tone == 'blue':   rgb = (0.10, 0.31, 0.63)   # --wb-primary
            elif tone == 'red': rgb = (0.75, 0.22, 0.17)    # --wb-bad
            elif tone == 'muted': rgb = (0.54, 0.58, 0.65)
            o.append('%.2f %.2f %.2f rg' % rgb)
            lines = []
            for seg in _pdf_safe(t).split('\n'):
                lines.extend(_pdf_wrap(seg, int(maxw / size * 2), maxlines))
                if len(lines) >= maxlines:
                    break
            for i, s in enumerate(lines[:maxlines]):
                if s:
                    o.append('BT /F1 %.1f Tf 1 0 0 1 %.2f %.2f Tm <%s> Tj ET'
                             % (size, x, H - y - i * ld, _pdf_hex(s)))
            return len(lines[:maxlines])

        # 版式：外框 / 左右分栏 / 上下分栏（与纸质模板一致）
        o.append('%.2f %.2f %.2f %.2f re S' % (18, H - 824, 559, 806))
        ln(172, 18, 172, 824)
        ln(18, 380, 577, 380)
        # 已掌握标记（v118：保留在册，不删不藏）
        if int(w.get('mastered') or 0):
            tx(430, 30, '【已掌握】', 11, False, 135, 1)
        # 左上
        tx(26, 30, '加入日期 / 复习计划 / 来源', 9.5, True, 140, 1)
        tx(26, 48, '来源：' + (w.get('source') or '练习'), 9.5, False, 140, 2)
        tx(26, 74, '日期：' + (w.get('added_at') or '')[:10], 9.5, False, 140, 1)
        # 复习计划压成一行星星，与内置复习阶段同步，避免挤占下方内容
        _ps = _wb_mastery_from_stage(w.get('stage') or 0, w.get('mastered') or 0)
        tx(26, 96, '复习计划 ' + '*' * _ps + '-' * (5 - _ps), 9.5, False, 140, 1)
        py = 116
        stars = int(w.get('mastery') or 0)
        tx(26, py + 6, '掌握程度 ' + '*' * stars + '-' * (5 - stars), 9.5, False, 140, 1)
        tx(26, py + 22, '阶段 %s/%s（自动同步）' % (int(w.get('stage') or 0), EBB_GRADUATE_STAGE),
           8.5, True, 140, 1)
        tx(26, py + 38, '科目 ' + (w.get('wb_subject') or '-'), 8.5, True, 140, 1)
        # 左下：知识点总结覆盖整块区域
        tx(26, 396, '错因分析', 9.5, True, 140, 1)
        rf = (w.get('reason_flags') or '').split(',')
        ry = 414
        for r in WB_REASONS:
            tx(26, ry, ('[X] ' if r in rf else '[ ] ') + r, 9.5, False, 140, 1); ry += 16
        tx(26, ry + 4, '其他原因：' + (w.get('reason_other') or ''), 9, False, 140, 2)
        tx(26, ry + 36, '知识点总结', 9.5, True, 140, 1)
        tx(26, ry + 56, w.get('knowledge') or '', 9, False, 140, 18)
        # 右上：题目自动带入
        tx(182, 30, '题目 & 错解', 9.5, True, 385, 1)
        tx(182, 48, '第 %d 题  %s' % (sh['no'], _pdf_safe(w.get('title') or '')), 11, False, 385, 2, tone='blue')
        # 多小问：题干按问分行，错答按 || 拆分逐问列出（与站内/打印一致）
        _parts = []
        try:
            _parts = json.loads(w.get('parts') or '[]') if w.get('parts') else []
        except Exception:
            _parts = []
        if not isinstance(_parts, list):
            _parts = []
        _y = 78
        if _parts:
            used = tx(182, _y, _pdf_safe(w.get('content') or ''), 9.5, False, 385, 5)
            _y += used * 14.7 + 3
            for _pi, _p in enumerate(_parts[:8]):
                if _y > 250:
                    break
                _stem = _pdf_safe('(%d) %s' % (_pi + 1, (_p or {}).get('stem') or ''))
                used = tx(182, _y, _stem, 9.5, False, 385, 3)
                _y += used * 14.7 + 3
        else:
            used = tx(182, _y, w.get('content') or '', 9.5, False, 385, 8)
            _y += used * 14.7
        # 流式坐标：题干/选项/错答依次下移，且整体不越过右下区起点 y=396
        if w.get('option_a') or w.get('option_b') or w.get('option_c') or w.get('option_d'):
            opts = 'A. %s  B. %s\nC. %s  D. %s' % (w.get('option_a') or '-', w.get('option_b') or '-',
                                                     w.get('option_c') or '-', w.get('option_d') or '-')
            _y = min(_y, 250)
            tx(182, _y, opts, 9, False, 385, 3)
            _y += 3 * 13.95
        _ua_raw = w.get('user_answer') or '（未作答）'
        _uas = _ua_raw.split('||')
        _ans_y = min(_y + 6, 300)
        if _parts and len(_uas) > 1:
            tx(182, _ans_y, '我的错答（按小问）', 9.5, False, 385, 1, tone='red')
            for _pi in range(min(len(_parts), 5)):
                tx(182, _ans_y + 16 + _pi * 14.7,
                   '(%d) %s' % (_pi + 1, _uas[_pi] if _pi < len(_uas) else '（未作答）'),
                   9.5, False, 385, 1, tone='red')
        else:
            tx(182, _ans_y, '我的错答：' + _ua_raw, 9.5, False, 385, 3, tone='red')
        # 右下：v118 不自动填入正解 / 参考答案，整块留给自己写
        tx(182, 396, '正解 & 同类题型（自己写）', 9.5, True, 385, 1)
        tx(182, 414, w.get('correct_solution') or '', 9, False, 385, 24)
        # 页脚
        tx(26, 802, '%s  第 %d 页' % (_pdf_safe(book_name), sh['no']), 8.5, True, 540, 1)
        contents.append('\n'.join(o))

    n = len(contents)
    parts = []
    offsets = []

    def put(s):
        parts.append(s)

    def obj(num, body):
        offsets.append(sum(len(x.encode('latin-1')) for x in parts))
        put('%d 0 obj\n%s\nendobj\n' % (num, body))

    put('%PDF-1.4\n%\xe2\xe3\xcf\xd3\n')
    obj(1, '<< /Type /Catalog /Pages 2 0 R >>')
    kids = ' '.join('%d 0 R' % (5 + 2 * i) for i in range(n))
    obj(2, '<< /Type /Pages /Kids [%s] /Count %d >>' % (kids, n))
    obj(3, '<< /Type /Font /Subtype /Type0 /BaseFont /STSong-Light '
           '/Encoding /UniGB-UCS2-H /DescendantFonts [4 0 R] >>')
    obj(4, '<< /Type /Font /Subtype /CIDFontType0 /BaseFont /STSong-Light '
           '/CIDSystemInfo << /Registry (Adobe) /Ordering (GB1) /Supplement 4 >> /DW 1000 >>')
    for i, c in enumerate(contents):
        pnum, cnum = 5 + 2 * i, 6 + 2 * i
        obj(pnum, '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] '
                  '/Resources << /Font << /F1 3 0 R >> >> /Contents %d 0 R >>' % cnum)
        cb = c.encode('latin-1', 'replace')
        obj(cnum, '<< /Length %d >>\nstream\n' % len(cb) + c + '\nendstream')
    xref = sum(len(x.encode('latin-1')) for x in parts)
    total_obj = 4 + 2 * n
    put('xref\n0 %d\n' % (total_obj + 1))
    put('0000000000 65535 f \n')
    for off in offsets:
        put('%010d 00000 n \n' % off)
    put('trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n' % (total_obj + 1, xref))
    return ''.join(parts).encode('latin-1', 'replace')


def _wb_split_parts(conn, user_id, q, user_answer, source, ref_qid, subject,
                    explanation, image, judge_mode, bid, ask, only=None):
    """PARTS_SPLIT_V1 / SELECT_V1：把多小问错题拆成独立错题。
    only = None 收全部小问；only = {0,2} 只收第 1、3 问（从 0 计）。
    每条：题干 = 原题题干 + 第N问问句；答案/选项 = 该问；错答 = 提交答案串里对应的一段；
    parts 只放这一问（重练时按单问判分）；source/title 带「第N问」避免多条互相覆盖。"""
    # FIX: q 可能是 sqlite3.Row（question/set/contest 三路直传），Row 无 .get()；
    # 统一用与 add_wrong 一致的 g() 兼容 dict 与 Row，避免 AttributeError 被静默吞掉导致错题不入库。
    def g(k, d=''):
        try:
            return q[k] if k in q.keys() and q[k] is not None else d
        except Exception:
            return d
    parts = parts_of(q)
    uas = [x.strip() for x in str(user_answer or '').split(SUBQ_ANS_SEP)]
    base_content = str(g('content') or g('question') or '')
    title0 = str(g('title') or '').strip()
    src0 = str(source or '').strip()
    ids = []
    for idx, p in enumerate(parts):
        if only is not None and idx not in only:
            continue
        stem = str(p.get('stem') or '').strip()
        opts = p.get('opts') or []
        ans = str(p.get('ans') or '').strip()
        ua = uas[idx] if idx < len(uas) else ''
        content = base_content + ('\n\n' + '『第%d问』' % (idx + 1) + stem if stem else '')
        title = (title0 + ' · 第%d问' % (idx + 1)) if title0 else '第%d问' % (idx + 1)
        src = '%s｜第%d问' % (src0, idx + 1)
        one_part = json.dumps([{'stem': stem, 'ans': ans,
                                'score': p.get('score') or 1,
                                'type': p.get('type') or 'fill',
                                'opts': opts}], ensure_ascii=False)
        # 同一讲次同一小问只留一条未掌握记录
        old = conn.execute("""SELECT id FROM wrong_questions
            WHERE user_id=? AND ref_qid=? AND source=? AND book_id=? AND mastered=0""",
            (user_id, ref_qid, src, bid)).fetchone()
        if old:
            # FIX: 补齐 redo_times 递增，与原 add_wrong 重做口径一致（原拆分路径漏计重做次数）。
            conn.execute("""UPDATE wrong_questions SET user_answer=?, parts=?,
                added_at=?, redo_times=COALESCE(redo_times,0)+1,
                stage=0, mastered=0, mastery=0, next_review=?,
                wrong_count=COALESCE(wrong_count,0)+1 WHERE id=?""",
                (ua, one_part, now_str(), ebb_next_date(0), old['id']))
            wid = old['id']
        else:
            cur = conn.execute("""INSERT INTO wrong_questions
                (user_id,question_id,ref_qid,source,qtype,title,content,
                 option_a,option_b,option_c,option_d,answer,alt_answers,
                 user_answer,added_at,mastered,redo_times,stage,next_review,
                 review_count,wrong_count,subject,explanation,image,judge_mode,book_id,parts)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,0,0,0,?,0,1,?,?,?,?,?,?)""",
                (user_id, None, ref_qid, src, str(p.get('type') or g('qtype') or 'choice'),
                 title, content,
                 str(opts[0] if len(opts) > 0 else ''),
                 str(opts[1] if len(opts) > 1 else ''),
                 str(opts[2] if len(opts) > 2 else ''),
                 str(opts[3] if len(opts) > 3 else ''),
                 ans, '', ua, now_str(), ebb_init_new(),
                 subject or '', explanation or '', image or '',
                 int(judge_mode or 1), bid, one_part))
            wid = cur.lastrowid
        ids.append(wid)
        if ask and wid:
            _wb_pending_add(wid)
    return ids


def _wrong_part_indices(q, ua, correct=None):
    """SELECT_V1：多小问题里，返回答错的小问序号集合（0 起）；无小问返回 None。
    correct=False 时全部视为错；否则逐问比对 parts[i].ans 与作答分段。"""
    parts = parts_of(q)
    if not parts:
        return None
    uas = [x.strip() for x in str(ua or '').split(SUBQ_ANS_SEP)]
    wrong = set()
    for i, p in enumerate(parts):
        got = uas[i] if i < len(uas) else ''
        ans = str(p.get('ans') or '').strip()
        if correct is False or got.upper() != ans.upper():
            wrong.add(i)
    return wrong or None


def add_wrong(conn, user_id, q, user_answer, source='', ref_qid=None, pid=None, book_id=None, only=None):
    """把答错的题加入电子错题本；同一用户同一题在【同一本】里只留一条未掌握记录。
    book_id=None 表示自动入口（先进待确认清单，由用户选择加入哪个本 / 不加入）。
    PARTS_SPLIT_V1：多小问题按小问拆成多条独立错题；only 可指定只收第几问（0 起）。"""
    _ask = (book_id is None)
    try:
        bid = int(book_id) if book_id else _wb_default(conn, user_id)
        def g(k, d=''):
            try:
                return q[k] if k in q.keys() and q[k] is not None else d
            except Exception:
                return d
        qid = q['id'] if 'id' in q.keys() else None
        # PARTS_SPLIT_V1：多小问题按小问拆成多条，原题本身不再单独入库
        if parts_of(q):
            return _wb_split_parts(conn, user_id, q, user_answer, source,
                                   ref_qid if ref_qid is not None else qid,
                                   g('subject'), g('explanation'), g('image'),
                                   g('judge_mode', 1), bid, _ask, only)
        if qid:
            old = conn.execute(
                "SELECT id FROM wrong_questions WHERE user_id=? AND question_id=? AND book_id=? AND mastered=0",
                (user_id, qid, bid)).fetchone()
        else:
            old = conn.execute(
                "SELECT id FROM wrong_questions WHERE user_id=? AND ref_qid=? AND source=? AND book_id=? AND mastered=0",
                (user_id, ref_qid, source, bid)).fetchone()
        if old:
            conn.execute("""UPDATE wrong_questions SET user_answer=?, added_at=?,
                redo_times=COALESCE(redo_times,0)+1,
                wrong_count=COALESCE(wrong_count,0)+1,
                stage=0, mastered=0, mastery=0, next_review=? WHERE id=?""",
                         (user_answer or '', now_str(), ebb_next_date(0), old['id']))
            _wid = old['id']
        else:
            cur = conn.execute("""INSERT INTO wrong_questions
                (user_id,question_id,ref_qid,source,qtype,title,content,
                 option_a,option_b,option_c,option_d,answer,alt_answers,
                 user_answer,added_at,mastered,redo_times,
                 stage,next_review,review_count,wrong_count,book_id)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,0,0,0,?,0,1,?)""",
                     (user_id, qid, ref_qid, source, g('qtype', 'choice'),
                      g('title'), g('content') or g('question'),
                      g('option_a'), g('option_b'), g('option_c'), g('option_d'),
                      g('answer'), g('alt_answers'),
                      user_answer or '', now_str(), ebb_init_new(), bid))
            _wid = cur.lastrowid
        if _ask and _wid:
            _wb_pending_add(_wid)
        return _wid
    except Exception:
        return None


def wrong_to_question(w):
    """把错题本记录伪装成一个 question 行，便于复用 judge_scored 判分"""
    return {
        'id': w['question_id'], 'qtype': w['qtype'], 'title': w['title'],
        'question': w['content'], 'option_a': w['option_a'], 'option_b': w['option_b'],
        'option_c': w['option_c'], 'option_d': w['option_d'],
        'answer': w['answer'], 'alt_answers': w['alt_answers'],
        'judge_mode': ((w['judge_mode'] or 1) if 'judge_mode' in w.keys() else 1),
        'rubric': '',
        'image': (w['image'] if 'image' in w.keys() else ''),
        'parts': (w['parts'] if 'parts' in w.keys() else None)
    }


def wrong_answer_from_form(w):
    """错题重做/考前复习读取答案：多选题（答案多字母）用 checkbox 拼接"""
    if parts_of(w):
        # 多小问：前端 subq.js 已把逐问答案合并进隐藏的 answer 字段
        return (request.form.get('answer', '') or '').strip()
    raw = [x.strip() for x in request.form.getlist('answer') if x.strip()]
    letters = re.sub(r'[^A-Za-z]', '', str(w['answer'] or ''))
    if w['qtype'] == 'choice' and len(letters) > 1:
        return ''.join(sorted(x.upper() for x in raw))
    ua = (raw[0] if raw else '')
    if w['qtype'] == 'choice':
        ua = ua.upper()
    return ua.strip()


# ---------- 试卷列表 ----------
@app.route('/papers')
@login_required
def papers():
    conn = get_db()
    _pf, _pp = ctx_sql('p.team_id')  # PERF_V1：单次计算复用
    rows = conn.execute("""SELECT p.*, COALESCE(NULLIF(u.name,''),u.student_id) owner_name
        FROM papers p LEFT JOIN users u ON p.owner_id=u.id
        WHERE 1=1""" + _pf + """ ORDER BY p.id DESC""",
        tuple(_pp)).fetchall()
    out = []
    for p in rows:
        d = dict(p)
        d['pcount'] = conn.execute("SELECT COUNT(*) c FROM paper_problems WHERE paper_id=?", (p['id'],)).fetchone()['c']
        d['done'] = conn.execute("SELECT COUNT(*) c FROM paper_sessions WHERE paper_id=? AND user_id=? AND submitted_at IS NOT NULL",
                                 (p['id'], current_user.id)).fetchone()['c']
        out.append(d)
    conn.close()
    return render_template('papers.html', papers=out, can_pub=can_publish_paper())


# ---------- 新建试卷 ----------
@app.route('/paper/new', methods=['GET', 'POST'])
@login_required
def paper_new():
    if not can_publish_paper():
        flash('你没有发布试卷的权限，请联系管理员授权'); return redirect(url_for('papers'))
    conn = get_db()
    _bf, _bp = ctx_sql('team_id')
    _bbank = "" if ctx_team_id() else " AND COALESCE(in_main_bank,0)=1"
    bank = conn.execute("""SELECT id,title,subject,qtype,difficulty FROM questions
        WHERE verified=1""" + _bbank + _bf + """ AND qtype IN ('choice','fill','special')
        ORDER BY id DESC LIMIT 500""", tuple(_bp)).fetchall()
    if request.method == 'POST':
        title = (request.form.get('title') or '').strip()
        description = (request.form.get('description') or '').strip()
        try:
            duration = int(request.form.get('duration', '0') or 0)
        except Exception:
            duration = 0
        password = (request.form.get('password') or '').strip()
        mode = request.form.get('config_mode', 'gui')
        config_text = (request.form.get('config_text') or '').strip()
        problems = []
        if mode == 'text' and config_text:
            problems, errors = parse_config_text(config_text, request.form.get('config_sep', '::'))
            for e in errors[:10]:
                flash(e)
        else:
            import json as _json
            try:
                problems = _json.loads(request.form.get('gui_problems') or '[]')
            except Exception:
                problems = []
            validated = []
            for it in problems:
                qt = (it.get('qtype') or 'choice')
                ref = it.get('ref_qid')
                if ref:
                    # 团队卷：还可引用本团队内部题（in_main_bank=0 但 team_id 相同）
                    q = conn.execute("""SELECT * FROM questions WHERE id=? AND verified=1
                        AND (COALESCE(in_main_bank,0)=1
                             OR (team_id IS NOT NULL AND team_id=?))""",
                        (int(ref), _p_team)).fetchone()
                    if q:
                        validated.append({'qtype': q['qtype'], 'title': q['title'], 'content': q['question'],
                                          'option_a': q['option_a'], 'option_b': q['option_b'],
                                          'option_c': q['option_c'], 'option_d': q['option_d'],
                                          'answer': q['answer'], 'score': _score2(it.get('score', 10)),
                                          'ref_qid': q['id'], 'alt_answers': q['alt_answers'] or '',
                                          'judge_mode': q['judge_mode'] if 'judge_mode' in q.keys() else 1,
                                          'rubric': q['rubric'] if 'rubric' in q.keys() else '',
                                          'explanation': (it.get('explanation') or '').strip()
                                                         or (q['explanation'] if 'explanation' in q.keys() else '') or '',
                                          'grading': (it.get('grading') or '').strip(),
                                          'src_team_id': (_row_team_id(q) or None)})
                        continue
                if qt == 'choice':
                    if not (it.get('option_a') and it.get('option_b') and it.get('answer')):
                        flash('选择题「%s」选项或答案未填全' % (it.get('title') or '')); continue
                elif qt in ('fill', 'special'):
                    if not it.get('answer'):
                        flash('%s「%s」未填答案' % ('填空题' if qt == 'fill' else '解答题', it.get('title') or '')); continue
                validated.append({'qtype': qt, 'title': it.get('title', ''), 'content': it.get('content', ''),
                                  'option_a': it.get('option_a', ''), 'option_b': it.get('option_b', ''),
                                  'option_c': it.get('option_c', ''), 'option_d': it.get('option_d', ''),
                                  'answer': it.get('answer', ''), 'score': _score2(it.get('score', 10)),
                                  'ref_qid': None, 'alt_answers': it.get('alt_answers', ''),
                                  'judge_mode': int(it.get('judge_mode', 1) or 1),
                                  'rubric': it.get('rubric', ''),
                                  'image': (it.get('image') or '').strip() or None,
                                  'explanation': (it.get('explanation') or '').strip(),
                                  'grading': (it.get('grading') or '').strip(),
                                  'src_team_id': None})
            problems = validated
        if not title:
            conn.close(); flash('请填写试卷标题'); return redirect(url_for('paper_new'))
        if not problems:
            conn.close(); flash('试卷至少要有一道题'); return redirect(url_for('paper_new'))
        total = round(sum(_score2(p.get('score', 10)) for p in problems), 2)
        show_exp = 1 if request.form.get('show_explanation') else 0
        allow_retake = 1 if request.form.get('allow_retake') else 0
        _p_team = _resolve_team_id(request.form.get('team_id'))
        _p_state = 'pending' if (_p_team and team_need_review(conn, _p_team)) else 'approved'
        cur = conn.execute("""INSERT INTO papers
            (title,description,owner_id,duration,password,created_at,config_text,total_score,
             show_explanation,allow_retake,team_id,review_state)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                           (title, description, current_user.id, duration, password or None,
                            now_str(), config_text, total, show_exp, allow_retake, _p_team, _p_state))
        pid = cur.lastrowid
        for i, p in enumerate(problems):
            # 图片：自建题用前端上传的；引用题库题则从题库继承（老试卷不会因此丢图）
            img = p.get('image') or None
            if not img and p.get('ref_qid'):
                try:
                    img = conn.execute("SELECT image FROM questions WHERE id=?", (p['ref_qid'],)).fetchone()['image']
                except Exception:
                    img = None
            # 解析与主观题评分标准：自建题用表单填的；引用题库题则从题库继承
            exp = (p.get('explanation') or '').strip()
            grading = (p.get('grading') or '').strip()
            if (not exp or not grading) and p.get('ref_qid'):
                try:
                    row = conn.execute("SELECT explanation FROM questions WHERE id=?", (p['ref_qid'],)).fetchone()
                    if row and not exp:
                        exp = row['explanation'] or ''
                except Exception:
                    pass
            conn.execute("""INSERT INTO paper_problems
                (paper_id,ref_qid,qtype,title,content,option_a,option_b,option_c,option_d,
                 answer,score,order_index,alt_answers,image,judge_mode,rubric,explanation,grading,src_team_id,parts)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                         (pid, p.get('ref_qid'), p.get('qtype'), p.get('title'), p.get('content'),
                          p.get('option_a', ''), p.get('option_b', ''), p.get('option_c', ''), p.get('option_d', ''),
                          p.get('answer', ''), _score2(p.get('score', 10)), i,
                          p.get('alt_answers', ''), img, int(p.get('judge_mode', 1) or 1), p.get('rubric', ''),
                          exp, grading, p.get('src_team_id'), (p.get('parts') or None)))
        conn.commit(); conn.close()
        flash('试卷已创建：%s（共 %d 题，满分 %d）' % (title, len(problems), total))
        return redirect(url_for('paper_detail', pid=pid))
    _my_teams = my_teams_of(conn, current_user.id)
    conn.close()
    return render_template('paper_new.html', bank=bank, qtypes=QTYPE,
                           ai_prompt=CONTEST_AI_PROMPT, latex_guide=LATEX_GUIDE,
                           my_teams=_my_teams)


# ---------- 试卷配图（建卷后逐题上传） ----------
@app.route('/paper/<int:pid>/images', methods=['GET', 'POST'])
@login_required
def paper_images(pid):
    conn = get_db()
    p = conn.execute("SELECT * FROM papers WHERE id=?", (pid,)).fetchone()
    if not p:
        conn.close(); flash('试卷不存在'); return redirect(url_for('papers'))
    if not (p['owner_id'] == current_user.id or current_user.is_admin):
        conn.close(); flash('只有发布者或管理员可配图'); return redirect(url_for('paper_detail', pid=pid))
    if request.method == 'POST':
        saved = 0
        for key in request.files:
            if not key.startswith('img_'):
                continue
            prid = key[4:]
            f = request.files[key]
            if f and f.filename:
                name = save_question_image(f)
                if name:
                    conn.execute("UPDATE paper_problems SET image=?, images=? WHERE id=? AND paper_id=?",
                                 (name, json.dumps([name], ensure_ascii=False), prid, pid))
                    saved += 1
        # 移除
        for k in request.form:
            if k.startswith('del_'):
                prid = k[4:]
                conn.execute("UPDATE paper_problems SET image=NULL, images='[]' WHERE id=? AND paper_id=?", (prid, pid))
        conn.commit(); conn.close()
        flash('已为 %d 道题配置图片' % saved)
        return redirect(url_for('paper_detail', pid=pid))
    problems = conn.execute("SELECT * FROM paper_problems WHERE paper_id=? ORDER BY order_index", (pid,)).fetchall()
    conn.close()
    return render_template('paper_images.html', p=p, problems=problems, qtypes=QTYPE)


# ---------- 试卷补充说明（发布后可随时补充，逐题可写） ----------
@app.route('/paper/<int:pid>/notes', methods=['GET', 'POST'])
@login_required
def paper_notes(pid):
    conn = get_db()
    p = conn.execute("SELECT * FROM papers WHERE id=?", (pid,)).fetchone()
    if not p:
        conn.close(); flash('试卷不存在'); return redirect(url_for('papers'))
    if not (p['owner_id'] == current_user.id or current_user.is_admin):
        conn.close(); flash('只有发布者或管理员可写补充说明'); return redirect(url_for('paper_detail', pid=pid))
    problems = conn.execute("SELECT * FROM paper_problems WHERE paper_id=? ORDER BY order_index", (pid,)).fetchall()
    if request.method == 'POST':
        # 卷级说明
        conn.execute("UPDATE papers SET note=? WHERE id=?",
                     ((request.form.get('paper_note') or '').strip(), pid))
        n = 0
        for pr in problems:
            key = 'note_%d' % pr['id']
            val = (request.form.get(key) or '').strip()
            conn.execute("UPDATE paper_problems SET note=? WHERE id=? AND paper_id=?", (val, pr['id'], pid))
            if val:
                n += 1
        conn.commit(); conn.close()
        flash('补充说明已保存（共 %d 道题有说明），学生刷新答题页即可看到' % n)
        return redirect(url_for('paper_detail', pid=pid))
    conn.close()
    return render_template('paper_notes.html', p=p, problems=problems, qtypes=QTYPE)


# ---------- 试卷详情 ----------
@app.route('/paper/<int:pid>', methods=['GET', 'POST'])
@login_required
def paper_detail(pid):
    conn = get_db()
    p = conn.execute("SELECT * FROM papers WHERE id=?", (pid,)).fetchone()
    if not p:
        conn.close(); flash('试卷不存在'); return redirect(url_for('papers'))
    # 团队内部测试：仅成员 / 主管理员可见
    if p['team_id'] if 'team_id' in p.keys() else None:
        if not can_see_team(conn, p['team_id'], current_user.id, current_user.is_admin):
            conn.close(); flash('该测试属于团队内部，你没有权限查看')
            return redirect(url_for('papers'))
    # 公共卷里混入了团队内部题（多为改归属造成）：内容已快照进卷，必须拦住
    if has_forbidden_snapshot(conn, 'paper_problems', 'paper_id', pid,
                              current_user.id, current_user.is_admin):
        conn.close(); flash('该试卷包含你无权查看的团队内部题目，请联系创建者调整')
        return redirect(url_for('papers'))
    sess = conn.execute("""SELECT * FROM paper_sessions WHERE paper_id=? AND user_id=?
        ORDER BY id DESC LIMIT 1""", (pid, current_user.id)).fetchone()
    if request.method == 'POST':
        act = request.form.get('action', '')
        if act == 'start':
            if sess and sess['submitted_at']:
                pass
            elif not sess:
                conn.execute("INSERT INTO paper_sessions (paper_id,user_id,started_at) VALUES (?,?,?)",
                             (pid, current_user.id, now_str_sec()))
                conn.commit()
            elif p['password']:
                pw = (request.form.get('password') or '').strip()
                if pw != (p['password'] or ''):
                    conn.close(); flash('密码不正确'); return redirect(url_for('paper_detail', pid=pid))
        elif act == 'check_pw':
            pw = (request.form.get('password') or '').strip()
            if pw != (p['password'] or ''):
                conn.close(); flash('密码不正确'); return redirect(url_for('paper_detail', pid=pid))
            if not sess:
                conn.execute("INSERT INTO paper_sessions (paper_id,user_id,started_at) VALUES (?,?,?)",
                             (pid, current_user.id, now_str_sec()))
                conn.commit()
    problems = conn.execute("SELECT * FROM paper_problems WHERE paper_id=? ORDER BY order_index", (pid,)).fetchall()
    sess = conn.execute("""SELECT * FROM paper_sessions WHERE paper_id=? AND user_id=?
        ORDER BY id DESC LIMIT 1""", (pid, current_user.id)).fetchone()
    owner = conn.execute("SELECT * FROM users WHERE id=?", (p['owner_id'],)).fetchone()
    done = conn.execute(
        "SELECT attempt, total_score, full_score, correct_count, submitted_at "
        "FROM paper_sessions WHERE paper_id=? AND user_id=? AND submitted_at IS NOT NULL "
        "ORDER BY attempt DESC", (pid, current_user.id)).fetchall()
    conn.close()
    need_pw = bool(p['password']) and not sess
    left_sec = None
    if sess and not sess['submitted_at']:
        left_sec = paper_left_sec(p, sess)
    cur_attempt = 1
    if sess:
        try:
            cur_attempt = int(sess['attempt'] or 1)
        except Exception:
            cur_attempt = 1
    _pc = get_db()
    _pbooks = _wb_list(_pc, current_user.id)
    _pc.close()
    return render_template('paper_detail.html', p=p, problems=problems, sess=sess,
                           books=_pbooks, uas={},
                           owner=owner, need_pw=need_pw, left_sec=left_sec,
                           is_owner=(p['owner_id'] == current_user.id) or current_user.is_admin,
                           qtypes=QTYPE, done=done, cur_attempt=cur_attempt)


# ---------- 答题 ----------
@app.route('/paper/<int:pid>/take', methods=['GET', 'POST'])
@login_required
def paper_take(pid):
    conn = get_db()
    p = conn.execute("SELECT * FROM papers WHERE id=?", (pid,)).fetchone()
    if not p:
        conn.close(); flash('试卷不存在'); return redirect(url_for('papers'))
    sess = conn.execute("""SELECT * FROM paper_sessions WHERE paper_id=? AND user_id=?
        ORDER BY id DESC LIMIT 1""", (pid, current_user.id)).fetchone()
    if not sess:
        conn.close(); flash('请先从试卷页开始作答'); return redirect(url_for('paper_detail', pid=pid))
    if has_forbidden_snapshot(conn, 'paper_problems', 'paper_id', pid,
                              current_user.id, current_user.is_admin):
        conn.close(); flash('该试卷包含你无权查看的团队内部题目，请联系创建者调整')
        return redirect(url_for('papers'))
    if sess['submitted_at']:
        conn.close(); flash('本试卷已提交，可查看报告'); return redirect(url_for('paper_report', pid=pid))
    problems = conn.execute("SELECT * FROM paper_problems WHERE paper_id=? ORDER BY order_index", (pid,)).fetchall()

    # 限时：到点未交卷 -> 按草稿自动交卷
    if paper_overtime(p, sess):
        conn.execute("UPDATE paper_sessions SET left_sec=0, timing_started_at=NULL WHERE id=?", (sess['id'],))
        conn.commit()
        got, cnt = grade_paper(conn, p, sess, problems, draft_getter(conn, pid, current_user.id))
        conn.close()
        flash('时间已到，系统已自动交卷，得分 %.1f / %d' % (got, p['total_score'] or 0))
        return redirect(url_for('paper_report', pid=pid))

    # 进入即开始计时：结算上次剩余（扣除未正常暂停流逝的时间）并记下本次起点
    left_sec = paper_left_sec(p, sess)
    if left_sec is not None:
        conn.execute("UPDATE paper_sessions SET left_sec=?, timing_started_at=? WHERE id=?",
                     (left_sec, now_str_sec(), sess['id']))
        conn.commit()

    # 已保存的草稿（刷新不丢作答）
    saved = {}
    for d in conn.execute("SELECT * FROM paper_drafts WHERE paper_id=? AND user_id=?", (pid, current_user.id)).fetchall():
        saved[d['problem_id']] = d
    deadline = paper_deadline(p, sess) if left_sec is not None else None
    try:
        cur_attempt = int(sess['attempt'] or 1)
    except Exception:
        cur_attempt = 1
    _edit_notices = _pb_notices_take(conn, 'paper', pid, current_user.id)
    conn.close()
    return render_template('paper_take.html', p=p, problems=problems, saved=saved,
                           deadline=deadline, left_sec=left_sec, qtypes=QTYPE,
                           cur_attempt=cur_attempt, edit_notices=_edit_notices)


# ---------- 限时工具 ----------
def _parse_dt(v):
    """兼容 'YYYY-MM-DD HH:MM' 与 'YYYY-MM-DD HH:MM:SS'（now_str 无秒）"""
    if not v:
        return None
    v = str(v).strip().replace('T', ' ')
    for f in ('%Y-%m-%d %H:%M:%S', '%Y-%m-%d %H:%M'):
        try:
            return datetime.strptime(v, f)
        except Exception:
            continue
    return None


def paper_total_sec(p):
    """限时总秒数；不限时返回 None"""
    if not (p['duration'] and int(p['duration'] or 0) > 0):
        return None
    return int(p['duration']) * 60


def paper_left_sec(p, sess):
    """当前剩余秒数。
    - 不限时 -> None
    - 结算规则：以持久化的 left_sec 为准，若上次「开始计时」后没有正常暂停
      （直接关页面/断网），则扣掉从那一刻到现在流逝的时间，防止白赚时间。
    """
    total = paper_total_sec(p)
    if total is None:
        return None
    try:
        raw = sess['left_sec'] if (sess is not None and 'left_sec' in sess.keys()) else None
    except Exception:
        raw = None
    if raw is None:
        raw = total
    try:
        ts = sess['timing_started_at'] if (sess is not None and 'timing_started_at' in sess.keys()) else None
    except Exception:
        ts = None
    if ts:
        t0 = _parse_dt(ts)
        if t0:
            raw = int(raw) - int((datetime.now() - t0).total_seconds())
    return max(0, int(raw))


def paper_deadline(p, sess):
    """按「剩余时间」推算本次进入的截止时间；不限时返回 None"""
    left = paper_left_sec(p, sess)
    if left is None:
        return None
    return (datetime.now() + timedelta(seconds=int(left))).strftime('%Y-%m-%d %H:%M:%S')


def paper_overtime(p, sess):
    left = paper_left_sec(p, sess)
    return bool(left is not None and left <= 0)


def grade_paper(conn, p, sess, problems, getter):
    """统一判卷。getter(pr) -> (answer, self_score, self_reason)
    返回 (实得总分, 答对题数)"""
    pid = p['id']
    total_got = 0.0
    correct_cnt = 0
    # 轮次：同一份试卷可反复作答，每轮答案独立保存，历史成绩可回看
    try:
        attempt = int(sess['attempt'] or 1) if ('attempt' in sess.keys() and sess['attempt']) else 1
    except Exception:
        attempt = 1
    # 本轮若已有作答（重复提交/超时自动交卷后再交），先清掉再写，避免叠加
    conn.execute("DELETE FROM paper_answers WHERE paper_id=? AND user_id=? AND attempt=?",
                 (pid, sess['user_id'], attempt))
    for pr in problems:
        ua, self_score, self_reason = getter(pr)
        ua = (ua or '').strip()
        score = float(pr['score'] or 10)
        q = {'id': pr['ref_qid'], 'qtype': pr['qtype'], 'title': pr['title'], 'question': pr['content'],
             'option_a': pr['option_a'], 'option_b': pr['option_b'], 'option_c': pr['option_c'],
             'option_d': pr['option_d'], 'answer': pr['answer'], 'alt_answers': pr['alt_answers'] or '',
             'judge_mode': pr['judge_mode'] if 'judge_mode' in pr.keys() else 1,
             'rubric': pr['rubric'] if 'rubric' in pr.keys() else '',
              'parts': pr['parts'] if 'parts' in pr.keys() else ''}
        if pr['qtype'] == 'subjective':
            # SELF_JUDGE_V1：作答阶段不计分，提交后看解析自判
            conn.execute("""INSERT INTO paper_answers
                (paper_id,problem_id,user_id,answer,auto_score,judge_score,self_score,self_reason,correct,submitted_at,attempt)
                VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                         (pid, pr['id'], sess['user_id'], ua, 0, None, None, None, 0, now_str(), attempt))
            # SELFJUDGE_SHOW_FIX_V1：同样把题干/标题写进独立列，供自判页渲染
            conn.execute("""INSERT INTO self_judges
                (kind,parent_id,user_id,problem_id,attempt,answer,explanation,grading,full_score,created_at,title,content)
                VALUES ('paper',?,?,?,?,?,?,?,?,?,?,?)""",
                         (pid, sess['user_id'], pr['id'], attempt, ua,
                          pr['explanation'] if 'explanation' in pr.keys() else '',
                          pr['grading'] if 'grading' in pr.keys() else '', score, now_str(),
                          pr['title'] if 'title' in pr.keys() else '',
                          pr['content'] if 'content' in pr.keys() else ''))
            continue
        else:
            full = 1.0
            if pr['qtype'] == 'special':
                mode = pr['judge_mode'] if 'judge_mode' in pr.keys() else 1
                if int(mode or 1) == 2:
                    full = rubric_total(pr['rubric'] if 'rubric' in pr.keys() else '') or 1.0
            got, correct, ua2 = judge_scored(q, ua, full)
            ratio = (got / full) if full else 0
            final = round(ratio * score, 1)
            conn.execute("""INSERT INTO paper_answers
                (paper_id,problem_id,user_id,answer,auto_score,judge_score,self_score,self_reason,correct,submitted_at,attempt)
                VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                         (pid, pr['id'], sess['user_id'], ua2, got, None, None, None, correct, now_str(), attempt))
            if pr['ref_qid']:
                conn.execute("""INSERT INTO records (user_id,question_id,user_answer,correct,time,score,full_score)
                    VALUES (?,?,?,?,?,?,?)""", (sess['user_id'], pr['ref_qid'], ua2, correct, now_str(), got, full))
            total_got += final
            if correct:
                correct_cnt += 1
            else:
                # SELECT_V1：多小问只把做错的那几问收进错题本
                add_wrong(conn, sess['user_id'], q, ua2, 'paper', ref_qid=pr['id'],
                          only=_wrong_part_indices(q, ua2))
    conn.execute("""UPDATE paper_sessions SET submitted_at=?, total_score=?, full_score=?, correct_count=?
        WHERE id=?""", (now_str(), round(total_got, 1), p['total_score'] or 0, correct_cnt, sess['id']))
    conn.commit()
    return round(total_got, 1), correct_cnt


def draft_getter(conn, pid, uid):
    """构造从草稿读取答案的 getter"""
    drafts = {}
    for d in conn.execute("SELECT * FROM paper_drafts WHERE paper_id=? AND user_id=?", (pid, uid)).fetchall():
        drafts[d['problem_id']] = d
    def _g(pr):
        d = drafts.get(pr['id'])
        if not d:
            return '', 0, ''
        return d['answer'] or '', d['self_score'] or 0, d['self_reason'] or ''
    return _g


# ---------- 保存草稿 ----------
@app.route('/paper/<int:pid>/draft', methods=['POST'])
@login_required
def paper_draft(pid):
    conn = get_db()
    p = conn.execute("SELECT * FROM papers WHERE id=?", (pid,)).fetchone()
    if not p:
        conn.close(); return jsonify({'ok': False, 'msg': 'no paper'})
    sess = conn.execute("""SELECT * FROM paper_sessions WHERE paper_id=? AND user_id=?
        ORDER BY id DESC LIMIT 1""", (pid, current_user.id)).fetchone()
    if not sess or sess['submitted_at']:
        conn.close(); return jsonify({'ok': False, 'msg': 'closed'})
    if paper_overtime(p, sess):
        conn.close(); return jsonify({'ok': False, 'msg': 'overtime'})
    try:
        data = request.get_json(force=True) or {}
    except Exception:
        data = request.form.to_dict()
    # 客户端带 __ts（编辑时刻，毫秒）。乱序到达的旧请求不得覆盖较新的作答。
    try:
        _cts = float(data.get('__ts') or 0)
    except Exception:
        _cts = 0
    if _cts > 0:
        try:
            _stamp = datetime.fromtimestamp(_cts / 1000.0).strftime('%Y-%m-%d %H:%M:%S.%f')
        except Exception:
            _stamp = now_str()
    else:
        _stamp = now_str()
    n = 0
    for pr in conn.execute("SELECT * FROM paper_problems WHERE paper_id=?", (pid,)).fetchall():
        key = str(pr['id'])
        if key not in data and ('q_%s' % key) not in data:
            continue
        val = data.get(key, data.get('q_%s' % key, ''))
        ssc = data.get('self_%s' % key, 0)
        try:
            ssc = float(ssc or 0)
        except Exception:
            ssc = 0.0
        rsn = data.get('reason_%s' % key, '') or ''
        conn.execute("""INSERT INTO paper_drafts (paper_id,user_id,problem_id,answer,self_score,self_reason,updated_at)
            VALUES (?,?,?,?,?,?,?)
            ON CONFLICT(paper_id,user_id,problem_id) DO UPDATE SET
              answer=excluded.answer, self_score=excluded.self_score,
              self_reason=excluded.self_reason, updated_at=excluded.updated_at
            WHERE excluded.updated_at >= IFNULL(paper_drafts.updated_at,'')""",
                     (pid, current_user.id, pr['id'], (val or '')[:8000], ssc, rsn[:2000], _stamp))
        n += 1
    conn.commit(); conn.close()
    return jsonify({'ok': True, 'saved': n})


# ---------- 暂停计时（退出答题页时保存剩余时间） ----------
@app.route('/paper/<int:pid>/pause', methods=['POST'])
@login_required
def paper_pause(pid):
    """前端离开答题页时调用：保存剩余秒数并停止计时。
    这样退出后不再流逝，下次进入按剩余时间继续。
    支持 navigator.sendBeacon（表单编码）与普通 JSON 两种提交方式。"""
    conn = get_db()
    p = conn.execute("SELECT * FROM papers WHERE id=?", (pid,)).fetchone()
    if not p:
        conn.close(); return jsonify({'ok': False, 'msg': 'no paper'})
    sess = conn.execute("""SELECT * FROM paper_sessions WHERE paper_id=? AND user_id=?
        ORDER BY id DESC LIMIT 1""", (pid, current_user.id)).fetchone()
    if not sess or sess['submitted_at']:
        conn.close(); return jsonify({'ok': False, 'msg': 'closed'})

    total = paper_total_sec(p)
    if total is None:
        conn.close(); return jsonify({'ok': True, 'unlimited': True})

    # 剩余秒数：优先用前端上报值；没有就用服务端结算值
    raw = None
    try:
        if request.is_json:
            raw = (request.get_json(force=True) or {}).get('left')
        else:
            raw = request.form.get('left')
    except Exception:
        raw = None
    try:
        left = int(float(raw))
    except Exception:
        left = paper_left_sec(p, sess)
    # 安全夹紧：不超过总时长，不低于 0
    left = max(0, min(total, int(left)))

    # resume=1 -> 用户仍在答题（心跳同步），保存剩余后继续计时；
    # 否则 -> 真正离开，停止计时（timing_started_at=NULL）
    try:
        if request.is_json:
            resume = str((request.get_json(force=True) or {}).get('resume', '0'))
        else:
            resume = str(request.form.get('resume', '0'))
    except Exception:
        resume = '0'
    if resume == '1':
        conn.execute("UPDATE paper_sessions SET left_sec=?, timing_started_at=? WHERE id=?",
                     (left, now_str_sec(), sess['id']))
    else:
        conn.execute("UPDATE paper_sessions SET left_sec=?, timing_started_at=NULL WHERE id=?", (left, sess['id']))
    conn.commit(); conn.close()
    return jsonify({'ok': True, 'left': left, 'resume': resume == '1'})


# ---------- 提交试卷 ----------
@app.route('/paper/<int:pid>/submit', methods=['POST'])
@login_required
def paper_submit(pid):
    conn = get_db()
    p = conn.execute("SELECT * FROM papers WHERE id=?", (pid,)).fetchone()
    if not p:
        conn.close(); flash('试卷不存在'); return redirect(url_for('papers'))
    sess = conn.execute("""SELECT * FROM paper_sessions WHERE paper_id=? AND user_id=?
        ORDER BY id DESC LIMIT 1""", (pid, current_user.id)).fetchone()
    if not sess:
        conn.close(); flash('请先开始作答'); return redirect(url_for('paper_detail', pid=pid))
    if has_forbidden_snapshot(conn, 'paper_problems', 'paper_id', pid,
                              current_user.id, current_user.is_admin):
        conn.close(); flash('该试卷包含你无权查看的团队内部题目，请联系创建者调整')
        return redirect(url_for('papers'))
    if sess['submitted_at']:
        conn.close(); flash('已提交过'); return redirect(url_for('paper_report', pid=pid))
    problems = conn.execute("SELECT * FROM paper_problems WHERE paper_id=? ORDER BY order_index", (pid,)).fetchall()

    # 限时：超时则忽略本次提交，直接按已保存草稿自动交卷
    if paper_overtime(p, sess):
        got, cnt = grade_paper(conn, p, sess, problems, draft_getter(conn, pid, current_user.id))
        conn.close()
        _award_paper_coins(pid, got, p['total_score'] or 0, sess)
        flash('时间已到，系统已按你保存的作答自动交卷，得分 %.1f / %d' % (got, p['total_score'] or 0))
        return redirect(url_for('paper_report', pid=pid))

    def _g(pr):
        return (_form_subq_answer(pr['id']),
                request.form.get('self_%d' % pr['id'], '0'),
                request.form.get('reason_%d' % pr['id'], ''))
    got, cnt = grade_paper(conn, p, sess, problems, _g)
    _sj_init_tables(conn)
    _att = int(sess['attempt'] or 1)
    _left = _sj_pending(conn, 'paper', pid, current_user.id, _att)
    conn.execute('UPDATE paper_sessions SET judge_done=? WHERE id=?',
                 (0 if _left else 1, sess['id']))
    conn.commit(); conn.close()
    if _left:
        flash('已提交，还有 %d 道主观题待「看解析自判」，判完才出总分' % _left)
        return redirect(url_for('paper_selfjudge', pid=pid))
    _award_paper_coins(pid, got, p['total_score'] or 0, sess)
    flash('已提交，得分 %.1f / %d' % (got, p['total_score'] or 0))
    return redirect(url_for('paper_report', pid=pid))


# ---------- 重开一轮 / 放弃草稿 ----------
@app.route('/paper/<int:pid>/selfjudge', methods=['GET', 'POST'])
@login_required
def paper_selfjudge(pid):
    """主观题：看解析 -> 自评打分 -> 全部判完才出总分。未判完可续判。"""
    conn = get_db()
    _sj_init_tables(conn)
    p = conn.execute('SELECT * FROM papers WHERE id=?', (pid,)).fetchone()
    if not p:
        conn.close(); flash('试卷不存在'); return redirect(url_for('papers'))
    sess = conn.execute("SELECT * FROM paper_sessions WHERE paper_id=? AND user_id=? "
                        "ORDER BY id DESC LIMIT 1", (pid, current_user.id)).fetchone()
    if not sess:
        conn.close(); flash('请先作答'); return redirect(url_for('paper_detail', pid=pid))
    att = int(sess['attempt'] or 1)
    if request.method == 'POST':
        rows = conn.execute("SELECT * FROM self_judges WHERE kind='paper' AND parent_id=? "
                            "AND user_id=? AND attempt=? AND self_score IS NULL",
                            (pid, current_user.id, att)).fetchall()
        for r in rows:
            raw = request.form.get('score_%d' % r['id'], '')
            if raw == '':
                continue
            try:
                v = float(raw)
            except Exception:
                continue
            v = max(0.0, min(v, float(r['full_score'] or 0)))
            conn.execute('UPDATE self_judges SET self_score=?, self_reason=?, judged_at=? WHERE id=?',
                         (v, request.form.get('reason_%d' % r['id'], '')[:2000], now_str(), r['id']))
        left = _sj_pending(conn, 'paper', pid, current_user.id, att)
        if not left:
            total = _sj_finalize_paper(conn, pid, current_user.id, att, sess, p)
            conn.close(); flash('自判完成，最终得分 %.1f / %d' % (total, p['total_score'] or 0))
            return redirect(url_for('paper_report', pid=pid))
        conn.commit(); conn.close()
        flash('已保存 %d 题，还有 %d 题待判' % (len(rows) - left, left))
        return redirect(url_for('paper_selfjudge', pid=pid))
    rows = conn.execute("SELECT * FROM self_judges WHERE kind='paper' AND parent_id=? "
                        "AND user_id=? AND attempt=? AND self_score IS NULL ORDER BY id",
                        (pid, current_user.id, att)).fetchall()
    # SELFJUDGE_SHOW_FIX_V1：老记录题干列可能为空，按试卷题目快照回填
    out = []
    for r in rows:
        d = dict(r)
        _pp = conn.execute("SELECT title,content,explanation,grading,explanation_images FROM paper_problems WHERE id=?",
                           (r['problem_id'],)).fetchone()
        if _pp:
            d['title'] = d.get('title') or _pp['title'] or '主观题'
            d['content'] = d.get('content') or _pp['content'] or ''
            d['explanation'] = _pp['explanation'] or d.get('explanation') or ''
            d['grading'] = d.get('grading') or _pp['grading'] or ''
            d['explanation_images'] = _pp['explanation_images'] or ''
        if not (d.get('answer') or '').strip():
            _pa = conn.execute("SELECT answer FROM paper_answers WHERE paper_id=? AND problem_id=? "
                               "AND user_id=? AND attempt=?",
                               (pid, r['problem_id'], current_user.id, att)).fetchone()
            if _pa:
                d['answer'] = _pa['answer'] or ''
        out.append(d)
    conn.close()
    return render_template('selfjudge.html', p=p, rows=out, kind='paper',
                           final_score=sess['total_score'], full_score=p['total_score'] or 0,
                           back_url=url_for('paper_report', pid=pid))


@app.route('/paper/<int:pid>/restart', methods=['POST'])
@login_required
def paper_restart(pid):
    """放弃当前草稿，重开一轮作答。

    mode=discard  只清空本轮草稿并重置计时，仍算同一轮（attempt 不变）
    mode=retake   结束上一轮，新开一轮（attempt +1），历史成绩保留可回看
    """
    conn = get_db()
    p = conn.execute("SELECT * FROM papers WHERE id=?", (pid,)).fetchone()
    if not p:
        conn.close(); flash('试卷不存在'); return redirect(url_for('papers'))
    mode = (request.form.get('mode') or 'discard').strip()
    sess = conn.execute("""SELECT * FROM paper_sessions WHERE paper_id=? AND user_id=?
        ORDER BY id DESC LIMIT 1""", (pid, current_user.id)).fetchone()

    if mode == 'retake':
        try:
            allow = int(p['allow_retake'] if 'allow_retake' in p.keys() else 1)
        except Exception:
            allow = 1
        if not allow:
            conn.close(); flash('本试卷不允许多次作答'); return redirect(url_for('paper_detail', pid=pid))
        # 上一轮必须已提交才能开新一轮（未提交就用 discard）
        if sess and not sess['submitted_at']:
            conn.close(); flash('请先提交或放弃当前作答'); return redirect(url_for('paper_take', pid=pid))
        last = int(sess['attempt'] or 1) if sess else 0
        attempt = last + 1
        total = paper_total_sec(p)
        conn.execute("""INSERT INTO paper_sessions
            (paper_id,user_id,started_at,total_score,full_score,correct_count,attempt,left_sec,timing_started_at)
            VALUES (?,?,?,0,?,0,?,?,NULL)""",
            (pid, current_user.id, now_str_sec(), p['total_score'] or 0, attempt,
             total if total is not None else None))
    else:
        # 放弃草稿：仍在同一轮，清空作答与计时
        if not sess or sess['submitted_at']:
            conn.close(); flash('当前没有进行中的作答'); return redirect(url_for('paper_detail', pid=pid))
        attempt = int(sess['attempt'] or 1)
        total = paper_total_sec(p)
        conn.execute("""UPDATE paper_sessions SET started_at=?, left_sec=?, timing_started_at=NULL
            WHERE id=?""", (now_str_sec(), total if total is not None else None, sess['id']))

    # 清空草稿
    conn.execute("DELETE FROM paper_drafts WHERE paper_id=? AND user_id=?", (pid, current_user.id))
    conn.commit(); conn.close()
    flash('已重开第 %d 轮作答，计时重置' % attempt if mode == 'retake' else '已放弃草稿，重新开始本轮作答')
    return redirect(url_for('paper_take', pid=pid))


# ---------- 试卷报告 ----------
@app.route('/paper/<int:pid>/report')
@login_required
def paper_report(pid):
    conn = get_db()
    p = conn.execute("SELECT * FROM papers WHERE id=?", (pid,)).fetchone()
    if not p:
        conn.close(); flash('试卷不存在'); return redirect(url_for('papers'))
    # 轮次：默认看最新一轮，?attempt=N 看指定轮次
    sess = conn.execute("""SELECT * FROM paper_sessions WHERE paper_id=? AND user_id=?
        ORDER BY id DESC LIMIT 1""", (pid, current_user.id)).fetchone()
    if not sess:
        conn.close(); flash('尚未开始作答'); return redirect(url_for('paper_detail', pid=pid))
    if has_forbidden_snapshot(conn, 'paper_problems', 'paper_id', pid,
                              current_user.id, current_user.is_admin):
        conn.close(); flash('该试卷包含你无权查看的团队内部题目，请联系创建者调整')
        return redirect(url_for('papers'))
    # 未提交也能查看：读取草稿作为作答内容，页面顶部会提示「未提交」
    not_submitted = not sess['submitted_at']
    # 历史轮次列表
    history = conn.execute("""SELECT attempt, submitted_at, total_score, full_score, correct_count
        FROM paper_sessions WHERE paper_id=? AND user_id=? AND submitted_at IS NOT NULL
        ORDER BY attempt DESC""", (pid, current_user.id)).fetchall()
    try:
        want = int(request.args.get('attempt') or 0)
    except Exception:
        want = 0
    cur_attempt = int(sess['attempt'] or 1)
    if want and want != cur_attempt:
        s2 = conn.execute("""SELECT * FROM paper_sessions WHERE paper_id=? AND user_id=? AND attempt=?
            ORDER BY id DESC LIMIT 1""", (pid, current_user.id, want)).fetchone()
        if s2:
            sess = s2; cur_attempt = want
    problems = conn.execute("SELECT * FROM paper_problems WHERE paper_id=? ORDER BY order_index", (pid,)).fetchall()
    ans = {}
    for a in conn.execute("SELECT * FROM paper_answers WHERE paper_id=? AND user_id=? AND attempt=?",
                          (pid, current_user.id, cur_attempt)).fetchall():
        ans[a['problem_id']] = a
    # 未提交时，用草稿内容填充，让作答者能回看自己写了什么
    if not_submitted:
        import sqlite3 as _sq
        for d in conn.execute("SELECT * FROM paper_drafts WHERE paper_id=? AND user_id=?",
                              (pid, current_user.id)).fetchall():
            if d['problem_id'] in ans:
                continue
            if not (d['answer'] or '').strip() and not (d['self_reason'] or '').strip():
                continue
            ans[d['problem_id']] = {'answer': d['answer'] or '',
                                    'self_score': d['self_score'] or 0,
                                    'self_reason': d['self_reason'] or '',
                                    'correct': 0, 'auto_score': 0}
    conn.close()
    items = []
    for pr in problems:
        a = ans.get(pr['id'])
        got = 0.0
        if a:
            if pr['qtype'] == 'subjective':
                got = a['self_score'] or 0
            else:
                full = 1.0
                if pr['qtype'] == 'special' and int(pr['judge_mode'] or 1) == 2:
                    full = rubric_total(pr['rubric'] or '') or 1.0
                got = round(((a['auto_score'] or 0) / full) * float(pr['score'] or 10), 1) if full else 0
        items.append({'pr': pr, 'ans': a, 'got': got,
                      'full': float(pr['score'] or 10),
                      'correct': (a['correct'] if a else 0)})
    wrong_items = [x for x in items if not x['correct']]
    try:
        show_exp = int(p['show_explanation'] or 0)
    except Exception:
        show_exp = 0
    try:
        allow_retake = int(p['allow_retake'] if 'allow_retake' in p.keys() else 1)
    except Exception:
        allow_retake = 1
    return render_template('paper_report.html', p=p, sess=sess, items=items,
                           wrong_items=wrong_items, qtypes=QTYPE,
                           show_exp=show_exp, history=history,
                           cur_attempt=cur_attempt, allow_retake=allow_retake)


# ---------- 删除试卷 ----------
@app.route('/paper/<int:pid>/delete', methods=['POST'])
@login_required
def paper_delete(pid):
    conn = get_db()
    p = conn.execute("SELECT * FROM papers WHERE id=?", (pid,)).fetchone()
    if not p:
        conn.close(); flash('试卷不存在'); return redirect(url_for('papers'))
    if not (p['owner_id'] == current_user.id or current_user.is_admin):
        conn.close(); flash('只有发布者或管理员可删除'); return redirect(url_for('papers'))
    conn.execute("DELETE FROM paper_answers WHERE paper_id=?", (pid,))
    conn.execute("DELETE FROM paper_problems WHERE paper_id=?", (pid,))
    conn.execute("DELETE FROM paper_sessions WHERE paper_id=?", (pid,))
    conn.execute("DELETE FROM papers WHERE id=?", (pid,))
    conn.commit(); conn.close()
    flash('试卷已删除')
    return redirect(url_for('papers'))


# ==========================================================
#  电子错题本
# ==========================================================
@app.route('/wrong_book')
@login_required
def wrong_book():
    """纸质错题本：一次摊开两页，一题一页，字段可自动保存"""
    conn = get_db(); uid = current_user.id
    bid, books = _wb_resolve(conn, uid, request.args.get('book'))
    # 老库里 book_id=0 的历史错题全部归入默认本
    conn.execute("UPDATE wrong_questions SET book_id=? WHERE user_id=? AND (book_id IS NULL OR book_id=0)",
                 (bid, uid))
    conn.commit()
    rows = _wb_sheets(conn, uid, bid)
    total_pages = len(rows)
    spreads = max(1, (total_pages + 1) // 2)
    try:
        page = int(request.args.get('page', 1) or 1)
    except Exception:
        page = 1
    page = max(1, min(page, spreads))
    pair = rows[(page - 1) * 2: (page - 1) * 2 + 2]
    for i, w in enumerate(pair):
        w['page_no'] = (page - 1) * 2 + i + 1
    book = next((b for b in books if b['id'] == bid), books[0])
    mastered_cnt = sum(1 for r in rows if r['is_mastered'])
    conn.close()
    return render_template('wrong_book.html', rows=rows, pair=pair, total=total_pages,
                           total_pages=total_pages,
                           wb_total=total_pages,
                           mastered_cnt=mastered_cnt,
                           spreads=spreads, page=page, book=book, books=books,
                           plans=WB_PLANS, reasons=WB_REASONS, qtypes=QTYPE,
                           ebb_total=EBB_GRADUATE_STAGE)


@app.route('/wrong/<int:wid>/master', methods=['POST'])
@login_required
def wrong_master(wid):
    """v118：标记已掌握只加标记，不删、不藏；星级与复习阶段同步。"""
    conn = get_db()
    conn.execute("""UPDATE wrong_questions SET mastered=1, stage=?,
        next_review=NULL, mastery=5 WHERE id=? AND user_id=?""",
                 (EBB_GRADUATE_STAGE, wid, current_user.id))
    conn.commit(); conn.close()
    flash('🎉 已标记为掌握，仍保留在纸质错题本和列表里')
    return redirect(request.referrer or url_for('wrong_book'))


@app.route('/wrong/<int:wid>/unmaster', methods=['POST'])
@login_required
def wrong_unmaster(wid):
    """把已掌握的题目放回复习计划"""
    conn = get_db()
    conn.execute("""UPDATE wrong_questions SET mastered=0, stage=0,
        next_review=?, mastery=0 WHERE id=? AND user_id=?""",
                 (ebb_next_date(0), wid, current_user.id))
    conn.commit(); conn.close()
    flash('已放回复习计划，明天重新复习')
    return redirect(request.referrer or url_for('wrong_book'))


@app.route('/wrong/<int:wid>/redo', methods=['GET', 'POST'])
@login_required
def wrong_redo(wid):
    """重做一道错题（艾宾浩斯：答对进阶段，答错回零）
    支持 ?from=review，复习模式下答完自动跳下一题"""
    back = request.args.get('from', '')
    conn = get_db()
    w = conn.execute("SELECT * FROM wrong_questions WHERE id=? AND user_id=?", (wid, current_user.id)).fetchone()
    if not w:
        conn.close(); flash('错题不存在'); return redirect(url_for('wrong_book'))
    q = wrong_to_question(w)
    result = None
    if request.method == 'POST':
        ua = wrong_answer_from_form(w)
        # WRONG_SUBJ_SELFJUDGE_V1：主观错题不机器硬判，转自判页看解析自己打分
        if (w['qtype'] or '') == 'subjective':
            _sj_init_tables(conn)
            # 回查原题库拿解析/评分标准（wrong_questions 本身无这些列）
            _exp = _grading = _eimgs = ''
            _src = None
            _wqid0 = (w['question_id'] or (w['ref_qid'] if 'ref_qid' in w.keys() else None))
            for _tbl in ('questions', 'paper_problems', 'contest_problems', 'res_questions'):
                _qid = _wqid0
                if not _qid:
                    break
                try:
                    _src = conn.execute("SELECT * FROM %s WHERE id=?" % _tbl, (_qid,)).fetchone()
                except Exception:
                    _src = None
                if _src:
                    break
            if _src:
                _keys = _src.keys()
                _exp = (_src['explanation'] if 'explanation' in _keys else '') or ''
                _grading = (_src['rubric'] if 'rubric' in _keys else '') or (_src['grading'] if 'grading' in _keys else '') or ''
                _eimgs = (_src['explanation_images'] if 'explanation_images' in _keys else '') or ''
            _wqid = (w['question_id'] or (w['ref_qid'] if 'ref_qid' in w.keys() else None))
            conn.execute("""INSERT INTO self_judges
                (kind,parent_id,user_id,problem_id,attempt,answer,explanation,grading,
                 full_score,self_score,title,content,created_at)
                VALUES ('wrong',?,?,?,?,?,?,?,?,NULL,?,?,?)""",
                (wid, current_user.id, _wqid, 1, ua, _exp, _grading, 1.0,
                 w['title'] or '主观错题', w['content'] or '', now_str()))
            # explanation_images 不在新表列里则忽略（模板用 exp_img_urls 传空即可）
            conn.execute("UPDATE wrong_questions SET redo_times=COALESCE(redo_times,0)+1 WHERE id=?", (wid,))
            conn.commit(); conn.close()
            flash('请对照解析给自己打分，判完才更新复习进度')
            return redirect(url_for('wrong_selfjudge', wid=wid, **({'from': 'review'} if back == 'review' else {})))
        got, correct, ua = judge_scored(q, ua, 1.0)
        conn.execute("UPDATE wrong_questions SET redo_times=COALESCE(redo_times,0)+1 WHERE id=?", (wid,))
        info = ebb_apply_result(conn, wid, correct)
        # FIX: PARTS_SPLIT_V1 拆分题的 question_id=None，原 `if correct and q['id']` 恒假，
        # 导致这类错题重做答对永不写 records（学习统计丢失）。改用母题 ref_qid 兜底记一笔作答历史。
        _rid = q['id'] or (w['ref_qid'] if 'ref_qid' in w.keys() else None)
        if correct and _rid:
            conn.execute("""INSERT INTO records (user_id,question_id,user_answer,correct,time,score,full_score)
                VALUES (?,?,?,?,?,?,?)""", (current_user.id, _rid, ua, 1, now_str(), 1.0, 1.0))
        # PARTS_SPLIT_V1：默认不覆盖用户手写的错答；只有勾了「带入上次错答」才记录本次作答
        if not correct and request.form.get('prefill_ua'):
            conn.execute("UPDATE wrong_questions SET user_answer=?, added_at=? WHERE id=?",
                         (ua, now_str(), wid))
        conn.commit()
        # 复习模式：找下一道【优先级最高】的到期题
        nxt_id = None
        if back == 'review':
            rest = ebb_due_sorted(conn, current_user.id, 200)
            for r in rest:
                if r['id'] != wid:
                    nxt_id = r['id']; break
            conn.close()
            if info and info['mastered']:
                flash('🎉 答对！这道题已完成全部复习阶段，标记「已掌握」（记录保留）')
            elif correct:
                flash('✅ 答对！进入第 %d 阶段，下次复习：%s' % (info['stage'], info['next_review']))
            else:
                flash('❌ 答错，复习阶段归零，明天重新复习')
            if nxt_id:
                return redirect(url_for('wrong_redo', wid=nxt_id, **{'from': 'review'}))
            flash('今日到期题目已全部复习完 👏')
            return redirect(url_for('wrong_review'))
        if info and info['mastered']:
            conn.close()
            flash('🎉 答对！已完成全部复习阶段，标记「已掌握」（记录保留）')
            return redirect(url_for('wrong_book'))
        conn.close()
        flash('✅ 答对！进入第 %d 阶段，下次复习：%s' % (info['stage'], info['next_review'])
              if correct else '❌ 答错，复习阶段归零，明天重新复习')
        return redirect(url_for('wrong_book'))
    conn.close()
    return render_template('wrong_redo.html', w=w, result=result, qtypes=QTYPE,
                           back=back, ebb_total=EBB_GRADUATE_STAGE,
                           ebb_intervals=EBB_INTERVALS)


@app.route('/wrong/<int:wid>/selfjudge', methods=['GET', 'POST'])
@login_required
def wrong_selfjudge(wid):
    """WRONG_SUBJ_SELFJUDGE_V1：主观错题重做后看解析自评打分，判完更新艾宾浩斯进度。"""
    back = request.args.get('from', '')
    conn = get_db()
    _sj_init_tables(conn)
    w = conn.execute("SELECT * FROM wrong_questions WHERE id=? AND user_id=?", (wid, current_user.id)).fetchone()
    if not w:
        conn.close(); flash('错题不存在'); return redirect(url_for('wrong_book'))
    if request.method == 'POST':
        rows = conn.execute("SELECT * FROM self_judges WHERE kind='wrong' AND parent_id=? "
                            "AND user_id=? AND self_score IS NULL",
                            (wid, current_user.id)).fetchall()
        for r in rows:
            raw = request.form.get('score_%d' % r['id'], '')
            if raw == '':
                continue
            try:
                v = float(raw)
            except Exception:
                continue
            v = max(0.0, min(v, float(r['full_score'] or 1)))
            conn.execute('UPDATE self_judges SET self_score=?, self_reason=?, judged_at=? WHERE id=?',
                         (v, request.form.get('reason_%d' % r['id'], '')[:2000], now_str(), r['id']))
        left = _sj_pending(conn, 'wrong', wid, current_user.id)
        if not left:
            # 全部判完：按自判总分决定对错（≥50% 视为答对，进阶）
            _sc = conn.execute("SELECT coalesce(sum(self_score),0) FROM self_judges "
                               "WHERE kind='wrong' AND parent_id=? AND user_id=? AND self_score IS NOT NULL",
                               (wid, current_user.id)).fetchone()[0] or 0
            _full = conn.execute("SELECT coalesce(sum(full_score),0) FROM self_judges "
                                 "WHERE kind='wrong' AND parent_id=? AND user_id=? AND self_score IS NOT NULL",
                                 (wid, current_user.id)).fetchone()[0] or 1
            _correct = 1 if float(_sc) >= float(_full) * 0.5 - 1e-6 else 0
            info = ebb_apply_result(conn, wid, _correct)
            # 自判视为已作答一次；清掉本条待判记录，避免重复计分
            conn.execute("DELETE FROM self_judges WHERE kind='wrong' AND parent_id=? AND user_id=?",
                         (wid, current_user.id))
            conn.commit(); conn.close()
            if _correct and info and info.get('mastered'):
                flash('🎉 自判通过！已完成全部复习阶段，标记「已掌握」')
            elif _correct:
                flash('✅ 自判通过！进入第 %d 阶段，下次复习：%s' % (info['stage'], info['next_review']))
            else:
                flash('❌ 自判未通过，复习阶段归零，明天重新复习')
            if back == 'review':
                return redirect(url_for('wrong_review'))
            return redirect(url_for('wrong_book'))
        conn.commit(); conn.close()
        flash('已保存，还有 %d 题待自判' % left)
        return redirect(url_for('wrong_selfjudge', wid=wid, **({'from': 'review'} if back == 'review' else {})))
    rows = conn.execute("SELECT * FROM self_judges WHERE kind='wrong' AND parent_id=? "
                        "AND user_id=? AND self_score IS NULL ORDER BY id",
                        (wid, current_user.id)).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        if not (d.get('content') or '').strip():
            d['content'] = w['content'] or ''
        if not (d.get('title') or '').strip():
            d['title'] = w['title'] or '主观错题'
        out.append(d)
    conn.close()
    return render_template('selfjudge.html', p={'title': '主观错题重练'}, rows=out, kind='wrong',
                           final_score=0, full_score=sum(float(r['full_score'] or 0) for r in out),
                           back_url=url_for('wrong_book'))


@app.route('/wrong/review')
@login_required
def wrong_review():
    """今日复习清单（艾宾浩斯到期题，按优先级从高到低）"""
    conn = get_db()
    uid = current_user.id
    rows = ebb_due_sorted(conn, uid, 200)
    # 附带优先级得分，页面显示「优先度」
    today = today_str()
    scored = [{'row': r, 'pri': ebb_priority(r, today)} for r in rows]
    # 未来 7 天复习计划
    plan = []
    for i in range(1, 8):
        d = (datetime.now().date() + timedelta(days=i)).strftime('%Y-%m-%d')
        c = conn.execute("""SELECT COUNT(*) c FROM wrong_questions
            WHERE user_id=? AND mastered=0 AND next_review=?""",
                         (uid, d)).fetchone()['c'] or 0
        plan.append({'date': d, 'count': c})
    total = conn.execute("SELECT COUNT(*) c FROM wrong_questions WHERE user_id=? AND mastered=0",
                         (uid,)).fetchone()['c'] or 0
    mastered_cnt = conn.execute("SELECT COUNT(*) c FROM wrong_questions WHERE user_id=? AND mastered=1",
                                (uid,)).fetchone()['c'] or 0
    conn.close()
    return render_template('wrong_review.html', rows=rows, scored=scored, plan=plan,
                           total=total, mastered_cnt=mastered_cnt,
                           qtypes=QTYPE, ebb_intervals=EBB_INTERVALS,
                           ebb_total=EBB_GRADUATE_STAGE, today=today)


@app.route('/wrong/exam', methods=['GET', 'POST'])
@login_required
def wrong_exam():
    """考前复习：按错误次数加权随机抽题（不重复）
    可选题数、是否纳入「已掌握」的题、考试/练习模式"""
    conn = get_db()
    uid = current_user.id
    total = conn.execute("SELECT COUNT(*) c FROM wrong_questions WHERE user_id=? AND mastered=0",
                         (uid,)).fetchone()['c'] or 0
    mastered_cnt = conn.execute("SELECT COUNT(*) c FROM wrong_questions WHERE user_id=? AND mastered=1",
                                (uid,)).fetchone()['c'] or 0
    # 错误次数分布（用于展示权重）
    dist = conn.execute("""SELECT COALESCE(wrong_count,1) wc, COUNT(*) c
        FROM wrong_questions WHERE user_id=? AND mastered=0
        GROUP BY wc ORDER BY wc DESC LIMIT 8""", (uid,)).fetchall()
    subjects = [r['subject'] for r in conn.execute(
        """SELECT DISTINCT q.subject s FROM wrong_questions w
           JOIN questions q ON q.id=w.question_id
           WHERE w.user_id=? AND w.mastered=0 AND q.subject IS NOT NULL""", (uid,)) if r['s']]
    conn.close()

    if request.method == 'POST':
        try:
            cnt = int(request.form.get('count', '10') or 10)
        except Exception:
            cnt = 10
        if cnt == -1:
            cnt = 9999
        inc_mastered = 1 if request.form.get('include_mastered') else 0
        mode = 'exam' if request.form.get('mode', 'exam') == 'exam' else 'practice'
        subject = request.form.get('subject', '') or ''
        qtype = request.form.get('qtype', '') or ''
        conn = get_db()
        picked = exam_draw(conn, uid, cnt, include_mastered=bool(inc_mastered),
                           subject=subject, qtype=qtype)
        conn.close()
        if not picked:
            flash('没有可抽的错题')
            return redirect(url_for('wrong_exam'))
        session['exam_ids'] = [p['id'] for p in picked]
        session['exam_mode'] = mode
        session['exam_idx'] = 0
        session['exam_ans'] = {}
        session['exam_inc'] = inc_mastered
        if len(picked) < cnt and cnt != 9999:
            flash('可抽题目不足，已抽取全部 %d 道' % len(picked))
        return redirect(url_for('wrong_exam_q', idx=0))
    return render_template('wrong_exam.html', total=total, mastered_cnt=mastered_cnt,
                           dist=dist, subjects=subjects, qtypes=QTYPE)


@app.route('/wrong/exam/q/<int:idx>', methods=['GET', 'POST'])
@login_required
def wrong_exam_q(idx):
    ids = session.get('exam_ids') or []
    if not ids or idx < 0 or idx >= len(ids):
        return redirect(url_for('wrong_exam_done'))
    mode = session.get('exam_mode', 'exam')
    conn = get_db()
    w = conn.execute("SELECT * FROM wrong_questions WHERE id=? AND user_id=?",
                     (ids[idx], current_user.id)).fetchone()
    if not w:
        conn.close()
        return redirect(url_for('wrong_exam_done'))
    q = wrong_to_question(w)
    if request.method == 'POST':
        ua = wrong_answer_from_form(w)
        got, correct, ua = judge_scored(q, ua, 1.0)
        ans = dict(session.get('exam_ans') or {})
        ans[str(ids[idx])] = {'ua': ua, 'ok': 1 if correct else 0}
        session['exam_ans'] = ans
        # 答错累加错误次数（下一轮抽中概率自动升高）
        if not correct:
            conn.execute("""UPDATE wrong_questions
                SET wrong_count=COALESCE(wrong_count,1)+1 WHERE id=?""", (ids[idx],))
            conn.commit()
        conn.close()
        if idx + 1 >= len(ids):
            return redirect(url_for('wrong_exam_done'))
        return redirect(url_for('wrong_exam_q', idx=idx + 1))
    conn.close()
    saved = (session.get('exam_ans') or {}).get(str(ids[idx]))
    return render_template('wrong_exam_q.html', w=w, qtypes=QTYPE, idx=idx,
                           total=len(ids), mode=mode, saved=saved)


@app.route('/wrong/exam/done')
@login_required
def wrong_exam_done():
    ids = session.get('exam_ids') or []
    ans = session.get('exam_ans') or {}
    conn = get_db()
    items = []
    ok_cnt = 0
    for wid in ids:
        w = conn.execute("SELECT * FROM wrong_questions WHERE id=? AND user_id=?",
                         (wid, current_user.id)).fetchone()
        if not w:
            continue
        a = ans.get(str(wid)) or {}
        ok = int(a.get('ok', 0))
        ok_cnt += ok
        items.append({'w': w, 'ua': a.get('ua', ''), 'ok': ok})
    conn.close()
    total = len(items)
    rate = round(ok_cnt / total * 100, 1) if total else 0.0
    weak = [i for i in items if not i['ok']]
    session.pop('exam_ids', None)
    session.pop('exam_ans', None)
    session.pop('exam_idx', None)
    session.pop('exam_inc', None)
    return render_template('wrong_exam_done.html', items=items, total=total,
                           ok_cnt=ok_cnt, rate=rate, weak=weak, qtypes=QTYPE,
                           mode=session.get('exam_mode', 'exam'))


@app.route('/wrong/clear_mastered', methods=['POST'])
@login_required
def wrong_clear():
    conn = get_db()
    conn.execute("DELETE FROM wrong_questions WHERE user_id=? AND mastered=1", (current_user.id,))
    conn.commit(); conn.close()
    flash('已清空已掌握的错题')
    return redirect(url_for('wrong_book'))


# ==================== v117 纸质错题本 / 多本 / 询问式入本 / 导出 ====================

@app.route('/wrong/list')
@login_required
def wrong_list():
    """原列表视图：筛选、复习排期、掌握、重做都保留"""
    conn = get_db(); uid = current_user.id
    bid, books = _wb_resolve(conn, uid, request.args.get('book'))
    subject = request.args.get('subject', '')
    qtype = request.args.get('qtype', '')
    order = request.args.get('order', 'new')
    status = request.args.get('status', 'all')
    sql = """SELECT w.*, q.difficulty,
        COALESCE(NULLIF(q.subject,''), w.subject) AS res_subject,
        COALESCE(NULLIF(q.explanation,''), w.explanation) AS res_explanation
        FROM wrong_questions w LEFT JOIN questions q ON q.id=w.question_id
        WHERE w.user_id=? AND w.book_id=?"""
    params = [uid, bid]
    if status == 'active':
        sql += " AND w.mastered=0"
    elif status == 'mastered':
        sql += " AND w.mastered=1"
    if subject:
        sql += " AND COALESCE(NULLIF(q.subject,''), w.subject)=?"; params.append(subject)
    if qtype:
        sql += " AND w.qtype=?"; params.append(qtype)
    sql += " ORDER BY w.id DESC" if order == 'new' else " ORDER BY w.id ASC"
    rows = conn.execute(sql, params).fetchall()
    total = conn.execute("SELECT COUNT(*) c FROM wrong_questions WHERE user_id=? AND mastered=0 AND book_id=?",
                         (uid, bid)).fetchone()['c']
    mastered = conn.execute("SELECT COUNT(*) c FROM wrong_questions WHERE user_id=? AND mastered=1 AND book_id=?",
                            (uid, bid)).fetchone()['c']
    by_subject = conn.execute("""SELECT COALESCE(NULLIF(q.subject,''), w.subject) subj, COUNT(*) c
        FROM wrong_questions w LEFT JOIN questions q ON q.id=w.question_id
        WHERE w.user_id=? AND w.mastered=0 AND w.book_id=?
        GROUP BY subj HAVING subj IS NOT NULL AND subj<>'' ORDER BY c DESC""",
        (uid, bid)).fetchall()
    subjects = [r['subj'] for r in by_subject if r['subj']]
    due = ebb_due_count(conn, uid)
    upcoming = conn.execute("""SELECT COUNT(*) c FROM wrong_questions
        WHERE user_id=? AND mastered=0 AND book_id=? AND next_review > ?""",
                            (uid, bid, today_str())).fetchone()['c'] or 0
    conn.close()
    return render_template('wrong_list.html', rows=rows, total=total, mastered=mastered,
                           due=due, upcoming=upcoming, book_id=bid, status=status,
                           ebb_intervals=EBB_INTERVALS, ebb_total=EBB_GRADUATE_STAGE,
                           today=today_str(), by_subject=by_subject, subjects=subjects,
                           qtypes=QTYPE, subject=subject, qtype=qtype, order=order)


@app.route('/wrong/book/new', methods=['POST'])
@login_required
def wb_book_new():
    name = (request.form.get('name') or '').strip()[:24] or '新错题本'
    conn = get_db()
    conn.execute("INSERT INTO wrong_books (user_id,name,is_default,created_at) VALUES (?,?,0,?)",
                 (current_user.id, name, now_str()))
    bid = conn.execute("SELECT last_insert_rowid() id").fetchone()['id']
    conn.commit(); conn.close()
    flash('已新建错题本「%s」' % name)
    return redirect(url_for('wrong_book', book=bid))


@app.route('/wrong/book/<int:bid>/rename', methods=['POST'])
@login_required
def wb_book_rename(bid):
    conn = get_db()
    r = conn.execute("SELECT id FROM wrong_books WHERE id=? AND user_id=?",
                     (bid, current_user.id)).fetchone()
    if not r:
        conn.close(); flash('本子不存在'); return redirect(url_for('wrong_book'))
    name = (request.form.get('name') or '').strip()[:24] or '未命名'
    conn.execute("UPDATE wrong_books SET name=? WHERE id=?", (name, bid))
    conn.commit(); conn.close(); flash('已重命名')
    return redirect(url_for('wrong_book', book=bid))


@app.route('/wrong/book/<int:bid>/delete', methods=['POST'])
@login_required
def wb_book_delete(bid):
    conn = get_db(); d = _wb_default(conn, current_user.id)
    b = conn.execute("SELECT * FROM wrong_books WHERE id=? AND user_id=?",
                     (bid, current_user.id)).fetchone()
    if not b or b['is_default'] or bid == d:
        conn.close(); flash('默认本不能删除'); return redirect(url_for('wrong_book'))
    conn.execute("UPDATE wrong_questions SET book_id=? WHERE user_id=? AND book_id=?",
                 (d, current_user.id, bid))
    conn.execute("DELETE FROM wrong_books WHERE id=? AND user_id=?", (bid, current_user.id))
    conn.commit(); conn.close(); flash('本子已删除，题目移回默认本')
    return redirect(url_for('wrong_book'))


@app.route('/wrong/<int:wid>/note', methods=['POST'])
@login_required
def wb_note(wid):
    """纸质页字段：失焦即存（白名单防注入）"""
    f = request.form.get('field', ''); v = request.form.get('value', '')
    if f not in WB_NOTE_FIELDS:
        return jsonify(ok=False, msg='bad field')
    conn = get_db()
    r = conn.execute("SELECT id FROM wrong_questions WHERE id=? AND user_id=?",
                     (wid, current_user.id)).fetchone()
    if not r:
        conn.close(); return jsonify(ok=False, msg='not found')
    conn.execute("UPDATE wrong_questions SET %s=? WHERE id=?" % f, (str(v)[:4000], wid))
    conn.commit(); conn.close()
    return jsonify(ok=True)


@app.route('/wrong/<int:wid>/answer')
@login_required
def wb_answer(wid):
    """v118：参考答案按需查看，纸质页 HTML 默认完全不带答案，不自动填正解。"""
    conn = get_db()
    r = conn.execute("SELECT answer, explanation FROM wrong_questions WHERE id=? AND user_id=?",
                     (wid, current_user.id)).fetchone()
    conn.close()
    if not r:
        return jsonify(ok=False, msg='not found')
    return jsonify(ok=True, answer=r['answer'] or '', explanation=r['explanation'] or '')


def _wb_manual_row(conn, wid):
    return conn.execute("""SELECT * FROM wrong_questions
        WHERE id=? AND user_id=? AND source LIKE ?""",
        (wid, current_user.id, WB_MANUAL_TAG + '%')).fetchone()


@app.route('/wrong/<int:wid>/stem', methods=['POST'])
@login_required
def wb_stem(wid):
    """未收录错题：改题目 / 我的错答 / 参考答案（正解区仍不自动填）"""
    conn = get_db()
    if not _wb_manual_row(conn, wid):
        conn.close(); flash('只能修改新建的未收录错题'); return redirect(url_for('wrong_new'))
    for f in WB_STEM_FIELDS:
        if f in request.form:
            conn.execute("UPDATE wrong_questions SET %s=? WHERE id=?" % f,
                         ((request.form.get(f) or '')[:8000], wid))
    conn.commit(); conn.close()
    flash('题目已更新')
    return redirect(request.referrer or url_for('wrong_new'))


@app.route('/wrong/<int:wid>/image', methods=['POST'])
@login_required
def wb_image(wid):
    """未收录错题：导入文本后再逐题配图（走 /uploads/）"""
    ajax = request.args.get('ajax') == '1'
    conn = get_db()
    if not _wb_manual_row(conn, wid):
        conn.close()
        if ajax: return jsonify(ok=False, msg='只能给未收录错题配图')
        flash('只能给新建的未收录错题配图'); return redirect(url_for('wrong_new'))
    f = request.files.get('image')
    if not f or not f.filename:
        conn.close()
        if ajax: return jsonify(ok=False, msg='未选择文件')
        flash('未选择文件'); return redirect(request.referrer or url_for('wrong_new'))
    nm = _res_save_image(f)
    if not nm:
        conn.close()
        if ajax: return jsonify(ok=False, msg='仅支持 jpg/png/gif/webp/bmp')
        flash('配图格式不支持'); return redirect(request.referrer or url_for('wrong_new'))
    conn.execute("UPDATE wrong_questions SET image=? WHERE id=?", (nm, wid))
    conn.commit(); conn.close()
    if ajax: return jsonify(ok=True, name=nm, url='/uploads/' + nm)
    flash('配图已保存')
    return redirect(request.referrer or url_for('wrong_new'))


@app.route('/wrong/<int:wid>/image/remove', methods=['POST'])
@login_required
def wb_image_remove(wid):
    conn = get_db()
    conn.execute("""UPDATE wrong_questions SET image='' WHERE id=? AND user_id=?
        AND source LIKE ?""", (wid, current_user.id, WB_MANUAL_TAG + '%'))
    conn.commit(); conn.close()
    if request.args.get('ajax') == '1':
        return jsonify(ok=True)
    flash('配图已移除')
    return redirect(request.referrer or url_for('wrong_new'))


@app.route('/wrong/<int:wid>/delete', methods=['POST'])
@login_required
def wb_delete(wid):
    """v119：删除单道错题（不要的、误导入的、已掌握的都能删），只删自己的"""
    conn = get_db()
    n = conn.execute("DELETE FROM wrong_questions WHERE id=? AND user_id=?",
                     (wid, current_user.id)).rowcount
    conn.commit(); conn.close()
    flash('已删除这道错题（不可恢复）' if n else '这道错题不存在或不是你的，未删除')
    return redirect(request.referrer or url_for('wrong_book'))


@app.route('/wrong/delete_batch', methods=['POST'])
@login_required
def wb_delete_batch():
    """v119：批量删除勾选的错题，误导入一批时一次清掉；只删自己的"""
    conn = get_db(); uid = current_user.id
    wids = []
    for x in request.form.getlist('wids'):
        v = int(x) if str(x).isdigit() else None
        if v is not None and v not in wids:
            wids.append(v)
        if len(wids) >= 500:
            break
    n = 0
    for wid in wids:
        n += conn.execute("DELETE FROM wrong_questions WHERE id=? AND user_id=?",
                          (wid, uid)).rowcount
    conn.commit(); conn.close()
    flash(('已删除 %d 道错题（不可恢复）' % n) if n else '没有勾选要删除的错题')
    return redirect(request.referrer or url_for('wrong_book'))


@app.route('/wrong/<int:wid>/move', methods=['POST'])
@login_required
def wb_move(wid):
    conn = get_db()
    bid, _ = _wb_resolve(conn, current_user.id, request.form.get('to_book'))
    conn.execute("UPDATE wrong_questions SET book_id=? WHERE id=? AND user_id=?",
                 (bid, wid, current_user.id))
    conn.commit(); conn.close(); flash('已移动')
    return redirect(request.referrer or url_for('wrong_book'))


@app.route('/wrong/move_batch', methods=['POST'])
@login_required
def wb_move_batch():
    conn = get_db(); uid = current_user.id
    bid, _ = _wb_resolve(conn, uid, request.form.get('to_book'))
    wids = [int(x) for x in request.form.getlist('wids') if str(x).isdigit()]
    for wid in wids:
        conn.execute("UPDATE wrong_questions SET book_id=? WHERE id=? AND user_id=?", (bid, wid, uid))
    conn.commit(); conn.close(); flash('已移动 %d 道题' % len(wids))
    return redirect(url_for('wrong_book', book=bid))


@app.route('/wrong/<int:wid>/remove', methods=['POST'])
@login_required
def wb_remove(wid):
    conn = get_db()
    conn.execute("DELETE FROM wrong_questions WHERE id=? AND user_id=?", (wid, current_user.id))
    conn.commit(); conn.close()
    return jsonify(ok=True)


@app.route('/wrong/pending', methods=['POST'])
@login_required
def wb_pending():
    """自动入口的错题：用户决定加入哪个本，或不加入"""
    uid = current_user.id
    try:
        pset = set(int(x) for x in (session.get('wb_pending') or []))
    except Exception:
        pset = set()
    wids = [int(x) for x in request.form.getlist('wids')
            if str(x).isdigit() and int(x) in pset]
    act = request.form.get('action', 'add')
    conn = get_db()
    if act == 'drop':
        for wid in wids:
            conn.execute("DELETE FROM wrong_questions WHERE id=? AND user_id=? AND mastered=0",
                         (wid, uid))
        conn.commit()
    else:
        bid, _ = _wb_resolve(conn, uid, request.form.get('book_id'))
        for wid in wids:
            conn.execute("UPDATE wrong_questions SET book_id=? WHERE id=? AND user_id=?",
                         (bid, wid, uid))
        conn.commit()
    conn.close()
    session.pop('wb_pending', None)
    flash('已加入所选错题本' if act != 'drop' else '这几道题没有加入错题本')
    return redirect(request.referrer or url_for('wrong_book'))


@app.route('/wrong/add_selected', methods=['POST'])
@login_required
def wb_add_selected():
    """从卷子（校本 / 平台试卷）里挑任意几道题，加入指定错题本"""
    uid = current_user.id
    kind = request.form.get('kind', 'res')
    pid = request.form.get('pid', '')
    # 同一个 qid 若同时出现「纯题号」和「题号:小问」两种形式（前端主框未正确禁用时），
    # 一律以带小问为准、跳过纯题号那次，避免 only=None 把整题所有小问都收进来。
    _raw_qids = [str(x) for x in request.form.getlist('qids')]
    part_pick_keys = set()
    for raw in _raw_qids:
        if ':' in str(raw):
            try:
                _q, _ps = str(raw).split(':', 1)
                _set = {int(x) for x in _ps.split(',') if x.strip().isdigit()}
                if _set:
                    part_pick_keys.add(int(_q))
            except Exception:
                pass
    qids = []
    for raw in _raw_qids:
        head = str(raw).split(':', 1)[0]
        if not head.isdigit():
            continue
        q = int(head)
        # 该 qid 已指定小问 → 跳过它的纯数字提交，只用带小问的那次
        if ':' not in str(raw) and q in part_pick_keys:
            continue
        if q not in qids:
            qids.append(q)
    # SELECT_V1：qids 支持 "题号:小问序号,小问序号"（小问从 0 计），只收选中的小问；
    # 纯数字仍表示整题（收全部小问，保持旧行为）。
    part_pick = {}
    for raw in request.form.getlist('qids'):
        if ':' not in str(raw):
            continue
        try:
            _q, _ps = str(raw).split(':', 1)
            _set = {int(x) for x in _ps.split(',') if x.strip().isdigit()}
            if _set:
                part_pick[int(_q)] = _set
        except Exception:
            pass
    try:
        uas = json.loads(request.form.get('uas') or '{}')
    except Exception:
        uas = {}
    conn = get_db(); bid, books = _wb_resolve(conn, uid, request.form.get('book_id'))
    n = 0
    def _ua(qid):
        return str(uas.get(str(qid)) or uas.get(qid) or '')
    if kind == 'res' and str(pid).isdigit():
        paper = conn.execute("SELECT * FROM res_papers WHERE id=?", (int(pid),)).fetchone()
        if paper:
            for qid in qids:
                qr = conn.execute("SELECT * FROM res_questions WHERE id=? AND paper_id=?",
                                  (qid, int(pid))).fetchone()
                if not qr:
                    continue
                _res_add_wrong(conn, uid, _res_qdict(qr), _ua(qid), paper,
                               book_id=bid, only=part_pick.get(qid))
                n += 1
    elif kind == 'paper' and str(pid).isdigit():
        paper = conn.execute("SELECT * FROM papers WHERE id=?", (int(pid),)).fetchone()
        if paper:
            for qid in qids:
                pr = conn.execute("SELECT * FROM paper_problems WHERE id=? AND paper_id=?",
                                  (qid, int(pid))).fetchone()
                if not pr:
                    continue
                qd = dict(pr); qd.pop('id', None); qd['question'] = pr['content']
                add_wrong(conn, uid, qd, _ua(qid), '试卷·%s' % (paper['title'] or ''),
                          ref_qid=pr['id'], book_id=bid, only=part_pick.get(qid))
                n += 1
    conn.commit(); conn.close()
    bname = next((b['name'] for b in books if b['id'] == bid), '错题本')
    flash('已把 %d 道题加入「%s」' % (n, bname))
    return redirect(request.form.get('back') or url_for('wrong_book', book=bid))


@app.route('/wrong/new', methods=['GET', 'POST'])
@login_required
def wrong_new():
    """v118：新建未收录错题 —— 批量文本导入题目，导入后逐题配图 / 改题。
    题目自动带入；右下「正解」永远留空，不自动填入参考答案。"""
    conn = get_db(); uid = current_user.id
    bid, books = _wb_resolve(conn, uid, request.form.get('book_id') or request.args.get('book'))
    book = next((b for b in books if b['id'] == bid), books[0])
    if request.method == 'POST':
        text = request.form.get('text') or ''
        subj = (request.form.get('subject') or '').strip()[:40]
        src = (request.form.get('source') or '').strip()[:120] or '手工录入'
        items, errs = _wb_parse_manual(text, subj, src)
        now = now_str()
        for d in items:
            conn.execute("""INSERT INTO wrong_questions
                (user_id,question_id,ref_qid,source,qtype,title,content,
                 option_a,option_b,option_c,option_d,answer,alt_answers,
                 user_answer,added_at,mastered,redo_times,
                 stage,next_review,review_count,wrong_count,
                 subject,explanation,image,judge_mode,book_id,
                 review_plan,mastery,reason_flags,reason_other,knowledge,correct_solution,parts)
                VALUES (:uid,NULL,NULL,:source,:qtype,:title,:content,
                 :option_a,:option_b,:option_c,:option_d,:answer,'',
                 :user_answer,:added_at,0,0,
                 0,:next_review,0,1,
                 :subject,:explanation,'',1,:bid,
                 '',0,'','','','',:parts)""",
                dict(uid=uid, source=d['source'], qtype=d['qtype'], title=d['title'],
                     content=d['content'], option_a=d['option_a'], option_b=d['option_b'],
                     option_c=d['option_c'], option_d=d['option_d'], answer=d['answer'],
                     user_answer=d['user_answer'], added_at=now,
                     next_review=ebb_init_new(), subject=d['subject'],
                     explanation=d['explanation'], bid=bid, parts=(d.get('parts') or None)))
        conn.commit()
        flash('已新建 %d 道未收录错题，题目已自动填入；正解留空，下面可逐题配图。%s'
              % (len(items), ('；'.join(errs) if not items else '')))
        conn.close()
        return redirect(url_for('wrong_new', book=bid))
    manual = [dict(r) for r in conn.execute("""SELECT * FROM wrong_questions
        WHERE user_id=? AND book_id=? AND source LIKE ?
        ORDER BY id DESC LIMIT 60""", (uid, bid, WB_MANUAL_TAG + '%')).fetchall()]
    conn.close()
    return render_template('wrong_new.html', book=book, books=books,
                           manual=manual, fmt=WB_MANUAL_TEMPLATE, qtypes=QTYPE)


@app.route('/wrong/print')
def wb_print():
    """打印 / 浏览器另存为 PDF：只输出指定页码，含配图。
    headless=1 + 有效令牌 = 服务端无头浏览器渲染，不弹打印对话框。"""
    _tok = request.args.get('token', '')
    _uid = _wb_export_consume(_tok) if (request.args.get('headless') == '1' and _tok) else None
    if _uid is not None:
        if request.remote_addr not in ('127.0.0.1', '::1'):
            return Response('Forbidden', 403)
        uid, headless = _uid, True
    else:
        if not current_user.is_authenticated:
            return redirect(url_for('login', next=request.full_path))
        uid, headless = current_user.id, False
    conn = get_db()
    bid, books = _wb_resolve(conn, uid, request.args.get('book'))
    sheets = _wb_sheets(conn, uid, bid)
    picks = _wb_parse_pages(request.args.get('pages', ''), len(sheets))
    sel = [{'no': i + 1, 'w': sheets[i]} for i in picks if i < len(sheets)]
    book = next((b for b in books if b['id'] == bid), books[0])
    conn.close()
    return render_template('wrong_print.html', sheets=sel, book=book,
                           plans=WB_PLANS, reasons=WB_REASONS, qtypes=QTYPE,
                           ebb_total=EBB_GRADUATE_STAGE, headless=headless)


@app.route('/wrong/export.pdf')
@login_required
def wb_export_pdf():
    """直接下载 .pdf（零第三方依赖，中文用 Adobe-GB1 标准 CJK 字体）"""
    conn = get_db(); uid = current_user.id
    bid, books = _wb_resolve(conn, uid, request.args.get('book'))
    sheets = _wb_sheets(conn, uid, bid)
    picks = _wb_parse_pages(request.args.get('pages', ''), len(sheets))
    sel = [{'no': i + 1, 'w': sheets[i]} for i in picks if i < len(sheets)]
    if not sel:
        sel = [{'no': 1, 'w': {'title': '暂无错题', 'content': '所选页码没有错题。'}}]
    book = next((b for b in books if b['id'] == bid), books[0])
    conn.close()
    # 优先用本机无头浏览器渲染打印页：版式 / MathJax 公式 / 配图与站内完全一致
    _hp = (request.host or '').rsplit(':', 1)
    _pfromhost = _hp[1] if len(_hp) == 2 and _hp[1].isdigit() else ''
    # 端口：显式配置 > Host 中的端口 > WSGI SERVER_PORT > 默认 5000
    _port = (os.environ.get('CLASS_WEB_INTERNAL_PORT') or _pfromhost
             or str(request.environ.get('SERVER_PORT') or '5000'))
    _tok = _wb_export_token(current_user.id)
    _url = ('http://127.0.0.1:%s/wrong/print?book=%s&pages=%s&token=%s&headless=1'
            % (_port, quote(str(bid)), quote(request.args.get('pages', '')), quote(_tok)))
    _pdf = _wb_render_pdf(_url)
    _engine = 'edge' if _pdf else 'text'
    data = _pdf or _wb_pdf_build(sel, book['name'])
    resp = make_response(data)
    resp.headers['X-WB-Export'] = _engine
    resp.headers['Content-Type'] = 'application/pdf'
    resp.headers['Content-Disposition'] = "attachment; filename*=UTF-8''%s" % quote(book['name'] + '.pdf')
    return resp



# ==================== 更多功能页（NAV_V2） ====================

@app.route('/more')
@login_required
def more_page():
    """更多功能：收拢主导航之外的入口，分普通功能与管理功能，按权限显示。"""
    return render_template('more.html', items=more_items_for(current_user),
                           groups=MORE_GROUPS)


# ==================== 活动页（EVENT_V1） ====================
# 页面结构与「HTML 作品」接近，但只有主管理员能上传，且 iframe 铺满导航栏以下整屏，
# 平台只在最上层叠一个寄语气泡/面板，不遮挡中间的圣诞树。
def _event_render(slug):
    if slug not in EVENT_SLUGS:
        abort(404)
    if not event_enabled(slug):
        flash('活动还没有开放')
        return redirect(url_for('index'))
    ev = event_get(slug)
    uid = current_user.id
    mine = event_my_message(slug, uid)
    _revealed = event_revealed(slug)
    revealed = _revealed or bool(current_user.is_admin)
    total = event_message_count(slug)
    if revealed:
        wall = event_wall(slug)
    elif mine:
        wall = [{'user_id': mine['user_id'], 'user_name': mine['user_name'],
                 'content': mine['content'], 'created_at': mine['created_at']}]
    else:
        wall = []
    return render_template('event.html', slug=slug,
                           title=(ev['title'] if ev and ev['title'] else EVENT_SLUGS[slug]),
                           has_html=bool(ev and (ev['content'] or '').strip()),
                           mine=mine, wall=wall, total=total, revealed=revealed,
                           admin_preview=bool(current_user.is_admin and not _revealed),
                           reveal_at=event_reveal_at(slug),
                           claimed=event_claimed(slug, uid),
                           reward_coins=EVENT_XMAS_REWARD_COINS,
                           coins=coins_of(uid),
                           has_theme=(EVENT_XMAS_REWARD_THEME in owned_themes(uid)),
                           msg_max=EVENT_MSG_MAXLEN)


@app.route('/xmas')
@login_required
def event_xmas():
    return _event_render('xmas')


@app.route('/event/<slug>')
@login_required
def event_page(slug):
    return _event_render(slug)


@app.route('/event/<slug>/raw')
@login_required
def event_raw(slug):
    """iframe 取用的活动页 HTML（沙盒隔离，与作品页同一套 CSP）"""
    if slug not in EVENT_SLUGS:
        abort(404)
    if not event_enabled(slug):
        return 'event closed', 404
    ev = event_get(slug)
    body = ((ev['content'] if ev else '') or '')
    r = make_response(body)
    r.headers['Content-Type'] = 'text/html; charset=utf-8'
    r.headers['X-Frame-Options'] = 'SAMEORIGIN'
    r.headers['Content-Security-Policy'] = HTML_SANDBOX_CSP
    r.headers['X-Content-Type-Options'] = 'nosniff'
    return r


@app.route('/api/event/<slug>/message', methods=['POST'])
@login_required
def event_post_message(slug):
    """写/改自己的寄语（每人 1 句）。首次写成功即发奖励。"""
    if slug not in EVENT_SLUGS:
        return jsonify(ok=False, msg='活动不存在')
    if not event_enabled(slug):
        return jsonify(ok=False, msg='活动还没有开放')
    raw = (request.form.get('content') or '')
    txt = ' '.join((raw or '').split())      # 压掉换行与连续空格，确保是「1 句」
    if not txt:
        return jsonify(ok=False, msg='写一句再提交吧')
    if len(txt) > EVENT_MSG_MAXLEN:
        return jsonify(ok=False, msg='最多 %d 个字' % EVENT_MSG_MAXLEN)
    uid = current_user.id
    name = current_user.name or current_user.student_id or ('同学%d' % uid)
    conn = get_db()
    existed = conn.execute("SELECT id FROM event_messages WHERE slug=? AND user_id=?",
                           (slug, uid)).fetchone()
    try:
        if existed:
            conn.execute("UPDATE event_messages SET content=?, created_at=? WHERE id=?",
                         (txt, now_str_sec(), existed['id']))
        else:
            conn.execute("INSERT INTO event_messages(slug,user_id,user_name,content,created_at) "
                         "VALUES (?,?,?,?,?)", (slug, uid, name, txt, now_str_sec()))
        conn.commit()
    except Exception:
        try:
            conn.rollback()
        except Exception:
            pass
        conn.close()
        return jsonify(ok=False, msg='保存失败，请稍后再试')
    conn.close()
    rw = event_claim_reward(slug, uid)
    return jsonify(ok=True, msg='寄语已挂上圣诞树', first=rw['first'],
                   theme_new=rw['theme_new'], coins=rw['coins'],
                   claimed=True, reveal_at=event_reveal_at(slug),
                   revealed=event_revealed(slug))


@app.route('/api/event/<slug>/wall')
@login_required
def event_wall_api(slug):
    """寄语墙数据（未到公开时间只返回自己的）"""
    if slug not in EVENT_SLUGS:
        return jsonify(ok=False, msg='活动不存在')
    uid = current_user.id
    revealed = event_revealed(slug) or bool(current_user.is_admin)
    mine = event_my_message(slug, uid)
    if revealed:
        msgs = event_wall(slug)
    elif mine:
        msgs = [{'user_name': mine['user_name'], 'content': mine['content'],
                 'created_at': mine['created_at'], 'user_id': mine['user_id']}]
    else:
        msgs = []
    return jsonify(ok=True, revealed=revealed, total=event_message_count(slug),
                   msgs=msgs, reveal_at=event_reveal_at(slug))


# ==================== 限定主题 / 装扮 ====================

@app.route('/theme')
@login_required
def theme_page():
    """装扮页：切换已获得的限定主题"""
    uid = current_user.id
    owned = owned_themes(uid)
    cur = active_theme_of(uid)
    cards = []
    for t in THEME_DEFS:
        got = (t['key'] in owned) or t.get('free')
        cards.append({
            'key': t['key'], 'name': t['name'], 'desc': t['desc'],
            'how': t['how'], 'got': got, 'active': (t['key'] == cur),
            'prev': t['key'], 'price': int(t.get('price') or 0),
            'fx': t.get('fx') or '',
            'buyable': (not got) and int(t.get('price') or 0) > 0,
            'afford': coins_of(uid) >= int(t.get('price') or 0),
        })
    # 学币流水（最近 30 条）
    logs = []
    try:
        conn = get_db()
        logs = [dict(r) for r in conn.execute(
            "SELECT amount,reason,created_at FROM coin_logs WHERE user_id=? "
            "ORDER BY id DESC LIMIT 30", (uid,)).fetchall()]
        conn.close()
    except Exception:
        logs = []
    return render_template('theme.html', cards=cards, cur=cur,
                           egg=theme_egg_active(),
                           egg_deadline=THEME_EGG_DEADLINE,
                           egg_got=('winter' in owned),
                           coins=coins_of(uid), motion=theme_motion_of(uid),
                           logs=logs, weather=weather_override_of(uid),
                           ctx_merge=ctx_merge_on(uid),
                           nav_layout=nav_layout_of(uid),
                           nav_items=NAV_ITEMS, nav_groups=NAV_GROUPS,
                           nav_hidden=nav_hidden_of(uid))


@app.route('/api/theme/select', methods=['POST'])
@login_required
def theme_select():
    """启用某个主题（必须已拥有）"""
    key = (request.values.get('key') or '').strip()
    uid = current_user.id
    if key not in THEME_KEYS:
        return jsonify(ok=False, msg='主题不存在')
    if key not in owned_themes(uid):
        return jsonify(ok=False, msg='你还没有获得这个主题')
    conn = get_db()
    conn.execute("UPDATE users SET theme=? WHERE id=?", (key, uid))
    conn.commit(); conn.close()
    return jsonify(ok=True, theme=key)


@app.route('/api/theme/buy', methods=['POST'])
@login_required
def theme_buy():
    """用学币购买主题"""
    key = (request.values.get('key') or '').strip()
    uid = current_user.id
    t = THEME_DEFS_BY_KEY.get(key)
    if not t:
        return jsonify(ok=False, msg='主题不存在')
    price = int(t.get('price') or 0)
    if price <= 0:
        return jsonify(ok=False, msg='该主题不能用学币购买')
    if key in owned_themes(uid):
        return jsonify(ok=False, msg='你已经拥有这个主题了')
    bal = coins_of(uid)
    if bal < price:
        return jsonify(ok=False, msg='学币不足，还差 %d 枚' % (price - bal))
    # 先扣币再发主题：扣成功但发失败要把币退回去，不能白扣
    spent = add_coins(uid, -price, '购买主题：%s' % t['name'], '')
    if spent is None:
        return jsonify(ok=False, msg='学币不足')
    if not grant_theme(uid, key):
        add_coins(uid, price, '购买失败退款：%s' % t['name'], '')
        return jsonify(ok=False, msg='发放失败，已退还学币')
    conn = get_db()
    conn.execute("UPDATE users SET theme=? WHERE id=?", (key, uid))
    conn.commit(); conn.close()
    return jsonify(ok=True, theme=key, coins=coins_of(uid), msg='购买成功，已启用')


@app.route('/api/theme/weather', methods=['POST'])
@login_required
def theme_weather_set():
    """手动天气覆盖：rain / snow / clear / 空=跟随实际天气（不依赖网络）"""
    v = (request.values.get('w') or '').strip().lower()
    if v not in ('', 'rain', 'snow', 'clear'):
        return jsonify(ok=False, msg='参数错误')
    conn = get_db()
    conn.execute("UPDATE users SET weather_override=? WHERE id=?", (v, current_user.id))
    conn.commit(); conn.close()
    return jsonify(ok=True, weather=v)


@app.route('/api/geo_weather')
@login_required
def api_geo_weather():
    """服务端兜底定位 + 天气：按访问 IP 定位城市，再取 Open-Meteo 实况。
    浏览器 geolocation 失败时用这个。取不到返回 ok=False，前端提示可手动设置。"""
    import urllib.request, json as _json
    lat = request.args.get('lat', type=float)
    lon = request.args.get('lon', type=float)
    city = ''
    src = 'coords'
    # 没给坐标就按公网 IP 定位（局域网 IP 定位不出来）
    if lat is None or lon is None:
        src = 'ip'
        try:
            ip = client_ip()
            if ip and not (ip.startswith('192.168.') or ip.startswith('10.')
                           or ip.startswith('127.') or ip.startswith('172.')
                           or ip.startswith('::')):
                req = urllib.request.Request(
                    'http://ip-api.com/json/%s?fields=status,city,lat,lon' % ip,
                    headers={'User-Agent': 'class-web/1.0'})
                with urllib.request.urlopen(req, timeout=4) as r:
                    j = _json.loads(r.read().decode('utf-8', 'ignore'))
                if j.get('status') == 'success':
                    lat = j.get('lat'); lon = j.get('lon'); city = j.get('city') or ''
        except Exception:
            pass
    if lat is None or lon is None:
        return jsonify(ok=False, msg='无法定位（局域网访问取不到公网位置）', src=src)
    try:
        url = ('https://api.open-meteo.com/v1/forecast?latitude=%.4f&longitude=%.4f'
               '&current=weather_code,temperature_2m' % (lat, lon))
        req = urllib.request.Request(url, headers={'User-Agent': 'class-web/1.0'})
        with urllib.request.urlopen(req, timeout=4) as r:
            j = _json.loads(r.read().decode('utf-8', 'ignore'))
        c = j.get('current') or {}
        code = c.get('weather_code'); temp = c.get('temperature_2m')
        if code is None:
            return jsonify(ok=False, msg='天气接口没返回数据', src=src)
        rainy = code in (51, 53, 55, 56, 57, 61, 63, 65, 66, 67, 80, 81, 82, 95, 96, 99)
        snowy = code in (71, 73, 75, 77, 85, 86) or (temp is not None and temp <= 0 and rainy)
        return jsonify(ok=True, rainy=bool(rainy), snow=bool(snowy),
                       temp=temp, code=code, city=city, src=src,
                       lat=round(lat, 3), lon=round(lon, 3))
    except Exception as e:
        return jsonify(ok=False, msg='天气获取失败：%s' % e, src=src)


@app.route('/api/theme/motion', methods=['POST'])
@login_required
def theme_motion():
    """动态特效总开关（对所有主题生效）"""
    try:
        on = int(request.values.get('on', '0'))
    except Exception:
        on = 0
    on = 1 if on else 0
    conn = get_db()
    conn.execute("UPDATE users SET theme_motion=? WHERE id=?", (on, current_user.id))
    conn.commit(); conn.close()
    return jsonify(ok=True, motion=bool(on))


@app.route('/api/theme/ctx_merge', methods=['POST'])
@login_required
def theme_ctx_merge():
    """CTX_MERGE_V1：归属混合模式总开关。
    开启后隐藏归属切换器，各页面混合显示本人加入的所有团队+公共区资源。"""
    if getattr(current_user, 'is_guest', False):
        return jsonify(ok=False, msg='无账号成员固定在所属团队，不能使用混合模式')
    try:
        on = int(request.values.get('on', '0'))
    except Exception:
        on = 0
    on = 1 if on else 0
    conn = get_db()
    conn.execute("UPDATE users SET ctx_merge=? WHERE id=?", (on, current_user.id))
    conn.commit(); conn.close()
    return jsonify(ok=True, ctx_merge=bool(on))


@app.route('/api/theme/nav_layout', methods=['POST'])
@login_required
def theme_nav_layout():
    """NAV_LAYOUT_V1：导航栏布局。layout=horizontal(顶部横栏)/vertical(左侧竖栏)。"""
    layout = (request.values.get('layout') or '').strip()
    if layout not in ('horizontal', 'vertical'):
        return jsonify(ok=False, msg='无效的布局选项')
    conn = get_db()
    conn.execute("UPDATE users SET nav_layout=? WHERE id=?", (layout, current_user.id))
    conn.commit(); conn.close()
    return jsonify(ok=True, nav_layout=layout)


@app.route('/api/theme/nav', methods=['POST'])
@login_required
def theme_nav_hidden():
    """保存自定义导航栏：hidden=要隐藏的 key 列表（JSON 或逗号分隔）。"""
    if (request.values.get('action') or '') == 'show_all':
        keys = []
    else:
        raw = (request.values.get('hidden') or '').strip()
        try:
            v = json.loads(raw) if raw.startswith('[') else [x.strip() for x in raw.split(',') if x.strip()]
        except Exception:
            return jsonify(ok=False, msg='格式错误')
        if not isinstance(v, list):
            return jsonify(ok=False, msg='格式错误')
        keys = [str(k) for k in v]
    out = set_nav_hidden(current_user.id, keys)
    return jsonify(ok=True, hidden=out)


@app.route('/api/theme/letter', methods=['POST'])
@login_required
def theme_letter():
    """冬日来信：点「收到了」后授予冬日主题（幂等）"""
    uid = current_user.id
    if not theme_egg_active():
        return jsonify(ok=False, msg='来信已经过期了')
    owned = owned_themes(uid)
    if 'winter' in owned:
        return jsonify(ok=True, theme='winter', already=True)
    if grant_theme(uid, 'winter'):
        # 首次获得就顺手启用，让用户立刻看到效果
        conn = get_db()
        conn.execute("UPDATE users SET theme='winter' WHERE id=?", (uid,))
        conn.commit(); conn.close()
        return jsonify(ok=True, theme='winter', already=False)
    return jsonify(ok=False, msg='领取失败，请稍后再试')


# ==========================================================
#                    团队专栏
# ==========================================================
# 规则：
#   - 专栏仅团队内部可见（跟随归属上下文，切到哪个团队看哪个团队的专栏）
#   - 只有团队创建者 / 团队管理员 / 主管理员能建专栏、删专栏、改写作权限
#   - 专栏内文章可配图；图片存在 uploads 下并登记，访问时校验团队归属
#   - 写作权限三档：仅管理员 / 全体成员 / 指定成员

COL_WRITE_MODES = [
    ('admin',    '仅创建者与团队管理员'),
    ('member',   '全体成员'),
    ('specific', '指定成员'),
]


def column_row(conn, cid):
    return conn.execute("SELECT * FROM team_columns WHERE id=?", (cid,)).fetchone()


def col_team_id(col):
    """专栏归属团队 id；0/NULL = 公共区专栏（所有人可见）"""
    try:
        return int(col['team_id'] or 0)
    except Exception:
        return 0


def is_public_col(col):
    return col_team_id(col) == 0


def can_see_column(conn, col, uid, is_admin=False):
    """专栏可见性：公共区专栏所有人可见；团队专栏仅成员可见"""
    if not col:
        return False
    if is_public_col(col):
        return True
    return can_see_team(conn, col['team_id'], uid, is_admin)


def can_manage_column(conn, col, uid, is_admin=False):
    """专栏管理权：改名、删专栏、改写作权限、删他人文章

    公共区专栏：只有主管理员能管理（学生一律不行）。"""
    if not col:
        return False
    if is_public_col(col):
        return bool(is_admin)
    return can_manage_team(conn, col['team_id'], uid, is_admin)


def can_write_column(conn, col, uid, is_admin=False):
    """能否在本专栏里新增文章

    公共区专栏：只有主管理员能发文（学生一律不行）。"""
    if not col:
        return False
    if is_public_col(col):
        return bool(is_admin)
    tid = col['team_id']
    if not can_see_team(conn, tid, uid, is_admin):
        return False
    if can_manage_team(conn, tid, uid, is_admin):
        return True
    mode = (col['write_mode'] or 'admin')
    if mode == 'member':
        return True      # 上面已确认是成员
    if mode == 'specific':
        r = conn.execute("SELECT id FROM column_writers WHERE column_id=? AND user_id=?",
                         (col['id'], uid)).fetchone()
        return r is not None
    return False


def can_edit_article(conn, art, uid, is_admin=False):
    """文章编辑/删除权：作者本人，或对该专栏有管理权的人"""
    if not art:
        return False
    if is_admin:
        return True
    if art['author_id'] == uid:
        return True
    col = column_row(conn, art['column_id'])
    return can_manage_column(conn, col, uid, is_admin)


_COL_IMG_RE = re.compile(r'!\[([^\]]*)\]\(([^)\s]+)\)')
# COL_WRAP_V2：不再在服务端篡改正文插入硬换行——那会把 "自动换的行" 写进显示内容，
# 用户无从编辑、观感突兀。改由源头限量 + 显示层 CSS 软折行防护。
# 正文/标题长度上限：新建与编辑均校验，超限拒绝保存，防止超长文本拖垮浏览器布局。
COL_CONTENT_MAX = 6000
COL_TITLE_MAX = 60


def _validate_article_input(title, content):
    """专栏文章新建/编辑的输入校验，返回错误提示串；None 表示通过。"""
    if not content:
        return '正文不能为空'
    if len(content) > COL_CONTENT_MAX:
        return '正文不能超过 %d 字（当前 %d 字）' % (COL_CONTENT_MAX, len(content))
    if len(title) > COL_TITLE_MAX:
        return '标题不能超过 %d 字（当前 %d 字）' % (COL_TITLE_MAX, len(title))
    return None


def _copy_perms(row):
    """从文章行取复制权限设置（兼容旧数据缺列）。"""
    def g(k, d):
        try:
            return row[k] if k in row.keys() else d
        except Exception:
            return d
    perm = (g('copy_perm', 'all') or 'all')
    if perm not in ('all', 'author', 'none'):
        perm = 'all'
    return {
        'perm': perm,
        'md': bool(g('md_copy', 1)),
        'md_author': bool(g('md_author', 1)),
        'md_link': bool(g('md_link', 0)),
    }


def _can_copy_article(row, uid, is_admin=False):
    """判定当前用户是否允许复制该文章。作者与管理员始终可复制自己的/管理的内容。"""
    cp = _copy_perms(row)
    if cp['perm'] == 'none':
        return False
    if cp['perm'] == 'author':
        try:
            return int(row['author_id']) == int(uid) or bool(is_admin)
        except Exception:
            return False
    return True


def _article_markdown(title, author_name, content, url, meta):
    """按发布者设置生成 Markdown 文本；站内图片相对路径转绝对链接便于转载。"""
    parts = []
    if title:
        parts.append('# ' + str(title).strip())
    head = []
    if meta.get('md_author') and author_name:
        head.append('> 作者：' + str(author_name))
    if meta.get('md_link') and url:
        head.append('> 来源：' + str(url))
    if head:
        parts.append('\n'.join(head))
    body = (content or '').strip()
    try:
        root = request.url_root.rstrip('/')
        body = re.sub(r'!\[([^\]]*)\]\((/uploads/[^)]+)\)',
                      lambda m: '![%s](%s%s)' % (m.group(1), root, m.group(2)), body)
    except Exception:
        pass
    parts.append(body)
    return '\n\n'.join(parts).strip() + '\n'


# ===== FEATURE_GATE_V1：按人禁用功能 =====
FEATURE_DEFS = [
    ('download_material', '⬇️ 下载资料'),
    ('upload_material',   '⬆️ 上传资料'),
    ('create_team',       '👥 创建团队'),
    ('publish_post',      '📝 发布文章'),
    ('publish_question',  '❓ 发布题目'),
    ('comment',           '💬 发表评论'),
    ('publish_html',      '🌐 发布 HTML'),
    ('use_html',          '🧩 使用 HTML'),
    ('feedback',          '📮 发送反馈'),
    ('contest',           '🏆 参加比赛'),
    ('solve',             '✏️ 做题'),
    ('paper',             '📄 刷卷'),
    ('res',               '📚 查看校本资源'),
]
FEATURE_KEYS = set(k for k, _ in FEATURE_DEFS)


def _disabled_features(uid):
    """取用户被禁用的功能 key 集合（json 存 users.disabled_features）。"""
    try:
        conn = get_db()
        row = conn.execute("SELECT disabled_features FROM users WHERE id=?", (uid,)).fetchone()
        conn.close()
        raw = row['disabled_features'] if row else '[]'
        v = json.loads(raw or '[]')
        if not isinstance(v, list):
            return set()
        return set(str(x) for x in v if str(x) in FEATURE_KEYS)
    except Exception:
        return set()


def _feature_allowed(feature, uid=None, is_admin=None):
    """该功能是否允许。主管理员永远全权限。"""
    try:
        if is_admin is None or uid is None:
            is_admin = bool(getattr(current_user, 'is_admin', False))
            uid = getattr(current_user, 'id', None)
        if is_admin:
            return True
        return feature not in _disabled_features(uid)
    except Exception:
        return True


def _require_feature(feature):
    """返回拦截响应（不允许时），允许则返回 None。用于路由开头。"""
    try:
        if getattr(current_user, 'is_admin', False):
            return None
        if _feature_allowed(feature, current_user.id, False):
            return None
    except Exception:
        return None
    label = dict(FEATURE_DEFS).get(feature, feature)
    flash('你的账号已被禁用「%s」功能，请联系管理员' % label)
    try:
        return redirect(request.referrer or url_for('index'))
    except Exception:
        return redirect(url_for('index'))


# ===== UPLOAD_QUEUE_V1：上传限速 =====
_upload_rate_lock = threading.RLock()
_upload_active = {}   # uid -> [bytes, last_ts]  最近1秒上传字节（用于全局带宽保护）

def _setting(key, default=''):
    try:
        conn = get_db()
        r = conn.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
        conn.close()
        return r['value'] if r else default
    except Exception:
        return default


def _effective_upload_kbps(uid=None):
    """该用户实际生效的限速 KB/s（0=不限）。
    个人限速(upload_rate_kbps)>0 用它；否则用全局默认(settings.upload_global_kbps)。
    全局总带宽(settings.upload_total_kbps)>0 且当前活跃总速率超标时，按比例给每人降速。
    """
    try:
        if uid is None:
            uid = getattr(current_user, 'id', 0)
        conn = get_db()
        row = conn.execute("SELECT upload_rate_kbps FROM users WHERE id=?", (uid,)).fetchone()
        conn.close()
        personal = int(row['upload_rate_kbps'] or 0) if row else 0
    except Exception:
        personal = 0
    try:
        default = int(_setting('upload_global_kbps', '0') or 0)
    except Exception:
        default = 0
    kbps = personal if personal > 0 else default
    # 全局总带宽保护：活跃总速率超上限时，按比例缩减（每人至少 32KB/s）
    try:
        total_cap = int(_setting('upload_total_kbps', '0') or 0)
        if total_cap > 0 and kbps > 0:
            now = time.time()
            with _upload_rate_lock:
                # 清掉过期计数
                for k in [k for k, v in _upload_active.items() if now - v[1] > 2]:
                    _upload_active.pop(k, None)
                active_sum = sum(v[0] for v in _upload_active.values()) / 1024.0  # KB/s
            if active_sum > total_cap:
                ratio = total_cap / max(active_sum, 1)
                kbps = max(32, int(kbps * ratio))
    except Exception:
        pass
    return int(kbps)


def _throttle_upload(uid, nbytes):
    """按限速睡眠，并登记本连接速率供全局保护使用。"""
    kbps = _effective_upload_kbps(uid)
    if kbps <= 0:
        return
    delay = nbytes / (kbps * 1024.0)
    if delay > 0:
        time.sleep(delay)
    now = time.time()
    with _upload_rate_lock:
        cur = _upload_active.get(uid)
        if not cur or now - cur[1] > 1:
            _upload_active[uid] = [nbytes, now]
        else:
            cur[0] += nbytes; cur[1] = now


# UPLOAD_STREAM_THROTTLE_V1：边接收边限速。
# 原来 upload_direct/upload_chunk 在收完文件后才 time.sleep，属于「假限速」：
# 数据早已进缓冲区，onprogress 瞬间 100% 后卡住，带宽也早已占满。
# 改为在 WSGI 输入流层分块读取+限速，产生真实 TCP 背压：
# 进度条随接收平滑推进、速率真正受限。实测 waitress 下 multipart 解析同样生效。
class _ThrottledInput(object):
    """包装 wsgi.input：分块读取，按字节限速 sleep，产生真实背压。"""
    def __init__(self, raw, bps, uid=None):
        self._raw = raw
        self._bps = float(bps) if bps and bps > 0 else 0.0
        self._uid = uid
        self._acc = 0
        self._t0 = time.time()
        self._block = 64 * 1024          # 64KB 一小块，背压粒度细

    def _pace(self, n):
        if n <= 0 or self._bps <= 0:
            return
        delay = n / self._bps
        if delay > 0.0005:
            time.sleep(delay)
        self._acc += n
        # 登记实际速率供全局带宽保护使用
        if self._uid is not None:
            now = time.time()
            with _upload_rate_lock:
                cur = _upload_active.get(self._uid)
                elapsed = now - self._t0
                rate = self._acc / elapsed if elapsed > 0 else 0
                if not cur or now - cur[1] > 1:
                    _upload_active[self._uid] = [rate * 1024, now]
                else:
                    cur[0] = rate * 1024
                    cur[1] = now

    def read(self, size=-1):
        if self._bps <= 0:
            return self._raw.read(size)
        if size is None or size < 0:
            size = self._block
        n = min(size, self._block)
        data = self._raw.read(n)
        self._pace(len(data))
        return data

    def readinto(self, b):
        if self._bps <= 0:
            return self._raw.readinto(b)
        # 限制单次读取量，保证背压粒度
        try:
            mv = memoryview(b)[:self._block]
        except Exception:
            mv = b
        n = self._raw.readinto(mv)
        self._pace(n or 0)
        return n

    def readline(self, size=-1):
        if self._bps <= 0:
            return self._raw.readline(size)
        data = self._raw.readline(self._block if size is None or size < 0 else min(size, self._block))
        self._pace(len(data))
        return data

    def __iter__(self):
        return self

    def __next__(self):
        line = self.readline()
        if not line:
            raise StopIteration
        return line

    def __getattr__(self, name):
        return getattr(self._raw, name)


@app.before_request
def _upload_stream_throttle():
    """在上传请求解析 multipart 前替换 wsgi.input 为限速流（真实背压）。"""
    if request.path not in ('/upload_direct', '/upload_chunk'):
        return
    if not current_user.is_authenticated:
        return
    # 只包装一次：钩子可能在同一次请求里被重复触发时跳过
    if getattr(g, '_upload_throttled', False):
        return
    try:
        kbps = _effective_upload_kbps(current_user.id)
    except Exception:
        kbps = 0
    if not kbps or kbps <= 0:
        return
    raw = request.environ.get('wsgi.input')
    if raw is None or isinstance(raw, _ThrottledInput):
        return
    request.environ['wsgi.input'] = _ThrottledInput(raw, kbps * 1024, current_user.id)
    g._upload_throttled = True


# UPLOAD_SPEED_UNIFY_V1：模板展示当前生效限速（统一由管理员配置）
app.jinja_env.globals['effective_upload_kbps'] = _effective_upload_kbps


def _parse_copy_form(src=None):
    """从表单读取复制权限设置，返回可直接入库的 4 个值。"""
    src = src if src is not None else request.form
    perm = (src.get('copy_perm') or 'all').strip()
    if perm not in ('all', 'author', 'none'):
        perm = 'all'
    def b(name, default=1):
        # 表单用同名 hidden(0)+checkbox(1) 兜底，必须看全部值：
        # 只要有一个是勾选态就算开，不能只取 get() 的第一个值。
        if hasattr(src, 'getlist'):
            vals = src.getlist(name)
            if not vals:
                return default
            return 1 if any(str(v) in ('1', 'on', 'true', 'yes') for v in vals) else 0
        raw = src.get(name)
        if raw is None:
            return default
        return 1 if str(raw) in ('1', 'on', 'true', 'yes') else 0
    return perm, b('md_copy', 1), b('md_author', 1), b('md_link', 0)


def render_column_content(raw):
    """把正文里的 ![说明](/uploads/xxx) 渲染成图片，其余内容转义后按换行分段。

    安全：只允许指向站内 /uploads/ 的图片，其他链接一律当普通文本显示，
    避免有人在正文里塞外链或 javascript: 伪协议。
    """
    def esc(s):
        return (s or '').replace('&', '&amp;').replace('<', '&lt;') \
                        .replace('>', '&gt;').replace('"', '&quot;')
    raw = raw or ''
    out = []
    pos = 0
    for m in _COL_IMG_RE.finditer(raw):
        out.append(esc(raw[pos:m.start()]))
        url = m.group(2)
        if url.startswith('/uploads/'):
            fn = secure_filename(url[len('/uploads/'):])
            out.append('<img src="/uploads/%s" alt="%s" class="col-img">'
                       % (esc(fn), esc(m.group(1))))
        else:
            out.append(esc(m.group(0)))
        pos = m.end()
    out.append(esc(raw[pos:]))
    html = ''.join(out)
    html = re.sub(r'\n{2,}', '</p><p>', html)
    html = html.replace('\n', '<br>')
    return Markup('<p>' + html + '</p>')


def _save_column_images(conn, aid, files):
    """保存文章配图，返回 (追加到正文的 markdown 串, 保存张数)"""
    marks = []
    n = 0
    for f in files:
        if not f or not f.filename:
            continue
        # 用原始文件名取扩展名：secure_filename 会把中文名里的「.jpg」压成「jpg」，
        # 导致中文命名的图片被静默跳过（一张都传不上来）。
        ext = os.path.splitext(f.filename or '')[1].lower()
        if ext not in ('.png', '.jpg', '.jpeg', '.gif', '.webp', '.bmp'):
            continue
        disk = 'col%d_%d_%s%s' % (aid, int(time.time() * 1000) % 100000,
                                  random.randint(100, 999), ext)
        try:
            f.save(os.path.join(app.config['UPLOAD_FOLDER'], disk))
        except Exception:
            continue
        conn.execute("""INSERT INTO column_article_imgs (article_id, filename, orig_name, created_at)
            VALUES (?,?,?,?)""", (aid, disk, secure_filename(f.filename), now_str()))
        marks.append('![配图](/uploads/%s)' % disk)
        n += 1
    return '\n'.join(marks), n


@app.route('/columns')
@login_required
def columns():
    """团队专栏列表：跟随归属上下文，只显示当前团队（或公开区）的专栏"""
    tid = ctx_team_id()
    conn = get_db()
    sql = """
        SELECT c.*, COALESCE(NULLIF(u.name,''),u.student_id) owner_name,
        (SELECT COUNT(*) FROM column_articles a WHERE a.column_id=c.id) art_cnt,
        (SELECT MAX(a.updated_at) FROM column_articles a WHERE a.column_id=c.id) last_at
        FROM team_columns c LEFT JOIN users u ON c.owner_id=u.id
        WHERE 1=1"""
    # 公共区专栏（team_id=0）全校可见，所以在团队上下文里也会一并显示；
    # 团队专栏仍然只在本团队上下文出现。
    # CTX_MERGE_V1：混合模式显示所有加入团队 + 公共区的专栏。
    if tid == CTX_ALL:
        _cf, _cp = ctx_sql('c.team_id')
        sql += _cf
        params = list(_cp)
    elif tid:
        sql += " AND (c.team_id=? OR c.team_id IS NULL OR c.team_id=0)"
        params = [tid]
    else:
        sql += " AND (c.team_id IS NULL OR c.team_id=0)"
        params = []
    cols = conn.execute(sql + " ORDER BY (c.team_id IS NULL OR c.team_id=0) ASC, c.id DESC",
                        tuple(params)).fetchall()
    # 我参与管理的团队（决定能不能建专栏）
    # 公共区（tid=0）：只有主管理员能建公共专栏；学生不能
    can_create = False
    create_team = 0
    is_admin = bool(getattr(current_user, 'is_admin', False))
    if getattr(current_user, 'is_guest', False):
        pass
    elif tid == CTX_ALL:
        # 混合模式：建专栏时落到我管理的第一个团队，没有则只有主管理员能建公共区
        for t in my_teams_of(conn, current_user.id):
            if can_manage_team(conn, t['id'], current_user.id, is_admin):
                can_create = True
                create_team = t['id']
                break
        if not can_create and is_admin:
            can_create = True
            create_team = 0
    else:
        if tid:
            if can_manage_team(conn, tid, current_user.id, is_admin):
                can_create = True
                create_team = tid
        else:
            if is_admin:
                can_create = True
                create_team = 0
            else:
                for t in my_teams_of(conn, current_user.id):
                    if can_manage_team(conn, t['id'], current_user.id, is_admin):
                        can_create = True
                        create_team = t['id']
                        break
    my_teams = []
    if not getattr(current_user, 'is_guest', False):
        for t in my_teams_of(conn, current_user.id):
            if can_manage_team(conn, t['id'], current_user.id, is_admin):
                my_teams.append(dict(t))
    conn.close()
    return render_template('columns.html', cols=cols, tid=tid,
                           can_create=can_create, create_team=create_team,
                           my_teams=my_teams,
                           write_modes=COL_WRITE_MODES)


@app.route('/columns/new', methods=['GET', 'POST'])
@login_required
def column_new():
    """新建专栏：仅团队创建者 / 团队管理员 / 主管理员"""
    is_admin = bool(getattr(current_user, 'is_admin', False))
    conn = get_db()
    if getattr(current_user, 'is_guest', False):
        conn.close()
        flash('无账号成员不能创建专栏')
        return redirect(url_for('columns'))
    managed = []
    for t in my_teams_of(conn, current_user.id):
        if can_manage_team(conn, t['id'], current_user.id, is_admin):
            managed.append(dict(t))
    if request.method == 'POST':
        title = (request.form.get('title') or '').strip()
        intro = (request.form.get('intro') or '').strip()
        # 归属：'0' 表示公共区（仅主管理员），其他走常规团队解析
        raw_tid = (request.form.get('team_id') or '').strip()
        if raw_tid in ('0', 'public', 'pub'):
            tid = 0
        else:
            tid = _resolve_team_id(raw_tid)
        if not title:
            conn.close(); flash('专栏标题不能为空'); return redirect(url_for('column_new'))
        if tid:
            if not can_manage_team(conn, tid, current_user.id, is_admin):
                conn.close(); flash('只有团队创建者或团队管理员可以创建专栏')
                return redirect(url_for('columns'))
        else:
            # 公共区专栏：仅主管理员
            if not is_admin:
                conn.close(); flash('只有主管理员可以创建公共区专栏')
                return redirect(url_for('columns'))
        mode = (request.form.get('write_mode') or 'admin').strip()
        if mode not in [k for k, _ in COL_WRITE_MODES]:
            mode = 'admin'
        if not tid:
            mode = 'admin'      # 公共区专栏恒定「仅管理员可写」
        cur = conn.execute("""INSERT INTO team_columns
            (team_id,title,intro,owner_id,write_mode,created_at,updated_at)
            VALUES (?,?,?,?,?,?,?)""",
                           (tid, title, intro, current_user.id, mode,
                            now_str(), now_str()))
        cid = cur.lastrowid
        # 指定成员模式：保存被勾选的人
        if mode == 'specific':
            picked = [int(x) for x in request.form.getlist('writers') if str(x).isdigit()]
            for uid in picked:
                if is_team_member(conn, tid, uid):
                    try:
                        conn.execute("INSERT OR IGNORE INTO column_writers (column_id,user_id) VALUES (?,?)",
                                     (cid, uid))
                    except Exception:
                        pass
        conn.commit(); conn.close()
        flash('专栏已创建')
        return redirect(url_for('column_detail', cid=cid))
    # GET
    members = []
    tid0 = ctx_team_id()
    # CTX_MERGE_FIX_V1：混合模式哨兵 -1 不是合法 team_id，传给模板会导致
    # 公共区/团队 option 均不选中、默认落浏览器首项。归一化为可管理的首个团队，
    # 与「新内容落到最早加入团队」的既定口径一致（无团队则 0=公共区）。
    if tid0 == CTX_ALL:
        tid0 = managed[0]['id'] if managed else 0
    if tid0 and any(t['id'] == tid0 for t in managed):
        members = conn.execute("""SELECT tm.user_id id, COALESCE(NULLIF(u.name,''),u.student_id) uname,
            tm.role FROM team_members tm JOIN users u ON tm.user_id=u.id
            WHERE tm.team_id=? ORDER BY tm.id ASC""", (tid0,)).fetchall()
    elif managed:
        members = conn.execute("""SELECT tm.user_id id, COALESCE(NULLIF(u.name,''),u.student_id) uname,
            tm.role FROM team_members tm JOIN users u ON tm.user_id=u.id
            WHERE tm.team_id=? ORDER BY tm.id ASC""", (managed[0]['id'],)).fetchall()
    conn.close()
    return render_template('column_new.html', managed=managed, members=[dict(m) for m in members],
                           tid0=tid0, write_modes=COL_WRITE_MODES,
                           can_public=is_admin)


@app.route('/columns/<int:cid>')
@login_required
def column_detail(cid):
    """专栏详情：文章列表"""
    conn = get_db()
    col = column_row(conn, cid)
    if not col or not can_see_column(conn, col, current_user.id,
                                     bool(getattr(current_user, 'is_admin', False))):
        conn.close()
        flash('专栏不存在或你无权查看')
        return redirect(url_for('columns'))
    is_admin = bool(getattr(current_user, 'is_admin', False))
    can_manage = can_manage_column(conn, col, current_user.id, is_admin)
    can_write = can_write_column(conn, col, current_user.id, is_admin)
    arts = conn.execute("""SELECT a.*, COALESCE(NULLIF(u.name,''),u.student_id) author_name
        FROM column_articles a LEFT JOIN users u ON a.author_id=u.id
        WHERE a.column_id=? ORDER BY a.order_index DESC, a.id DESC""", (cid,)).fetchall()
    writers = []
    if (col['write_mode'] or 'admin') == 'specific':
        writers = conn.execute("""SELECT cw.user_id id, COALESCE(NULLIF(u.name,''),u.student_id) uname
            FROM column_writers cw JOIN users u ON cw.user_id=u.id
            WHERE cw.column_id=? ORDER BY cw.id ASC""", (cid,)).fetchall()
    team = conn.execute("SELECT id,name FROM teams WHERE id=?", (col['team_id'],)).fetchone()
    conn.close()
    return render_template('column_detail.html', col=col, arts=arts,
                           can_manage=can_manage, can_write=can_write,
                           writers=[dict(w) for w in writers],
                           team=team, write_modes=COL_WRITE_MODES,
                           render_content=render_column_content)


@app.route('/columns/<int:cid>/article/new', methods=['GET', 'POST'])
@login_required
def column_article_new(cid):
    conn = get_db()
    col = column_row(conn, cid)
    is_admin = bool(getattr(current_user, 'is_admin', False))
    if not col or not can_see_column(conn, col, current_user.id, is_admin):
        conn.close(); flash('专栏不存在或你无权查看'); return redirect(url_for('columns'))
    if not can_write_column(conn, col, current_user.id, is_admin):
        conn.close(); flash('你没有在本专栏发表文章的权限'); return redirect(url_for('column_detail', cid=cid))
    if request.method == 'POST':
        title = (request.form.get('title') or '').strip()
        content = (request.form.get('content') or '').strip()
        err = _validate_article_input(title, content)
        if err:
            conn.close(); flash(err); return redirect(url_for('column_article_new', cid=cid))
        cp = _parse_copy_form()
        cur = conn.execute("""INSERT INTO column_articles
            (column_id,team_id,title,content,author_id,order_index,created_at,updated_at,
             copy_perm,md_copy,md_author,md_link)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                           (cid, col['team_id'], title, content, current_user.id,
                            0, now_str(), now_str()) + cp)
        aid = cur.lastrowid
        marks, n = _save_column_images(conn, aid, request.files.getlist('images'))
        img_note = ''
        if marks:
            if len(content) + len(marks) + 2 <= COL_CONTENT_MAX:
                content = (content + '\n\n' + marks).strip()
                conn.execute("UPDATE column_articles SET content=? WHERE id=?", (content, aid))
            else:
                img_note = '（正文已达字数上限，配图未插入正文）'
        conn.commit(); conn.close()
        flash('文章已发布' + ('（含 %d 张配图）' % n if n else '') + img_note)
        return redirect(url_for('column_article', cid=cid, aid=aid))
    conn.close()
    return render_template('column_article_edit.html', col=col, art=None, cid=cid)


@app.route('/columns/<int:cid>/article/<int:aid>/edit', methods=['GET', 'POST'])
@login_required
def column_article_edit(cid, aid):
    conn = get_db()
    col = column_row(conn, cid)
    is_admin = bool(getattr(current_user, 'is_admin', False))
    if not col or not can_see_column(conn, col, current_user.id, is_admin):
        conn.close(); flash('专栏不存在或你无权查看'); return redirect(url_for('columns'))
    art = conn.execute("SELECT * FROM column_articles WHERE id=? AND column_id=?", (aid, cid)).fetchone()
    if not art or not can_edit_article(conn, art, current_user.id, is_admin):
        conn.close(); flash('文章不存在或你无权编辑'); return redirect(url_for('column_detail', cid=cid))
    if request.method == 'POST':
        title = (request.form.get('title') or '').strip()
        content = (request.form.get('content') or '').strip()
        err = _validate_article_input(title, content)
        if err:
            conn.close(); flash(err)
            return redirect(url_for('column_article_edit', cid=cid, aid=aid))
        marks, n = _save_column_images(conn, aid, request.files.getlist('images'))
        img_note = ''
        if marks:
            if len(content) + len(marks) + 2 <= COL_CONTENT_MAX:
                content = (content + '\n\n' + marks).strip()
            else:
                img_note = '（正文已达字数上限，配图未插入正文）'
        cp = _parse_copy_form()
        conn.execute("""UPDATE column_articles SET title=?,content=?,updated_at=?,
            copy_perm=?,md_copy=?,md_author=?,md_link=? WHERE id=?""",
                     (title, content, now_str()) + cp + (aid,))
        conn.commit(); conn.close()
        flash('已保存' + ('（新增 %d 张配图）' % n if n else '') + img_note)
        return redirect(url_for('column_article', cid=cid, aid=aid))
    imgs = conn.execute("SELECT * FROM column_article_imgs WHERE article_id=? ORDER BY id", (aid,)).fetchall()
    conn.close()
    return render_template('column_article_edit.html', col=col, art=art, cid=cid,
                           imgs=[dict(i) for i in imgs])


@app.route('/columns/<int:cid>/article/<int:aid>/delete', methods=['POST'])
@login_required
def column_article_delete(cid, aid):
    conn = get_db()
    col = column_row(conn, cid)
    is_admin = bool(getattr(current_user, 'is_admin', False))
    if not col:
        conn.close(); flash('专栏不存在'); return redirect(url_for('columns'))
    art = conn.execute("SELECT * FROM column_articles WHERE id=? AND column_id=?", (aid, cid)).fetchone()
    if not art or not can_edit_article(conn, art, current_user.id, is_admin):
        conn.close(); flash('你无权删除这篇文章'); return redirect(url_for('column_detail', cid=cid))
    imgs = conn.execute("SELECT filename FROM column_article_imgs WHERE article_id=?", (aid,)).fetchall()
    conn.execute("DELETE FROM column_article_imgs WHERE article_id=?", (aid,))
    conn.execute("DELETE FROM column_articles WHERE id=?", (aid,))
    conn.commit(); conn.close()
    for r in imgs:
        try:
            os.remove(os.path.join(app.config['UPLOAD_FOLDER'], r['filename']))
        except Exception:
            pass
    flash('文章已删除')
    return redirect(url_for('column_detail', cid=cid))


@app.route('/columns/<int:cid>/article/<int:aid>')
@login_required
def column_article(aid, cid=0):
    """文章详情（cid 仅用于 URL 美观，实际以文章所属专栏为准）"""
    conn = get_db()
    art = conn.execute("SELECT * FROM column_articles WHERE id=?", (aid,)).fetchone()
    if not art:
        conn.close(); flash('文章不存在'); return redirect(url_for('columns'))
    col = column_row(conn, art['column_id'])
    is_admin = bool(getattr(current_user, 'is_admin', False))
    if not col or not can_see_column(conn, col, current_user.id, is_admin):
        conn.close(); flash('你无权查看这篇文章'); return redirect(url_for('columns'))
    author = conn.execute("SELECT COALESCE(NULLIF(name,''),student_id) uname FROM users WHERE id=?",
                          (art['author_id'],)).fetchone()
    team = conn.execute("SELECT id,name FROM teams WHERE id=?", (col['team_id'],)).fetchone()
    can_edit = can_edit_article(conn, art, current_user.id, is_admin)
    # 同专栏的上一篇 / 下一篇
    prev_ = conn.execute("""SELECT id,title FROM column_articles WHERE column_id=? AND id<?
        ORDER BY id DESC LIMIT 1""", (art['column_id'], aid)).fetchone()
    next_ = conn.execute("""SELECT id,title FROM column_articles WHERE column_id=? AND id>?
        ORDER BY id ASC LIMIT 1""", (art['column_id'], aid)).fetchone()
    cp = _copy_perms(art)
    can_copy = _can_copy_article(art, current_user.id, is_admin)
    copy_plain = art['content'] or ''
    copy_md = _article_markdown(art['title'], author['uname'] if author else '', art['content'],
                                request.base_url, cp) if (can_copy and cp['md']) else ''
    conn.close()
    return render_template('column_article.html', art=art, col=col,
                           author_name=(author['uname'] if author else '未知'),
                           team=team, can_edit=can_edit, prev=prev_, next=next_,
                           content_html=render_column_content(art['content']),
                           can_copy=can_copy, show_md=(can_copy and cp['md']),
                           copy_plain=copy_plain, copy_md=copy_md)


@app.route('/columns/<int:cid>/edit', methods=['GET', 'POST'])
@login_required
def column_edit(cid):
    """改专栏标题/简介/写作权限"""
    conn = get_db()
    col = column_row(conn, cid)
    is_admin = bool(getattr(current_user, 'is_admin', False))
    if not col or not can_manage_column(conn, col, current_user.id, is_admin):
        conn.close(); flash('只有团队创建者或团队管理员可以修改专栏')
        return redirect(url_for('columns'))
    if request.method == 'POST':
        title = (request.form.get('title') or '').strip()
        intro = (request.form.get('intro') or '').strip()
        mode = (request.form.get('write_mode') or 'admin').strip()
        if mode not in [k for k, _ in COL_WRITE_MODES]:
            mode = 'admin'
        if is_public_col(col):
            mode = 'admin'      # 公共区专栏恒定「仅主管理员可写」
        if not title:
            conn.close(); flash('标题不能为空')
            return redirect(url_for('column_edit', cid=cid))
        conn.execute("UPDATE team_columns SET title=?,intro=?,write_mode=?,updated_at=? WHERE id=?",
                     (title, intro, mode, now_str(), cid))
        conn.execute("DELETE FROM column_writers WHERE column_id=?", (cid,))
        if mode == 'specific':
            picked = [int(x) for x in request.form.getlist('writers') if str(x).isdigit()]
            for uid in picked:
                if is_team_member(conn, col['team_id'], uid):
                    try:
                        conn.execute("INSERT OR IGNORE INTO column_writers (column_id,user_id) VALUES (?,?)",
                                     (cid, uid))
                    except Exception:
                        pass
        conn.commit(); conn.close()
        flash('专栏已更新')
        return redirect(url_for('column_detail', cid=cid))
    members = conn.execute("""SELECT tm.user_id id, COALESCE(NULLIF(u.name,''),u.student_id) uname, tm.role
        FROM team_members tm JOIN users u ON tm.user_id=u.id
        WHERE tm.team_id=? ORDER BY tm.id ASC""", (col['team_id'],)).fetchall()
    picked = [r['user_id'] for r in conn.execute(
        "SELECT user_id FROM column_writers WHERE column_id=?", (cid,)).fetchall()]
    conn.close()
    return render_template('column_edit.html', col=col, members=[dict(m) for m in members],
                           picked=picked, write_modes=COL_WRITE_MODES,
                           is_public=is_public_col(col))


@app.route('/columns/<int:cid>/delete', methods=['POST'])
@login_required
def column_delete(cid):
    """删除专栏及其全部文章与配图"""
    conn = get_db()
    col = column_row(conn, cid)
    is_admin = bool(getattr(current_user, 'is_admin', False))
    if not col or not can_manage_column(conn, col, current_user.id, is_admin):
        conn.close(); flash('只有团队创建者或团队管理员可以删除专栏')
        return redirect(url_for('columns'))
    aids = [r['id'] for r in conn.execute("SELECT id FROM column_articles WHERE column_id=?", (cid,)).fetchall()]
    files = []
    for aid in aids:
        for r in conn.execute("SELECT filename FROM column_article_imgs WHERE article_id=?", (aid,)).fetchall():
            files.append(r['filename'])
        conn.execute("DELETE FROM column_article_imgs WHERE article_id=?", (aid,))
    conn.execute("DELETE FROM column_articles WHERE column_id=?", (cid,))
    conn.execute("DELETE FROM column_writers WHERE column_id=?", (cid,))
    conn.execute("DELETE FROM team_columns WHERE id=?", (cid,))
    conn.commit(); conn.close()
    for fn in files:
        try:
            os.remove(os.path.join(app.config['UPLOAD_FOLDER'], fn))
        except Exception:
            pass
    flash('专栏已删除')
    return redirect(url_for('columns'))


# ==========================================================
#   远程更新：主管理员 + 二级密码 → 上传源码包覆盖 → 可选重启
# ==========================================================

UPDATE_PWD_KEY = 'update_pwd_hash'
UPDATE_PWD_AT = 'update_pwd_set_at'
# 更新时绝不覆盖：数据库、学生上传的文件、备份
UPDATE_PROTECT_DIRS = ('uploads', 'backups', 'work_backends', '__pycache__', '.git')


def update_pwd_ready():
    return bool(get_setting(UPDATE_PWD_KEY, ''))


def update_log_rows(limit=15):
    try:
        conn = get_db()
        rows = [dict(r) for r in conn.execute(
            "SELECT * FROM update_logs ORDER BY id DESC LIMIT ?", (limit,)).fetchall()]
        conn.close()
        return rows
    except Exception:
        return []


def _update_add_log(admin_id, admin_name, filename, size, files, restarted, note):
    try:
        conn = get_db()
        conn.execute("INSERT INTO update_logs "
                     "(ts,admin_id,admin_name,filename,size,files,restarted,version,note) "
                     "VALUES (?,?,?,?,?,?,?,?,?)",
                     (datetime.now().strftime('%Y-%m-%d %H:%M:%S'), admin_id, admin_name,
                      filename, size, files, 1 if restarted else 0, APP_VERSION, note))
        conn.commit(); conn.close()
    except Exception:
        pass


def _zip_rel(name, strip):
    n = (name or '').replace('\\', '/')
    if strip and n.startswith(strip):
        n = n[len(strip):]
    return n


def _update_is_protected(rel):
    r = (rel or '').replace('\\', '/').strip('/').lower()
    if not r:
        return True
    if r == 'database.db' or r.endswith('.db'):
        return True
    if r == 'update_notes.md':
        return True          # UPDATE_NOTICE_V1：内容文件，禁止被代码包覆盖
    if r.split('/')[0] in UPDATE_PROTECT_DIRS:
        return True
    # 拒绝可执行/脚本类文件与新增 Python 模块，避免更新包被植入后门后随重启执行
    ext = r.rsplit('.', 1)[-1] if '.' in r else ''
    if ext in ('exe', 'dll', 'bat', 'cmd', 'ps1', 'vbs', 'scr', 'msi',
               'com', 'pif', 'jar', 'sh', 'so', 'pyd'):
        return True
    if ext == 'py' and r not in (
            'app.py', 'start_prod.py', 'scan_draft.py',
            '_restart_boot.py', 'apply_hardening.py'):
        return True
    return False


def _update_backup():
    """覆盖前把现有代码打包留底；备份失败不阻断更新"""
    try:
        bdir = os.path.join(BASE_DIR, 'backups')
        os.makedirs(bdir, exist_ok=True)
        fn = os.path.join(bdir, 'before_update_%s.zip'
                          % datetime.now().strftime('%Y%m%d_%H%M%S'))
        n = 0
        with zipfile.ZipFile(fn, 'w', zipfile.ZIP_DEFLATED) as z:
            for name in sorted(os.listdir(BASE_DIR)):
                if name.endswith('.py') and name != '_restart_boot.py':
                    p = os.path.join(BASE_DIR, name)
                    if os.path.isfile(p):
                        z.write(p, name); n += 1
            for sub, exts in (('templates', ('.html',)), ('static', ('.js', '.css'))):
                d = os.path.join(BASE_DIR, sub)
                if not os.path.isdir(d):
                    continue
                for root, dirs, files in os.walk(d):
                    dirs[:] = [x for x in dirs if x != '__pycache__']
                    for f in files:
                        if f.endswith(exts):
                            p = os.path.join(root, f)
                            z.write(p, os.path.relpath(p, BASE_DIR)); n += 1
        return fn, n
    except Exception:
        return None, 0


RESTART_BOOT_SRC = """# -*- coding: utf-8 -*-
# RESTART_V1
\"\"\"Auto-generated restart helper. ASCII only. Launches start.bat.\"\"\"
import os, sys, time, subprocess

HERE = os.path.dirname(os.path.abspath(__file__))
time.sleep(4)
os.chdir(HERE)

bat = os.path.join(HERE, "start.bat")
if os.name == "nt" and os.path.isfile(bat):
    comspec = os.environ.get("COMSPEC", "cmd.exe")
    subprocess.call([comspec, "/c", bat], cwd=HERE)
else:
    for target in ("start_prod.py", "app.py"):
        p = os.path.join(HERE, target)
        if os.path.isfile(p):
            try:
                os.execv(sys.executable, [sys.executable, target])
            except Exception:
                subprocess.call([sys.executable, target])
            break
"""


def _spawn_restart():
    """另起独立进程，等本进程退出后重新拉起服务端"""
    try:
        boot = os.path.join(BASE_DIR, '_restart_boot.py')
        with open(boot, 'w', encoding='utf-8') as f:
            f.write(RESTART_BOOT_SRC)
        py = sys.executable or 'python'
        if os.name == 'nt':
            subprocess.Popen([py, boot],
                             creationflags=subprocess.CREATE_NEW_CONSOLE,
                             close_fds=True)
        else:
            subprocess.Popen([py, boot], start_new_session=True, close_fds=True)
        return True
    except Exception:
        return False



# ==================== RESTART_V1 手动重启服务端 ====================
_LAST_RESTART_TS = 0.0
_restart_lock = threading.Lock()


@app.route('/admin/restart', methods=['POST'])
@login_required
def admin_restart():
    """仅主管理员：用 start.bat 重新拉起服务端（复用远程更新自举链路）。"""
    if not current_user.is_admin:
        flash('仅主管理员可重启服务端')
        return redirect(url_for('index'))
    global _LAST_RESTART_TS
    with _restart_lock:
        _now = time.time()
        if _now - _LAST_RESTART_TS < 60:
            flash('刚刚已触发过重启，请稍候再试')
            return redirect(url_for('admin_update') + '#restart')
        _LAST_RESTART_TS = _now
    if not _spawn_restart():
        with _restart_lock:
            _LAST_RESTART_TS = 0.0
        flash('自动重启失败 —— 请手动双击 start.bat')
        return redirect(url_for('admin_update') + '#restart')
    try:
        _update_add_log(current_user.id, current_user.name or current_user.student_id,
                        '-', 0, 0, 1, '手动重启服务端（start.bat）')
    except Exception:
        pass
    threading.Timer(2.0, lambda: os._exit(0)).start()
    return render_template('admin_restarting.html')
# ==================== RESTART_V1 结束 ====================


@app.route('/admin/update')
@login_required
def admin_update():
    if not current_user.is_admin:
        flash('仅主管理员可使用远程更新'); return redirect(url_for('index'))
    return render_template('admin_update.html',
                           version=APP_VERSION,
                           base_dir=BASE_DIR,
                           pwd_ready=update_pwd_ready(),
                           pwd_at=get_setting(UPDATE_PWD_AT, ''),
                           logs=update_log_rows(),
                           max_mb=UPDATE_MAX_MB)


@app.route('/admin/update/pwd', methods=['POST'])
@login_required
def admin_update_pwd():
    if not current_user.is_admin:
        flash('无权限'); return redirect(url_for('index'))
    old = (request.form.get('old') or '').strip()
    new = (request.form.get('new') or '').strip()
    new2 = (request.form.get('new2') or '').strip()
    ready = update_pwd_ready()
    if ready and not check_password_hash(get_setting(UPDATE_PWD_KEY, ''), old):
        flash('原二级密码不正确'); return redirect(url_for('admin_update') + '#pwd')
    if len(new) < 6:
        flash('二级密码至少 6 位'); return redirect(url_for('admin_update') + '#pwd')
    if new != new2:
        flash('两次输入的新密码不一致'); return redirect(url_for('admin_update') + '#pwd')
    if new in ('123456', '000000', 'admin123', 'password'):
        flash('二级密码太简单，换一个'); return redirect(url_for('admin_update') + '#pwd')
    set_setting(UPDATE_PWD_KEY, generate_password_hash(new))
    set_setting(UPDATE_PWD_AT, datetime.now().strftime('%Y-%m-%d %H:%M:%S'))
    flash('二级密码已设置，现在可以上传更新包' if not ready else '二级密码已修改')
    return redirect(url_for('admin_update') + '#pwd')


@app.route('/admin/update/apply', methods=['POST'])
@login_required
def admin_update_apply():
    if not current_user.is_admin:
        flash('无权限'); return redirect(url_for('index'))
    # 公网入口禁用源码覆盖；更新请在局域网/本机直连操作。
    # 只要请求经过可信代理（cpolar 单跳）就视为公网入口，
    # 即便 client_ip 落到私网地址也一律拒绝，避免代理配置差异造成绕过。
    _ra = (request.remote_addr or '').strip().strip('[]').lower()
    if _ra.startswith('::ffff:'):
        _ra = _ra[7:]
    _via_proxy = _ra in TRUSTED_PROXIES
    if (os.environ.get('CLASS_WEB_ALLOW_REMOTE_UPDATE', '0') != '1'
            and (_via_proxy or not _is_private_client())):
        flash('远程更新仅允许在局域网或本机直连操作（公网入口已禁用）')
        return redirect(url_for('admin_update') + '#apply')
    if not update_pwd_ready():
        flash('请先设置二级密码'); return redirect(url_for('admin_update') + '#pwd')
    if not check_password_hash(get_setting(UPDATE_PWD_KEY, ''),
                               (request.form.get('pwd') or '').strip()):
        flash('二级密码不正确，更新已取消')
        return redirect(url_for('admin_update') + '#apply')

    f = request.files.get('pkg')
    if not f or not f.filename:
        flash('请选择要上传的源码压缩包')
        return redirect(url_for('admin_update') + '#apply')
    if not f.filename.lower().endswith('.zip'):
        flash('只支持 .zip 格式的源码包')
        return redirect(url_for('admin_update') + '#apply')

    do_restart = (request.form.get('restart') or '') in ('1', 'on', 'yes', 'true')
    bdir = os.path.join(BASE_DIR, 'backups')
    os.makedirs(bdir, exist_ok=True)
    tmp = os.path.join(bdir, '_incoming_%s.zip' % uuid.uuid4().hex)
    try:
        f.save(tmp)
    except Exception as e:
        flash('上传保存失败：%s' % e)
        return redirect(url_for('admin_update') + '#apply')

    size = os.path.getsize(tmp)
    if size > UPDATE_MAX_MB * 1024 * 1024:
        try: os.remove(tmp)
        except Exception: pass
        flash('压缩包 %.1f MB，超过 %d MB 上限' % (size / 1048576.0, UPDATE_MAX_MB))
        return redirect(url_for('admin_update') + '#apply')

    try:
        zf = zipfile.ZipFile(tmp)
    except Exception:
        try: os.remove(tmp)
        except Exception: pass
        flash('压缩包打不开，可能不是有效的 zip 文件')
        return redirect(url_for('admin_update') + '#apply')

    base = os.path.realpath(BASE_DIR)
    names = [n for n in zf.namelist() if not n.endswith('/')]
    if not names:
        zf.close(); os.remove(tmp)
        flash('压缩包里没有任何文件'); return redirect(url_for('admin_update') + '#apply')
    if len(names) > 5000 or sum(i.file_size for i in zf.infolist()) > UPDATE_MAX_MB * 4 * 1024 * 1024:
        zf.close(); os.remove(tmp)
        flash('更新包条目过多或解压体积过大，已拒绝')
        return redirect(url_for('admin_update') + '#apply')

    # 只有一层外层文件夹（如 class-web-v96/）时自动剥掉
    tops = set(n.replace('\\', '/').split('/')[0] for n in names)
    strip = ''
    if len(tops) == 1:
        t = list(tops)[0]
        if all(n.replace('\\', '/').startswith(t + '/') for n in names):
            strip = t + '/'

    pairs, bad = [], []
    for n in names:
        raw = n.replace('\\', '/')
        if raw.startswith('/') or re.match(r'^[A-Za-z]:', raw):
            bad.append(raw); continue
        rel = _zip_rel(n, strip)
        if _update_is_protected(rel):
            continue
        dest = os.path.realpath(os.path.join(BASE_DIR, rel))
        if dest != base and not dest.startswith(base + os.sep):
            bad.append(raw); continue      # 防 zip slip 目录穿越
        pairs.append((n, rel, dest))
    if bad:
        zf.close(); os.remove(tmp)
        flash('压缩包含非法路径，已拒绝：%s' % bad[:3])
        return redirect(url_for('admin_update') + '#apply')
    if not any(r == 'app.py' for _, r, _ in pairs):
        zf.close(); os.remove(tmp)
        flash('包里没找到 app.py —— 请确认源码在包的根目录（或只套了一层文件夹）')
        return redirect(url_for('admin_update') + '#apply')

    bfn, bn = _update_backup()
    written, errs = 0, []
    for n, rel, dest in pairs:
        try:
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            with zf.open(n) as src, open(dest, 'wb') as out:
                shutil.copyfileobj(src, out)
            written += 1
        except Exception as e:
            errs.append('%s(%s)' % (rel, e))
    try:
        zf.close()
    except Exception:
        pass
    try:
        os.remove(tmp)
    except Exception:
        pass

    note = ('备份 %d 个文件' % bn) if bfn else '未备份'
    if errs:
        note += '；失败 %d 个：%s' % (len(errs), '、'.join(errs[:3]))
    _update_add_log(current_user.id, current_user.name or current_user.student_id,
                    f.filename, size, written, do_restart, note)
    # UPDATE_NOTICE_V1：把本次更新写进公告文件，重启后所有用户会看到一次
    _un_append_update_log(f.filename, size, written,
                          current_user.name or current_user.student_id,
                          APP_VERSION, do_restart, note)

    if do_restart:
        ok = _spawn_restart()
        if not ok:
            flash('更新已写入 %d 个文件，但自动重启失败 —— 请手动双击 start.bat' % written)
            return redirect(url_for('admin_update') + '#logs')
        threading.Timer(2.0, lambda: os._exit(0)).start()
        return render_template('admin_update_restarting.html', files=written)

    flash('已写入 %d 个文件（%s）。未勾选重启 —— 代码虽已替换，但要重启服务端才会生效。'
          % (written, note))
    return redirect(url_for('admin_update') + '#logs')



# ==========================================================
#  校本资源（v115 重做）
#  - 题型、文本格式、判分全部复用平台「试卷」(QTYPE / parse_config_text / judge_scored)
#  - 错题统一写入平台 wrong_questions，直接在 /wrong_book 里查看、复习、重练
#  - 点进试卷即可逐题配图；列表/编辑/预览统一浅色观感
# ==========================================================
import json as _res_json

RES_SUBJECTS = {
    '语文': 'YW', '数学': 'SX', '英语': 'YY', '物理': 'WL',
    '道法': 'DF', '历史': 'LS', '地理': 'DL', '生物': 'SW', '数思': 'SS',
}
RES_SMALL_FOUR = ('道法', '历史', '地理', '生物')
RES_GRADES = {
    '7上': '7S', '7下': '7X', '8上': '8S', '8下': '8X', '9上': '9S', '9下': '9X',
}
RES_GRADE_NAME = {v: k for k, v in RES_GRADES.items()}
RES_IMG_EXT = {'.jpg', '.jpeg', '.png', '.gif', '.webp', '.bmp'}
# 题型与平台试卷完全一致
RES_QTYPES = dict(QTYPE)
RES_QTYPE_KEYS = list(QTYPE.keys())


def _res_init_db():
    conn = get_db()
    # v115 改用了平台试卷的题目结构；用户尚未录入过校本数据，
    # 检测到旧结构即重建这五张表（其它平台数据一律不动）。
    cols = [r[1] for r in conn.execute("PRAGMA table_info(res_questions)").fetchall()]
    if cols and 'title' not in cols:
        # 默认绝不自动删表（会无声清空校本试卷与作答）。
        # 确需重建时先备份数据库，再显式设置 CLASS_WEB_ALLOW_RES_RESET=1 重启。
        if os.environ.get('CLASS_WEB_ALLOW_RES_RESET', '0') == '1':
            conn.executescript("""
            DROP TABLE IF EXISTS res_book_items;
            DROP TABLE IF EXISTS res_books;
            DROP TABLE IF EXISTS res_attempts;
            DROP TABLE IF EXISTS res_questions;
            DROP TABLE IF EXISTS res_papers;
            """)
        else:
            print('[数据保护] 检测到旧版 res_questions 结构，已跳过自动重建（不会删除任何数据）')
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS res_papers (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        code TEXT UNIQUE NOT NULL,
        subject TEXT NOT NULL,
        subject_code TEXT NOT NULL,
        grade TEXT NOT NULL,
        grade_code TEXT NOT NULL,
        seq INTEGER NOT NULL DEFAULT 0,
        title TEXT NOT NULL,
        description TEXT DEFAULT '',
        image TEXT DEFAULT '',
        creator_id INTEGER,
        creator_name TEXT,
        created_at TEXT
    );
    CREATE TABLE IF NOT EXISTS res_questions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        paper_id INTEGER NOT NULL,
        sort INTEGER DEFAULT 0,
        qtype TEXT DEFAULT 'choice',
        title TEXT DEFAULT '',
        content TEXT DEFAULT '',
        option_a TEXT DEFAULT '', option_b TEXT DEFAULT '',
        option_c TEXT DEFAULT '', option_d TEXT DEFAULT '',
        answer TEXT DEFAULT '',
        alt_answers TEXT DEFAULT '',
        judge_mode INTEGER DEFAULT 1,
        rubric TEXT DEFAULT '',
        explanation TEXT DEFAULT '',
        explanation_images TEXT DEFAULT '',
        image TEXT DEFAULT '',
        score INTEGER DEFAULT 10
    );
    CREATE TABLE IF NOT EXISTS res_attempts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        paper_id INTEGER,
        score INTEGER,
        total INTEGER,
        detail TEXT,
        created_at TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_res_q_paper ON res_questions(paper_id);
    CREATE INDEX IF NOT EXISTS idx_res_attempt_user ON res_attempts(user_id);
    -- RES_DRAFT_V1：校本做题草稿（参照 paper_drafts，独立表避免与正式试卷混淆）
    CREATE TABLE IF NOT EXISTS res_drafts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        paper_id INTEGER, user_id INTEGER, problem_id INTEGER,
        answer TEXT, updated_at TEXT
    );
    CREATE UNIQUE INDEX IF NOT EXISTS idx_rd
        ON res_drafts(paper_id, user_id, problem_id);
    """)
    conn.commit()
    conn.close()


_res_init_db()


def _res_now():
    return datetime.now().strftime('%Y-%m-%d %H:%M:%S')


def _res_can_edit():
    """可添加/编辑：主管理员 或 主管理员授权过的人"""
    return bool(current_user.is_authenticated and (
        getattr(current_user, 'is_admin', False)
        or getattr(current_user, 'can_paper', False)))


def _res_can_delete():
    """删除：仅主管理员"""
    return bool(current_user.is_authenticated and getattr(current_user, 'is_admin', False))


def _res_need_edit():
    if not _res_can_edit():
        flash('仅主管理员或被授权的老师可以添加/编辑校本试卷')
        return redirect(url_for('res_index'))
    return None


def _res_can_touch(conn, pid):
    """授权人只能改自己添加的卷；主管理员不限"""
    if _res_can_delete():
        return True
    p = conn.execute("SELECT creator_id FROM res_papers WHERE id=?", (pid,)).fetchone()
    return bool(p and p['creator_id'] == current_user.id)


def _res_next_code(conn, subject, grade):
    """编号 = 2 字母科目前缀 + 年级编码 + 5 位编号，如 YW7S00001。
    序号在同一科目、同一年级内从 00001 起递增（固定补零到 5 位）。"""
    sc = RES_SUBJECTS[subject]
    gc = RES_GRADES[grade]
    row = conn.execute(
        "SELECT MAX(seq) m FROM res_papers WHERE subject_code=? AND grade_code=?",
        (sc, gc)).fetchone()
    seq = int(row['m'] or 0) + 1
    return '%s%s%05d' % (sc, gc, seq), sc, gc, seq


def _res_save_image(f):
    """配图存 uploads 根目录（走 /uploads/<fn>）"""
    try:
        orig = (f.filename or '').strip()
        ext = os.path.splitext(orig)[1].lower()
        if ext not in RES_IMG_EXT:
            return None
        name = 'res%d_%s%s' % (int(time.time() * 1000), uuid.uuid4().hex[:8], ext)
        try:
            f.save(os.path.join(app.config['UPLOAD_FOLDER'], name), buffer_size=1024 * 1024)
        except TypeError:
            f.save(os.path.join(app.config['UPLOAD_FOLDER'], name))
        return name
    except Exception:
        return None


def _res_opts(q):
    out = []
    for k in 'abcd':
        v = (q.get('option_' + k) or '').strip()
        if v:
            out.append((k.upper(), v))
    return out


def _res_qdict(row):
    d = dict(row) if not isinstance(row, dict) else dict(row)
    d['opts'] = _res_opts(d)
    letters = re.sub(r'[^A-Za-z]', '', str(d.get('answer') or ''))
    d['is_multi'] = (d.get('qtype') == 'choice' and len(letters) > 1)
    d['qtype_name'] = RES_QTYPES.get(d.get('qtype'), '题目')
    return d


def _res_judge_dict(q):
    """构造平台 judge_scored 需要的题面 dict"""
    return {
        'id': None, 'qtype': q['qtype'], 'title': q.get('title') or '',
        'question': q.get('content') or '',
        'option_a': q.get('option_a') or '', 'option_b': q.get('option_b') or '',
        'option_c': q.get('option_c') or '', 'option_d': q.get('option_d') or '',
        'answer': q.get('answer') or '', 'alt_answers': q.get('alt_answers') or '',
        'judge_mode': q.get('judge_mode') or 1, 'rubric': q.get('rubric') or '',
        'parts': q.get('parts') or '',
    }


def _res_score_split(q, full):
    """RES_SUBJ_PART_V1：把一道题的分值拆成 (机器可判分值, 主观项列表)。
    主观项 = [(小问序号(0=整题), 分值, 题干, 参考答案)]。
    - 整题 subjective 且无小问 → 整题走自判
    - 有小问：type=subjective 的小问走自判，其余走机器判
    """
    full = float(full or 0)
    parts = parts_of(q)
    if not parts:
        if q.get('qtype') == 'subjective':
            return 0.0, [(0, full, q.get('content') or '', q.get('answer') or '')]
        return full, []
    machine = 0.0
    subj = []
    for i, p in enumerate(parts, 1):
        if _part_judgeable(p):
            machine += p['score']
        else:
            # ANS_BLANK_FIX_V1：空答案小问按主观处理，交卷后自判给分，
            # 避免「答对了却因没有参考答案被判 0 分」
            subj.append((i, p['score'], p['stem'], p['ans']))
    return machine, subj


def _res_judge_q(q, ua):
    """复用平台试卷判分；主观题返回 None 由作答者自评"""
    if q['qtype'] == 'subjective':
        return None, (ua or '').strip()
    try:
        got, correct, ua2 = judge_scored(_res_judge_dict(q), ua, 1.0)
        return bool(correct), ua2
    except Exception:
        return False, (ua or '').strip()


def _res_add_wrong(conn, uid, q, ua, paper, book_id=None, only=None):
    """校本错题写进平台已有的 wrong_questions（/wrong_book 直接可见、可复习重练）。
    book_id=None = 自动入口，先进待确认清单。only 可指定只收第几问（0 起）。"""
    _ask = (book_id is None)
    try:
        bid = int(book_id) if book_id else _wb_default(conn, uid)
        src = '校本·%s' % paper['code']
        # PARTS_SPLIT_V1：多小问按小问拆成多条（题干+错误小问一起显示）
        if parts_of(q):
            return _wb_split_parts(conn, uid, q, ua, src, q['id'],
                                   (paper['subject'] if 'subject' in paper.keys() else '') or '',
                                   q.get('explanation') or '', q.get('image') or '',
                                   q.get('judge_mode') or 1, bid, _ask, only)
        old = conn.execute("""SELECT id FROM wrong_questions
            WHERE user_id=? AND ref_qid=? AND source=? AND book_id=? AND mastered=0""",
            (uid, q['id'], src, bid)).fetchone()
        vals = (ua or '', now_str(), paper['subject'], q.get('explanation') or '',
                q.get('image') or '', int(q.get('judge_mode') or 1))
        if old:
            conn.execute("""UPDATE wrong_questions SET user_answer=?, added_at=?,
                subject=?, explanation=?, image=?, judge_mode=?,
                redo_times=COALESCE(redo_times,0)+1,
                wrong_count=COALESCE(wrong_count,0)+1,
                stage=0, mastered=0, mastery=0, next_review=? WHERE id=?""",
                vals + (ebb_next_date(0), old['id']))
            _wid = old['id']
        else:
            cur = conn.execute("""INSERT INTO wrong_questions
                (user_id,question_id,ref_qid,source,qtype,title,content,
                 option_a,option_b,option_c,option_d,answer,alt_answers,
                 user_answer,added_at,mastered,redo_times,
                 stage,next_review,review_count,wrong_count,
                 subject,explanation,image,judge_mode,book_id)
                VALUES (?,NULL,?,?,?,?,?,?,?,?,?,?,?,?,?,0,0,0,?,0,1,?,?,?,?,?)""",
                 (uid, q['id'], src, q['qtype'], q.get('title') or '', q.get('content') or '',
                  q.get('option_a') or '', q.get('option_b') or '',
                  q.get('option_c') or '', q.get('option_d') or '',
                  q.get('answer') or '', q.get('alt_answers') or '',
                  ua or '', now_str(), ebb_init_new(),
                  paper['subject'], q.get('explanation') or '', q.get('image') or '',
                  int(q.get('judge_mode') or 1), bid))
            _wid = cur.lastrowid
        if _ask and _wid:
            _wb_pending_add(_wid)
        return _wid
    except Exception:
        return None

def _res_norm_problem(d):
    """把编辑页/JSON 的一道题规范化（沿用平台试卷答案规则）"""
    qt = (d.get('qtype') or 'choice').strip()
    if qt not in RES_QTYPES:
        qt = 'choice'
    ans = (d.get('answer') or '').strip()
    alt = ''
    mode = 1
    try:
        mode = int(d.get('judge_mode') or 1)
    except Exception:
        mode = 1
    if mode not in (1, 2, 3):
        mode = 1
    if qt == 'choice':
        ans = ''.join(c for c in ans.upper() if c in 'ABCDEFGH')
    elif qt == 'fill':
        alt = ans if mode != 1 else normalize_alt(ans)
        ans = (alt.split('||')[0] if alt else '')
    elif qt == 'special':
        alt = normalize_alt(ans)
        ans = (alt.split('||')[0] if alt else '')
    else:
        ans = ''
    try:
        score = _score2(d.get('score'))
    except Exception:
        score = 10.0
    # SUBQ_OPT_V1：小问数据必须原样回传，否则编辑器保存一次就把小问清空
    _pr = d.get('parts')
    if isinstance(_pr, list):
        _pr = _json.dumps(_pr, ensure_ascii=False)
    _pr = (_pr or '').strip() if isinstance(_pr, str) else ''
    if _pr:
        try:
            _pp = _json.loads(_pr)
        except Exception:
            _pp = []
        if not isinstance(_pp, list):
            _pp = []
        if _pp and qt == 'choice':
            # 主答案只保留第 1 问，否则 "DCB" 会被当成多选题渲染
            _a0 = str((_pp[0] or {}).get('ans') or '').strip().upper()
            if _a0:
                ans = ''.join(c for c in _a0 if c in 'ABCDEFGH') or ans
        _pr = _json.dumps(_pp, ensure_ascii=False) if _pp else ''
    return {
        'qtype': qt, 'title': (d.get('title') or '').strip(),
        'content': (d.get('content') or '').strip(),
        'option_a': (d.get('option_a') or '').strip(),
        'option_b': (d.get('option_b') or '').strip(),
        'option_c': (d.get('option_c') or '').strip(),
        'option_d': (d.get('option_d') or '').strip(),
        'answer': ans, 'alt_answers': alt,
        'judge_mode': mode, 'rubric': (d.get('rubric') or '').strip(),
        'explanation': (d.get('explanation') or '').strip(),
        'image': (d.get('image') or '').strip(),
        # SCORE_IMPORT_V1：分值统一由 _score2 规范化（0~10000），不再二次截断到 100
        'score': score,
        'parts': _pr,
    }


def _res_problem_from_parsed(p):
    """parse_config_text() 的产物 -> 统一题目 dict"""
    try:
        score = _score2(p.get('score'))
    except Exception:
        score = 10.0
    return {
        'qtype': p.get('qtype') or 'choice',
        'title': p.get('title') or '', 'content': p.get('content') or '',
        'option_a': p.get('option_a') or '', 'option_b': p.get('option_b') or '',
        'option_c': p.get('option_c') or '', 'option_d': p.get('option_d') or '',
        'answer': p.get('answer') or '', 'alt_answers': p.get('alt_answers') or '',
        'judge_mode': p.get('judge_mode') or 1, 'rubric': p.get('rubric') or '',
        'explanation': p.get('explanation') or '', 'image': p.get('image') or '',
        # SCORE_IMPORT_V1：分值统一由 _score2 规范化（0~10000），不再二次截断到 100
        'score': score,
        # SUBQ_OPT_V1：这里原来漏传 parts，导致导入的小问结构在落库前被丢掉
        'parts': p.get('parts') or '',
    }


def _res_check_problems(problems):
    """返回错误列表"""
    errs = []
    if not problems:
        return ['没有解析到任何有效题目']
    for i, q in enumerate(problems, 1):
        if not q['content']:
            errs.append('第 %d 题题干为空' % i)
        _sp2 = (q.get('qtype') == 'special' and str(q.get('judge_mode') or 1) == '2'
                and bool(parse_rubric(q.get('rubric') or '')))
        if q['qtype'] != 'subjective' and not q['answer'] and not _sp2:
            errs.append('第 %d 题缺答案' % i)
        if q['qtype'] == 'choice' and not _res_opts(q):
            errs.append('第 %d 题选择题缺选项' % i)
    return errs


def _res_questions_from_request():
    """新建/编辑页：优先图形化 JSON，其次文本配置（与平台试卷同格式）"""
    raw = (request.form.get('questions_json') or '').strip()
    if raw:
        try:
            data = _res_json.loads(raw)
            if not isinstance(data, list):
                return None, ['题目数据格式错误']
            return [_res_norm_problem(x) for x in data], []
        except Exception as e:
            return None, ['题目数据解析失败：%s' % str(e)[:80]]
    text = request.form.get('config_text') or ''
    sep = (request.form.get('config_sep') or '::').strip()
    if sep not in ('::', '|', ';;'):
        sep = '::'
    parsed, errs = parse_config_text(text, sep)
    problems = [_res_problem_from_parsed(p) for p in parsed]
    return problems, errs + _res_check_problems(problems)


def _res_insert_questions(conn, pid, problems):
    for idx, q in enumerate(problems):
        if (q.get('qtype') == 'special' and str(q.get('judge_mode') or 1) == '2'
                and not (q.get('answer') or '').strip()):
            _ri = parse_rubric(q.get('rubric') or '')
            if _ri:
                q['answer'] = _ri[0][0][0]
        conn.execute("""INSERT INTO res_questions
            (paper_id,sort,qtype,title,content,option_a,option_b,option_c,option_d,
             answer,alt_answers,judge_mode,rubric,explanation,image,score,parts)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (pid, idx, q['qtype'], q['title'], q['content'],
             q['option_a'], q['option_b'], q['option_c'], q['option_d'],
             q['answer'], q['alt_answers'], q['judge_mode'], q['rubric'],
              q['explanation'], q['image'], q['score'], (q.get('parts') or None)))


def _res_insert_paper(conn, meta, problems, uid, uname):
    subject = meta.get('subject') or ''
    grade = meta.get('grade') or ''
    if subject not in RES_SUBJECTS:
        return None, '科目「%s」不在允许的科目内' % subject
    if grade not in RES_GRADES:
        return None, '年级「%s」不是 7上/7下/8上/8下/9上/9下' % grade
    if not (meta.get('title') or '').strip():
        return None, '标题为空'
    errs = _res_check_problems(problems)
    if errs:
        return None, '；'.join(errs[:4])
    for attempt in range(5):
        code, sc, gc, seq = _res_next_code(conn, subject, grade)
        try:
            cur = conn.execute("""INSERT INTO res_papers
                (code,subject,subject_code,grade,grade_code,seq,title,description,image,
                 creator_id,creator_name,created_at)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                (code, subject, sc, grade, gc, seq, meta['title'].strip(),
                 meta.get('description', ''), meta.get('image', ''), uid, uname, _res_now()))
            pid = cur.lastrowid
            _res_insert_questions(conn, pid, problems)
            conn.commit()
            return pid, None
        except sqlite3.IntegrityError:
            conn.rollback()
            continue
    return None, '编号生成冲突，请重试'


RES_TEMPLATE = r"""你是一个平台的题目转换助手：
请一定写完整简单易懂的题目解析，且在用户无特殊说明时禁止擅自更改或不写解析。
请回答前先问用户要出到网站上的哪里（题库 / 文本快速录题 / 校本资源批量导入 / 比赛或试卷出题 / 试卷），各处要求不同。
不要猜不懂的地方：第一遍先给出你识别/已知的题目信息让用户浏览纠错，仅在用户明确同意后才开始转换。
把配图给用户；解析要写出「为什么这么做」和完整过程，不要只给结论；仔细检查答案、不要盲信原题答案，发现错误及时提出。
一道题有多个空请出成多小题，不要滥用 special judge。
# 校本资源批量导入模板（UTF-8）

【文件结构】
- 每份试卷之间用单独一行 ==== 分隔（试卷信息全写完后再分割）。
- 试卷元信息写在题目行之前，每行一项：
  标题: 试卷标题
  科目: 数学
  年级: 7上
- 科目可填：语文、数学、英语、物理、化学、生物、历史、地理、政治。
- 年级必须是 7上/7下/8上/8下/9上/9下 中的一个。

【本页（校本资源批量导入）与「标准统一格式」的不同】
1. 题干字段仍是标准的 类型::题名::题干::答案::分值；但本页可以一次导入多份试卷，用单独一行 ==== 分隔，试卷信息（标题/科目/年级）写在题目行之前。
2. 行尾的 ::%科目 和 ::^难度 在校本导入里会被忽略——科目/年级以试卷信息为准（那是题库导入专用标记）。
3. ::#解析 仍生效，会存进题目的解析且必须写完整；::@评分标准 供主观题自评。
4. 本页支持 T00007 10 引用题库已审核题（题库导入页不支持）。
5. 多小问写法与标准一致：题干写 [1][2]、答案用 ||、分值用逗号；选择题每问选项各写一组、组内用 || 拆。收藏到错题本时可按小问选择。
6. 年级应是 7上/7下/8上/8下/9上/9下 中的一个。
7. 有多个空的题必须出成多小问并把每问答案写进答案段，禁止把答案只写进解析——否则会全部判成 0 分。

【题目行格式（与题库、试卷、比赛完全相同，请完整阅读）】

【统一导入格式 · 全平台通用】

一、基本规则
1. 每行一道题，# 开头的行是注释，会被跳过。
2. 字段之间用两个冒号 :: 分隔，单冒号 : 无效；不要用中文冒号 ：。
3. 每行固定 5 个必填字段，顺序：类型::题名::题干::答案::分值。
4. 题名不能为空，建议 10 字以内。
5. 题干可写 $...$ 行内公式、$$...$$ 独立公式；题干内换行写成 \n，不要真的换行。
6. 分值是数字，可带小数，如 10、2.5。

二、七种题型的答案写法
【C 选择题】
格式：C::题名::题干::答案::分值::A选项::B选项::C选项::D选项
答案只写 A、B、C、D 中的一个字母，不写「B选项」「答案B」。
例：C::有理数加法::计算 $(-12)+7$::A::10::-5::-19::19::A

【F 填空题·精确匹配】
格式：F::题名::题干::答案::分值
多个等价答案用分号 ; 分隔，命中任意一个即判对。
例：F::科学记数法::用科学记数法表示 $0.000308$::3.08×10^-4;3.08e-4::10

【F2 填空题·数值区间】
格式：F2::题名::题干::规则::分值
规则写法：-1<x<0、0<=x<=100、>=60、x<=-3、-1~0。
例：F2::负有理数::写出一个大于-1且小于0的负有理数::-1<x<0::10

【F3 填空题·关键词组】
格式：F3::题名::题干::规则::分值
规则写法：&& 分隔多个要点组，组内用 | 分隔同义词，每组都要命中一个。
例：F3::负数意义::-30g 表示什么::少|不足|低于&&30::10

【J 解答题·关键串】
格式：J::题名::题干::关键串::分值
学生作答中包含任意一个关键串即判对；多个关键串用分号 ; 分隔。
例：J::分数加法::计算 $\frac{1}{2}+\frac{1}{3}$ 等于多少::5/6;六分之五::10

【J2 解答题·给分点】
格式：J2::题名::题干::给分点::分值
给分点写法：关键串@分值；多个给分点用 § 分隔（也可用 ;;），不要用单竖线 | —— 绝对值 |x| 里的竖线会被误判。
全部给分点命中（拿满分）才算 AC、才计入估值。
例：J2::古诗默写::默写《静夜思》前两句::床前明月光@5§疑是地上霜@5::10

【S 主观题·学生自评】
格式：S::题名::题干::::分值
答案段留空：题名、题干、分值之间连写两个 ::，答案段不写任何内容。
学生提交后看解析和评分标准自己打分；未判完下次可继续判。
例：S::证明题::证明三角形内角和180度，写出完整过程::::20

三、多小问（一题多问）怎么写
1. 在题干里用 [1][2][3] 标出每一问。
2. 在答案段用双竖线 || 按顺序写出每一问的答案。
3. 在分值段用逗号 , 按顺序写出每一问的分值；不写逗号则平均分配。
4. 小问答案必须用双竖线 ||；给分点之间只用 §（或 ;;），单竖线 | 仅用于绝对值 |x| 这类数学写法。
5. 选择题也能多小问：在 4 个选项字段里各写一组，每组内部用 || 按小问顺序拆开，段数必须等于小问数。
   格式：C::题名::题干::答案1||答案2::分值1,分值2::A组1||A组2::B组1||B组2::C组1||C组2::D组1||D组2
   例：C::阅读三问::...[1]问一[2]问二::D||C::2,3::甲1||甲2::乙1||乙2::丙1||丙2::丁1||丁2
例：J::二次函数::$[1]$求对称轴[2]$求顶点::x=1||(1,-4)::5,5

三之二、答案必须写进「答案段」（最严重错误，务必遵守）
- 选择题、填空题（F/F2/F3）、解答题（J/J2）必须有非空答案段，按上面格式写。
- 有多个空/多小问时，每一问的答案都要写进答案段并用 || 分隔；禁止把答案只写在 ::#解析 里。
- 只有真正无法机器判定的题（如要求写出完整证明过程）才用 S；S 的答案段才留空，并用 ::@评分标准 写明给分点。
- 答案段为空而题型不是 S，会导致系统把答对的题判成 0 分——绝对禁止。
- 等价答案写进答案段用分号 ; 分隔（如 ④ 与 4、10 与 -4），不要依赖解析兜底。

四、行尾可选标记（写在行尾，多个标记顺序随意）
::#解析内容   本题解析，报告页开启「显示解析」后可见；必须写完整、简单易懂、含推导过程
::@评分标准   主观题自评标准，学生作答完成后才显示
::%科目       题库用，如 ::%数学；不写默认「未分类」
::^难度       题库用，如 ::^入门；不写默认「入门」
难度可填：入门、普及−、普及/提高−、普及+/提高、提高+/省选−、省选/NOI−、NOI/NOI+/CTSC

五、引用题库已有题
格式：T题号 分值
例：T00007 10
只能引用题库中已审核通过的选择题、填空题、解答题。

六、最容易写错的 7 处
1. 用单冒号 : 或中文冒号 ：分隔 → 必须双冒号 ::
2. 选择题答案写「B选项」→ 只写字母 B
3. 小问答案用单竖线 | → 必须双竖线 ||；给分点分隔符改用 §
4. 主观题答案段写「无」或 0 → 必须留空，连写两个 ::
5. 题干里真的换行 → 改写成 \n
6. 多小问选择题只写一组选项 → 必须写 4 组，每组用 || 拆成和小问数一样多的段
7. 把答案只写进 ::#解析、答案段留空（非 S 题）→ 必须把答案写进答案段，解析里也要写完整过程

【完整示例（可直接复制修改）】
====
标题: 七年级上册数学测验
科目: 数学
年级: 7上
C::有理数加法::计算 $(-12)+7$::A::10::-5::-19::19::A::#异号相加取绝对值较大者的符号
F::科学记数法::用科学记数法表示 $0.000308$::3.08×10^-4;3.08e-4::10::#小数点右移4位
J::分数加法::计算 $\frac{1}{2}+\frac{1}{3}$ 等于多少::5/6;六分之五::10::#先通分再相加
J::两个空::$[1]$求对称轴[2]$求顶点::x=1||(1,-4)::5,5::#配方后读出顶点
S::证明题::证明三角形内角和180度，写出完整过程::::20::@每步推理4分，结论4分
====
"""


def _res_parse_import_text(text):
    """==== 分卷 -> (meta, problems) 列表；题目解析复用平台试卷的 parse_config_text"""
    papers, errors = [], []
    for blk in re.split(r'^\s*={4,}\s*$', text or '', flags=re.M):
        meta = {'title': '', 'subject': '', 'grade': '', 'description': '',
                'image': '', 'sep': '::'}
        body = []
        for line in blk.split('\n'):
            st = line.strip()
            m = re.match(r'^(标题|科目|年级|说明|配图|分隔符)\s*[:：]\s*(.*)$', st)
            if m:
                key = {'标题': 'title', '科目': 'subject', '年级': 'grade',
                       '说明': 'description', '配图': 'image', '分隔符': 'sep'}[m.group(1)]
                meta[key] = m.group(2).strip()
            else:
                body.append(line)
        sep = meta['sep'] if meta['sep'] in ('::', '|', ';;') else '::'
        parsed, errs = parse_config_text('\n'.join(body), sep)
        problems = [_res_problem_from_parsed(p) for p in parsed]
        if not (meta['title'] or problems):
            continue
        errors.extend(errs)
        papers.append((meta, problems))
    return papers, errors


# ---------------- 列表 / 搜索 ----------------
@app.route('/res')
@login_required
def res_index():
    subject = (request.args.get('subject') or '').strip()
    grade = (request.args.get('grade') or '').strip()
    kw = (request.args.get('q') or '').strip()
    sql = "SELECT * FROM res_papers WHERE 1=1"
    args = []
    if subject in RES_SUBJECTS:
        sql += " AND subject=?"; args.append(subject)
    if grade in RES_GRADES:
        sql += " AND grade=?"; args.append(grade)
    if kw:
        sql += " AND (title LIKE ? OR code LIKE ? OR description LIKE ?)"
        args += ['%' + kw + '%'] * 3
    sql += " ORDER BY id DESC"
    conn = get_db()
    rows = conn.execute(sql, args).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d['qcount'] = conn.execute("SELECT COUNT(*) c FROM res_questions WHERE paper_id=?", (r['id'],)).fetchone()['c']
        d['total_score'] = conn.execute("SELECT COALESCE(SUM(score),0) s FROM res_questions WHERE paper_id=?", (r['id'],)).fetchone()['s']
        out.append(d)
    conn.close()
    return render_template('res_index.html', papers=out,
                           subjects=list(RES_SUBJECTS.keys()), grades=list(RES_GRADES.keys()),
                           subject=subject, grade=grade, kw=kw,
                           can_edit=_res_can_edit(), is_admin=_res_can_delete())


# ---------------- 授权管理（仅主管理员） ----------------
@app.route('/res/auth', methods=['GET', 'POST'])
@login_required
def res_auth():
    if not _res_can_delete():
        flash('仅主管理员可管理校本资源授权')
        return redirect(url_for('res_index'))
    conn = get_db()
    if request.method == 'POST':
        uid = request.form.get('uid', '')
        act = request.form.get('action', '')
        try:
            u = conn.execute("SELECT * FROM users WHERE id=?", (int(uid),)).fetchone()
        except Exception:
            u = None
        if not u:
            flash('用户不存在')
        elif u['student_id'] == 'admin':
            flash('主管理员无需授权')
        elif act == 'grant':
            conn.execute("UPDATE users SET can_paper=1 WHERE id=?", (u['id'],))
            _sys_notify(conn, u['id'], '权限变更通知', '管理员已授予你「添加校本试卷」权限。',
                        kind='perm', sender_id=current_user.id)
            conn.commit(); flash('已授权 %s 可添加校本试卷' % (u['name'] or u['student_id']))
        elif act == 'revoke':
            conn.execute("UPDATE users SET can_paper=0 WHERE id=?", (u['id'],))
            _sys_notify(conn, u['id'], '权限变更通知', '管理员已收回你的「添加校本试卷」权限。',
                        kind='perm', sender_id=current_user.id)
            conn.commit(); flash('已收回 %s 的校本试卷权限' % (u['name'] or u['student_id']))
        conn.close()
        return redirect(url_for('res_auth'))
    users = conn.execute("SELECT id,student_id,name,is_subadmin,can_paper FROM users WHERE student_id<>'admin' ORDER BY id").fetchall()
    conn.close()
    return render_template('res_auth.html', users=users)


# ---------------- 新建 / 编辑 ----------------
def _res_meta_from_form():
    return {
        'title': (request.form.get('title') or '').strip(),
        'subject': (request.form.get('subject') or '').strip(),
        'grade': (request.form.get('grade') or '').strip(),
        'description': (request.form.get('description') or '').strip(),
        'image': (request.form.get('image_name') or '').strip(),
    }


def _res_cover_upload(meta):
    f = request.files.get('image')
    if f and f.filename:
        nm = _res_save_image(f)
        if not nm:
            return '配图格式不支持（仅 jpg/png/gif/webp/bmp）'
        meta['image'] = nm
    return None


@app.route('/res/new', methods=['GET', 'POST'])
@login_required
def res_new():
    deny = _res_need_edit()
    if deny: return deny
    if request.method == 'POST':
        meta = _res_meta_from_form()
        err = _res_cover_upload(meta)
        problems, errs = _res_questions_from_request()
        if err: errs = [err] + errs
        if meta['subject'] not in RES_SUBJECTS or meta['grade'] not in RES_GRADES or not meta['title']:
            errs = ['科目 / 年级 / 标题不合法'] + errs
        if errs:
            flash('；'.join(errs[:4]))
            return render_template('res_edit.html', meta=meta, qs=problems or [],
                                   subjects=list(RES_SUBJECTS.keys()), grades=list(RES_GRADES.keys()),
                                   qtypes=RES_QTYPES, qkeys=RES_QTYPE_KEYS,
                                   editing=False, pid=None, fmt=RES_TEMPLATE,
                                   config_text=request.form.get('config_text') or '')
        conn = get_db()
        pid, err = _res_insert_paper(conn, meta, problems, current_user.id,
                                     current_user.name or current_user.student_id)
        code = ''
        if pid:
            code = conn.execute("SELECT code FROM res_papers WHERE id=?", (pid,)).fetchone()['code']
        conn.close()
        if err:
            flash(err)
            return render_template('res_edit.html', meta=meta, qs=problems or [],
                                   subjects=list(RES_SUBJECTS.keys()), grades=list(RES_GRADES.keys()),
                                   qtypes=RES_QTYPES, qkeys=RES_QTYPE_KEYS,
                                   editing=False, pid=None, fmt=RES_TEMPLATE,
                                   config_text=request.form.get('config_text') or '')
        flash('试卷已添加，编号 ' + code + '。可在试卷页逐题上传配图。')
        return redirect(url_for('res_detail', pid=pid))
    return render_template('res_edit.html', meta={}, qs=[],
                           subjects=list(RES_SUBJECTS.keys()), grades=list(RES_GRADES.keys()),
                           qtypes=RES_QTYPES, qkeys=RES_QTYPE_KEYS,
                           editing=False, pid=None, fmt=RES_TEMPLATE, config_text='')


@app.route('/res/paper/<int:pid>/edit', methods=['GET', 'POST'])
@login_required
def res_edit(pid):
    deny = _res_need_edit()
    if deny: return deny
    conn = get_db()
    p = conn.execute("SELECT * FROM res_papers WHERE id=?", (pid,)).fetchone()
    if not p:
        conn.close(); flash('试卷不存在'); return redirect(url_for('res_index'))
    if not _res_can_touch(conn, pid):
        conn.close(); flash('只能编辑自己添加的试卷'); return redirect(url_for('res_detail', pid=pid))
    ctx = dict(subjects=list(RES_SUBJECTS.keys()), grades=list(RES_GRADES.keys()),
               qtypes=RES_QTYPES, qkeys=RES_QTYPE_KEYS, editing=True, pid=pid,
               fmt=RES_TEMPLATE, config_text='')
    if request.method == 'POST':
        meta = _res_meta_from_form()
        err = _res_cover_upload(meta)
        problems, errs = _res_questions_from_request()
        if err: errs = [err] + errs
        if meta['subject'] not in RES_SUBJECTS or meta['grade'] not in RES_GRADES or not meta['title']:
            errs = ['科目 / 年级 / 标题不合法'] + errs
        if errs:
            conn.close(); flash('；'.join(errs[:4]))
            ctx.update(meta=meta, qs=problems or [], config_text=request.form.get('config_text') or '')
            return render_template('res_edit.html', **ctx)
        if p['subject'] != meta['subject'] or p['grade'] != meta['grade']:
            code, sc, gc, seq = _res_next_code(conn, meta['subject'], meta['grade'])
            while conn.execute("SELECT id FROM res_papers WHERE code=? AND id<>?", (code, pid)).fetchone():
                seq += 1
                code = '%s%s%05d' % (sc, gc, seq)
            conn.execute("""UPDATE res_papers SET code=?,subject=?,subject_code=?,grade=?,grade_code=?,seq=?
                WHERE id=?""", (code, meta['subject'], sc, meta['grade'], gc, seq, pid))
        conn.execute("""UPDATE res_papers SET title=?,description=?,image=? WHERE id=?""",
                     (meta['title'], meta['description'], meta['image'], pid))
        conn.execute("DELETE FROM res_questions WHERE paper_id=?", (pid,))
        _res_insert_questions(conn, pid, problems)
        conn.commit(); conn.close()
        flash('试卷已更新')
        return redirect(url_for('res_detail', pid=pid))
    qs = [_res_qdict(r) for r in conn.execute(
        "SELECT * FROM res_questions WHERE paper_id=? ORDER BY sort,id", (pid,)).fetchall()]
    conn.close()
    ctx.update(meta=dict(p), qs=qs)
    return render_template('res_edit.html', **ctx)


@app.route('/res/paper/<int:pid>/delete', methods=['POST'])
@login_required
def res_delete(pid):
    if not _res_can_delete():
        flash('仅主管理员可删除校本试卷')
        return redirect(url_for('res_detail', pid=pid))
    conn = get_db()
    conn.execute("DELETE FROM res_questions WHERE paper_id=?", (pid,))
    conn.execute("DELETE FROM res_papers WHERE id=?", (pid,))
    conn.execute("DELETE FROM res_attempts WHERE paper_id=?", (pid,))
    conn.commit(); conn.close()
    flash('试卷已删除（已收进错题本的题目快照仍保留，可继续重练）')
    return redirect(url_for('res_index'))


# ---------------- 配图：逐题直接上传 ----------------
@app.route('/res/upload_image', methods=['POST'])
@login_required
def res_upload_image():
    """AJAX：新题 / 封面先上传拿文件名"""
    deny = _res_need_edit()
    if deny: return jsonify({'ok': False, 'msg': '无权限'})
    f = request.files.get('image') or request.files.get('file')
    if not f or not f.filename:
        return jsonify({'ok': False, 'msg': '未选择文件'})
    nm = _res_save_image(f)
    if not nm:
        return jsonify({'ok': False, 'msg': '仅支持 jpg/png/gif/webp/bmp'})
    return jsonify({'ok': True, 'name': nm, 'url': '/uploads/' + nm})


@app.route('/res/q/<int:qid>/image', methods=['POST'])
@login_required
def res_q_image(qid):
    """AJAX：试卷页逐题配图，上传即生效"""
    if not _res_can_edit():
        return jsonify({'ok': False, 'msg': '无权限'})
    conn = get_db()
    row = conn.execute("""SELECT q.id, p.id pid, p.creator_id FROM res_questions q
        JOIN res_papers p ON p.id=q.paper_id WHERE q.id=?""", (qid,)).fetchone()
    if not row:
        conn.close(); return jsonify({'ok': False, 'msg': '题目不存在'})
    if not _res_can_delete() and row['creator_id'] != current_user.id:
        conn.close(); return jsonify({'ok': False, 'msg': '只能给自己添加的试卷配图'})
    f = request.files.get('image')
    if not f or not f.filename:
        conn.close(); return jsonify({'ok': False, 'msg': '未选择文件'})
    nm = _res_save_image(f)
    if not nm:
        conn.close(); return jsonify({'ok': False, 'msg': '仅支持 jpg/png/gif/webp/bmp'})
    conn.execute("UPDATE res_questions SET image=?, images=? WHERE id=?",
                 (nm, json.dumps([nm], ensure_ascii=False), qid))
    conn.commit(); conn.close()
    return jsonify({'ok': True, 'name': nm, 'url': '/uploads/' + nm})


@app.route('/res/q/<int:qid>/image/remove', methods=['POST'])
@login_required
def res_q_image_remove(qid):
    if not _res_can_edit():
        return jsonify({'ok': False, 'msg': '无权限'})
    conn = get_db()
    row = conn.execute("""SELECT q.id, p.creator_id FROM res_questions q
        JOIN res_papers p ON p.id=q.paper_id WHERE q.id=?""", (qid,)).fetchone()
    if not row:
        conn.close(); return jsonify({'ok': False, 'msg': '题目不存在'})
    if not _res_can_delete() and row['creator_id'] != current_user.id:
        conn.close(); return jsonify({'ok': False, 'msg': '只能改自己添加的试卷'})
    conn.execute("UPDATE res_questions SET image='', images='[]' WHERE id=?", (qid,))
    conn.commit(); conn.close()
    return jsonify({'ok': True})


@app.route('/res/paper/<int:pid>/cover', methods=['POST'])
@login_required
def res_cover(pid):
    """AJAX：试卷页直接更换封面配图"""
    if not _res_can_edit():
        return jsonify({'ok': False, 'msg': '无权限'})
    conn = get_db()
    p = conn.execute("SELECT id, creator_id FROM res_papers WHERE id=?", (pid,)).fetchone()
    if not p:
        conn.close(); return jsonify({'ok': False, 'msg': '试卷不存在'})
    if not _res_can_delete() and p['creator_id'] != current_user.id:
        conn.close(); return jsonify({'ok': False, 'msg': '只能改自己添加的试卷'})
    f = request.files.get('image')
    if not f or not f.filename:
        conn.close(); return jsonify({'ok': False, 'msg': '未选择文件'})
    nm = _res_save_image(f)
    if not nm:
        conn.close(); return jsonify({'ok': False, 'msg': '仅支持 jpg/png/gif/webp/bmp'})
    conn.execute("UPDATE res_papers SET image=? WHERE id=?", (nm, pid))
    conn.commit(); conn.close()
    return jsonify({'ok': True, 'name': nm, 'url': '/uploads/' + nm})


@app.route('/res/parse_text', methods=['POST'])
@login_required
def res_parse_text():
    """AJAX：把平台试卷格式的文本转成题目，追加到编辑页"""
    if not _res_can_edit():
        return jsonify({'ok': False, 'msg': '无权限'})
    text = request.form.get('text') or ''
    sep = request.form.get('sep') or '::'
    if sep not in ('::', '|', ';;'):
        sep = '::'
    parsed, errs = parse_config_text(text, sep)
    problems = [_res_problem_from_parsed(p) for p in parsed]
    errs = errs + _res_check_problems(problems) if problems else errs or ['没有解析到题目']
    return jsonify({'ok': not errs, 'questions': problems, 'errors': errs})


# ---------------- 预览 / 收藏 ----------------
@app.route('/res/paper/<int:pid>')
@login_required
def res_detail(pid):
    conn = get_db()
    p = conn.execute("SELECT * FROM res_papers WHERE id=?", (pid,)).fetchone()
    if not p:
        conn.close(); flash('试卷不存在'); return redirect(url_for('res_index'))
    qs = [_res_qdict(r) for r in conn.execute(
        "SELECT * FROM res_questions WHERE paper_id=? ORDER BY sort,id", (pid,)).fetchall()]
    conn.close()
    conn2 = get_db()
    _books = _wb_list(conn2, current_user.id)
    conn2.close()
    return render_template('res_detail.html', p=p, qs=qs, qtypes=RES_QTYPES,
                           books=_books, uas={},
                           can_edit=_res_can_edit(), is_admin=_res_can_delete())


@app.route('/res/paper/<int:pid>/collect', methods=['POST'])
@login_required
def res_collect(pid):
    """整卷 / 指定题收藏到所选错题本"""
    conn = get_db()
    p = conn.execute("SELECT * FROM res_papers WHERE id=?", (pid,)).fetchone()
    if not p:
        conn.close(); flash('试卷不存在'); return redirect(url_for('res_index'))
    qids = [int(str(x).split(':', 1)[0]) for x in request.form.getlist('qids')
            if str(x).split(':', 1)[0].isdigit()]
    # SELECT_V1：支持「题号:小问序号」只收指定小问
    part_pick = {}
    for raw in request.form.getlist('qids'):
        if ':' in str(raw):
            try:
                _q, _ps = str(raw).split(':', 1)
                _set = {int(x) for x in _ps.split(',') if x.strip().isdigit()}
                if _set:
                    part_pick[int(_q)] = _set
            except Exception:
                pass
    sql = "SELECT * FROM res_questions WHERE paper_id=? ORDER BY sort,id"
    qs = [dict(r) for r in conn.execute(sql, (pid,)).fetchall()]
    if qids:
        qs = [q for q in qs if q['id'] in qids]
    bid, books = _wb_resolve(conn, current_user.id, request.form.get('book_id'))
    for q in qs:
        _res_add_wrong(conn, current_user.id, _res_qdict(q), '', p,
                       book_id=bid, only=part_pick.get(q['id']))
    conn.commit(); conn.close()
    flash('已把 %d 道题收进错题本' % len(qs))
    return redirect(url_for('wrong_book', book=bid))


# ---------------- 做题草稿 ----------------
@app.route('/res/paper/<int:pid>/draft', methods=['POST'])
@login_required
def res_draft(pid):
    """RES_DRAFT_V1：参照 paper_draft，保存当前用户的作答草稿（不存自判）。"""
    conn = get_db()
    if not conn.execute("SELECT 1 FROM res_papers WHERE id=?", (pid,)).fetchone():
        conn.close(); return jsonify({'ok': False, 'msg': 'no paper'})
    try:
        data = request.get_json(force=True) or {}
    except Exception:
        data = request.form.to_dict()
    # 乱序到达的旧请求不得覆盖较新的作答
    try:
        _cts = float(data.get('__ts') or 0)
    except Exception:
        _cts = 0
    if _cts > 0:
        try:
            _stamp = datetime.fromtimestamp(_cts / 1000.0).strftime('%Y-%m-%d %H:%M:%S.%f')
        except Exception:
            _stamp = now_str()
    else:
        _stamp = now_str()
    _ids = {r[0] for r in conn.execute(
        "SELECT id FROM res_questions WHERE paper_id=?", (pid,)).fetchall()}
    n = 0
    for k, v in data.items():
        if not k.isdigit() or int(k) not in _ids:
            continue
        conn.execute("""INSERT INTO res_drafts (paper_id,user_id,problem_id,answer,updated_at)
            VALUES (?,?,?,?,?)
            ON CONFLICT(paper_id,user_id,problem_id) DO UPDATE SET
              answer=excluded.answer, updated_at=excluded.updated_at
            WHERE excluded.updated_at >= IFNULL(res_drafts.updated_at,'')""",
            (pid, current_user.id, int(k), (str(v) or '')[:8000], _stamp))
        n += 1
    conn.commit(); conn.close()
    return jsonify({'ok': True, 'saved': n})


# ---------------- 做题 ----------------
@app.route('/res/paper/<int:pid>/take', methods=['GET', 'POST'])
@login_required
def res_take(pid):
    """交卷只判分，不自动塞错题；结果页询问是否加入、加入哪个本"""
    conn = get_db()
    p = conn.execute("SELECT * FROM res_papers WHERE id=?", (pid,)).fetchone()
    if not p:
        conn.close(); flash('试卷不存在'); return redirect(url_for('res_index'))
    qs = [_res_qdict(r) for r in conn.execute(
        "SELECT * FROM res_questions WHERE paper_id=? ORDER BY sort,id", (pid,)).fetchall()]
    if request.method == 'POST':
        # RES_PICK_V1：只判勾选的题；回退到旧页面（无 pick_mode）时保持全卷行为
        if request.form.get('pick_mode'):
            _picked = set()
            for _v in request.form.getlist('pick_q'):
                try:
                    _picked.add(int(_v))
                except Exception:
                    pass
            if not _picked:
                flash('请至少勾选一道题；点「全选」就是做全卷')
                return redirect(url_for('res_take', pid=pid))
            qs = [q for q in qs if q['id'] in _picked]
            if not qs:
                flash('所选题目不存在')
                return redirect(url_for('res_take', pid=pid))
        detail, score, total, wrong_items, uas = [], 0, 0, [], {}
        _sj_init_tables(conn)
        # SELFJUDGE_RETAKE_FIX_V1：重考先清掉本卷旧自判记录，避免自判分重复累加
        conn.execute("DELETE FROM self_judges WHERE kind='res' AND parent_id=? AND user_id=?",
                     (pid, current_user.id))
        for q in qs:
            key = 'q_%d' % q['id']
            if q['is_multi']:
                ua = ''.join(sorted(request.form.getlist(key)))
            else:
                ua = _form_subq_answer(q['id'])
            sc = float(q['score'] or 0)
            total += sc
            # RES_SUBJ_PART_V1：机器可判部分与主观自判部分拆开
            machine_sc, subj_items = _res_score_split(q, sc)
            ua2 = (ua or '').strip()
            if machine_sc > 0:
                try:
                    _got, _ac, ua2 = judge_scored(_res_judge_dict(q), ua, 1.0)
                    _ratio = float(_got or 0)
                    ok = bool(_ac)
                except Exception:
                    _ratio, ok = 0.0, False
                got_sc = round(min(machine_sc, _ratio * machine_sc), 1)
                score += got_sc
                if got_sc < machine_sc - 1e-9:
                    wrong_items.append(q['id'])
            else:
                got_sc, ok = 0.0, None
            uas[str(q['id'])] = ua2
            # 交卷后才写自判记录：整题主观 + 每个主观小问，各自独立打分
            _answers = subq_answers(ua2)
            for _pidx, _pscore, _pstem, _pans in subj_items:
                # SELFJUDGE_SHOW_FIX_V1：pidx=0 是整题主观题，作答=整题 ua2；
                # 旧写法 `0 < _pidx` 让整题作答永远落空 → 自判页显示「未作答」
                _pua = ua2 if _pidx == 0 else (_answers[_pidx - 1] if 0 < _pidx <= len(_answers) else '')
                # 题干/标题写进独立列（模板读 r.content / r.title）；
                # 解析列写真正的解析，旧写法把题干塞进 explanation → 解析栏显示题干
                if _pidx > 0:
                    _ptitle = '%s · 第%d问' % (q.get('title') or '主观题', _pidx)
                    _pcontent = _pstem or ''
                else:
                    _ptitle = q.get('title') or '主观题'
                    _pcontent = q.get('content') or ''
                _pexp = q.get('explanation') or ''
                _pgr = (q.get('rubric') or q.get('grading') or '')
                if _pans:
                    _pgr = ('参考答案：' + _pans + '\n' + _pgr).strip()
                conn.execute("""INSERT INTO self_judges
                    (kind,parent_id,user_id,problem_id,part_idx,attempt,answer,explanation,grading,full_score,created_at,title,content)
                    VALUES ('res',?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (pid, current_user.id, q['id'], _pidx, 1, _pua,
                     _pexp, _pgr, _pscore, _res_now(), _ptitle, _pcontent))
            detail.append({'q': q, 'ua': ua2, 'ok': ok, 'score': sc,
                           'got': got_sc, 'self': bool(subj_items)})
        _cur = conn.execute("""INSERT INTO res_attempts
            (user_id,paper_id,score,total,detail,created_at,judge_done) VALUES (?,?,?,?,?,?,?)""",
            (current_user.id, pid, score, total,
             _res_json.dumps([{'qid': d['q']['id'], 'ua': d['ua'], 'ok': d['ok']}
                              for d in detail], ensure_ascii=False), _res_now(),
             0 if _sj_pending(conn, 'res', pid, current_user.id) else 1))
        _aid = _cur.lastrowid
        # RES_DRAFT_V1：交卷后清掉草稿，避免下次进入误带旧答案
        conn.execute("DELETE FROM res_drafts WHERE paper_id=? AND user_id=?",
                     (pid, current_user.id))
        conn.commit()
        _pending = _sj_pending(conn, 'res', pid, current_user.id)
        books = _wb_list(conn, current_user.id)
        conn.close()
        if _pending:
            flash('已交卷，还有主观题待「看解析自判」，判完才出最终分')
            return redirect(url_for('res_selfjudge', pid=pid))
        return render_template('res_result.html', p=p, detail=detail, score=score,
                               total=total, wrong_items=wrong_items, uas=uas,
                               books=books, qtypes=RES_QTYPES)
    books = _wb_list(conn, current_user.id)
    if _sj_pending(conn, 'res', pid, current_user.id):
        flash('还有主观题未自判，可继续看解析打分')
    _edit_notices = _pb_notices_take(conn, 'res', pid, current_user.id)
    # RES_DRAFT_V1：读取草稿回填作答（不覆盖用户刚提交前的状态）
    _drafts = {}
    for d in conn.execute("SELECT problem_id,answer FROM res_drafts "
                          "WHERE paper_id=? AND user_id=?", (pid, current_user.id)).fetchall():
        _drafts[str(d['problem_id'])] = d['answer'] or ''
    conn.close()
    return render_template('res_take.html', p=p, qs=qs, qtypes=RES_QTYPES, books=books,
                           edit_notices=_edit_notices, saved=_drafts,
                           saved_any=bool(_drafts))


# ---------------- 批量导入 ----------------
@app.route('/res/paper/<int:pid>/result')
@login_required
def res_result(pid):
    """RES_RESULT_ROUTE_V1：交卷/自判后的结果页。
    历史上 url_for('res_result') 被引用却从未注册路由，导致自判完成跳 404；本路由补齐。"""
    conn = get_db()
    p = conn.execute("SELECT * FROM res_papers WHERE id=?", (pid,)).fetchone()
    if not p:
        conn.close(); flash('试卷不存在'); return redirect(url_for('res_index'))
    _att = conn.execute("SELECT * FROM res_attempts WHERE user_id=? AND paper_id=? "
                        "ORDER BY id DESC LIMIT 1", (current_user.id, pid)).fetchone()
    if not _att:
        conn.close(); flash('还没有作答记录'); return redirect(url_for('res_take', pid=pid))
    try:
        _saved = _res_json.loads(_att['detail'] or '[]')
    except Exception:
        _saved = []
    _qmap = {r['id']: r for r in conn.execute(
        "SELECT * FROM res_questions WHERE paper_id=?", (pid,)).fetchall()}
    detail, total, wrong_items, uas = [], 0, [], {}
    for d in _saved:
        q = _qmap.get(d.get('qid'))
        if not q:
            continue
        qd = _res_qdict(q)
        sc = float(q['score'] or 0)
        total += sc
        uas[str(q['id'])] = d.get('ua', '')
        # SELFJUDGE_RESULT_FIX_V1：结果页要合并自判分，否则自判满分仍显示「答错 0 分」
        _sj = conn.execute(
            "SELECT self_score FROM self_judges WHERE kind='res' AND parent_id=? "
            "AND user_id=? AND problem_id=?",
            (pid, current_user.id, q['id'])).fetchall()
        _sj_got = sum(float(r['self_score'] or 0) for r in _sj
                      if r['self_score'] is not None)
        _self = bool(_sj)
        _mach_got = sc if d.get('ok') else 0.0
        got = round(min(sc, _mach_got + _sj_got), 1)
        _ok = got >= sc - 1e-9
        if not _ok:
            wrong_items.append(q['id'])
        detail.append({'q': qd, 'ua': d.get('ua', ''), 'ok': _ok,
                       'score': sc, 'got': got, 'self': _self})
    books = _wb_list(conn, current_user.id)
    conn.close()
    return render_template('res_result.html', p=p, detail=detail,
                           score=int(_att['score'] or 0), total=total,
                           wrong_items=wrong_items, uas=uas, books=books, qtypes=RES_QTYPES)


@app.route('/res/paper/<int:pid>/selfjudge', methods=['GET', 'POST'])
@login_required
def res_selfjudge(pid):
    """校本主观题：看解析 -> 自评 -> 判完出分，未判完可续判。"""
    conn = get_db()
    _sj_init_tables(conn)
    p = conn.execute('SELECT * FROM res_papers WHERE id=?', (pid,)).fetchone()
    if not p:
        conn.close(); flash('试卷不存在'); return redirect(url_for('res_index'))
    if request.method == 'POST':
        rows = conn.execute("SELECT * FROM self_judges WHERE kind='res' AND parent_id=? "
                            "AND user_id=? AND self_score IS NULL",
                            (pid, current_user.id)).fetchall()
        for r in rows:
            raw = request.form.get('score_%d' % r['id'], '')
            if raw == '':
                continue
            try:
                v = float(raw)
            except Exception:
                continue
            v = max(0.0, min(v, float(r['full_score'] or 0)))
            conn.execute('UPDATE self_judges SET self_score=?, self_reason=?, judged_at=? WHERE id=?',
                         (v, request.form.get('reason_%d' % r['id'], '')[:2000], _res_now(), r['id']))
        left = _sj_pending(conn, 'res', pid, current_user.id)
        if not left:
            sub = conn.execute("SELECT coalesce(sum(self_score),0) FROM self_judges "
                               "WHERE kind='res' AND parent_id=? AND user_id=?",
                               (pid, current_user.id)).fetchone()[0] or 0
            _att = conn.execute("SELECT * FROM res_attempts WHERE user_id=? AND paper_id=? "
                                "ORDER BY id DESC LIMIT 1", (current_user.id, pid)).fetchone()
            obj = int(_att['score'] or 0) if _att else 0
            total_final = int(round(obj + float(sub)))
            conn.execute("UPDATE res_attempts SET score=?, judge_done=1 WHERE id=?",
                         (total_final, _att['id']))
            conn.commit(); conn.close()
            flash('自判完成，最终得分 %d' % total_final)
            return redirect(url_for('res_result', pid=pid))
        conn.commit()
        flash('已保存，还有 %d 题待判' % left)
        return redirect(url_for('res_selfjudge', pid=pid))
    rows = conn.execute("SELECT * FROM self_judges WHERE kind='res' AND parent_id=? "
                        "AND user_id=? AND self_score IS NULL ORDER BY id",
                        (pid, current_user.id)).fetchall()
    # SELFJUDGE_SHOW_FIX_V1：历史记录里 title/content/answer/explanation 可能为空或串位，
    # 一律以题源为准回填，作答从 res_attempts 补，保证老记录也能看到题干/作答/解析
    out = []
    _att = conn.execute("SELECT detail FROM res_attempts WHERE user_id=? AND paper_id=? "
                        "ORDER BY id DESC LIMIT 1", (current_user.id, pid)).fetchone()
    _att_detail = []
    if _att:
        try:
            _att_detail = _res_json.loads(_att['detail'] or '[]')
        except Exception:
            _att_detail = []
    for r in rows:
        d = dict(r)
        _part = int(r['part_idx'] or 0)
        _q = conn.execute("SELECT title,content,parts,explanation,rubric,answer FROM res_questions "
                          "WHERE id=?", (r['problem_id'],)).fetchone()
        if _q:
            _ps = parts_of(_q)
            if _part > 0 and 0 < _part <= len(_ps):
                d['content'] = _ps[_part - 1]['stem'] or d.get('content') or ''
                d['title'] = '%s · 第%d问' % (_q['title'] or '主观题', _part)
                if _ps[_part - 1].get('ans'):
                    d['grading'] = ('参考答案：' + _ps[_part - 1]['ans'] + '\n'
                                    + (d.get('grading') or '')).strip()
            else:
                d['content'] = _q['content'] or d.get('content') or ''
                d['title'] = _q['title'] or d.get('title') or '主观题'
            d['explanation'] = _q['explanation'] or d.get('explanation') or ''
            if not (d.get('grading') or '').strip():
                d['grading'] = _q['rubric'] or ''
        if not (d.get('answer') or '').strip():
            for _d in _att_detail:
                if _d.get('qid') == r['problem_id']:
                    _uas = subq_answers(_d.get('ua') or '')
                    d['answer'] = (_uas[_part - 1] if _part > 0 and _part <= len(_uas)
                                   else (_d.get('ua') or ''))
                    break
        out.append(d)
    conn.close()
    return render_template('selfjudge.html', p=p, rows=out, kind='res',
                           final_score=0, full_score=sum(int(r['full_score'] or 0) for r in out),
                           back_url=url_for('res_index'))


@app.route('/res/import', methods=['GET', 'POST'])
@login_required
def res_import():
    deny = _res_need_edit()
    if deny: return deny
    if request.method == 'POST':
        mode = request.form.get('mode') or 'text'
        results, errs = [], []
        conn = get_db()
        papers = []
        if mode == 'json':
            try:
                data = _res_json.loads(request.form.get('json_text') or '')
                plist = data.get('papers', []) if isinstance(data, dict) else data
                for meta0 in plist:
                    qs = [_res_norm_problem(q) for q in meta0.get('questions', [])]
                    meta = {'title': meta0.get('title', ''), 'subject': meta0.get('subject', ''),
                            'grade': meta0.get('grade', ''),
                            'description': meta0.get('description', ''),
                            'image': meta0.get('image', '')}
                    papers.append((meta, qs))
            except Exception as e:
                errs.append('JSON 解析失败：%s' % str(e)[:120])
        else:
            papers, perrs = _res_parse_import_text(request.form.get('text') or '')
            errs.extend(perrs)
        for meta, qs in papers:
            perr = _res_check_problems(qs)
            if perr:
                errs.append('%s：%s' % (meta.get('title') or '未命名', '；'.join(perr[:3])))
                continue
            pid, err = _res_insert_paper(conn, meta, qs, current_user.id,
                                         current_user.name or current_user.student_id)
            if err:
                errs.append('%s：%s' % (meta.get('title') or '未命名', err))
            else:
                code = conn.execute("SELECT code FROM res_papers WHERE id=?", (pid,)).fetchone()['code']
                results.append((code, meta['title'], len(qs)))
        conn.close()
        return render_template('res_import_result.html', results=results, errs=errs)
    return render_template('res_import.html', fmt=RES_TEMPLATE)


@app.route('/res/import/template')
@login_required
def res_import_template():
    return Response(RES_TEMPLATE, mimetype='text/plain; charset=utf-8',
                    headers={'Content-Disposition': 'attachment; filename=res_import_template.txt'})



# ==================== OWNER_EDIT_V1 出卷者题目编辑器 ====================
PB_CFG = {
    'paper':   ('paper_problems',   'paper_id',   'order_index', 'paper_detail',   'pid'),
    'contest': ('contest_problems', 'contest_id', 'order_index', 'contest_detail', 'cid'),
    'res':     ('res_questions',    'paper_id',   'sort',        'res_detail',     'pid'),
}
PB_NOTICE = '出卷方已修改该题目，请审题后重新作答，补时可找出卷方申请。'


def _pb_parent(conn, kind, pid):
    if kind == 'paper':
        return conn.execute("SELECT id, owner_id AS owner FROM papers WHERE id=?", (pid,)).fetchone()
    if kind == 'contest':
        return conn.execute("SELECT id, owner_id AS owner FROM contests WHERE id=?", (pid,)).fetchone()
    if kind == 'res':
        return conn.execute("SELECT id, creator_id AS owner FROM res_papers WHERE id=?", (pid,)).fetchone()
    return None


def _pb_can_edit(conn, kind, pid):
    # 仅出卷者本人 + 主管理员；题目快照表没有创建者列，必须 JOIN 父表反查
    r = _pb_parent(conn, kind, pid)
    if not r:
        return False
    try:
        same = str(r['owner']) == str(current_user.id)
    except Exception:
        same = False
    return bool(same or getattr(current_user, 'is_admin', False))


def pb_image_names(row):
    # images(JSON 数组) 优先；旧数据回退到单图 image 列
    try:
        raw = row['images']
    except Exception:
        raw = None
    if raw:
        try:
            v = json.loads(raw)
            if isinstance(v, list):
                return [str(x)[:200] for x in v if x][:12]
        except Exception:
            pass
    try:
        one = row['image']
    except Exception:
        one = ''
    return [str(one)] if one else []


def pb_img_url(name):
    n = str(name or '')
    # 校本历史配图落在 uploads 根目录，其余（含编辑器新上传）在 qimg/
    if n.startswith('res') and '_' in n and n[3:4].isdigit():
        return '/uploads/' + n
    return '/qimg/' + n


def pb_images(row):
    return [{'name': n, 'url': pb_img_url(n)} for n in pb_image_names(row)]


app.jinja_env.globals['pb_images'] = pb_images


def _pb_ensure_schema():
    # 幂等迁移：换新库 / 官方更新覆盖代码后也能自动补齐
    try:
        c = sqlite3.connect(DB, timeout=15)
        c.row_factory = sqlite3.Row
        for t in ('paper_problems', 'contest_problems', 'res_questions'):
            cols = [r['name'] for r in c.execute('PRAGMA table_info(%s)' % t)]
            if 'images' not in cols:
                c.execute('ALTER TABLE %s ADD COLUMN images TEXT' % t)
            if 'rev' not in cols:
                c.execute('ALTER TABLE %s ADD COLUMN rev INTEGER DEFAULT 0' % t)
        if 'explanation' not in [r['name'] for r in c.execute('PRAGMA table_info(contest_problems)')]:
            c.execute('ALTER TABLE contest_problems ADD COLUMN explanation TEXT')
        c.execute('CREATE TABLE IF NOT EXISTS answer_notices ('
                  'id INTEGER PRIMARY KEY AUTOINCREMENT, '
                  'user_id INTEGER, kind TEXT, parent_id INTEGER, problem_id INTEGER, '
                  'msg TEXT, created_at TEXT, seen INTEGER DEFAULT 0)')
        c.execute('CREATE INDEX IF NOT EXISTS ix_answer_notices '
                  'ON answer_notices(user_id,kind,parent_id,seen)')
        c.commit()
        c.close()
    except Exception as e:
        print('[owner-edit] schema skip:', e)


_pb_ensure_schema()


def _pb_notices_add(conn, kind, pid, pids, nums):
    # 改动/删除题目后：清空「正在作答且该题已有答案」的同学的该题答案，并留提示
    pids = sorted(set(int(x) for x in (pids or [])))
    if not pids:
        return
    marks = ','.join('?' * len(pids))
    now = now_str()
    users = []
    try:
        if kind == 'paper':
            sql = ("SELECT DISTINCT s.user_id FROM paper_sessions s "
                   "JOIN paper_drafts d ON d.paper_id=s.paper_id AND d.user_id=s.user_id "
                   "WHERE s.paper_id=? AND s.submitted_at IS NULL "
                   "AND d.problem_id IN (%s) AND COALESCE(d.answer,'')<>''" % marks)
            users = [r['user_id'] for r in conn.execute(sql, [pid] + pids).fetchall()]
            for u in users:
                conn.execute("UPDATE paper_drafts SET answer='',self_score=0,self_reason='' "
                             "WHERE paper_id=? AND user_id=? AND problem_id IN (%s)" % marks,
                             [pid, u] + pids)
        elif kind == 'contest':
            sql = ("SELECT DISTINCT a.user_id FROM contest_answers a "
                   "JOIN contest_participants p ON p.contest_id=a.contest_id AND p.user_id=a.user_id "
                   "WHERE a.contest_id=? AND COALESCE(p.submitted,0)=0 "
                   "AND a.problem_id IN (%s) AND COALESCE(a.answer_text,'')<>''" % marks)
            users = [r['user_id'] for r in conn.execute(sql, [pid] + pids).fetchall()]
            for u in users:
                conn.execute("UPDATE contest_answers SET answer_text='',answer_image=NULL,"
                             "auto_score=NULL,judge_score=NULL "
                             "WHERE contest_id=? AND user_id=? AND problem_id IN (%s)" % marks,
                             [pid, u] + pids)
        else:
            # 校本是一次性交卷，没有进行中草稿：只提示曾作答者，不改历史成绩
            users = [r['user_id'] for r in conn.execute(
                "SELECT DISTINCT user_id FROM res_attempts WHERE paper_id=?", (pid,)).fetchall()]
    except Exception as e:
        print('[owner-edit] notice scan skip:', e)
    for u in users:
        for q in pids:
            conn.execute("INSERT INTO answer_notices "
                         "(user_id,kind,parent_id,problem_id,msg,created_at,seen) "
                         "VALUES (?,?,?,?,?,?,0)",
                         (u, kind, pid, q, '第 %d 题：%s' % (nums.get(q, 0), PB_NOTICE), now))


def _pb_notices_take(conn, kind, pid, uid):
    # 进入答题页时取走未读提示（一次性显示）
    try:
        rows = conn.execute("SELECT id,msg FROM answer_notices "
                            "WHERE user_id=? AND kind=? AND parent_id=? AND seen=0 "
                            "ORDER BY id LIMIT 10", (uid, kind, pid)).fetchall()
        if rows:
            conn.execute("UPDATE answer_notices SET seen=1 WHERE id IN (%s)"
                         % ','.join('?' * len(rows)), [r['id'] for r in rows])
            conn.commit()
        return [r['msg'] for r in rows]
    except Exception:
        return []


def _score2(v, default=10.0):
    """导入/保存分值规范化：最多 2 位小数、0~10000，非法回退 default（SCORE_IMPORT_V1）。"""
    try:
        f = round(float(v), 2)
    except Exception:
        return float(default)
    if f < 0:
        return 0.0
    if f > 10000:
        return 10000.0
    return f


def _editor_score(v):
    """编辑器分值规范化：最多 2 位小数、0~10000，非法取 0（EDITOR_SUBQ_V1）。"""
    try:
        f = round(float(v or 0), 2)
    except Exception:
        return 0.0
    if f < 0:
        return 0.0
    if f > 10000:
        return 10000.0
    return f


@app.route('/editor/<kind>/<int:pid>', methods=['GET', 'POST'])
@login_required
def problem_editor(kind, pid):
    if kind not in PB_CFG:
        return abort(404)
    table, pcol, ocol, back, kw = PB_CFG[kind]
    conn = get_db()
    if not _pb_can_edit(conn, kind, pid):
        conn.close()
        flash('只有出卷者或主管理员可编辑题目与配图')
        return redirect(url_for(back, **{kw: pid}))
    allowed = set(r['name'] for r in conn.execute('PRAGMA table_info(%s)' % table))

    if request.method == 'POST':
        try:
            data = json.loads(request.form.get('problems_json') or '[]')
        except Exception:
            data = []
        if not isinstance(data, list) or len(data) > 300:
            conn.close()
            flash('题目数据不合法或超过 300 题')
            return redirect(request.url)
        existing = {}
        for r in conn.execute("SELECT * FROM %s WHERE %s=?" % (table, pcol), (pid,)).fetchall():
            existing[r['id']] = dict(r)
        keep, changed, nums = set(), [], {}
        for i, p in enumerate(data):
            if not isinstance(p, dict):
                continue
            imgs = [str(x)[:200] for x in (p.get('images') or []) if x][:12]
            imgs_json = json.dumps(imgs, ensure_ascii=False)
            # EXP_IMG_V1：解析配图（最多 3 张），独立于题干配图
            _eimgs = [str(x)[:200] for x in (p.get('explanation_images') or []) if x][:3]
            fields = {
                'explanation_images': json.dumps(_eimgs, ensure_ascii=False),
                'qtype': str(p.get('qtype') or 'choice')[:20],
                'title': str(p.get('title') or '')[:300],
                'content': str(p.get('content') or '')[:8000],
                'option_a': str(p.get('option_a') or '')[:500],
                'option_b': str(p.get('option_b') or '')[:500],
                'option_c': str(p.get('option_c') or '')[:500],
                'option_d': str(p.get('option_d') or '')[:500],
                'answer': str(p.get('answer') or '')[:2000],
                'score': _editor_score(p.get('score')),
                'alt_answers': str(p.get('alt_answers') or '')[:2000],
                'judge_mode': int(p.get('judge_mode') or 1),
                'rubric': str(p.get('rubric') or '')[:4000],
                'explanation': str(p.get('explanation') or '')[:4000],
                'image': imgs[0] if imgs else '',
                'images': imgs_json,
            }
            # 按真实列过滤：三张表字段不同，避免 UPDATE 到不存在的列
            # PARTS_UI_V1：前端显式传 parts 才写该列；未传则完全不碰，保留原值
            if isinstance(p.get('parts'), list):
                _pl = []
                for _one in p['parts'][:30]:
                    if not isinstance(_one, dict):
                        continue
                    _pl.append({'stem': str(_one.get('stem') or '')[:2000],
                                'ans': str(_one.get('ans') or '')[:1000],
                                'score': _editor_score(_one.get('score')),
                                'type': str(_one.get('type') or 'fill')[:20]})
                    # PARTS_OPT_V1：保留每问独立 A/B/C/D，否则编辑器保存一次就抹掉
                    _op = _one.get('opts')
                    if isinstance(_op, list):
                        _pl[-1]['opts'] = [str(x).strip()[:500] for x in _op][:4]
                fields['parts'] = json.dumps(_pl, ensure_ascii=False)[:8000] if _pl else None
            fields = {k: v for k, v in fields.items() if k in allowed}
            # SPECIAL_JUDGE_V1：与题库 upload_question 同款规范化
            if str(p.get('qtype') or '') == 'special':
                try:
                    _jm = int(fields.get('judge_mode') or 1)
                except Exception:
                    _jm = 1
                if _jm not in (1, 2):
                    _jm = 1
                if _jm == 2:
                    _items = parse_rubric(str(fields.get('rubric') or ''))
                    if not _items:
                        _jm = 1
                        if 'rubric' in fields:
                            fields['rubric'] = ''
                    elif not str(fields.get('answer') or '').strip():
                        fields['answer'] = _items[0][0][0]
                fields['judge_mode'] = _jm
            elif str(p.get('qtype') or '') == 'fill':
                try:
                    _jm = int(fields.get('judge_mode') or 1)
                except Exception:
                    _jm = 1
                fields['judge_mode'] = _jm if _jm in (1, 2, 3) else 1
            try:
                qid_ = int(p.get('id') or 0)
            except Exception:
                qid_ = 0
            sig_keys = ('qtype', 'title', 'content', 'option_a', 'option_b',
                        'option_c', 'option_d', 'answer', 'score',
                        'alt_answers', 'judge_mode', 'rubric')
            if qid_ in existing:
                old = existing[qid_]
                # 位置变化也算改动：题号变了，正在作答的同学必须重新审题
                sig_old = (tuple(str(old.get(k) or '') for k in sig_keys)
                           + (str(old.get(ocol) or 0),
                              json.dumps(pb_image_names(old), ensure_ascii=False)))
                sig_new = (tuple(str(fields.get(k) or '') for k in sig_keys)
                           + (str(i), imgs_json))
                if sig_old != sig_new:
                    changed.append(qid_)
                sets = ['%s=?' % k for k in fields] + ['%s=?' % ocol, 'rev=rev+1']
                conn.execute("UPDATE %s SET %s WHERE id=? AND %s=?"
                             % (table, ','.join(sets), pcol),
                             list(fields.values()) + [i, qid_, pid])
                keep.add(qid_)
                nums[qid_] = i + 1
            else:
                cols = [pcol, ocol] + list(fields.keys())
                vals = [pid, i] + list(fields.values())
                conn.execute("INSERT INTO %s (%s) VALUES (%s)"
                             % (table, ','.join(cols), ','.join('?' * len(cols))), vals)
                new_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
                keep.add(new_id)
                nums[new_id] = i + 1
        deleted = [k for k in existing if k not in keep]
        for k in deleted:
            conn.execute("DELETE FROM %s WHERE id=? AND %s=?" % (table, pcol), (k, pid))
        if kind == 'paper':
            conn.execute("UPDATE papers SET total_score=? WHERE id=?",
                         (round(sum(_editor_score(x.get('score')) for x in data if isinstance(x, dict)), 2), pid))
        _pb_notices_add(conn, kind, pid, changed + deleted, nums)
        conn.commit()
        conn.close()
        flash('题目与配图已保存' + ('；已通知正在作答的同学' if (changed or deleted) else ''))
        return redirect(url_for(back, **{kw: pid}))

    rows = conn.execute("SELECT * FROM %s WHERE %s=? ORDER BY %s,id"
                        % (table, pcol, ocol), (pid,)).fetchall()
    items = []
    for r in rows:
        d = dict(r)
        d['images'] = pb_image_names(r)
        # EXP_IMG_V1：解析配图解析成数组供前端编辑器使用
        try:
            _ei = json.loads(d.get('explanation_images') or '[]')
            d['explanation_images'] = [str(x)[:200] for x in _ei if x][:3] if isinstance(_ei, list) else []
        except Exception:
            d['explanation_images'] = []
        items.append(d)
    conn.close()
    return render_template('problem_editor.html', kind=kind, pid=pid, items=items,
                           back=url_for(back, **{kw: pid}))


@app.route('/editor/<kind>/<int:pid>/image', methods=['POST'])
@login_required
def editor_upload_image(kind, pid):
    if kind not in PB_CFG:
        return jsonify({'ok': False, 'msg': '类型错误'}), 404
    conn = get_db()
    if not _pb_can_edit(conn, kind, pid):
        conn.close()
        return jsonify({'ok': False, 'msg': '只有出卷者或主管理员可编辑'}), 403
    conn.close()
    f = request.files.get('image') or request.files.get('file')
    if not f or not f.filename:
        return jsonify({'ok': False, 'msg': '未选择文件'}), 400
    name = save_question_image(f)
    if not name:
        return jsonify({'ok': False, 'msg': '保存失败'}), 500
    return jsonify({'ok': True, 'name': name, 'url': '/qimg/' + name})
# ==================== OWNER_EDIT_V1 结束 ====================


# ==================== WB_FIX_V1 错题本配图 URL / 复习星数 ====================
def pb_img_url(name):
    # 以磁盘实际位置为准：错题本的题目来源混杂，仅凭文件名猜前缀会 404
    n = str(name or '')
    if not n:
        return ''
    try:
        up = app.config['UPLOAD_FOLDER']
        if os.path.isfile(os.path.join(up, 'qimg', n)):
            return '/qimg/' + n
        if os.path.isfile(os.path.join(up, n)):
            return '/uploads/' + n
    except Exception:
        pass
    return (('/uploads/' + n)
            if (n.startswith('res') and '_' in n and n[3:4].isdigit())
            else ('/qimg/' + n))


app.jinja_env.globals['pb_img_url'] = pb_img_url


def exp_img_urls(raw):
    """EXP_IMG_V1：解析配图文件名(JSON数组) -> 可访问 URL 列表（最多3张）。
    传入行对象(dict/sqlite3.Row)时自动取 explanation_images 字段；也可直接传数组/JSON字符串。"""
    names = []
    if raw is None:
        return []
    if hasattr(raw, 'keys'):
        try:
            raw = raw['explanation_images'] if 'explanation_images' in raw.keys() else None
        except Exception:
            raw = None
    if raw is None:
        return []
    if isinstance(raw, str):
        try:
            raw = json.loads(raw or '[]')
        except Exception:
            raw = []
    if not isinstance(raw, (list, tuple)):
        return []
    for n in raw[:3]:
        ns = str(n or '').strip()
        if not ns:
            continue
        url = pb_img_url(ns)
        if url:
            names.append(url)
    return names


app.jinja_env.globals['exp_img_urls'] = exp_img_urls


def wb_stage_stars(w):
    # 复习计划星数：与内置艾宾浩斯复习进度同步（stage 0..7 -> 0..5 星）
    try:
        return _wb_mastery_from_stage(
            w.get('stage') or 0,
            w.get('mastered') or w.get('is_mastered') or 0)
    except Exception:
        return 0


app.jinja_env.globals['wb_stage_stars'] = wb_stage_stars
# ==================== WB_FIX_V1 结束 ====================


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=False)
