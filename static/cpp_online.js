/* CPP_ONLINE_V1：在线完整编译 backend（Wandbox / GCC）
   - 后端零参与：浏览器直接请求第三方编译服务，本站只提供源码读取(GET)
   - 发原始源码，不做 JSCPP 归一化，让 GCC 自己处理 bits/stdc++.h 与 STL
   - endpoint 可由 window.CW_CPP_ONLINE_URL 注入，便于测试与将来换 backend
   - 超时 / 体积上限 / 纯文本输出 / 中文错误 */
(function () {
    var DEFAULT_URL = 'https://wandbox.org/api/compile.json';
    var COMPILER = 'gcc-head';
    var TIMEOUT = 60000, MAX_CODE = 262144, MAX_IN = 8192, MAX_OUT = 65536;

    // 端点白名单：只放行官方编译端点或同源相对路径（本地 mock / 自建 backend）。
    // 页面被注入成其它外部地址时一律回退默认，避免把源码发到未授权主机。
    function endpoint() {
        var u = window.CW_CPP_ONLINE_URL;
        if (!u) return DEFAULT_URL;
        u = String(u).trim();
        if (u.charAt(0) === '/' && u.charAt(1) !== '/') return u;
        return DEFAULT_URL;
    }
    function out(t) {
        var el = document.getElementById('cppOut');
        if (el) el.textContent = t;          // 纯文本，绝不解析为 HTML
    }
    function clip(s) { return String(s || '').slice(0, MAX_OUT); }

    function parse(d) {
        d = d || {};
        var ok = String(d.status) === '0';
        var ce = clip(d.compiler_error || d.compiler_message || d.compiler_output || '');
        var po = clip(d.program_output || d.program_message || '');
        var pe = clip(d.program_error || '');
        var arr = ['在线编译（GCC / ' + COMPILER + '）'];
        if (ce) arr.push('编译信息：\n' + ce);
        if (ok) {
            arr.push(po || '（程序无输出）');
            if (pe) arr.push('stderr：\n' + pe);
            if (d.signal) arr.push('程序被信号终止：' + d.signal);
        } else {
            arr.push('未成功（status=' + String(d.status) + '）');
            if (po) arr.push('输出：\n' + po);
            if (pe) arr.push('错误：\n' + pe);
        }
        return arr.join('\n\n');
    }

    function friendly(err) {
        var s = String((err && (err.name || err.message)) || err || '未知错误');
        if (/AbortError|timeout/i.test(s)) {
            return '在线编译超时（1 分钟）：第三方服务无响应或编译过慢。\n' +
                   '可稍后重试，或改用本地 g++ / 左侧「▶ 运行」快速模式。';
        }
        return '在线编译不可用：' + s + '\n' +
               '常见原因：网络无法访问 wandbox.org、浏览器 CORS 被拦、服务限流。\n' +
               '本站服务器未参与执行，代码也没有留在平台上；可稍后重试或用本地 g++。';
    }

    function run(code, input) {
        var ctl = window.AbortController ? new AbortController() : null;
        var timer = setTimeout(function () { if (ctl) ctl.abort(); }, TIMEOUT);
        var opts = {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ compiler: COMPILER, code: code, stdin: input })
        };
        if (ctl) opts.signal = ctl.signal;
        return fetch(endpoint(), opts)
            .then(function (r) {
                if (!r.ok) throw new Error('HTTP ' + r.status);
                return r.json();
            })
            .then(function (d) { clearTimeout(timer); return parse(d); })
            .catch(function (e) { clearTimeout(timer); return friendly(e); });
    }

    window.cppRunOnline = function () {
        var btn = document.getElementById('cppGoOnline');
        function restore() {
            if (btn) { btn.disabled = false; btn.textContent = '🌐 在线完整编译（STL）'; }
        }
        var msg = '这段代码将发送到第三方编译服务 wandbox.org（GCC）进行编译运行。\n\n' +
                  '· 请勿在代码或注释里写姓名、学号等个人信息；\n' +
                  '· 该服务免费、无可用性保证，可能超时或限流；\n' +
                  '· 代码不会经过本站服务器。\n\n确定继续吗？';
        // 二次确认：环境不支持对话框时一律取消发送，避免静默外发
        if (typeof window.confirm !== 'function') {
            out('当前环境不支持确认对话框，已取消在线编译，请改用左侧「▶ 运行」。');
            return;
        }
        if (!window.confirm(msg)) return;
        if (btn) { btn.disabled = true; btn.textContent = '编译中…'; }
        out('正在读取源码并发送到在线编译服务…');
        var m = location.pathname.match(/^\/preview\/(\d+)/);
        if (!m) { out('无法识别预览地址'); restore(); return; }
        var input = ((document.getElementById('cppIn') || {}).value || '').slice(0, MAX_IN);
        fetch('/preview/text/' + m[1] + '?offset=0&limit=' + MAX_CODE)
            .then(function (r) { return r.json(); })
            .then(function (d) {
                if (!d || !d.ok) throw new Error('读取源码失败');
                var code = String(d.text || '').slice(0, MAX_CODE);
                if (!code.trim()) throw new Error('源码为空');
                out('源码 ' + code.length + ' 字符，正在在线编译…');
                return run(code, input);
            })
            .then(function (text) { out(text); })
            .catch(function (e) { out('读取源码失败：' + (e.message || e)); })
            .then(function () { restore(); });
    };

    window.CppOnline = { parse: parse, run: run, friendly: friendly,
                         endpoint: endpoint,
                         limits: { code: MAX_CODE, input: MAX_IN,
                                   output: MAX_OUT, timeout: TIMEOUT } };
})();
