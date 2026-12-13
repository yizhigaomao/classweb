/* 预览页 C++ 运行控制器（CPP_COMPAT_V2）
   - normalize: 运行前归一化头文件，保证 #include <iostream> 恒在第一位
   - friendly : 把 JSCPP 英文/内部异常转成中文可读提示
   - 全程不向服务端提交代码，服务端不做任何编译或执行 */
(function () {
    var TIMEOUT = 20000, MAX_CODE = 262144, MAX_IN = 8192;  // CPP_TIMEOUT_V1：TIMEOUT 仅作兜底，实际用用户设置
    function userTimeout() {
        var el = document.getElementById('cppTimeout');
        var v = el ? parseInt(el.value, 10) : 0;
        if (!v || isNaN(v)) return TIMEOUT;
        return Math.max(5000, Math.min(60000, v * 1000));  // 5~60 秒
    }
    var worker = null, timer = null, busy = false;

    var LIB_ORDER = ['cstdio', 'cstring', 'cmath', 'cctype', 'cstdlib'];
    var HEADER_MAP = {
        'iostream': 'iostream', 'iostream.h': 'iostream',
        'stdio': 'cstdio', 'cstdio': 'cstdio', 'stdio.h': 'cstdio',
        'string': 'cstring', 'cstring': 'cstring', 'string.h': 'cstring',
        'math': 'cmath', 'cmath': 'cmath', 'math.h': 'cmath',
        'ctype': 'cctype', 'cctype': 'cctype', 'ctype.h': 'cctype',
        'stdlib': 'cstdlib', 'cstdlib': 'cstdlib', 'stdlib.h': 'cstdlib',
        'bits/stdc++': '__BITS__', 'bits/stdc++.h': '__BITS__'
    };

    function normalize(src) {
        var lines = String(src || '').split(/\r?\n/);
        var wanted = { iostream: true };
        var ignoredHeads = [], ignoredDirectives = [];
        var firstInc = -1, out = [], i, m, h, hit, j, bitsSeen = false;

        for (i = 0; i < lines.length; i++) {
            m = /^\s*#\s*include\s*[<"]([^>"]+)[>"]/.exec(lines[i]);
            if (m) {
                h = m[1].trim().toLowerCase();
                hit = HEADER_MAP[h];
                if (hit === '__BITS__') {
                    // GCC 万能头只替换为 iostream：展开全部库会触发
                    // JSCPP 内置 abs(int) 重复定义，且预览本就不支持 STL。
                    wanted.iostream = true;
                    bitsSeen = true;
                } else if (hit) {
                    wanted[hit] = true;
                } else {
                    ignoredHeads.push(m[1]);
                }
                // 第一个 include 位置放 iostream，其余置空行（尽量保留行号）
                if (firstInc < 0) { out.push('#include <iostream>'); firstInc = i; }
                else { out.push(''); }
                continue;
            }
            if (/^\s*#\s*(define|pragma|undef|if|ifdef|ifndef|else|elif|endif)\b/.test(lines[i])) {
                ignoredDirectives.push(lines[i].trim().slice(0, 60));
                out.push('');
                continue;
            }
            out.push(lines[i]);
        }

        // cmath 与 cstdlib 各自定义 abs(int)，同时加载会让 JSCPP 抛 already defined
        if (wanted.cmath && wanted.cstdlib) {
            delete wanted.cstdlib;
            ignoredHeads.push('cstdlib（与 cmath 冲突，已跳过）');
        }

        // 追加库一律排在 iostream 之后：JSCPP 在 cstdio 先于 iostream 时会内部异常
        var extra = [];
        for (j = 0; j < LIB_ORDER.length; j++) {
            if (wanted[LIB_ORDER[j]]) extra.push('#include <' + LIB_ORDER[j] + '>');
        }
        if (firstInc < 0) {
            out = ['#include <iostream>'].concat(extra).concat(out);
        } else {
            var at = out.indexOf('#include <iostream>');
            out = out.slice(0, at + 1).concat(extra).concat(out.slice(at + 1));
        }

        var notes = [];
        if (bitsSeen) {
            notes.push('已把 GCC 万能头 bits/stdc++.h 替换为 <iostream>（预览不支持 STL；'
                       + '如用到 printf / memset 请改用对应标准头）');
        }
        if (ignoredHeads.length) {
            notes.push('已忽略不支持的头文件：' + ignoredHeads.join('、') +
                '（预览仅支持 iostream / cstdio / cstring / cmath / cctype / cstdlib）');
        }
        if (ignoredDirectives.length) {
            notes.push('已忽略 ' + ignoredDirectives.length +
                ' 条预处理指令（#define 等，预览不支持宏）');
        }
        if (extra.length) notes.push('已自动加载：' + extra.join(' '));
        return { code: out.join('\n'), notes: notes, ignoredHeads: ignoredHeads };
    }

    function friendly(err) {
        var s = String(err || '未知错误'), tip;
        if (/Parsing Failure/i.test(s)) {
            tip = '语法解析失败：预览只支持教学常用 C++ 子集，不支持 STL、指针、' +
                  'std:: 限定名等 GCC 专用写法。头文件已自动归一化；复杂代码请用本地 g++ 编译。';
        } else if (/null is not an object|Cannot read properties of null|reading ["']length["']/i.test(s)) {
            tip = '解释器内部错误：通常由头文件顺序或不受支持的语法触发。' +
                  '已自动把 #include <iostream> 放到最前；复杂代码请用本地 g++ 编译。';
        } else if (/cannot find library/i.test(s)) {
            tip = '检测到不支持的头文件（已自动忽略）。请改用 iostream / cstdio / ' +
                  'cstring / cmath / cctype / cstdlib。';
        } else if (/does not exist/i.test(s)) {
            tip = '使用了预览不支持的变量或函数：请保留 using namespace std;，' +
                  '不要写 std::cin，也不要用 vector / sort 等 STL。';
        } else {
            return '运行错误：' + s.slice(0, 260);
        }
        return tip + '\n\n原始信息：' + s.slice(0, 180);
    }

    // 暴露给专项验证脚本直调（不影响页面行为）
    window.CppCompat = { normalize: normalize, friendly: friendly };

    function out(t) {
        var el = document.getElementById('cppOut');
        if (el) el.textContent = t;          // textContent，绝不解析为 HTML
    }
    // 正常结束保留 Worker 复用，省去每次重新 importScripts 436KB 解释器；
    // 超时 / 异常时销毁重建，保证死循环仍能被掐断、解释器状态干净。
    function done(keepWorker) {
        busy = false;
        if (timer) { clearTimeout(timer); timer = null; }
        if (!keepWorker && worker) { worker.terminate(); worker = null; }
        var b = document.getElementById('cppGo');
        if (b) { b.disabled = false; b.textContent = '▶ 运行'; }
    }
    function fail(msg) { out(msg); done(false); }

    function run(rawCode, input, full) {
        var n;
        try { n = normalize(rawCode); }
        catch (e) { fail('源码预处理失败：' + (e.message || e)); return; }
        var prefix = full ? '' : '提示：文件过大，仅运行了源码前 256 KB。\n';
        if (n.notes.length) prefix += '自动处理：\n- ' + n.notes.join('\n- ') + '\n\n';

        try {
            if (!worker) worker = new Worker('/static/cpp_worker.js');
        } catch (e) {
            fail('浏览器不支持 Web Worker：' + (e.message || e)); return;
        }
        var limitMs = userTimeout();
        timer = setTimeout(function () {
            fail('运行超时（' + (limitMs / 1000) + ' 秒），已强制终止。请检查是否有死循环。');
        }, limitMs);
        worker.onmessage = function (e) {
            var d = e.data || {}, txt;
            if (d.ok) {
                txt = prefix + (d.output || '（程序无输出）') +
                      (d.truncated ? '\n[输出已截断]' : '') +
                      '\n--- 退出码 ' + d.exitCode + ' ---';
            } else {
                txt = prefix + friendly(d.error);
            }
            out(txt);
            done(true);
        };
        worker.onerror = function (e) { fail('解释器异常：' + (e.message || '未知')); };
        worker.postMessage({ code: n.code, input: input });
    }

    window.cppRun = function () {
        if (busy) return;
        busy = true;
        var b = document.getElementById('cppGo');
        if (b) { b.disabled = true; b.textContent = '运行中…'; }
        out('正在读取源码…');
        var m = location.pathname.match(/^\/preview\/(\d+)/);
        if (!m) { fail('无法识别预览地址'); return; }
        var input = ((document.getElementById('cppIn') || {}).value || '').slice(0, MAX_IN);
        fetch('/preview/text/' + m[1] + '?offset=0&limit=' + MAX_CODE)
            .then(function (r) { return r.json(); })
            .then(function (d) {
                if (!d || !d.ok) throw new Error('读取源码失败');
                var code = String(d.text || '').slice(0, MAX_CODE);
                if (!code.trim()) throw new Error('源码为空');
                out('运行中…');
                run(code, input, !!d.eof);
            })
            .catch(function (e) { fail('读取失败：' + (e.message || e)); });
    };
})();
