/* C++ 预览运行：JSCPP 在 Web Worker 内解释执行。
   Worker 无 DOM / 无 document.cookie；主页面可随时 terminate 掐断死循环。
   网络能力在 importScripts 完成后主动禁用，用户代码不可能外联。 */
importScripts('/static/JSCPP.es5.min.js');
try { self.fetch = function () { throw new Error('网络访问已禁用'); }; } catch (e) {}
try { self.XMLHttpRequest = function () { throw new Error('网络访问已禁用'); }; } catch (e) {}
try { self.WebSocket = function () { throw new Error('网络访问已禁用'); }; } catch (e) {}

self.onmessage = function (e) {
    var d = e.data || {}, out = '', cut = false;
    try {
        var api = self.JSCPP || (typeof JSCPP !== 'undefined' ? JSCPP : null);
        if (!api || typeof api.run !== 'function') {
            throw new Error('C++ 解释器未加载');
        }
        var cfg = { stdio: { write: function (s) {
            out += String(s);
            if (out.length > 65536) { out = out.slice(0, 65536); cut = true; }
        } } };
        var rc = api.run(String(d.code || ''), String(d.input || ''), cfg);
        self.postMessage({ ok: true, output: out, exitCode: rc, truncated: cut });
    } catch (err) {
        self.postMessage({ ok: false, output: out,
                           error: String((err && (err.message || err)) || err) });
    }
};
