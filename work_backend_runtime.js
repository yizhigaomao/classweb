'use strict';
/* WORK_BACKEND_V1：作品后端处理器隔离运行时。
 * 由 /api/work_backend/<hid>/call 每次调用起一个独立 node 进程，stdin/stdout 传 JSON。
 *
 * 严格隔离：
 * - vm 沙箱里没有 require / process / fetch / 文件与网络 API；
 * - 处理器唯一能看到的可变数据是 ctx.storage（该作品 localStorage 的快照）；
 * - 文件 I/O 全由 Python 宿主代理，且只针对 work_backends/<hid>/storage.json，
 *   处理器自身拿不到任何路径、文件句柄或目录信息 —— 物理上无法读写别的文件；
 * - codeGeneration 关闭，禁 eval / Function / wasm；vm 超时 1.5 秒。
 */
const vm = require('vm');
const crypto = require('crypto');

const MAX_INPUT = 8 * 1024 * 1024;
let input = '';
let overflow = false;
process.stdin.setEncoding('utf8');
process.stdin.on('data', function (chunk) {
  if (overflow) return;
  input += chunk;
  if (input.length > MAX_INPUT) overflow = true;
});
process.stdin.on('end', function () {
  if (overflow) { finish({ ok: false, error: '输入过大' }); return; }
  let out;
  try {
    const req = JSON.parse(input || '{}');
    const js = String(req.js || '');
    const op = String(req.op || 'get');
    const payload = (req.payload && typeof req.payload === 'object' && !Array.isArray(req.payload))
      ? req.payload : {};
    const storage = (req.storage && typeof req.storage === 'object' && !Array.isArray(req.storage))
      ? req.storage : {};

    // 身份白名单：绝不带网站管理员标记；作品内特权由 handler.js 自行定义
    const rawMe = (req.me && typeof req.me === 'object') ? req.me : {};
    const me = Object.freeze({
      id: String(rawMe.id || 'anon'),
      name: String(rawMe.name || '访客'),
      logged_in: rawMe.logged_in === true,
      is_guest: rawMe.is_guest === true
    });

    // 确定性随机：hash(seed, ...parts) -> [0,1)，同入参同结果，战报可复算
    function rand(seed) {
      const parts = Array.prototype.slice.call(arguments, 1);
      const s = [seed].concat(parts).map(function (x) {
        try { return (x && typeof x === 'object') ? JSON.stringify(x) : String(x); }
        catch (e) { return String(x); }
      }).join('|');
      const h = crypto.createHash('sha256').update(s).digest();
      return h.readUInt32BE(0) / 4294967296;
    }

    // ctx 是处理器唯一能读写的权威数据入口（storage 为快照引用）
    const ctx = Object.freeze({
      op: op,
      payload: payload,
      storage: storage,
      me: me,
      rand: rand,
      now: String(req.now || '')
    });

    const sandbox = Object.create(null);
    sandbox.module = { exports: null };
    sandbox.exports = sandbox.module.exports;
    sandbox.ctx = ctx;
    sandbox.console = Object.freeze({
      log: noop, info: noop, warn: noop, error: noop, debug: noop, trace: noop
    });
    function noop() {}

    const context = vm.createContext(sandbox, {
      codeGeneration: { strings: false, wasm: false }
    });

    // 把「函数体 + 两种调用约定」整体放进 vm，确保死循环也被 timeout 覆盖
    const body = '(function(module, exports, ctx){\n' + js + '\n})';
    const fnScript = new vm.Script(body, { filename: 'handler.js' });
    sandbox.__fn = fnScript.runInContext(context, { timeout: 1500 });
    const caller = new vm.Script([
      '(function(){',
      '  var __r = __fn(module, exports, ctx);',
      '  if (typeof module.exports === "function") __r = module.exports(ctx);',
      '  return __r;',
      '})()'
    ].join('\n'), { filename: 'work-call.js' });
    const result = caller.runInContext(context, { timeout: 1500 });

    if (result && typeof result.then === 'function') {
      out = { ok: false, msg: '处理器不能返回 Promise，请同步返回对象' };
    } else if (result && typeof result === 'object' && !Array.isArray(result)) {
      // 处理器可显式返回新 storage；否则用可能被改写的 ctx.storage。
      // storage_explicit 让宿主区分「显式返回」与「只改了 ctx」，后者在 sync 语义下
      // 应采用客户端乐观副本（处理器接受即生效）。
      const explicit = (result.storage && typeof result.storage === 'object' && !Array.isArray(result.storage));
      out = {
        ok: result.ok !== false,
        msg: result.msg === undefined ? '' : String(result.msg).slice(0, 500),
        value: result.value === undefined ? null : result.value,
        storage: explicit ? result.storage : storage,
        storage_explicit: explicit === true
      };
    } else {
      out = { ok: false, msg: '处理器必须返回对象（{ok, value?, storage?, msg?}）' };
    }
  } catch (e) {
    out = { ok: false, error: String((e && e.message) || e).slice(0, 500) };
  }
  finish(out);
});

function finish(out) {
  try {
    process.stdout.write(JSON.stringify(out || { ok: false, error: 'unknown' }));
  } catch (e) {
    process.stdout.write('{"ok":false,"error":"serialize failed"}');
  }
}
