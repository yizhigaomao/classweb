/* ==========================================================
 *  数学公式图形化编辑器
 *  用法：在需要的页面引入本文件，然后
 *        <button type="button" onclick="openFormulaEditor('textareaId')">∑ 公式</button>
 * ========================================================== */

var FM_GROUPS = {
  '常用': [
    { t: '\\frac{a}{b}', d: '分数', insert: '\\frac{}{}', caret: 6 },
    { t: 'x^{2}', d: '上标', insert: '^{}', caret: 2 },
    { t: 'x_{1}', d: '下标', insert: '_{}', caret: 2 },
    { t: '\\sqrt{x}', d: '根号', insert: '\\sqrt{}', caret: 6 },
    { t: '\\sqrt[n]{x}', d: 'n次根', insert: '\\sqrt[]{}', caret: 6 },
    { t: '|x|', d: '绝对值', insert: '||', caret: 1 },
    { t: '\\left(\\right)', d: '自动括号', insert: '\\left(\\right)', caret: 6 },
    { t: '\\overline{AB}', d: '上划线', insert: '\\overline{}', caret: 10 }
  ],
  '运算': [
    { t: '\\times', d: '乘号', insert: '\\times' },
    { t: '\\div', d: '除号', insert: '\\div' },
    { t: '\\pm', d: '正负', insert: '\\pm' },
    { t: '\\cdot', d: '点乘', insert: '\\cdot' },
    { t: '\\sum_{i=1}^{n}', d: '求和', insert: '\\sum_{i=1}^{n}' },
    { t: '\\prod', d: '连乘', insert: '\\prod_{}^{}', caret: 6 },
    { t: '\\int_{a}^{b}', d: '积分', insert: '\\int_{}^{}', caret: 6 },
    { t: '\\lim_{x\\to0}', d: '极限', insert: '\\lim_{x\\to}' },
    { t: '\\infty', d: '无穷', insert: '\\infty' },
    { t: '\\%', d: '百分号', insert: '\\%' }
  ],
  '希腊': [
    { t: '\\alpha', d: 'alpha', insert: '\\alpha' },
    { t: '\\beta', d: 'beta', insert: '\\beta' },
    { t: '\\gamma', d: 'gamma', insert: '\\gamma' },
    { t: '\\delta', d: 'delta', insert: '\\delta' },
    { t: '\\varepsilon', d: 'epsilon', insert: '\\varepsilon' },
    { t: '\\theta', d: 'theta', insert: '\\theta' },
    { t: '\\lambda', d: 'lambda', insert: '\\lambda' },
    { t: '\\mu', d: 'mu', insert: '\\mu' },
    { t: '\\pi', d: 'pi', insert: '\\pi' },
    { t: '\\rho', d: 'rho', insert: '\\rho' },
    { t: '\\sigma', d: 'sigma', insert: '\\sigma' },
    { t: '\\varphi', d: 'phi', insert: '\\varphi' },
    { t: '\\omega', d: 'omega', insert: '\\omega' },
    { t: '\\Delta', d: '大写Delta', insert: '\\Delta' },
    { t: '\\Sigma', d: '大写Sigma', insert: '\\Sigma' },
    { t: '\\Omega', d: '大写Omega', insert: '\\Omega' }
  ],
  '关系': [
    { t: '\\leq', d: '小于等于', insert: '\\leq' },
    { t: '\\geq', d: '大于等于', insert: '\\geq' },
    { t: '\\neq', d: '不等于', insert: '\\neq' },
    { t: '\\approx', d: '约等于', insert: '\\approx' },
    { t: '\\equiv', d: '恒等于', insert: '\\equiv' },
    { t: '<', d: '小于', insert: '<' },
    { t: '>', d: '大于', insert: '>' },
    { t: '\\propto', d: '正比于', insert: '\\propto' }
  ],
  '集合': [
    { t: '\\in', d: '属于', insert: '\\in' },
    { t: '\\notin', d: '不属于', insert: '\\notin' },
    { t: '\\subset', d: '子集', insert: '\\subset' },
    { t: '\\subseteq', d: '真子集', insert: '\\subseteq' },
    { t: '\\cup', d: '并集', insert: '\\cup' },
    { t: '\\cap', d: '交集', insert: '\\cap' },
    { t: '\\varnothing', d: '空集', insert: '\\varnothing' },
    { t: '\\forall', d: '任意', insert: '\\forall' },
    { t: '\\exists', d: '存在', insert: '\\exists' }
  ],
  '几何': [
    { t: '\\angle AOB', d: '角', insert: '\\angle ' },
    { t: '\\triangle ABC', d: '三角形', insert: '\\triangle ' },
    { t: '\\parallel', d: '平行', insert: '\\parallel' },
    { t: '\\perp', d: '垂直', insert: '\\perp' },
    { t: '38^\\circ', d: '度', insert: '^\\circ' },
    { t: '25^\\prime', d: '分(角度)', insert: '^\\prime' },
    { t: '\\mathrm{km/h}', d: '单位', insert: '\\mathrm{}', caret: 7 },
    { t: '\\overrightarrow{AB}', d: '向量', insert: '\\overrightarrow{}', caret: 14 }
  ],
  '函数': [
    { t: '\\sin', d: 'sin', insert: '\\sin' },
    { t: '\\cos', d: 'cos', insert: '\\cos' },
    { t: '\\tan', d: 'tan', insert: '\\tan' },
    { t: '\\log', d: 'log', insert: '\\log' },
    { t: '\\ln', d: 'ln', insert: '\\ln' },
    { t: '\\cdots', d: '省略号', insert: '\\cdots' },
    { t: '\\dots', d: '低省略号', insert: '\\dots' },
    { t: '\\Rightarrow', d: '推出', insert: '\\Rightarrow' }
  ]
};

var fmTarget = null;      // 当前编辑的 textarea id
var fmText = '';          // 当前公式内容（不含 $ ）

/* ==========================================================
 *  参数化模板：点一下 → 填几个空 → 自动生成 LaTeX
 *  slots 里的 {0} {1} 会被用户填的内容替换
 *  填完后光标自动停在第一个空 {} 里，方便继续嵌套
 * ========================================================== */
var FM_TEMPLATES = [
  { k: 'frac',  n: '分数',   p: ['分子', '分母'],                 t: '\\frac{{0}}{{1}}',        caret: 6 },
  { k: 'sup',   n: '上标',   p: ['底数', '指数'],                 t: '{0}^{{1}}',                caret: -1 },
  { k: 'sub',   n: '下标',   p: ['底数', '下标'],                 t: '{0}_{{1}}',                caret: -1 },
  { k: 'sqrt',  n: '平方根', p: ['内容'],                         t: '\\sqrt{{0}}',             caret: 6 },
  { k: 'nroot', n: 'n次根',  p: ['次数', '内容'],                 t: '\\sqrt[{0}]{{1}}',        caret: 7, w: 1 },
  { k: 'abs',   n: '绝对值', p: ['内容'],                         t: '\\left|{0}\\right|',    caret: 6 },
  { k: 'sum',   n: '求和',   p: ['下标变量', '上限', '表达式'],   t: '\\sum_{{0}=1}^{{1}} {2}', caret: 6, w: 2 },
  { k: 'int',   n: '定积分', p: ['下限', '上限', '被积函数'],     t: '\\int_{{0}}^{{1}} {2}', caret: 6, w: 2 },
  { k: 'lim',   n: '极限',   p: ['变量', '趋向', '表达式'],       t: '\\lim_{{0}\\to {1}} {2}', caret: 6, w: 2 },
  { k: 'log',   n: '对数',   p: ['底数', '真数'],                 t: '\\log_{{0}} {1}', caret: 6, w: 1 },
  { k: 'vec',   n: '向量',   p: ['内容'],                         t: '\\vec{{0}}',              caret: 5 },
  { k: 'over',  n: '上划线', p: ['内容'],                         t: '\\overline{{0}}',         caret: 11 },
  { k: 'mat2',  n: '2×2矩阵', p: ['左上', '右上', '左下', '右下'],
    t: '\\begin{pmatrix} {0} & {1} \\\\ {2} & {3} \\end{pmatrix}', caret: 16 },
  { k: 'mat3',  n: '3×3矩阵', p: ['a11','a12','a13','a21','a22','a23','a31','a32','a33'],
    t: '\\begin{pmatrix} {0} & {1} & {2} \\\\ {3} & {4} & {5} \\\\ {6} & {7} & {8} \\end{pmatrix}', caret: 16 },
  { k: 'cases', n: '方程组', p: ['第1行', '第2行', '第3行(可空)'],
    t: '\\begin{cases} {0} \\\\ {1}{2} \\end{cases}',      caret: 14 },
  { k: 'dms',   n: '度分秒', p: ['度', '分', '秒'], w: 0,
    t: '{0}^\\circ {1}^\\prime {2}^{\\prime\\prime}',      caret: -1 },
  { k: 'binom', n: '组合数', p: ['总数', '选取'],                 t: 'C_{{0}}^{{1}}', caret: 3 },
  { k: 'ang',   n: '角',     p: ['顶点字母(如 AOB)'],             t: '\\angle {0}',             caret: 7 }
];


function fmEnsureModal() {
  if (document.getElementById('fmModal')) return;
  var d = document.createElement('div');
  d.innerHTML =
    '<div id="fmModal" class="fm-modal">' +
    '  <div class="fm-panel">' +
    '    <div class="fm-head"><b>∑ 插入数学公式</b>' +
    '      <button type="button" class="fm-x" onclick="closeFormula()">×</button></div>' +
    '    <div class="fm-tabs" id="fmTabs"></div>' +
    '    <div class="fm-grid" id="fmGrid"></div>' +
    '    <div class="fm-tpl" id="fmTplBox" style="display:none">' +
    '      <div class="fm-tpl-head"><b id="fmTplName"></b>' +
    '        <button type="button" class="fm-x" onclick="fmTplClose()">×</button></div>' +
    '      <div id="fmTplFields"></div>' +
    '      <div class="fm-tpl-act">' +
    '        <button type="button" class="btn primary" onclick="fmTplGen()">生成</button>' +
    '        <span class="hint">留空的位置会生成空的 {}，可把光标放进去继续嵌套</span>' +
    '      </div>' +
    '    </div>' +
    '    <div class="fm-edit">' +
    '      <span>当前公式</span>' +
    '      <input id="fmInput" oninput="fmRender()">' +
    '    </div>' +
    '    <div class="fm-prev"><span>预览</span><div id="fmPrev"></div></div>' +
    '    <div class="fm-foot">' +
    '      <button type="button" class="btn" onclick="fmInsert()">插入到光标处</button>' +
    '      <button type="button" class="btn" onclick="fmClear()">清空</button>' +
    '      <span class="hint">插入后会自动补上 $...$</span>' +
    '    </div>' +
    '  </div>' +
    '</div>';
  // 关键：把弹窗本身挂到 body，不要再挪到游离容器里
  var el = d.firstChild;
  document.body.appendChild(el);
  // 构建标签
  var tabs = document.getElementById('fmTabs');
  Object.keys(FM_GROUPS).forEach(function (g) {
    var b = document.createElement('button');
    b.type = 'button';
    b.textContent = g;
    b.className = 'fm-tab';
    b.onclick = function () { fmTab(g); };
    tabs.appendChild(b);
  });
  // 模板标签（参数化，不用手写 LaTeX）
  var tb = document.createElement('button');
  tb.type = 'button';
  tb.textContent = '模板(填表生成)';
  tb.className = 'fm-tab';
  tb.onclick = function () { fmTab('__tpl__'); };
  tabs.appendChild(tb);
  fmTab(Object.keys(FM_GROUPS)[0]);
  el.addEventListener('click', function (e) { if (e.target === el) closeFormula(); });
}

function fmTab(g) {
  var grid = document.getElementById('fmGrid');
  if (!grid) return;
  var tplBox = document.getElementById('fmTplBox');
  if (g === '__tpl__') {
    grid.innerHTML = '';
    if (tplBox) tplBox.style.display = 'none';
    fmTplList(grid);
    var tabs = document.getElementById('fmTabs').children;
    for (var i = 0; i < tabs.length; i++) {
      tabs[i].className = 'fm-tab' + (tabs[i].textContent === '模板(填表生成)' ? ' on' : '');
    }
    return;
  }
  if (tplBox) tplBox.style.display = 'none';
  grid.innerHTML = '';
  (FM_GROUPS[g] || []).forEach(function (it) {
    var b = document.createElement('button');
    b.type = 'button';
    b.className = 'fm-item';
    b.title = it.d || '';
    b.innerHTML = '<span class="fm-tex">' + it.t + '</span><small>' + (it.d || '') + '</small>';
    b.onclick = function () { fmAppend(it); };
    grid.appendChild(b);
  });
  var tabs = document.getElementById('fmTabs').children;
  for (var i = 0; i < tabs.length; i++) {
    tabs[i].className = 'fm-tab' + (tabs[i].textContent === g ? ' on' : '');
  }
  fmTypeset(grid);
}

function fmTypeset(el) {
  if (window.MathJax && MathJax.typesetPromise) {
    MathJax.typesetPromise([el]).catch(function () { });
  }
}

function fmAppend(it) {
  var inp = document.getElementById('fmInput');
  var v = inp.value;
  var ins = it.insert;
  var pos = (inp.selectionStart != null ? inp.selectionStart : v.length);
  var caret = (it.caret != null ? it.caret : ins.length);
  // caret 是相对于插入片段的偏移
  inp.value = v.slice(0, pos) + ins + v.slice(pos);
  inp.focus();
  var np = pos + caret;
  try { inp.setSelectionRange(np, np); } catch (e) { }
  fmRender();
}

function fmRender() {
  var prev = document.getElementById('fmPrev');
  var v = document.getElementById('fmInput').value;
  fmText = v;
  if (!prev) return;
  prev.innerHTML = v.trim() ? '$' + v + '$' : '<span class="hint">（点击上方符号开始）</span>';
  fmTypeset(prev);
}

function fmClear() {
  document.getElementById('fmInput').value = '';
  fmRender();
}

function openFormulaEditor(targetId) {
  fmEnsureModal();
  fmTarget = targetId;
  document.getElementById('fmInput').value = '';
  fmRender();
  document.getElementById('fmModal').style.display = 'flex';
}

function closeFormula() {
  var m = document.getElementById('fmModal');
  if (m) m.style.display = 'none';
}

function fmInsert() {
  var v = (document.getElementById('fmInput').value || '').trim();
  if (!v) { closeFormula(); return; }
  var ta = document.getElementById(fmTarget);
  if (!ta) { closeFormula(); return; }
  var text = '$' + v + '$';
  var s = ta.selectionStart != null ? ta.selectionStart : ta.value.length;
  var e = ta.selectionEnd != null ? ta.selectionEnd : ta.value.length;
  ta.value = ta.value.slice(0, s) + text + ta.value.slice(e);
  var np = s + text.length;
  ta.focus();
  try { ta.setSelectionRange(np, np); } catch (err) { }
  if (typeof ta.oninput === 'function') ta.oninput();
  ta.dispatchEvent(new Event('input'));
  closeFormula();
}

/* ---------- 参数化模板：列表 / 打开 / 生成 ---------- */
var fmCurTpl = null;
var fmWrapSel = '';

function fmTplList(grid) {
  FM_TEMPLATES.forEach(function (tp) {
    var b = document.createElement('button');
    b.type = 'button';
    b.className = 'fm-item';
    b.innerHTML = '<span class="fm-tex">' + tp.n + '</span><small>填表生成</small>';
    b.onclick = function () { fmTplOpen(tp); };
    grid.appendChild(b);
  });
}

function fmTplOpen(tp) {
  fmCurTpl = tp;
  var box = document.getElementById('fmTplBox');
  var fld = document.getElementById('fmTplFields');
  if (!box || !fld) return;
  document.getElementById('fmTplName').textContent = tp.n;
  fld.innerHTML = '';

  // 若编辑区有选中内容，则作为「包裹目标」预填到第一个参数
  var inp0 = document.getElementById('fmInput');
  var sel = '';
  if (inp0 && inp0.selectionStart != null && inp0.selectionEnd != null) {
    if (inp0.selectionEnd > inp0.selectionStart) {
      sel = inp0.value.slice(inp0.selectionStart, inp0.selectionEnd);
    }
  }
  fmWrapSel = sel;

  tp.p.forEach(function (label, i) {
    var w = document.createElement('div');
    w.className = 'fm-fld';
    var ph = '可留空';
    if (sel && i === (tp.w != null ? tp.w : 0)) ph = '已选中内容将填入此处';
    w.innerHTML = '<label>' + label + '<input id="fmArg' + i + '" placeholder="' + ph + '"></label>';
    fld.appendChild(w);
  });
  if (sel) {
    var wi = (tp.w != null ? tp.w : 0);
    var e0 = document.getElementById('fmArg' + wi);
    if (e0) e0.value = sel;
    var tip = document.getElementById('fmTplTip');
    if (!tip) {
      tip = document.createElement('div');
      tip.id = 'fmTplTip';
      tip.className = 'fm-tip';
      box.insertBefore(tip, fld);
    }
    tip.textContent = '🔄 已选中内容，生成后会把它包进去（可继续向外嵌套）';
  } else {
    var t2 = document.getElementById('fmTplTip');
    if (t2) t2.textContent = '';
  }
  box.style.display = 'block';
  var f0 = document.getElementById('fmArg0');
  if (f0) f0.focus();
}

function fmTplClose() {
  var box = document.getElementById('fmTplBox');
  if (box) box.style.display = 'none';
  fmCurTpl = null;
}

function fmTplGen() {
  if (!fmCurTpl) return;
  var tp = fmCurTpl;
  // 关键：用正则【一次性】替换所有占位符。
  // 不能逐个 split().join() —— 否则填入的值（如数字 1）会和相邻花括号
  // 撞成新的 {1}，被后续替换误伤（例：分数填 1 和 n 会变成 \fracn{n}）。
  var vals = tp.p.map(function (_, i) {
    var el = document.getElementById('fmArg' + i);
    return el ? (el.value || '').trim() : '';
  });
  var out = tp.t.replace(/\{(\d+)\}/g, function (m, d) {
    var i = parseInt(d, 10);
    return (vals[i] !== undefined && vals[i] !== null) ? vals[i] : '';
  });
  // cases 模板：第3行留空则不输出该行
  if (tp.k === 'cases') {
    var a2 = document.getElementById('fmArg2');
    if (a2 && !(a2.value || '').trim()) {
      out = out.replace(' \\\\ \\\\end{cases}', ' \\\\end{cases}');
    } else {
      out = out.replace('{2}', ' \\\\ ' + (a2.value || '').trim());
    }
  }
  var inp = document.getElementById('fmInput');
  // 包裹模式：用生成结果替换掉原来选中的那段
  if (fmWrapSel) {
    var s0 = inp.selectionStart, s1 = inp.selectionEnd;
    inp.value = inp.value.slice(0, s0) + out + inp.value.slice(s1);
    inp.focus();
    try { inp.setSelectionRange(s0, s0 + out.length); } catch (e) { }
    fmWrapSel = '';
    fmRender();
    fmTplClose();
    return;
  }
  var pos = (inp.selectionStart != null ? inp.selectionStart : inp.value.length);
  inp.value = inp.value.slice(0, pos) + out + inp.value.slice(pos);
  inp.focus();
  // 光标停在第一个空 {} 里，方便继续嵌套
  var rel = (tp.caret != null && tp.caret >= 0) ? tp.caret : out.length;
  try { inp.setSelectionRange(pos + rel, pos + rel); } catch (e) { }
  fmRender();
  fmTplClose();
}
