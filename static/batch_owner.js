/* 批量改归属：配合 templates/_batch_owner.html 使用
   页面上每行复选框加 class="bochk" value="<id>" 即可 */
(function () {
    function boxes() {
        return Array.prototype.slice.call(document.querySelectorAll('.bochk'));
    }
    function upd() {
        var bs = boxes();
        var n = bs.filter(function (b) { return b.checked; }).length;
        var el = document.getElementById('boCount');
        if (el) el.textContent = '已选 ' + n + ' 项';
        var all = document.getElementById('boAll');
        if (all) all.checked = bs.length > 0 && bs.every(function (b) { return b.checked; });
    }
    window.boToggleAll = function (src) {
        boxes().forEach(function (b) { b.checked = src.checked; });
        upd();
    };
    window.boAsk = function (kind) {
        var sel = boxes().filter(function (b) { return b.checked; });
        if (sel.length === 0) { alert('请先勾选要改归属的内容'); return; }
        var kindEl = document.getElementById('boKind');
        var box = document.getElementById('boIds');
        var numEl = document.getElementById('boNum');
        if (!kindEl || !box) { alert('页面组件未加载完整，请刷新重试'); return; }
        kindEl.value = kind;
        box.innerHTML = '';
        sel.forEach(function (b) {
            var h = document.createElement('input');
            h.type = 'hidden'; h.name = 'ids'; h.value = b.value;
            box.appendChild(h);
        });
        if (numEl) numEl.textContent = sel.length;
        document.getElementById('boMask').style.display = 'flex';
    };
    window.boHide = function () {
        var m = document.getElementById('boMask');
        if (m) m.style.display = 'none';
    };
    // 任一复选框变化时刷新计数
    document.addEventListener('change', function (e) {
        if (e.target && e.target.classList && e.target.classList.contains('bochk')) upd();
    });
    document.addEventListener('DOMContentLoaded', upd);
    window.addEventListener('load', upd);
})();
