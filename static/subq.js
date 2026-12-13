/* 多小问：禁用原单题控件 + 提交前把逐问答案合并成 || 分隔的隐藏字段 */
(function(){
  function boxes(form){ return form.querySelectorAll('.subq-list'); }
  function prepare(form){
    var list = boxes(form);
    if (!list.length) return;
    list.forEach(function(box){
      var field = box.getAttribute('data-subq-field') || 'answer';
      form.querySelectorAll('[name="' + field + '"]').forEach(function(el){
        if (box.contains(el)) return;          // 合并字段本身在 box 内，保留
        el.disabled = true;                     // 原单题控件不参与提交 / required 校验
        var wrap = (el.closest && el.closest('label')) || el;
        if (wrap && wrap.style) wrap.style.display = 'none';
      });
    });
  }
  function merge(form){
    var list = boxes(form);
    if (!list.length) return;
    list.forEach(function(box){
      var field = box.getAttribute('data-subq-field') || 'answer';
      var items = box.querySelectorAll('.subq-item');
      var vals = [];
      for (var i = 0; i < items.length; i++){
        var n = field + '_p' + (i + 1);
        var els = form.querySelectorAll('[name="' + n + '"]');
        var v = '';
        if (els.length){
          if (els.length > 1 && (els[0].type === 'radio' || els[0].type === 'checkbox')){
            for (var j = 0; j < els.length; j++){ if (els[j].checked) v = els[j].value; }
          } else { v = els[0].value; }
        }
        vals.push((v == null ? '' : String(v)).trim());
      }
      var hidden = box.querySelector('.subq-merged');
      if (hidden) hidden.value = vals.join('||');
    });
  }
  document.addEventListener('submit', function(e){
    if (e.target && e.target.nodeName === 'FORM') merge(e.target);
  }, true);
  if (document.readyState === 'loading'){
    document.addEventListener('DOMContentLoaded', function(){
      document.querySelectorAll('form').forEach(prepare);
    });
  } else {
    document.querySelectorAll('form').forEach(prepare);
  }
})();
