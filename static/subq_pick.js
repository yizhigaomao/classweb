/* SELECT_V1：收藏时按小问勾选。
   页面结构：每题一个主勾选框 .pick[name=qids value=题号]；
   多小问题另有 .subq-pick 容器（.subq-all 全选、.subq-one 逐问）。
   提交前 syncSubqPick() 把结果写成隐藏字段 name=qids，值 = 题号 或 题号:0,2。*/
(function(){
  function qidOf(x){return x.getAttribute('data-qid')||x.value;}
  window.syncSubqPick = function(){
    var form = document.getElementById('wbPickForm');
    if(!form) return true;
    // 清掉旧的动态字段
    Array.prototype.forEach.call(form.querySelectorAll('input[data-subq-generated]'),function(x){x.parentNode.removeChild(x);});
    // 每个含小问勾选的题
    Array.prototype.forEach.call(document.querySelectorAll('.subq-pick'),function(box){
      var qid = box.getAttribute('data-qid');
      var ones = Array.prototype.slice.call(box.querySelectorAll('.subq-one'));
      var picked = ones.filter(function(x){return x.checked;}).map(function(x){return x.getAttribute('data-idx');});
      // 找对应的主勾选框：res_detail 里主框在 form 外部（靠 form="wbPickForm" 关联），
      // 所以 form.querySelector 找不到，必须用 document 兜底。
      // FIX 2026-11-21：原来只在 form 内找 → res 页找不到 → 不生成小问字段、不禁用主框 → 勾1问却收全部。
      var main = form.querySelector('.pick[value="'+qid+'"]')
              || document.querySelector('.pick[value="'+qid+'"]');
      if(!main) return;
      // SELECT_V2：小问勾了就是有效选择，不依赖主框是否勾（修「只勾小问收不上」）
      if(picked.length && !main.checked){ main.checked=true; }
      if(!main.checked) return;               // 主框与所有小问都没勾 → 本题不收
      if(picked.length === ones.length) { main.disabled=false; return; } // 全选 → 纯题号收全部
      if(!picked.length){ main.disabled=false; return; } // 主框勾但一问没选 → 收全部
      var h=document.createElement('input');
      h.type='hidden';h.name='qids';h.value=qid+':'+picked.join(',');
      h.setAttribute('data-subq-generated','1');
      form.appendChild(h);
      main.disabled=true;                      // 禁用主框，避免同时提交纯题号导致全收
    });
    return true;
  };
  // 全选/全不选按钮：同步主框与小问勾选
  window.wbPickAll = function(v){
    Array.prototype.forEach.call(document.querySelectorAll('.pick'),function(x){x.checked=v;x.disabled=false;});
    Array.prototype.forEach.call(document.querySelectorAll('.subq-all'),function(x){x.checked=v;});
    Array.prototype.forEach.call(document.querySelectorAll('.subq-one'),function(x){x.checked=v;});
  };
  document.addEventListener('DOMContentLoaded',function(){
    // SELECT_V2：主框勾/取消时，联动该题的所有小问，状态始终一致
    Array.prototype.forEach.call(document.querySelectorAll('.pick'),function(main){
      main.addEventListener('change',function(){
        var qid=main.value;
        Array.prototype.forEach.call(document.querySelectorAll('.subq-one[data-qid="'+qid+'"]'),function(x){x.checked=main.checked;});
        var all=document.querySelector('.subq-all[data-qid="'+qid+'"]');
        if(all)all.checked=main.checked;
      });
    });
    Array.prototype.forEach.call(document.querySelectorAll('.subq-all'),function(all){
      all.addEventListener('change',function(){
        var qid=all.getAttribute('data-qid');
        Array.prototype.forEach.call(document.querySelectorAll('.subq-one[data-qid="'+qid+'"]'),function(x){x.checked=all.checked;});
      });
    });
    Array.prototype.forEach.call(document.querySelectorAll('.subq-one'),function(one){
      one.addEventListener('change',function(){
        var qid=one.getAttribute('data-qid');
        var ones=document.querySelectorAll('.subq-one[data-qid="'+qid+'"]');
        var all=document.querySelector('.subq-all[data-qid="'+qid+'"]');
        if(all)all.checked=Array.prototype.every.call(ones,function(x){return x.checked;});
      });
    });
    var form=document.getElementById('wbPickForm');
    if(form)form.addEventListener('submit',function(){window.syncSubqPick();});
  });
})();
