/* ===== 限定主题：背景 / 特效 / 学币 / 动态特效总开关 ===== */
(function(){
  var T = window.__THEME__ || {};
  var cur = T.active || 'default';
  var egg = !!T.egg;          // 是否在彩蛋期内且未领取
  var owned = T.owned || [];
  var MOTION = (T.motion !== false);   // 动态特效总开关（对所有主题生效）
  var COINS = T.coins || 0;
  var BODY = document.body;
  var THEMES = ['autumn','winter','xmas','starry','town','shanhe','snowpeak','forest',
                'sakura','ocean','dawn','aurora','paper','mint'];
  var NEW_KEYS = ['sakura','ocean','dawn','aurora','paper','mint'];

  /* ---------- 图层 ---------- */
  var LAYERS = ['theme-bg','theme-light','theme-rain','theme-fall',
                'theme-stars','theme-aurora','theme-cloud','theme-bird',
                'theme-bug','theme-spot'];
  function ensureLayers(){
    LAYERS.forEach(function(id){
      if (!document.getElementById(id)){
        var d = document.createElement('div'); d.id = id;
        document.body.insertBefore(d, document.body.firstChild);
      }
    });
  }
  function clearAll(){
    ['theme-fall','theme-rain','theme-stars','theme-aurora','theme-cloud',
     'theme-bird','theme-bug','theme-spot'].forEach(function(id){
      var b = document.getElementById(id);
      if (b) b.innerHTML = '';
    });
  }

  /* ---------- 时段光线 ---------- */
  function applyLight(){
    var h = new Date().getHours();
    var cls = 'tl-noon';
    if (h >= 5 && h < 9)   cls = 'tl-dawn';
    else if (h >= 9 && h < 17) cls = 'tl-noon';
    else if (h >= 17 && h < 20) cls = 'tl-dusk';
    else cls = 'tl-night';
    BODY.classList.remove('tl-dawn','tl-noon','tl-dusk','tl-night');
    BODY.classList.add(cls);
  }
  var lightTimer = null;

  /* ---------- 落叶 / 雪花 ---------- */
  function startFall(snow, n){
    if (!MOTION) return;
    var box = document.getElementById('theme-fall');
    if (!box) return;
    var cnt = n || (snow ? 30 : 18);
    for (var i = 0; i < cnt; i++){
      var d = document.createElement('div');
      var size = snow ? (6 + Math.random()*8) : (13 + Math.random()*13);
      d.className = 'leaf' + (snow ? ' snow'
                    : (Math.random() < .34 ? ' l2' : (Math.random() < .5 ? ' l3' : '')));
      var dur = snow ? (9 + Math.random()*7) : (9 + Math.random()*8);
      d.style.left = (Math.random()*100) + 'vw';
      d.style.width = size.toFixed(1) + 'px';
      d.style.height = (size * (snow ? 1 : .82)).toFixed(1) + 'px';
      d.style.animationDuration = dur.toFixed(1) + 's';
      d.style.animationDelay = ('-' + (Math.random()*dur).toFixed(2)) + 's';
      d.style.setProperty('--lx', (Math.random()*180 - 90).toFixed(0) + 'px');
      var inner = document.createElement('i');
      if (!snow){
        inner.style.animationDuration = (2 + Math.random()*2.6).toFixed(1) + 's';
        inner.style.animationDelay = ('-' + (Math.random()*3).toFixed(2)) + 's';
      }
      d.appendChild(inner);
      box.appendChild(d);
    }
  }

  /* ---------- 雨 ---------- */
  function startRain(){
    if (!MOTION) return;
    var box = document.getElementById('theme-rain');
    if (!box) return;
    for (var i = 0; i < 70; i++){
      var d = document.createElement('div');
      d.className = 'raindrop';
      d.style.left = (Math.random()*100) + 'vw';
      d.style.height = (14 + Math.random()*22) + 'px';
      d.style.animationDuration = (0.5 + Math.random()*0.5) + 's';
      d.style.animationDelay = (Math.random()*1.2) + 's';
      d.style.opacity = String(.35 + Math.random()*.45);
      box.appendChild(d);
    }
    BODY.classList.add('is-rain');
  }
  function stopRain(){
    var box = document.getElementById('theme-rain');
    if (box) box.innerHTML = '';
    BODY.classList.remove('is-rain');
  }

  /* ---------- 松鼠 ---------- */
  function mountSquirrel(){
    if (!MOTION) return;
    if (document.getElementById('theme-squirrel')) return;
    var w = document.createElement('div');
    w.id = 'theme-squirrel';
    w.innerHTML =
      '<div class="sq">' +
        '<div class="sq-tail"></div>' +
        '<div class="sq-body"></div>' +
        '<div class="sq-belly"></div>' +
        '<div class="sq-head"><div class="sq-ear"></div><div class="sq-ear e2"></div>' +
          '<div class="sq-eye"></div><div class="sq-nose"></div></div>' +
        '<div class="sq-acorn"></div>' +
      '</div>';
    document.body.appendChild(w);
    setInterval(function(){
      w.classList.add('eat');
      setTimeout(function(){ w.classList.remove('eat'); }, 1400);
    }, 9000);
  }
  function unmountSquirrel(){
    var w = document.getElementById('theme-squirrel');
    if (w && w.parentNode) w.parentNode.removeChild(w);
  }

  /* ---------- 雪人（冬日限定，纯 CSS 绘制） ---------- */
  function mountSnowman(){
    if (!MOTION) return;
    if (document.getElementById('theme-snowman')) return;
    var w = document.createElement('div');
    w.id = 'theme-snowman';
    w.innerHTML =
      '<div class="sm">' +
        '<div class="sm-shadow"></div>' +
        '<div class="sm-arm a1"></div><div class="sm-arm a2"></div>' +
        '<div class="sm-base"></div>' +
        '<div class="sm-scarf"></div>' +
        '<div class="sm-head">' +
          '<div class="sm-hat"></div>' +
          '<div class="sm-eye e1"></div><div class="sm-eye e2"></div>' +
          '<div class="sm-nose"></div>' +
        '</div>' +
      '</div>';
    document.body.appendChild(w);
  }
  function unmountSnowman(){
    var w = document.getElementById('theme-snowman');
    if (w && w.parentNode) w.parentNode.removeChild(w);
  }

  /* ---------- 星星 + 流星（星夜） ---------- */
  var shootTimer = null;
  function startStars(){
    if (!MOTION) return;
    var box = document.getElementById('theme-stars');
    if (!box) return;
    for (var i = 0; i < 90; i++){
      var s = document.createElement('div');
      s.className = 'star';
      var sz = (1 + Math.random()*2.2).toFixed(1);
      s.style.width = sz + 'px'; s.style.height = sz + 'px';
      s.style.left = (Math.random()*100) + 'vw';
      s.style.top = (Math.random()*72) + 'vh';
      s.style.animationDuration = (2.2 + Math.random()*3.8).toFixed(1) + 's';
      s.style.animationDelay = ('-' + (Math.random()*5).toFixed(2)) + 's';
      box.appendChild(s);
    }
  }
  function shootOnce(){
    if (!MOTION) return;
    var box = document.getElementById('theme-stars');
    if (!box) return;
    var d = document.createElement('div');
    d.className = 'shoot';
    d.style.left = (Math.random()*60) + 'vw';
    d.style.top = (Math.random()*30) + 'vh';
    d.style.width = (70 + Math.random()*90) + 'px';
    box.appendChild(d);
    setTimeout(function(){ if (d.parentNode) d.parentNode.removeChild(d); }, 1600);
  }

  /* ---------- 极光 ---------- */
  function startAurora(){
    if (!MOTION) return;
    var box = document.getElementById('theme-aurora');
    if (!box) return;
    box.innerHTML = '<i></i><i></i>';
  }

  /* ---------- 流云（城镇 / 山河） ---------- */
  function startClouds(color){
    if (!MOTION) return;
    var box = document.getElementById('theme-cloud');
    if (!box) return;
    for (var i = 0; i < 6; i++){
      var c = document.createElement('div');
      c.className = 'cloud';
      var w = 160 + Math.random()*260;
      c.style.width = w + 'px';
      c.style.height = (w * (0.22 + Math.random()*0.12)).toFixed(0) + 'px';
      c.style.top = (6 + Math.random()*46) + 'vh';
      c.style.left = '-30vw';
      c.style.opacity = String(.30 + Math.random()*.4);
      if (color) c.style.background = color;
      c.style.animationDuration = (48 + Math.random()*46).toFixed(0) + 's';
      c.style.animationDelay = ('-' + (Math.random()*70).toFixed(0)) + 's';
      box.appendChild(c);
    }
  }

  /* ---------- 飞鸟（山河） ---------- */
  function startBirds(){
    if (!MOTION) return;
    var box = document.getElementById('theme-bird');
    if (!box) return;
    for (var i = 0; i < 4; i++){
      var b = document.createElement('div');
      b.className = 'bird';
      b.textContent = '🕊';
      b.style.top = (16 + Math.random()*34) + 'vh';
      b.style.left = '-10vw';
      b.style.fontSize = (12 + Math.random()*8).toFixed(0) + 'px';
      b.style.animationDuration = (26 + Math.random()*22).toFixed(0) + 's';
      b.style.animationDelay = ('-' + (Math.random()*30).toFixed(0)) + 's';
      box.appendChild(b);
    }
  }

  /* ---------- 萤火虫 + 林间光斑（森林） ---------- */
  function startFireflies(){
    if (!MOTION) return;
    var box = document.getElementById('theme-bug');
    if (!box) return;
    for (var i = 0; i < 22; i++){
      var f = document.createElement('div');
      f.className = 'bug';
      f.style.left = (Math.random()*100) + 'vw';
      f.style.top = (35 + Math.random()*60) + 'vh';
      f.style.setProperty('--bx', (Math.random()*220 - 110).toFixed(0) + 'px');
      f.style.setProperty('--by', (-30 - Math.random()*90).toFixed(0) + 'px');
      f.style.animationDuration = (4 + Math.random()*5).toFixed(1) + 's';
      f.style.animationDelay = ('-' + (Math.random()*6).toFixed(2)) + 's';
      box.appendChild(f);
    }
  }
  function startSpots(){
    if (!MOTION) return;
    var box = document.getElementById('theme-spot');
    if (!box) return;
    for (var i = 0; i < 9; i++){
      var s = document.createElement('div');
      s.className = 'spot';
      var w = 90 + Math.random()*190;
      s.style.width = w + 'px'; s.style.height = (w*0.6).toFixed(0) + 'px';
      s.style.left = (Math.random()*92) + 'vw';
      s.style.top = (Math.random()*88) + 'vh';
      s.style.animationDelay = ('-' + (Math.random()*7).toFixed(2)) + 's';
      box.appendChild(s);
    }
  }

  /* ---------- 天气：手动覆盖 > 浏览器定位 > 服务端IP定位 > 失败提示 ---------- */
  var RAINY_CODES = [51,53,55,56,57,61,63,65,66,67,80,81,82,95,96,99];
  var SNOW_CODES  = [71,73,75,77,85,86];
  var OVERRIDE = T.weather || '';      // rain / snow / clear / ''=跟随实际天气

  function getJSON(url, cb){
    try{
      var x = new XMLHttpRequest();
      x.open('GET', url, true); x.timeout = 4500;
      x.onload = function(){
        try { cb(JSON.parse(x.responseText)); } catch(e){ cb(null); }
      };
      x.onerror = function(){ cb(null); };
      x.ontimeout = function(){ cb(null); };
      x.send();
    }catch(e){ cb(null); }
  }

  /* 浏览器精确定位（会问授权），结果缓存 30 分钟；拒绝过就不再反复问 */
  function geoCache(k, v){
    try{
      if (v === undefined){
        var raw = localStorage.getItem(k);
        if (!raw) return null;
        var o = JSON.parse(raw);
        if (o && o.t && (Date.now() - o.t < 30*60*1000)) return o.v;
        return null;
      }
      localStorage.setItem(k, JSON.stringify({t: Date.now(), v: v}));
      return v;
    }catch(e){ return null; }
  }

  function resolveWeather(cb){
    if (OVERRIDE === 'rain')  return cb({rainy:true,  snow:false, src:'manual', city:''});
    if (OVERRIDE === 'snow')  return cb({rainy:false, snow:true,  src:'manual', city:''});
    if (OVERRIDE === 'clear') return cb({rainy:false, snow:false, src:'manual', city:''});

    function byCoords(lat, lon, city, src){
      getJSON('https://api.open-meteo.com/v1/forecast?latitude=' + lat +
              '&longitude=' + lon + '&current=weather_code,temperature_2m', function(j){
        var c = j && j.current;
        if (!c || c.weather_code === undefined) return cb(null);
        var code = c.weather_code, temp = c.temperature_2m;
        cb({
          rainy: RAINY_CODES.indexOf(code) >= 0,
          snow:  SNOW_CODES.indexOf(code) >= 0 || (temp !== undefined && temp <= 0),
          temp: temp, city: city || '', src: src
        });
      });
    }

    var denied = geoCache('cw_geo_denied');
    if (denied || !navigator.geolocation){
      // 未授权/不支持 → 服务端按 IP 兜底
      getJSON('/api/geo_weather', function(j){
        if (j && j.ok) cb({rainy:!!j.rainy, snow:!!j.snow, temp:j.temp,
                           city:j.city||'', src:j.src||'ip'});
        else cb(null);
      });
      return;
    }
    navigator.geolocation.getCurrentPosition(function(pos){
      var lat = pos.coords.latitude, lon = pos.coords.longitude;
      geoCache('cw_geo_pos', {lat:lat, lon:lon});
      byCoords(lat, lon, '', 'gps');
    }, function(){
      geoCache('cw_geo_denied', 1);
      var p = geoCache('cw_geo_pos');
      if (p){ byCoords(p.lat, p.lon, '', 'gps'); return; }
      getJSON('/api/geo_weather', function(j){
        if (j && j.ok) cb({rainy:!!j.rainy, snow:!!j.snow, temp:j.temp,
                           city:j.city||'', src:j.src||'ip'});
        else cb(null);
      });
    }, {timeout: 6000, maximumAge: 30*60*1000});
  }

  /* 天气状态条：取不到时明确告诉你，而不是毫无反应 */
  function setWeatherStatus(txt, bad){
    try{
      var el = document.getElementById('theme-wx-tip');
      if (!el){
        el = document.createElement('div');
        el.id = 'theme-wx-tip';
        el.style.cssText = 'position:fixed;right:14px;bottom:14px;z-index:9990;' +
          'background:rgba(255,255,255,.94);border:1px solid #e2d7c0;color:#6b5b45;' +
          'padding:7px 12px;border-radius:9px;font-size:12.5px;' +
          'box-shadow:0 6px 18px rgba(0,0,0,.14);max-width:70vw;pointer-events:none';
        document.body.appendChild(el);
      }
      el.textContent = txt;
      el.style.borderColor = bad ? '#e0b4b4' : '#e2d7c0';
      el.style.color = bad ? '#a33' : '#6b5b45';
      el.style.display = '';
      if (wxTipTimer) clearTimeout(wxTipTimer);
      wxTipTimer = setTimeout(function(){ el.style.display = 'none'; }, 7000);
    }catch(e){}
  }
  var wxTipTimer = null;

  function wxLabel(w){
    if (!w) return '';
    var parts = [];
    if (w.city) parts.push(w.city);
    if (w.temp !== undefined && w.temp !== null) parts.push(w.temp + '\u2103');
    var wx = w.snow ? '\u96ea' : (w.rainy ? '\u4e0b\u96e8' : '\u591a\u4e91');
    parts.push(wx);
    var from = w.src === 'manual' ? '\u624b\u52a8\u8bbe\u7f6e'
             : (w.src === 'gps' ? '\u5b9a\u4f4d' : 'IP\u5b9a\u4f4d');
    return parts.join(' / ') + ' \u00b7 \u6765\u81ea ' + from;
  }

  /* ---------- 各主题的天气表现（所有主题都联动） ---------- */
  function applyWeather(t){
    var BASE = {
      autumn:   function(){ startFall(false, 18); },
      winter:   function(){ startFall(true, 26); },
      starry:   function(){ /* 星夜常态无落物 */ },
      town:     function(){ /* 城镇常态无落物 */ },
      shanhe:   function(){ /* 山河常态无落物 */ },
      snowpeak: function(){ startFall(true, 22); },
      xmas:     function(){ startFall(true, 34); },   // 圣诞：常态小雪
      forest:   function(){ startFall(false, 8); }
    };
    var doBase = BASE[t] || function(){};

    resolveWeather(function(w){
      if (!w){
        doBase();
        // 取不到就明确提示，而不是静默什么都不做
        if (t !== 'default' && MOTION)
          setWeatherStatus('\u26a0\ufe0f \u5929\u6c14\u83b7\u53d6\u5931\u8d25\uff0c\u5df2\u8df3\u8fc7\u96e8\u96ea\u7279\u6548\uff08\u53ef\u5728\u300c\u88c5\u626e\u300d\u91cc\u624b\u52a8\u8bbe\u7f6e\uff09', true);
        return;
      }
      if (w.snow){
        BODY.classList.add('is-snow');
        if (t === 'snowpeak')      startFall(true, 40);   // 雪山：雪更大
        else if (t === 'winter')   startFall(true, 48);   // 冬日：漫天大雪
        else if (t === 'starry')   startFall(true, 26);
        else if (t === 'forest')   { startFall(false, 6); startFall(true, 18); }
        else if (t === 'shanhe')   startFall(true, 24);
        else if (t === 'town')     startFall(true, 22);
        else if (t === 'autumn')   startFall(true, 24);   // 落叶转雪花
        else                       startFall(true, 24);
        setWeatherStatus('\u2744\ufe0f ' + wxLabel(w));
      } else if (w.rainy){
        BODY.classList.add('is-rain');
        startRain();
        if (t === 'autumn')        startFall(false, 12);  // 雨中叶更少更慢
        else if (t === 'winter')   startFall(true, 20);   // 冬日：雨夹雪
        else if (t === 'snowpeak') startFall(true, 16);   // 雨夹雪
        else if (t === 'forest')   startFall(false, 6);
        setWeatherStatus('\ud83c\udf27\ufe0f ' + wxLabel(w));
      } else {
        doBase();
        setWeatherStatus('\u2601\ufe0f ' + wxLabel(w));
      }
    });
  }

  /* ---------- 应用主题 ---------- */
  function apply(t){
    THEMES.forEach(function(k){ BODY.classList.remove('theme-' + k); });
    clearAll(); stopRain(); unmountSquirrel(); unmountSnowman();
    BODY.classList.toggle('no-motion', !MOTION);
    ensureLayers();
    if (shootTimer){ clearInterval(shootTimer); shootTimer = null; }

    BODY.classList.remove('is-rain','is-snow');

    if (t === 'autumn'){
      BODY.classList.add('theme-autumn');
      applyLight();
      if (!lightTimer) lightTimer = setInterval(applyLight, 120000);
      mountSquirrel();
    } else if (t === 'winter'){
      BODY.classList.add('theme-winter');
      applyLight();
      if (!lightTimer) lightTimer = setInterval(applyLight, 120000);
      mountSnowman();
    } else if (t === 'starry'){
      BODY.classList.add('theme-starry');
      startStars(); startAurora();
      if (MOTION) shootTimer = setInterval(shootOnce, 8000);
    } else if (t === 'town'){
      BODY.classList.add('theme-town');
      startClouds('rgba(255,214,160,.5)');
    } else if (t === 'shanhe'){
      BODY.classList.add('theme-shanhe');
      startClouds('rgba(255,255,255,.6)'); startBirds();
    } else if (t === 'snowpeak'){
      BODY.classList.add('theme-snowpeak');
      startAurora();
    } else if (t === 'forest'){
      BODY.classList.add('theme-forest');
      startSpots(); startFireflies();
    } else if (t === 'xmas'){
      /* 圣诞：夜景/雪松/彩灯全在 theme.css，落雪由 applyWeather 的常态分支铺
         （与冬日同一套季节光线，保证「下雪天雪更大」不重复叠加） */
      BODY.classList.add('theme-xmas');
    } else if (NEW_KEYS.indexOf(t) >= 0){
      /* 纯 CSS 主题：只挂 class，装饰与动效全在 theme.css */
      BODY.classList.add('theme-' + t);
    }

    /* 每款主题都按天气出效果：先铺本主题的常态落物，再叠雨雪（只铺一次，不重复） */
    applyWeather(t);
    try { localStorage.setItem('cw_theme_cache', t); } catch(e){}
  }

  /* 首屏用缓存先上色，避免刷新闪一下 */
  if (cur === 'default'){
    try { var c = localStorage.getItem('cw_theme_cache'); } catch(e){ var c = null; }
    if (c && c !== 'default' && (owned.indexOf(c) >= 0)) cur = c;
  }
  apply(cur);

  /* ---------- 导航栏：只为老页面补齐装扮/学币；公共导航栏已自带则不再插入 ---------- */
  try{
    var nl = document.querySelector('.nav-links');
    if (nl){
      var me = nl.querySelector('a.me');
      var hasTheme = !!document.getElementById('nav-theme-link');
      if (!hasTheme){
        var tlinks = nl.querySelectorAll('a[href="/theme"]');
        for (var ti=0; ti<tlinks.length; ti++){
          if ((tlinks[ti].textContent || '').indexOf('装扮') >= 0){ hasTheme = true; break; }
        }
      }
      if (!hasTheme){
        var a = document.createElement('a');
        a.id = 'nav-theme-link';
        a.href = '/theme';
        a.textContent = '🎨 装扮';
        if (me) nl.insertBefore(a, me); else nl.appendChild(a);
      }
      /* 公共导航栏的「我的主页·🪙N」已经显示学币，别再插第二个 */
      var hasCoin = !!document.getElementById('nav-coin-link') || !!me ||
                    (nl.textContent || '').indexOf('🪙') >= 0;
      if (!hasCoin){
        var b = document.createElement('a');
        b.id = 'nav-coin-link';
        b.href = '/theme';
        b.textContent = '🪙 ' + COINS;
        b.title = '我的学币（点开可购买主题）';
        nl.appendChild(b);
      }
    }
  }catch(e){}

  /* ---------- 信件彩蛋 ---------- */
  var LETTER_TEXT =
    '秋天写完了最后一封信，\n' +
    '风就替它盖上了雪白的邮戳。\n\n' +
    '松树披着雪，站成一排安静的字，\n' +
    '小屋的窗透出暖黄的光，\n' +
    '像谁在冬夜里替你留着一盏。\n\n' +
    '雪人守在路口，不说话，\n' +
    '只把胡萝卜的鼻子朝向你走过的方向。\n' +
    '它说：慢一点也没关系，\n' +
    '雪会替你把来路都记下。\n\n' +
    '雪落下来的时候，世界很安静。\n' +
    '把题目做完，把日子过暖。';

  function showLetter(){
    var btn = document.createElement('button');
    btn.id = 'theme-letter';
    btn.title = '来自冬天的一封信';
    btn.innerHTML = '✉️<span class="dot"></span>';
    btn.onclick = function(){
      var mask = document.createElement('div');
      mask.className = 'letter-mask';
      mask.innerHTML =
        '<div class="letter-card">' +
          '<h3>❄️ 来自冬天的一封信</h3>' +
          '<div class="letter-body"></div>' +
          '<div class="letter-sign">—— 冬天的雪人 留</div>' +
          '<button class="letter-ok">收到了 ⛄</button>' +
        '</div>';
      mask.querySelector('.letter-body').textContent = LETTER_TEXT;
      mask.querySelector('.letter-ok').onclick = function(){
        var fly = document.createElement('div');
        fly.className = 'letter-fly'; fly.textContent = '✉️';
        document.body.appendChild(fly);
        setTimeout(function(){ if (fly.parentNode) fly.parentNode.removeChild(fly); }, 1600);
        if (btn.parentNode) btn.parentNode.removeChild(btn);
        if (mask.parentNode) mask.parentNode.removeChild(mask);
        try{
          var r = new XMLHttpRequest();
          r.open('POST', '/api/theme/letter', true);
          r.setRequestHeader('Content-Type','application/json');
          r.onload = function(){
            try{
              var j = JSON.parse(r.responseText);
              if (j && j.ok && j.theme){
                BODY.classList.remove('theme-default');
                apply(j.theme);
                var tip = document.createElement('div');
                tip.style.cssText = 'position:fixed;left:50%;top:24px;transform:translateX(-50%);' +
                  'z-index:10000;background:#f4faff;color:#1b4a72;border:1px solid #bcd8ec;' +
                  'padding:12px 20px;border-radius:10px;box-shadow:0 8px 24px rgba(0,0,0,.2);font-size:15px';
                tip.textContent = '🎁 已获得限定主题：冬日限定（去「装扮」里启用）';
                document.body.appendChild(tip);
                setTimeout(function(){ if (tip.parentNode) tip.parentNode.removeChild(tip); }, 4200);
              }
            }catch(e){}
          };
          r.send('{}');
        }catch(e){}
      };
      document.body.appendChild(mask);
    };
    document.body.appendChild(btn);
  }
  if (egg) showLetter();
})();
