
/* ════════════════════════════════════════
   OBLAST DATA
════════════════════════════════════════ */
const OBLASTS = [
  { id:'kyiv_city',    name:'Київ',              lat:50.450, lng:30.523, kw:['київ ','kyiv ','столиц','місто київ'] },
  { id:'kyiv',         name:'Київська',           lat:50.580, lng:31.300, kw:['київська обл','київська обл','kyivska'] },
  { id:'kharkiv',      name:'Харківська',         lat:49.993, lng:36.230, kw:['харків','харківська','kharkiv'] },
  { id:'dnipro',       name:'Дніпропетровська',   lat:48.465, lng:35.046, kw:['дніпро','дніпропетровськ','dnipro'] },
  { id:'donetsk',      name:'Донецька',           lat:48.200, lng:37.400, kw:['донецьк','донецька','donetsk'] },
  { id:'zaporizhzhia', name:'Запорізька',         lat:47.839, lng:35.140, kw:['запоріж','zaporizhzhia'] },
  { id:'odesa',        name:'Одеська',            lat:46.482, lng:30.723, kw:['одес','odesa'] },
  { id:'mykolaiv',     name:'Миколаївська',       lat:46.975, lng:31.995, kw:['миколаїв','mykolaiv'] },
  { id:'kherson',      name:'Херсонська',         lat:46.636, lng:32.617, kw:['херсон','kherson'] },
  { id:'luhansk',      name:'Луганська',          lat:48.574, lng:39.308, kw:['луганськ','luhansk'] },
  { id:'sumy',         name:'Сумська',            lat:50.922, lng:34.798, kw:['сум','sumy'] },
  { id:'chernihiv',    name:'Чернігівська',       lat:51.498, lng:31.289, kw:['чернігів','chernihiv'] },
  { id:'poltava',      name:'Полтавська',         lat:49.588, lng:34.551, kw:['полтав','poltava'] },
  { id:'zhytomyr',     name:'Житомирська',        lat:50.255, lng:28.659, kw:['житомир','zhytomyr'] },
  { id:'cherkasy',     name:'Черкаська',          lat:49.429, lng:32.060, kw:['черкас','cherkasy'] },
  { id:'vinnytsia',    name:'Вінницька',          lat:49.233, lng:28.468, kw:['вінниц','vinnytsia'] },
  { id:'khmelnytskyi', name:'Хмельницька',        lat:49.423, lng:26.987, kw:['хмельниц','khmelnytskyi'] },
  { id:'ternopil',     name:'Тернопільська',      lat:49.554, lng:25.595, kw:['тернопіль','ternopil'] },
  { id:'ivano',        name:'Івано-Франківська',  lat:48.923, lng:24.711, kw:['івано','франківськ','ivano'] },
  { id:'lviv',         name:'Львівська',          lat:49.840, lng:24.030, kw:['львів','lviv'] },
  { id:'rivne',        name:'Рівненська',         lat:50.620, lng:26.252, kw:['рівне','rivne'] },
  { id:'volyn',        name:'Волинська',          lat:50.747, lng:25.325, kw:['волин','луцьк','volyn'] },
  { id:'zakarpattia',  name:'Закарпатська',       lat:48.624, lng:22.288, kw:['закарпат','ужгород','zakarpattia'] },
  { id:'chernivtsi',   name:'Чернівецька',        lat:48.292, lng:25.936, kw:['чернівц','chernivtsi'] },
  { id:'kirovohrad',   name:'Кіровоградська',     lat:48.508, lng:32.262, kw:['кіровоград','кропивниц','kirovohrad'] },
];

/* ════════════════════════════════════════
   THREAT CLASSIFICATION
════════════════════════════════════════ */

// Patterns that CONFIRM this is a threat/alert message
const THREAT_RE = [
  /повітр[яіє]/i,
  /тривог[аиу]/i,
  /відбі[йю]/i,
  /відмін[аи]/i,
  /ракет[аиу]/i,
  /ракетн/i,
  /крилат[аи]/i,
  /балістич/i,
  /shahed|шахед/i,
  /дрон[иає]/i,
  /бпла\b/i,
  /\buav\b/i,
  /безпілотн/i,
  /обстріл/i,
  /вибух[ів]/i,
  /артилер/i,
  /\bгради\b|\bурган\b|\bсмерч\b/i,
  /\bудар(и|ів)?\b/i,
  /\bатак[аи]\b/i,
  /загроз[аи]/i,
  /небезпек[аи]/i,
  /зенітн/i,
  /пво\b|ппо\b/i,
  /перехоплен/i,
  /вертоліт/i,
  /\bf-16\b|\bsu-\d/i,
  /евакуац/i,
  /укриттям|укритт/i,
  /\balarm\b/i,
  /\bmissile\b/i,
  /air.?raid/i,
  /all.?clear/i,
  /\bartillery\b/i,
  /\bexplosion\b/i,
  /\bdrone\b/i,
  /снаряд/i,
  /міномет/i,
  /\bмін[аи]\b/i,
];

// Patterns that mark a message as NOT threat-related (spam / promo)
const SPAM_RE = [
  /задонат/i,
  /\bдонат[иіу]/i,
  /підтримай/i,
  /підписуйтесь/i,
  /підписк[аи]/i,
  /реклам/i,
  /купи|купіть/i,
  /знижк[аи]/i,
  /розіграш/i,
  /промокод/i,
  /казино/i,
  /\bставки\b/i,
  /вакансі/i,
  /партнер/i,
  /спонсор/i,
  /\bt\.me\/(?!s\/)/i,
  /https?:\/\//i,
  /погода сьогодні/i,
  /читайте також/i,
  /найближчих (день|днів)/i,
];

function isThreat(txt) {
  if (SPAM_RE.some(r => r.test(txt))) return false;
  return THREAT_RE.some(r => r.test(txt));
}

function classify(txt) {
  if (/відбі[йю]|відмін[аи]|all.?clear|скасовано тривог|знято тривог/i.test(txt))
    return { type:'clear',     label:'ВІДБІЙ',    cls:'clear',     pc:'pg' };
  if (/балістич|ракет[аи].*удар|missile|крилат[аи] ракет|перехоплен.*ракет/i.test(txt))
    return { type:'missile',   label:'РАКЕТА',    cls:'missile',   pc:'pr' };
  if (/повітр[яіє] тривог|air.?raid|air.?alarm|тривогу оголош/i.test(txt))
    return { type:'air',       label:'ТРИВОГА',   cls:'air',       pc:'pr' };
  if (/shahed|шахед|дрон|бпла|uav|безпілотн/i.test(txt))
    return { type:'drone',     label:'ДРОН',      cls:'drone',     pc:'py' };
  if (/обстріл|артилер|гради|вибух|снаряд|міномет/i.test(txt))
    return { type:'artillery', label:'ОБСТРІЛ',   cls:'artillery', pc:'po' };
  if (/тривог|загроз|небезпек|евакуац|укрит/i.test(txt))
    return { type:'air',       label:'ТРИВОГА',   cls:'air',       pc:'pr' };
  return   { type:'info',      label:'ІНФО',      cls:'info',      pc:'pi' };
}

function matchRegions(txt) {
  const t = txt.toLowerCase();
  // nationwide
  if (/вся україна|всі.{1,12}регіон|по всій україн|ukraine.?wide/i.test(txt))
    return OBLASTS.map(o => o.id);
  // Kyiv city vs oblast: if text says "місто київ" or bare "київ" it's city
  const out = [];
  for (const ob of OBLASTS) {
    if (ob.kw.some(k => t.includes(k.toLowerCase()))) out.push(ob.id);
  }
  return out;
}

/* ════════════════════════════════════════
   MAP INIT  (CartoDB Dark Matter)
════════════════════════════════════════ */
const map = L.map('map', {
  center: [49.0, 31.5],
  zoom: 6,
  zoomControl: true,
  attributionControl: false,
});

L.tileLayer(
  'https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png',
  { maxZoom: 19, subdomains: 'abcd' }
).addTo(map);

/* ── Oblast circles ── */
const OD = {};          // id -> { marker, threats:[] }
const PT = {};          // pulse timers

OBLASTS.forEach(ob => {
  OD[ob.id] = { marker: null, threats: [] };

  const mk = L.circleMarker([ob.lat, ob.lng], mkStyle('#3d5166', false)).addTo(map);

  const ic = L.divIcon({
    html: `<div style="font-family:'Share Tech Mono',monospace;font-size:8px;color:#3d5166;white-space:nowrap;text-align:center;pointer-events:none;line-height:1">${ob.name}</div>`,
    className: '',
    iconSize: [120, 12],
    iconAnchor: [60, -15],
  });
  L.marker([ob.lat, ob.lng], { icon: ic, interactive: false }).addTo(map);

  mk.on('click',     () => showPopup(ob));
  mk.on('mouseover', () => mk.setStyle({ weight: 2, opacity: 1, fillOpacity: .9 }));
  mk.on('mouseout',  () => mk.setStyle(mkStyle(topColor(ob.id), hasActive(ob.id))));

  OD[ob.id].marker = mk;
});

function mkStyle(col, active) {
  return {
    radius: active ? 13 : 11,
    color: col, weight: 1.5,
    fillColor: col,
    fillOpacity: active ? .2 : .1,
    opacity: .85,
  };
}
function hasActive(id) {
  return OD[id].threats.some(t => ['air','missile','drone','artillery'].includes(t.k.type));
}
function topColor(id) {
  const ts = OD[id].threats;
  if (!ts.length) return '#3d5166';
  const ty = ts.map(t => t.k.type);
  if (ty.some(t => t==='missile'||t==='air'))  return '#ff3355';
  if (ty.some(t => t==='artillery'))            return '#ff7a20';
  if (ty.some(t => t==='drone'))                return '#f5d800';
  if (ty.every(t => t==='clear'))               return '#24d08b';
  return '#3b9eff';
}
function refreshMk(id) {
  const col    = topColor(id);
  const active = hasActive(id);
  const mk     = OD[id].marker;
  mk.setStyle(mkStyle(col, active));
  if (PT[id]) { clearInterval(PT[id]); delete PT[id]; }
  if (active) {
    let r = 13, d = 1;
    PT[id] = setInterval(() => {
      r += d * .4; if (r > 17) d = -1; if (r < 13) d = 1;
      mk.setRadius(r);
    }, 60);
  }
}

function showPopup(ob) {
  const ts = OD[ob.id].threats;
  let body = ts.length
    ? dedup(ts).slice(0,6).map(m => `
        <div class="pu-item ${m.k.pc}">
          <span class="bk ${m.k.cls}">${m.k.label}</span>
          ${esc(trunc(m.text, 85))}
          <div class="pu-time">${m.time}</div>
        </div>`).join('')
    : '<div class="pu-empty">Загроз не зафіксовано</div>';

  L.popup({ maxWidth: 300 })
    .setLatLng([ob.lat, ob.lng])
    .setContent(`<div class="pu">
      <div class="pu-title">📍 ${ob.name.toUpperCase()}</div>${body}</div>`)
    .openOn(map);
}

/* ════════════════════════════════════════
   TELEGRAM FETCH
════════════════════════════════════════ */
const PROXY  = 'https://api.allorigins.win/get?url=';
const TG_URL = encodeURIComponent('https://t.me/s/ukrainealarmsignal');
const SEEN   = new Set();
let ALL      = [];

function h32(s) {
  let h = 0x811c9dc5;
  for (let i = 0; i < s.length; i++) h = Math.imul(h ^ s.charCodeAt(i), 0x01000193) >>> 0;
  return h.toString(36);
}

async function fetchTG() {
  const res = await fetch(PROXY + TG_URL, { cache: 'no-store' });
  const j   = await res.json();
  const doc = new DOMParser().parseFromString(j.contents, 'text/html');
  const out = [];

  doc.querySelectorAll('.tgme_widget_message').forEach(el => {
    const tEl = el.querySelector('.tgme_widget_message_text');
    const dEl = el.querySelector('time');
    if (!tEl) return;

    const raw = (tEl.innerText || tEl.textContent || '').trim();
    if (raw.length < 8) return;
    if (!isThreat(raw)) return;  // filter spam / irrelevant

    const key = h32(raw.slice(0,55).toLowerCase().replace(/\s+/g,''));
    if (SEEN.has(key)) return;
    SEEN.add(key);

    const rawTime = dEl ? (dEl.getAttribute('datetime') || dEl.textContent) : '';
    out.push({ text: raw, time: fmtTime(rawTime), k: classify(raw), regions: matchRegions(raw) });
  });
  return out;
}

function fmtTime(s) {
  if (!s) return '—';
  try {
    const d = new Date(s);
    return isNaN(d) ? s : d.toLocaleString('uk-UA',
      { day:'2-digit', month:'2-digit', hour:'2-digit', minute:'2-digit', timeZone:'Europe/Kyiv' });
  } catch { return s; }
}

/* ════════════════════════════════════════
   UI
════════════════════════════════════════ */
function applyMsgs(msgs) {
  msgs.forEach(m => {
    if (!ALL.find(x => x.text.slice(0,55) === m.text.slice(0,55))) ALL.unshift(m);
  });
  ALL = ALL.slice(0, 300);

  OBLASTS.forEach(ob => { OD[ob.id].threats = []; });
  ALL.forEach(msg => {
    (msg.regions.length ? msg.regions : []).forEach(id => {
      if (OD[id]) OD[id].threats.push(msg);
    });
  });

  OBLASTS.forEach(ob => refreshMk(ob.id));
  updStats();
  renderFeed();
}

function updStats() {
  const active  = ALL.filter(m => ['air','missile','drone','artillery'].includes(m.k.type)).length;
  const regions = OBLASTS.filter(ob => hasActive(ob.id)).length;
  document.getElementById('s-active').textContent  = active;
  document.getElementById('s-regions').textContent = regions;
  document.getElementById('s-total').textContent   = ALL.length;
}

function renderFeed() {
  const el   = document.getElementById('feed');
  const uniq = dedup(ALL);
  if (!uniq.length) { el.innerHTML='<div class="feed-empty">НЕМАЄ ДАНИХ</div>'; return; }
  el.innerHTML = '';
  uniq.slice(0, 60).forEach((msg, i) => {
    const regs = msg.regions.map(id => OBLASTS.find(o=>o.id===id)?.name||id).slice(0,3).join(', ')||'—';
    const d = document.createElement('div');
    d.className = `fc c-${msg.k.type}`;
    d.style.animationDelay = `${i*.03}s`;
    d.innerHTML = `
      <div class="fc-reg">${regs}</div>
      <div><span class="bk ${msg.k.cls}">${msg.k.label}</span><span class="fc-txt">${esc(trunc(msg.text,105))}</span></div>
      <div class="fc-time">${msg.time}</div>`;
    el.appendChild(d);
  });
}

/* ════════════════════════════════════════
   DEMO
════════════════════════════════════════ */
function loadDemo() {
  const items = [
    '🚨 Повітряна тривога оголошена у Харківській та Сумській областях. Є загроза ракетного удару.',
    '⚠️ Дрони типу Shahed зафіксовані у напрямку Дніпропетровської та Запорізької областей.',
    '🔴 Обстріл артилерією у Запорізькій області.',
    '✅ Відбій повітряної тривоги у Київській та Черкаській областях.',
    '🚨 Балістична ракета у напрямку Харкова!',
    '⚡ БпЛА зафіксовані над Одеською областю. ППО в роботі.',
    '🔴 Ракетний удар по Полтавській області.',
    '✅ Відбій в Сумській та Чернігівській областях.',
    '⚠️ Повітряна тривога у Вінницькій та Хмельницькій областях.',
    '🔴 Обстріл гарматами в Херсонській та Миколаївській областях.',
    '🚨 Тривога по всій Україні — масована ракетна атака.',
  ];
  const msgs = items.map(text => {
    const key = h32(text.slice(0,55).toLowerCase().replace(/\s+/g,''));
    SEEN.add(key);
    return { text, time: 'ДЕМО', k: classify(text), regions: matchRegions(text) };
  });
  applyMsgs(msgs);
}

/* ════════════════════════════════════════
   HELPERS
════════════════════════════════════════ */
function dedup(arr) {
  const s = new Set();
  return arr.filter(m => {
    const k = h32(m.text.slice(0,55).toLowerCase().replace(/\s+/g,''));
    if (s.has(k)) return false; s.add(k); return true;
  });
}
function trunc(s, n) { return s.length>n ? s.slice(0,n)+'…' : s; }
function esc(s) { return s.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;'); }

/* ════════════════════════════════════════
   CLOCK
════════════════════════════════════════ */
function tick() {
  document.getElementById('clock').textContent =
    new Date().toLocaleTimeString('uk-UA',
      { hour:'2-digit', minute:'2-digit', second:'2-digit', timeZone:'Europe/Kyiv' }) + ' КВ';
}
setInterval(tick, 1000); tick();

/* ════════════════════════════════════════
   MAIN
════════════════════════════════════════ */
async function doFetch() {
  const btn = document.getElementById('ref-btn');
  btn.disabled = true; btn.textContent = '↻ ...';
  try {
    const msgs = await fetchTG();
    applyMsgs(msgs);
    if (!ALL.length) loadDemo();
  } catch(e) {
    console.error(e);
    if (!ALL.length) loadDemo();
  }
  btn.disabled = false; btn.textContent = '↻ ОНОВИТИ';
}

async function boot() {
  await doFetch();
  document.getElementById('loading').style.display = 'none';
  setInterval(doFetch, 90_000);
}

boot();
