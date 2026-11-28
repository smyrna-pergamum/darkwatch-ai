/* DarkWatch AI website - behaviour. No dependencies.
   boot log · language switch · radar sweep with contact feed · reveal ·
   demo sweep terminal · screenshot tabs · risk calculator · custody chain ·
   capabilities · quick-start tabs. */
(function () {
  'use strict';

  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));
  const reduce = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const DW = window.DW || { tr: {}, shots: { en: [] }, caps: { en: [] }, contacts: [] };
  let lang = 'en';

  const store = {
    get(k) { try { return localStorage.getItem(k); } catch (e) { return null; } },
    set(k, v) { try { localStorage.setItem(k, v); } catch (e) { /* storage blocked */ } }
  };
  const once = {
    seen(k) { try { return sessionStorage.getItem(k) === '1'; } catch (e) { return true; } },
    mark(k) { try { sessionStorage.setItem(k, '1'); } catch (e) { /* storage blocked */ } }
  };

  /* ---------- boot log (once per session) ---------- */
  function boot() {
    const el = $('#boot');
    if (!el) return;
    if (reduce || once.seen('dw-boot')) { el.classList.add('done'); return; }
    once.mark('dw-boot');
    const lines = ['<b>DARKWATCH AI</b> 0.4.0', '[ok] database', '[ok] tor · exit verified', '[ok] ai engine · local', '[ok] scheduler', 'watching_'];
    const log = $('#bootLog');
    lines.forEach((l, i) => setTimeout(() => { log.innerHTML += l + '\n'; }, 120 + i * 150));
    setTimeout(() => el.classList.add('done'), 120 + lines.length * 150 + 250);
  }

  /* ---------- language ---------- */
  function applyLang(next) {
    lang = next === 'tr' ? 'tr' : 'en';
    document.documentElement.lang = lang;
    $$('[data-i18n]').forEach(el => {
      if (el.dataset.en === undefined) el.dataset.en = el.innerHTML;
      const t = lang === 'tr' ? DW.tr[el.dataset.i18n] : undefined;
      el.innerHTML = t !== undefined ? t : el.dataset.en;
    });
    $$('.lang button').forEach(b => b.setAttribute('aria-pressed', String(b.dataset.lang === lang)));
    store.set('dw-lang', lang);
    renderShots();
    renderCaps();
    if (renderRisk) renderRisk();
  }

  function initLang() {
    $$('.lang button').forEach(b => b.addEventListener('click', () => applyLang(b.dataset.lang)));
    const saved = store.get('dw-lang');
    const guess = (navigator.language || '').toLowerCase().startsWith('tr') ? 'tr' : 'en';
    applyLang(saved || guess);
  }

  /* ---------- mobile menu ---------- */
  function initMenu() {
    const bar = $('#bar'), btn = $('#menuBtn');
    btn.addEventListener('click', () => {
      const open = bar.classList.toggle('open');
      btn.setAttribute('aria-expanded', String(open));
    });
    $$('#nav a').forEach(a => a.addEventListener('click', () => {
      bar.classList.remove('open');
      btn.setAttribute('aria-expanded', 'false');
    }));
  }

  /* ---------- radar: the sweep lights blips and logs them ---------- */
  const SEV = { crit: 'var(--crit)', high: 'var(--high)', med: 'var(--med)', low: 'var(--low)' };
  const SEV_LABEL = { crit: 'CRIT', high: 'HIGH', med: 'MED', low: 'LOW' };

  function initRadar() {
    const radar = $('#radar'), sweep = $('#sweep'), feed = $('#feed');
    if (!radar) return;
    const blips = DW.contacts.map(c => {
      const b = document.createElement('span');
      b.className = 'blip';
      const rad = c.a * Math.PI / 180;
      b.style.left = (50 + Math.sin(rad) * c.r * 43) + '%';
      b.style.top = (50 - Math.cos(rad) * c.r * 43) + '%';
      b.style.setProperty('--sev', SEV[c.sev]);
      radar.appendChild(b);
      return { el: b, c };
    });

    function log(c) {
      const li = document.createElement('li');
      li.style.setProperty('--sev', SEV[c.sev]);
      const tag = document.createElement('b');
      tag.textContent = SEV_LABEL[c.sev];
      const txt = document.createElement('span');
      txt.textContent = c[lang] || c.en;
      li.append(tag, txt);
      feed.prepend(li);
      while (feed.children.length > 4) feed.lastElementChild.remove();
    }

    if (reduce) {
      blips.forEach(b => log(b.c));
      return;
    }

    const PERIOD = 6000, LEAD = 55; // leading edge of the bright band, degrees ahead of the rotation
    let visible = true, last = null, prevEdge = 0;
    new IntersectionObserver(e => { visible = e[0].isIntersecting; }).observe(radar);

    function frame(t) {
      if (visible) {
        const angle = (t % PERIOD) / PERIOD * 360;
        sweep.style.transform = `rotate(${angle}deg)`;
        const edge = (angle + LEAD) % 360;
        if (last !== null) {
          blips.forEach(b => {
            const passed = prevEdge <= edge ? (b.c.a > prevEdge && b.c.a <= edge) : (b.c.a > prevEdge || b.c.a <= edge);
            if (passed) {
              b.el.classList.add('hit');
              requestAnimationFrame(() => requestAnimationFrame(() => b.el.classList.remove('hit')));
              log(b.c);
            }
          });
        }
        prevEdge = edge;
        last = t;
      }
      requestAnimationFrame(frame);
    }
    requestAnimationFrame(frame);
  }

  /* ---------- reveal: panels power on ---------- */
  function initReveal() {
    const els = $$('.rv');
    if (reduce || !('IntersectionObserver' in window)) { els.forEach(e => e.classList.add('on')); return; }
    const io = new IntersectionObserver(entries => entries.forEach(e => {
      if (!e.isIntersecting) return;
      const i = Array.from(e.target.parentElement.children).indexOf(e.target);
      e.target.style.animationDelay = Math.min(i, 5) * 90 + 'ms';
      e.target.classList.add('on');
      io.unobserve(e.target);
    }), { threshold: .15 });
    els.forEach(e => io.observe(e));
  }

  /* ---------- demo sweep terminal (pure simulation) ---------- */
  const TERM_OK = /^[A-Za-z0-9.@_\- ]{2,48}$/;

  function demoLines(term, mode) {
    const t = term.trim();
    return [
      ['t', `[boot]   database ok · tor exit verified · circuit renewed (NEWNYM)`],
      ['', `[watch]  term "${t}" · scope same_site · mode ${mode}`],
      ['', `[intel]  hibp · intelx · ransomware.live · ahmia … queried for "${t}"`],
      ['', mode === 'agent' ? '[crawl]  agent: LLM picks next in-scope link · decision logged'
        : mode === 'smart' ? '[crawl]  smart: 12 links ranked by relevance to the watchlist'
          : '[crawl]  standard: breadth-first · 12 pages · byte cap ok'],
      ['', '[filter] 1 page discarded unread by the safety filter'],
      ['k', `[match]  "${t}" on onion forum post "[SALE] ${t} VPN access"`],
      ['', '[ioc]    2 onion v3 (checksum ok) · 1 BTC (Base58Check ok) · 3 credentials (password masked)'],
      ['', '[ai]     local model · summary written · category forum · severity high'],
      ['w', '[class]  initial_access · confidence 0.82 · T1078 Valid Accounts, T1133'],
      ['', '[risk]   severity high 55 + class 14 + domain asset 5 + AI triage 8'],
      ['crit', '[risk]   score 82 / 100 → critical'],
      ['', '[alert]  deduplicated → new · notify slack, e-mail (defanged URLs)'],
      ['t', '[evid]   snapshot sha256:9f2c…e41a captured · custody entry #1'],
      ['k', '[done]   1 alert waiting for a human. Nothing was posted, bought or downloaded.']
    ];
  }

  function initDemo() {
    const form = $('#demoForm'), out = $('#termOut'), state = $('#termState');
    if (!form) return;
    let timers = [];
    form.addEventListener('submit', e => {
      e.preventDefault();
      const term = form.term.value;
      if (!TERM_OK.test(term)) { form.term.reportValidity(); return; }
      timers.forEach(clearTimeout);
      timers = [];
      out.textContent = '';
      const head = document.createElement('span');
      head.className = 't';
      head.textContent = '$ ';
      out.append(head, document.createTextNode(`darkweb_monitor crawl --demo --mode ${form.mode.value}\n`));
      state.textContent = 'running';
      const caret = document.createElement('span');
      caret.className = 'caret';
      out.append(caret);
      const lines = demoLines(term, form.mode.value);
      lines.forEach(([cls, text], i) => {
        timers.push(setTimeout(() => {
          const s = document.createElement('span');
          if (cls) s.className = cls;
          s.textContent = text + '\n';
          out.insertBefore(s, caret);
          if (i === lines.length - 1) state.textContent = 'done';
        }, reduce ? 0 : 260 * (i + 1)));
      });
    });
  }

  /* ---------- screenshot tabs ---------- */
  let shotIndex = 0;
  function showShot(i, focus) {
    const list = DW.shots[lang] || DW.shots.en;
    shotIndex = (i + list.length) % list.length;
    const [file, name, cap] = list[shotIndex];
    const img = $('#shotImg');
    img.src = `images/${file}.png`;
    img.alt = `${name}: ${cap}`;
    $('#shotName').textContent = name;
    $('#shotCap').textContent = '— ' + cap;
    $$('#shotTabs .tab').forEach((b, k) => {
      b.setAttribute('aria-selected', String(k === shotIndex));
      b.tabIndex = k === shotIndex ? 0 : -1;
      if (k === shotIndex && focus) b.focus();
    });
  }
  function renderShots() {
    const box = $('#shotTabs');
    if (!box) return;
    const list = DW.shots[lang] || DW.shots.en;
    box.textContent = '';
    list.forEach(([file, name], i) => {
      const b = document.createElement('button');
      b.type = 'button';
      b.className = 'tab';
      b.setAttribute('role', 'tab');
      b.setAttribute('aria-controls', 'shotPanel');
      b.textContent = name;
      b.addEventListener('click', () => showShot(i));
      b.addEventListener('keydown', e => {
        if (e.key === 'ArrowRight') showShot(shotIndex + 1, true);
        if (e.key === 'ArrowLeft') showShot(shotIndex - 1, true);
      });
      box.appendChild(b);
    });
    showShot(shotIndex);
  }

  /* ---------- risk calculator: same terms as alert_risk() ---------- */
  const SEVERITY_BASE = { low: 10, medium: 30, high: 55, critical: 75 };
  const ASSET_BONUS = { email: 6, domain: 5, ip: 5, crypto: 4, brand: 3, keyword: 1 };
  const CLASSES = [
    ['ransomware', 30], ['initial_access', 28], ['credential_leak', 22], ['data_breach', 22], ['insider', 20],
    ['exploit', 18], ['malware', 18], ['phishing', 15], ['fraud', 12], ['doxxing', 12], ['ddos', 10], ['mention', 4]
  ];
  const LEVEL_COLOR = { low: 'var(--low)', medium: 'var(--med)', high: 'var(--high)', critical: 'var(--crit)' };
  const risk = { sev: 'high', tri: 'tp' };

  function levelFor(s) { return s >= 75 ? 'critical' : s >= 50 ? 'high' : s >= 25 ? 'medium' : 'low'; }

  function computeRisk(input) {
    const f = [];
    const add = (label, pts) => { if (pts) f.push([label, Math.round(pts * 10) / 10]); };
    add(`severity ${input.sev}`, SEVERITY_BASE[input.sev]);
    const cls = CLASSES.find(c => c[0] === input.cls);
    if (cls) add(`threat class ${cls[0]}`, cls[1] / 2);
    if (input.asset) add(`matched ${input.asset} asset`, ASSET_BONUS[input.asset] || 0);
    if (input.tri === 'tp') add('AI triage: likely true positive', 8);
    if (input.tri === 'fp') add('AI triage: likely false positive', -25);
    if (input.occ > 1) add(`seen ${input.occ} times`, Math.min(8, 3 * Math.log2(input.occ)));
    if (input.actor) add('linked to a known threat actor', 6);
    const score = Math.max(0, Math.min(100, f.reduce((s, x) => s + x[1], 0)));
    return { score: Math.round(score * 10) / 10, factors: f };
  }

  let renderRisk = null;
  function initRisk() {
    const cls = $('#cls');
    if (!cls) return;
    CLASSES.forEach(([k, w]) => {
      const o = document.createElement('option');
      o.value = k;
      o.textContent = `${k.replace('_', ' ')} · ${w}`;
      if (k === 'initial_access') o.selected = true;
      cls.appendChild(o);
    });
    $$('.seg').forEach(seg => seg.addEventListener('click', e => {
      const b = e.target.closest('button');
      if (!b) return;
      $$('button', seg).forEach(x => x.setAttribute('aria-pressed', String(x === b)));
      risk[seg.dataset.group] = b.dataset.v;
      renderRisk();
    }));
    ['#cls', '#asset', '#occ', '#actor'].forEach(s => $(s).addEventListener('input', () => renderRisk()));

    const arc = $('#gaugeArc'), C = 2 * Math.PI * 52;
    renderRisk = function () {
      const occ = Number($('#occ').value) || 1;
      $('#occOut').textContent = occ;
      const r = computeRisk({ sev: risk.sev, cls: cls.value, asset: $('#asset').value, tri: risk.tri, occ, actor: $('#actor').checked });
      const lvl = levelFor(r.score);
      $('#score').textContent = Math.round(r.score);
      $('#level').textContent = lvl;
      $('.gauge').style.setProperty('--lvl', LEVEL_COLOR[lvl]);
      arc.style.strokeDashoffset = String(C * (1 - r.score / 100));
      arc.style.stroke = LEVEL_COLOR[lvl];
      const ul = $('#factors');
      ul.textContent = '';
      r.factors.forEach(([label, pts]) => {
        const li = document.createElement('li');
        const b = document.createElement('b');
        b.textContent = (pts > 0 ? '+' : '') + pts;
        if (pts < 0) b.className = 'neg';
        li.append(document.createTextNode(label), b);
        ul.appendChild(li);
      });
    };
    renderRisk();
  }

  /* ---------- custody chain: each entry hashes the previous one ---------- */
  const CHAIN = [
    ['01', 'capture', 'snapshot sha256:9f2c…e41a · run #3'],
    ['02', 'verify', 'file re-hashed · match'],
    ['03', 'export', 'zip bundle + SHA256SUMS'],
    ['04', 'legal_hold', 'retention paused']
  ];
  let tampered = false, sealed = [];

  async function sha256(text) {
    if (window.crypto && crypto.subtle) {
      const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
      return Array.from(new Uint8Array(buf), b => b.toString(16).padStart(2, '0')).join('');
    }
    let h = 0x811c9dc5; // FNV-1a fallback for insecure contexts (demo only)
    for (let i = 0; i < text.length; i++) { h ^= text.charCodeAt(i); h = Math.imul(h, 0x01000193) >>> 0; }
    return h.toString(16).padStart(8, '0').repeat(8);
  }

  function record(i) {
    const [n, action, detail] = CHAIN[i];
    return `${n}|${action}|${tampered && i === 1 ? 'file re-hashed · match (edited)' : detail}`;
  }

  async function hashes() {
    const out = [];
    let prev = '0'.repeat(64);
    for (let i = 0; i < CHAIN.length; i++) { prev = await sha256(prev + record(i)); out.push(prev); }
    return out;
  }

  function drawChain(current, verdict) {
    const box = $('#chain');
    box.textContent = '';
    CHAIN.forEach(([n, action], i) => {
      const art = document.createElement('article');
      art.className = 'block panel';
      if (tampered && i === 1) art.classList.add('tampered');
      if (verdict) art.classList.add(current[i] === sealed[i] ? 'good' : 'bad');
      const rec = record(i).split('|')[2];
      art.innerHTML = `<span class="code">ENTRY ${n}</span><h3></h3><dl>
        <dt>record</dt><dd class="rec"></dd><dt>prev</dt><dd>${i ? sealed[i - 1].slice(0, 16) + '…' : '0000000000000000…'}</dd>
        <dt>hash</dt><dd class="h">${current[i].slice(0, 16)}…</dd></dl>`;
      $('h3', art).textContent = action;
      $('.rec', art).textContent = rec;
      box.appendChild(art);
    });
  }

  async function initChain() {
    if (!$('#chain')) return;
    sealed = await hashes();
    drawChain(sealed, false);
    $('#tamper').addEventListener('click', async () => {
      tampered = !tampered;
      $('#tamper').textContent = tampered ? (lang === 'tr' ? 'Kaydı geri al' : 'Restore entry 02') : (lang === 'tr' ? '02. kaydı kurcala' : 'Tamper with entry 02');
      $('#verdict').textContent = '';
      drawChain(sealed, false);
    });
    $('#verify').addEventListener('click', async () => {
      const now = await hashes();
      drawChain(now, true);
      const bad = now.findIndex((h, i) => h !== sealed[i]);
      const v = $('#verdict');
      v.className = 'verdict ' + (bad < 0 ? 'ok' : 'bad');
      v.textContent = bad < 0
        ? (lang === 'tr' ? '✓ zincir sağlam · 4/4 kayıt eşleşiyor' : '✓ chain intact · 4/4 entries match')
        : (lang === 'tr' ? `✗ zincir ${bad + 1}. kayıtta kırık` : `✗ chain broken at entry ${String(bad + 1).padStart(2, '0')}`);
    });
  }

  /* ---------- capabilities ---------- */
  function renderCaps() {
    const box = $('#caps');
    if (!box) return;
    const list = DW.caps[lang] || DW.caps.en;
    box.textContent = '';
    list.forEach(([title, text], i) => {
      const art = document.createElement('article');
      art.className = 'cap panel rv on';
      art.innerHTML = `<span class="code">${String(i + 1).padStart(2, '0')}</span><h3></h3><p></p>`;
      $('h3', art).textContent = title;
      $('p', art).textContent = text;
      box.appendChild(art);
    });
  }

  /* ---------- quick-start tabs + copy ---------- */
  function initQuickStart() {
    const tabs = $$('.qs [role="tab"]');
    function select(t, focus) {
      tabs.forEach(x => {
        const on = x === t;
        x.setAttribute('aria-selected', String(on));
        x.tabIndex = on ? 0 : -1;
        $('#' + x.getAttribute('aria-controls')).hidden = !on;
      });
      if (focus) t.focus();
    }
    tabs.forEach((t, i) => {
      t.addEventListener('click', () => select(t));
      t.addEventListener('keydown', e => {
        if (e.key === 'ArrowRight') select(tabs[(i + 1) % tabs.length], true);
        if (e.key === 'ArrowLeft') select(tabs[(i - 1 + tabs.length) % tabs.length], true);
      });
    });
    $$('[data-copy]').forEach(b => b.addEventListener('click', async () => {
      const text = $('pre', $('#' + b.dataset.copy)).innerText;
      try {
        await navigator.clipboard.writeText(text);
        b.textContent = 'copied';
      } catch (e) {
        b.textContent = 'select + ctrl-c';
      }
      setTimeout(() => { b.textContent = 'copy'; }, 1600);
    }));
  }

  boot();
  initMenu();
  initRisk();
  initLang();
  initRadar();
  initReveal();
  initDemo();
  initChain();
  initQuickStart();
})();
