/* どこでもカルタくん
 * - ホストが画像の札を用意して部屋（6桁の番号）を作り、参加者は番号を入れて入室する
 * - 札の画像はホストの端末で縮小してから、部屋の参加者にだけ送る（暗号化）
 * - ホストが読む札を選んで声に出して読み、参加者は自分の画面の場から札を取る
 * - 判定はホストの端末がする：正しい札を一番早く取った人が取得
 * - 違う札を触るとお手つき：ほかの人が札を触るまで取れない（札が終わったら解除）
 * - 全員パス・ホストの操作で「流れ」：答えを見せて、その札は誰のものにもならない
 * - 場の札が取られた／流れたら、山札から同じ場所に1枚補充。山札が尽きたら歯抜けになる
 * 遊び方「順番に答える」（mode = 'turn'）
 * - 参加者が順番に札を1枚選び、答えを声に出して言う。ホストが聞いて正解／不正解を押す
 * - 正解ならその札を獲得。不正解なら札は場に残る。どちらでも次の人の番
 * - パスは1人3回まで。ホストはいつでも場の札と山札を混ぜて並べ直せる
 * 通信まわり（暗号化・MQTT）は「どこでも早押しくん」と同じ仕組み
 */
(() => {
  'use strict';

  const BROKERS = [
    'wss://broker.hivemq.com:8884/mqtt',
    'wss://broker.emqx.io:8084/mqtt',
  ];
  const NS = 'dokodemo-karuta/v1/';
  const ICONS = ['😀', '😎', '🤓', '😈', '👻', '🤖', '👽', '🐱', '🐶', '🦊', '🐸', '🐼', '🐧', '🦁', '🐯', '🐰',
    '🐻', '🐵', '🦄', '🐙', '🦈', '🐔', '🍣', '🍙', '🍓', '🍩', '⭐', '🔥', '⚡', '🌈', '💎', '👑'];
  const FLOW_HEAD = { pass: '🙅 全員パス！', stuck: '🙅 もう取れる人がいません！', host: '⏭ 流れました！' };
  const FLOW_WHY = { pass: '全員パス', stuck: 'もう取れる人がいない', host: 'ホストが流した' };
  const SHUF_MAX = 3; // 「順番に答える」「ひとりで挑戦」で、1人がシャッフルできる回数
  const MISS_MAX = 3; // 「ひとりで挑戦」で、何回まちがえたらおしまいか
  const RULES = {
    karuta: '違う札を触ると「お手つき」で、ほかの人が札をタップするまで取れません。わからないときは「パス」。',
    turn: '自分の番が来たら札を1枚選んで、答えを声に出して言ってね。ホストが正解にしたら、その札がもらえます。わからない札ばかりのときは「シャッフル」（1人3回まで）。',
  };

  const $ = (id) => document.getElementById(id);
  const enc = new TextEncoder();
  const dec = new TextDecoder();
  const now = () => performance.now();
  const hex = (buf) => Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, '0')).join('');
  const rid = () => hex(crypto.getRandomValues(new Uint8Array(8)));
  const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const shuffle = (a) => {
    for (let i = a.length - 1; i > 0; i--) { const j = Math.floor(Math.random() * (i + 1)); [a[i], a[j]] = [a[j], a[i]]; }
    return a;
  };
  const cssId = (s) => (window.CSS && CSS.escape ? CSS.escape(s) : String(s).replace(/[^\w-]/g, ''));
  const ls = {
    get(k, d) { try { const v = localStorage.getItem(k); return v == null ? d : JSON.parse(v); } catch (e) { return d; } },
    set(k, v) { try { localStorage.setItem(k, JSON.stringify(v)); } catch (e) { /* ignore */ } },
  };
  const ss = {
    get(k, d) { try { const v = sessionStorage.getItem(k); return v == null ? d : JSON.parse(v); } catch (e) { return d; } },
    set(k, v) { try { sessionStorage.setItem(k, JSON.stringify(v)); } catch (e) { /* ignore */ } },
    del(k) { try { sessionStorage.removeItem(k); } catch (e) { /* ignore */ } },
  };

  // ------------------------------------------------------------------ crypto
  function b64enc(u8) {
    let s = '';
    for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode.apply(null, u8.subarray(i, i + 0x8000));
    return btoa(s);
  }
  function b64dec(s) {
    const bin = atob(s);
    const u = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i);
    return u;
  }
  async function roomKeys(room) {
    const h = await crypto.subtle.digest('SHA-256', enc.encode('dokodemo-karuta:topic:' + room));
    const base = await crypto.subtle.importKey('raw', enc.encode('dokodemo-karuta:key:' + room), 'PBKDF2', false, ['deriveKey']);
    const key = await crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt: enc.encode('dokodemo-karuta-salt-v1'), iterations: 120000, hash: 'SHA-256' },
      base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
    return { topic: NS + hex(h).slice(0, 40) + '/', key };
  }
  async function seal(key, obj) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(JSON.stringify(obj))));
    const out = new Uint8Array(12 + ct.length);
    out.set(iv);
    out.set(ct, 12);
    return b64enc(out);
  }
  async function unseal(key, text) {
    const u = b64dec(text);
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: u.subarray(0, 12) }, key, u.subarray(12));
    return JSON.parse(dec.decode(pt));
  }

  // ------------------------------------------------------------------ transport
  // 複数のブローカーに同時接続して、同じメッセージを全部に流す（片方が落ちても動く）
  class Bus {
    constructor(room, listen, onMsg, onState) {
      this.room = room;
      this.listen = listen;
      this.onMsg = onMsg;
      this.onState = onState;
      this.clients = [];
      this.seen = new Map();
      this.closed = false;
    }
    async start() {
      const { topic, key } = await roomKeys(this.room);
      this.topic = topic;
      this.key = key;
      if (typeof mqtt === 'undefined') {
        this.onState(false, '通信ライブラリを読み込めませんでした（ネット接続を確認してね）');
        return;
      }
      for (const url of BROKERS) {
        const c = mqtt.connect(url, {
          clientId: 'dk_' + rid(), clean: true, keepalive: 30, reconnectPeriod: 2000, connectTimeout: 8000,
        });
        c.on('connect', () => { c.subscribe(this.topic + this.listen, { qos: 0 }); this.report(); });
        c.on('close', () => this.report());
        c.on('offline', () => this.report());
        c.on('error', () => this.report());
        c.on('message', (_t, payload) => this.receive(payload.toString()));
        this.clients.push(c);
      }
      this.report();
    }
    report() {
      const n = this.clients.filter((c) => c.connected).length;
      this.onState(n > 0, n > 0 ? `接続OK（${n}/${BROKERS.length}）` : '接続中…');
    }
    async receive(text) {
      let msg;
      try { msg = await unseal(this.key, text); } catch (e) { return; } // 鍵が違う（別の部屋）なら無視
      if (!msg || !msg.mid || this.seen.has(msg.mid)) return;
      this.seen.set(msg.mid, 1);
      if (this.seen.size > 3000) this.seen.delete(this.seen.keys().next().value);
      this.onMsg(msg);
    }
    async send(to, obj) {
      if (!this.key) return;
      obj.mid = rid();
      const text = await seal(this.key, obj);
      for (const c of this.clients) if (c.connected) c.publish(this.topic + to, text, { qos: 0 });
    }
    stop() {
      this.closed = true;
      for (const c of this.clients) { try { c.end(true); } catch (e) { /* ignore */ } }
      this.clients = [];
    }
  }

  // ------------------------------------------------------------------ views
  function show(id) {
    for (const v of document.querySelectorAll('.view')) v.hidden = v.id !== id;
    window.scrollTo(0, 0);
  }
  document.querySelectorAll('[data-go]').forEach((b) => b.addEventListener('click', () => show(b.dataset.go)));
  const av = (icon) => `<span class="av">${esc(icon || '🔴')}</span>`;

  // ------------------------------------------------------------------ 取り札の山と、札が飛ぶ演出
  const reduceMotion = !!(window.matchMedia && matchMedia('(prefers-reduced-motion: reduce)').matches);
  const TILT = [-4, 3, -1, 5, -3, 1, 4, -2, 2, -5, 0, 3, -2, 1];

  // 裏向きの札を n 枚積んだ山（見た目は上限まで、枚数は数字で出す）
  function pileHTML(n, big, bump) {
    const k = Math.min(n, big ? 12 : 8);
    const step = big ? 2 : 1.6;
    let s = `<span class="pile${big ? ' big' : ''}${n ? '' : ' empty'}${bump ? ' bump' : ''}">`;
    for (let i = 0; i < k; i++) s += `<i style="--y:${(i * step).toFixed(1)}px;--r:${TILT[i % TILT.length]}deg"></i>`;
    return s + '</span>';
  }
  function renderScores(el, list, me, flying, bumpId) {
    el.innerHTML = list.map((p) => {
      const n = Math.max(0, p.score - ((flying && flying[p.id]) || 0));
      const badge = p.turn ? '<em class="bd turn">の番</em>' : p.locked ? '<em class="bd lock">お手つき</em>' : p.passed ? '<em class="bd pass">パス</em>' : '';
      return `<span class="sc${p.turn ? ' now' : ''}" data-id="${esc(p.id)}">${av(p.icon)}<span class="nm">${esc(p.name)}${p.id === me ? '（自分）' : ''}</span>`
        + `${pileHTML(n, false, bumpId === p.id)}<b>${n}</b>${badge}</span>`;
    }).join('');
  }

  // 場の札の、画像が写っている範囲（飛び立つ位置に使う）
  function slotRect(el) {
    if (!el) return null;
    const im = el.querySelector('img');
    if (im && im.complete && im.naturalWidth) return im.getBoundingClientRect();
    const r = el.getBoundingClientRect();
    if (!r.width) return null;
    const h = r.height * 0.86;
    const w = h * 5 / 7;
    return new DOMRect(r.left + (r.width - w) / 2, r.top + (r.height - h) / 2, w, h);
  }

  // from（DOMRect）から toEl まで、表→裏に返りながら飛んでいく
  function flyCard(from, toEl, src, done) {
    const finish = () => { if (done) done(); };
    if (!from || !toEl || reduceMotion || document.hidden) { finish(); return; }
    const to = toEl.getBoundingClientRect();
    const w = Math.max(24, from.width);
    const h = Math.max(32, from.height);
    const fly = document.createElement('div');
    fly.className = 'fly';
    Object.assign(fly.style, { left: from.left + 'px', top: from.top + 'px', width: w + 'px', height: h + 'px' });
    fly.innerHTML = '<div class="face front"></div><div class="face back"></div>';
    if (src) { const im = new Image(); im.alt = ''; im.src = src; fly.firstChild.appendChild(im); }
    document.body.appendChild(fly);
    const dx = to.left + to.width / 2 - (from.left + w / 2);
    const dy = to.top + to.height / 2 - (from.top + h / 2);
    const s = Math.max(0.1, Math.min(1, (to.height * 0.75) / h));
    const anim = fly.animate([
      { transform: 'perspective(800px) translate(0px, 0px) rotateY(0deg) scale(1)' },
      { offset: 0.3, transform: `perspective(800px) translate(${dx * 0.12}px, ${dy * 0.12 - 36}px) rotateY(180deg) scale(1.08)` },
      { transform: `perspective(800px) translate(${dx}px, ${dy}px) rotateY(180deg) scale(${s})` },
    ], { duration: 820, easing: 'cubic-bezier(.45,0,.25,1)', fill: 'forwards' });
    let ended = false;
    const end = () => { if (ended) return; ended = true; fly.remove(); finish(); };
    anim.onfinish = end;
    setTimeout(end, 1500); // 裏タブなどでアニメが止まっても、枚数の表示は進める
  }

  // 場の1マスを描く（cid が null なら歯抜け、画像がまだなら裏向き）
  function paintSlot(d, cid, src, fresh) {
    const key = cid == null ? '' : String(cid);
    if (d.dataset.cid !== key) {
      d.dataset.cid = key;
      d.innerHTML = '';
      d.classList.remove('answer', 'miss');
      if (key && !fresh && !reduceMotion) {
        d.animate([{ transform: 'rotateY(90deg) scale(.8)', opacity: 0 }, { transform: 'none', opacity: 1 }],
          { duration: 420, easing: 'ease-out' });
      }
    }
    d.classList.toggle('hole', !key);
    if (key && src && !d.querySelector('img')) {
      const im = document.createElement('img');
      im.alt = '';
      im.src = src;
      d.appendChild(im);
    }
    d.classList.toggle('back', !!key && !src);
  }

  // ------------------------------------------------------------------ 札を大きく見せる（画面いっぱいの重ね表示）
  // o: { src, head, ans, foot, actions: [{ label, cls, fn }], tap（画面タップで閉じるか）, onClose(画像の位置) }
  let zoomState = null;
  function openZoom(o) {
    closeZoom();
    const z = $('zoom');
    z.innerHTML = '';
    const add = (cls, text) => { const e = document.createElement('div'); e.className = cls; e.textContent = text; z.appendChild(e); return e; };
    if (o.head) add('zh', o.head);
    const im = new Image();
    im.alt = '';
    if (o.src) im.src = o.src;
    z.appendChild(im);
    if (o.ans) add('za', o.ans);
    if (o.actions && o.actions.length) {
      const row = add('zb', '');
      for (const a of o.actions) {
        const b = document.createElement('button');
        b.className = a.cls || '';
        b.textContent = a.label;
        b.addEventListener('click', (e) => { e.stopPropagation(); a.fn(); });
        row.appendChild(b);
      }
    }
    if (o.foot) add('zf', o.foot);
    z.hidden = false;
    if (!reduceMotion) z.animate([{ opacity: 0 }, { opacity: 1 }], { duration: 180 });
    if (!reduceMotion) im.animate([{ transform: 'scale(.6)' }, { transform: 'none' }], { duration: 260, easing: 'cubic-bezier(.2,.9,.3,1.2)' });
    zoomState = { onClose: o.onClose || null, tap: o.tap !== false, at: now() };
  }
  // 閉じる。silent なら onClose を呼ばない（ゲームを作り直すときなど）
  function closeZoom(silent) {
    const st = zoomState;
    if (!st) return;
    zoomState = null;
    const z = $('zoom');
    const im = z.querySelector('img');
    const r = im ? im.getBoundingClientRect() : null;
    z.hidden = true;
    z.innerHTML = '';
    if (!silent && st.onClose) st.onClose(r && r.width ? r : null);
  }
  $('zoom').addEventListener('click', () => {
    if (zoomState && zoomState.tap && now() - zoomState.at > 400) closeZoom();
  });

  // ================================================================== PLAYER
  const P = {
    bus: null, room: '', id: '', name: '', icon: '', welcomed: false,
    deck: '', n: 0, cols: 4, slots: [], imgs: {}, round: 0, armed: false, locked: false, passed: false, waiting: false,
    t0: 0, needTimer: null, scores: [], flying: {}, ended: false,
    mode: 'karuta', turn: null, turnN: 0, sel: null, shuffles: SHUF_MAX, shufWait: false,
  };
  const TURN_RESET = { turn: null, turnN: 0, sel: null, shuffles: SHUF_MAX, shufWait: false, rsv: 0, revealing: false };
  let chosenIcon = ls.get('dk.icon', ICONS[Math.floor(Math.random() * ICONS.length)]);

  function buildIconGrid() {
    const grid = $('iconGrid');
    grid.innerHTML = '';
    for (const e of ICONS) {
      const b = document.createElement('button');
      b.type = 'button';
      b.textContent = e;
      if (chosenIcon === e) b.classList.add('sel');
      b.addEventListener('click', () => { chosenIcon = e; buildIconGrid(); });
      grid.appendChild(b);
    }
  }
  $('goJoin').addEventListener('click', () => {
    $('nameIn').value = ls.get('dk.name', '');
    $('joinMsg').textContent = '';
    buildIconGrid();
    show('join');
  });

  $('joinBtn').addEventListener('click', async () => {
    const room = $('roomIn').value.replace(/\D/g, '');
    const name = $('nameIn').value.trim();
    if (room.length !== 6) { $('joinMsg').textContent = '部屋番号は6桁の数字だよ'; return; }
    if (!name) { $('joinMsg').textContent = '名前を入れてね'; return; }
    ls.set('dk.name', name);
    ls.set('dk.icon', chosenIcon);
    const ids = ss.get('dk.ids', {});
    if (!ids[room]) { ids[room] = rid(); ss.set('dk.ids', ids); }
    Object.assign(P, {
      room, name, icon: chosenIcon, id: ids[room], welcomed: false,
      deck: '', n: 0, slots: [], imgs: {}, round: 0, armed: false, locked: false, passed: false, waiting: false, scores: [], flying: {}, ended: false,
      mode: 'karuta', ...TURN_RESET,
    });
    $('pRoom').textContent = room;
    $('pName').innerHTML = `${av(P.icon)} ${esc(name)}`;
    $('board').innerHTML = '';
    $('pScores').innerHTML = '';
    renderMine();
    updateBar();
    setStatus('ホストを探しています…');
    show('player');
    if (P.bus) P.bus.stop();
    P.bus = new Bus(room, 'h', onPlayerMsg, (ok, text) => {
      $('pConn').textContent = text;
      $('pConn').className = 'conn ' + (ok ? 'ok' : 'ng');
      if (ok) sayHello();
    });
    await P.bus.start();
    setTimeout(() => {
      if (!P.welcomed) setStatus('部屋が見つかりません。番号と、ホストの画面が開いているかを確認してね（待っている間も探し続けます）');
    }, 7000);
  });

  function sayHello() { if (P.bus) P.bus.send('p', { t: 'hello', id: P.id, name: P.name, icon: P.icon }); }
  function setStatus(text, cls) { $('pStatus').textContent = text; $('pStatus').className = 'status' + (cls ? ' ' + cls : ''); }
  function nameOf(id) { const s = P.scores.find((x) => x.id === id); return s ? s.name : '誰か'; }
  function whoOf(id) { return id === P.id ? 'あなた' : `${nameOf(id)} `; } // 「あなたがパス」「Aさん がパス」

  // 「順番に答える」：いまの番を status に出す（pre は直前のできごと）
  function turnStatus(pre) {
    pre = pre || '';
    if (P.ended) return;
    if (!P.turn) { setStatus(pre + '順番を待っています'); return; }
    if (P.turn === P.id) {
      setStatus(pre + '🎯 あなたの番！札を選んで、答えを言ってね', 'go');
      if (navigator.vibrate) navigator.vibrate([30, 60, 30]);
    } else setStatus(pre + `${nameOf(P.turn)} の番です`);
  }

  function renderBoard(fresh) {
    const b = $('board');
    b.style.setProperty('--cols', P.cols);
    b.classList.toggle('myturn', P.mode === 'turn' && P.turn === P.id && !P.ended);
    if (b.children.length !== P.n) {
      b.innerHTML = '';
      fresh = true;
      for (let i = 0; i < P.n; i++) {
        const d = document.createElement('div');
        d.className = 'k';
        d.addEventListener('pointerdown', (e) => { e.preventDefault(); tapCard(i); });
        b.appendChild(d);
      }
    }
    [...b.children].forEach((d, i) => {
      const cid = P.slots[i];
      paintSlot(d, cid, cid == null ? null : P.imgs[cid], fresh);
      d.classList.toggle('sel', P.mode === 'turn' && P.sel === i && cid != null);
    });
  }

  function renderMine(bump) {
    const me = P.scores.find((s) => s.id === P.id);
    const n = Math.max(0, (me ? me.score : 0) - (P.flying[P.id] || 0));
    $('myPile').innerHTML = pileHTML(n, true, bump);
    $('myCount').textContent = n;
  }
  function renderAllScores(bumpId) {
    renderScores($('pScores'), P.scores, P.id, P.flying, bumpId);
    renderMine(bumpId === P.id);
  }

  // 下のバー：パス（順番モードではシャッフル）ボタンとひとこと
  function updateBar() {
    const btn = $('passBtn');
    const zb = $('zoomBtn');
    if (P.mode === 'turn') {
      const mine = !!P.deck && P.turn === P.id && !P.ended && !P.revealing;
      btn.classList.add('shuf');
      btn.disabled = !mine || P.shuffles <= 0 || P.shufWait || !P.rsv;
      btn.innerHTML = P.shuffles > 0 ? `🔀 シャッフル<small>あと${P.shuffles}回</small>` : '🔀 シャッフル<small>使い切り</small>';
      zb.hidden = P.sel == null || P.slots[P.sel] == null || !P.imgs[P.slots[P.sel]] || P.ended;
      $('pHint').textContent = !zb.hidden ? '' : P.ended ? 'おしまい！'
        : !P.deck ? ''
          : P.revealing ? 'ホストが次へ進めるのを待っています'
          : !P.turn ? '順番を待っています'
            : mine ? (P.sel != null ? '答えを声に出して言ってね（選び直してもOK）' : '札を選んで、答えを声に出して言ってね')
              : `${nameOf(P.turn)} の番`;
      return;
    }
    zb.hidden = true;
    btn.classList.remove('shuf');
    btn.disabled = !P.armed || P.passed;
    btn.textContent = P.passed && P.armed ? 'パス済み' : 'パス';
    $('pHint').textContent = P.ended ? 'おしまい！'
      : !P.armed ? (P.deck ? 'ホストが読むのを待っています' : '')
        : P.passed ? 'パスしました。ほかの人を待っています'
          : P.locked ? 'お手つき中…ほかの人が札をタップするまで待ってね'
            : 'わからなかったら「パス」';
  }

  function requestMissing() {
    clearTimeout(P.needTimer);
    if (!P.deck || !P.bus) return;
    const miss = [...new Set(P.slots.filter((c) => c != null && !P.imgs[c]))];
    if (!miss.length) return;
    P.bus.send('p', { t: 'need', id: P.id, deck: P.deck, cids: miss });
    P.needTimer = setTimeout(requestMissing, 5000);
  }
  function requestSoon(ms) {
    clearTimeout(P.needTimer);
    P.needTimer = setTimeout(requestMissing, ms || 1200);
  }

  function tapCard(i) {
    if (!P.deck || P.slots[i] == null) return;
    if (P.mode === 'turn') {
      if (P.ended || P.revealing) return;
      if (P.turn !== P.id) { setStatus(P.turn ? `今は ${nameOf(P.turn)} の番だよ` : '順番を待っています'); return; }
      if (P.shufWait) return;
      P.sel = i;
      renderBoard();
      if (navigator.vibrate) navigator.vibrate(15);
      P.bus.send('p', { t: 'pick', id: P.id, n: P.turnN, pos: i });
      setStatus('答えを声に出して言ってね。ホストが判定します', 'go');
      updateBar();
      return;
    }
    if (!P.armed) { setStatus('まだ読まれていません'); return; }
    if (P.passed) { setStatus('パスしたので、この札はもう取れません', 'miss'); return; }
    if (P.locked) { setStatus('お手つき中！ほかの人が札をタップするまで待ってね', 'miss'); return; }
    if (P.waiting) return;
    P.waiting = true;
    const el = now() - P.t0;
    if (navigator.vibrate) navigator.vibrate(20);
    P.bus.send('p', { t: 'take', id: P.id, r: P.round, pos: i, el });
    setStatus('判定中…');
    // 返事が来なかったとき（通信の取りこぼし）は、もう一度取れるように戻す
    const r = P.round;
    setTimeout(() => {
      if (P.waiting && P.round === r) {
        P.waiting = false;
        if (P.armed && !P.locked && !P.passed) setStatus('読まれています！札を取って！', 'go');
      }
    }, 2500);
  }

  $('passBtn').addEventListener('click', () => {
    if (P.mode === 'turn') {
      if (P.turn !== P.id || P.shuffles <= 0 || P.shufWait || P.ended) return;
      if (!confirm(`場の札と山札を混ぜて、並べ直しますか？（シャッフルはあと${P.shuffles}回）`)) return;
      P.shufWait = true;
      P.bus.send('p', { t: 'shuffle', id: P.id, n: P.turnN });
      setStatus('🔀 シャッフル中…');
      updateBar();
      const n = P.turnN;
      setTimeout(() => { if (P.shufWait && P.turnN === n) { P.shufWait = false; updateBar(); } }, 2500);
      return;
    }
    if (!P.armed || P.passed) return;
    P.passed = true;
    P.bus.send('p', { t: 'pass', id: P.id, r: P.round });
    setStatus('パスしました。ほかの人を待っています', 'miss');
    updateBar();
  });

  $('zoomBtn').addEventListener('click', () => {
    const cid = P.sel == null ? null : P.slots[P.sel];
    if (cid == null || !P.imgs[cid]) return;
    openZoom({ src: P.imgs[cid], foot: 'タップで閉じる' });
  });

  function onPlayerMsg(m) {
    switch (m.t) {
      case 'welcome':
        if (m.to !== P.id) return;
        P.welcomed = true;
        if (!P.deck) setStatus('入室しました！ホストが札を配るのを待っています');
        break;
      case 'who':
        sayHello();
        break;
      case 'ping':
        if (!P.bus) return;
        P.bus.send('p', { t: 'pong', id: P.id, n: m.n });
        if (!P.welcomed) sayHello();
        break;
      case 'scores': {
        P.scores = m.list || [];
        const me = P.scores.find((s) => s.id === P.id);
        if (me && typeof me.shuffles === 'number') P.shuffles = me.shuffles;
        renderAllScores();
        updateBar();
        break;
      }
      case 'deck': {
        if (m.to && m.to !== P.id) return;
        let fresh = false;
        if (m.deck !== P.deck) {
          closeZoom(true);
          Object.assign(P, { deck: m.deck, imgs: {}, flying: {}, armed: false, round: 0, locked: false, passed: false, waiting: false, ended: false, ...TURN_RESET });
          $('board').innerHTML = '';
          fresh = true;
          setStatus('札を受け取っています…');
        }
        P.mode = m.mode === 'turn' ? 'turn' : 'karuta';
        $('rules').textContent = RULES[P.mode];
        if (P.mode === 'turn' && (m.turnN || 0) >= P.turnN) {
          if (m.turnN !== P.turnN || m.turn !== P.turn || m.note === 'shuffle') P.shufWait = false;
          P.rsv = m.rsv || 0;
          P.turn = m.turn || null;
          P.turnN = m.turnN || 0;
          P.sel = m.sel == null ? null : m.sel;
        }
        P.n = m.n;
        P.cols = m.cols || 6;
        P.slots = Array.isArray(m.slots) ? m.slots.slice() : [];
        if (m.reading) {
          if (P.round !== m.round || !P.armed) {
            P.round = m.round; P.armed = true; P.waiting = false;
            P.passed = Array.isArray(m.passed) && m.passed.includes(P.id);
            setStatus('読まれています！札を取って！', 'go');
          }
          P.locked = m.locked === P.id;
          P.t0 = now() - (m.since || 0);
        } else P.armed = false;
        renderBoard(fresh);
        renderAllScores();
        updateBar();
        requestSoon(1500);
        if (P.mode === 'turn') {
          if (m.note === 'shuffle') turnStatus(m.by ? `🔀 ${whoOf(m.by)}がシャッフル！` : '🔀 ホストが札を混ぜて並べ直しました。');
          else if (fresh || m.to) turnStatus();
        }
        break;
      }
      case 'turn':
        if (m.deck !== P.deck || m.n < P.turnN) return;
        closeZoom(); // 正解の札を大きく見せていたら、ここで取り札の山へ飛ばす
        Object.assign(P, { turnN: m.n, turn: m.id || null, sel: null, shufWait: false, rsv: m.rsv || 0, revealing: false });
        renderBoard();
        turnStatus(m.what === 'miss' ? `${whoOf(m.prev)}は不正解。`
            : m.what === 'skip' ? `${whoOf(m.prev)}の番を飛ばしました。` : '');
        updateBar();
        break;
      case 'sel':
        if (m.deck !== P.deck || m.n !== P.turnN) return;
        P.sel = m.pos;
        renderBoard();
        if (P.turn !== P.id) setStatus(`${nameOf(P.turn)} が札を選びました。答えを聞いてね`);
        updateBar();
        break;
      case 'wrong': {
        if (m.deck !== P.deck) return;
        P.sel = null;
        renderBoard();
        const d = $('board').children[m.pos];
        if (d) { d.classList.remove('miss'); void d.offsetWidth; d.classList.add('miss'); setTimeout(() => d.classList.remove('miss'), 450); }
        if (m.id === P.id && navigator.vibrate) navigator.vibrate([40, 40, 40]);
        setStatus(`❌ ${whoOf(m.id)}は不正解`, 'miss');
        updateBar();
        break;
      }
      case 'card':
        if (m.deck !== P.deck || P.imgs[m.cid]) return;
        P.imgs[m.cid] = m.img;
        renderBoard();
        if (P.mode === 'karuta' && !P.armed && P.round === 0 && P.slots.every((c) => c == null || P.imgs[c])) setStatus('札がそろいました！ホストが読むのを待っています');
        break;
      case 'read':
        if (m.deck !== P.deck) return;
        Object.assign(P, { round: m.r, armed: true, locked: false, passed: false, waiting: false, t0: now() });
        setStatus('読まれています！札を取って！', 'go');
        updateBar();
        break;
      case 'lock': {
        if (m.r !== P.round) return;
        const d = $('board').children[m.pos];
        if (d) { d.classList.remove('miss'); void d.offsetWidth; d.classList.add('miss'); setTimeout(() => d.classList.remove('miss'), 450); }
        if (m.id === P.id) {
          P.locked = true; P.waiting = false;
          if (navigator.vibrate) navigator.vibrate([40, 40, 40]);
          setStatus('❌ お手つき！ほかの人が札をタップするまで取れません', 'miss');
        } else {
          const was = P.locked;
          P.locked = false;
          if (P.armed && !P.passed) setStatus(was ? `🔓 ${nameOf(m.id)} がお手つき！また取れるよ` : `😱 ${nameOf(m.id)} がお手つき！`, 'go');
        }
        updateBar();
        break;
      }
      case 'taken': {
        if (m.deck !== P.deck) return;
        if (m.r === P.round) Object.assign(P, { armed: false, waiting: false, locked: false });
        const mine = m.by === P.id;
        setStatus(mine ? `🎉 取った！「${m.text}」` : `${nameOf(m.by)} が「${m.text}」を取りました`, mine ? 'go' : '');
        if (mine && navigator.vibrate) navigator.vibrate(60);
        P.sel = null;
        P.flying[m.by] = (P.flying[m.by] || 0) + 1; // 山に着くまでは前の枚数のまま
        renderAllScores();
        if (P.mode === 'turn') {
          // 正解した札をいったん大きく見せる。ホストが次へ進めたら（またはタップで閉じたら）山へ飛ぶ
          const deck = P.deck;
          P.revealing = true; // ホストが次へ進めるまで、番の人の操作は止める
          openZoom({
            src: P.imgs[m.cid], head: mine ? '🎉 正解！' : `⭕ ${nameOf(m.by)} が正解！`, ans: m.text,
            foot: 'ホストが画面をタップすると次の人の番になります',
            onClose: (r) => { if (P.deck === deck) landTake(m, r); },
          });
        } else landTake(m, slotRect($('board').children[m.pos]));
        updateBar();
        break;
      }
      case 'flow': {
        if (m.deck !== P.deck) return;
        if (m.r === P.round) Object.assign(P, { armed: false, waiting: false, locked: false });
        setStatus(`${FLOW_HEAD[m.why] || '流れました！'} 答えは「${m.text}」でした`, 'miss');
        const d = $('board').children[m.pos];
        if (d) d.classList.add('answer');
        const deck = P.deck;
        const swap = () => {
          if (P.deck !== deck) return;
          P.slots[m.pos] = m.next;
          renderBoard();
          requestSoon();
        };
        setTimeout(() => {
          if (P.deck !== deck) return;
          if (d && !reduceMotion) {
            const a = d.animate([{ opacity: 1, transform: 'none' }, { opacity: 0, transform: 'scale(.6) rotate(-10deg)' }],
              { duration: 320, fill: 'forwards' });
            a.onfinish = () => { a.cancel(); swap(); };
          } else swap();
        }, 1700);
        updateBar();
        break;
      }
      case 'cancel':
        if (m.r !== P.round) return;
        Object.assign(P, { armed: false, waiting: false, locked: false, passed: false });
        setStatus('読み直し。ホストが次を読むのを待っています');
        updateBar();
        break;
      case 'end':
        if (m.deck && m.deck !== P.deck) return;
        closeZoom();
        P.armed = false;
        P.ended = true;
        P.revealing = false;
        P.turn = null;
        P.sel = null;
        renderBoard();
        setStatus(`おしまい！ ${m.text || ''}`, 'go');
        updateBar();
        break;
      case 'closed':
        P.armed = false;
        setStatus('ホストが部屋を閉じました');
        updateBar();
        break;
      default:
    }
  }
  // 取られた札を場から消して、取った人の山へ飛ばす。少しあとに山札から補充
  function landTake(m, from) {
    const mine = m.by === P.id;
    const src = P.imgs[m.cid];
    P.slots[m.pos] = null;
    renderBoard();
    const target = mine ? $('myPile').querySelector('.pile') : $('pScores').querySelector(`.sc[data-id="${cssId(m.by)}"] .pile`);
    flyCard(from, target || $('pScores'), src, () => {
      P.flying[m.by] = Math.max(0, (P.flying[m.by] || 1) - 1);
      renderAllScores(m.by);
    });
    const deck = P.deck;
    setTimeout(() => {
      if (P.deck !== deck) return;
      P.slots[m.pos] = m.next; // 山札から補充（なければ歯抜けのまま）
      renderBoard();
      requestSoon();
      updateBar();
    }, 500);
  }

  $('leave').addEventListener('click', () => {
    const b = P.bus;
    P.bus = null;
    if (b) { b.send('p', { t: 'bye', id: P.id }); setTimeout(() => b.stop(), 300); }
    clearTimeout(P.needTimer);
    closeZoom(true);
    show('home');
  });

  // ================================================================== HOST: 札の準備
  const DECK = []; // { name, text, img(dataURL) }
  $('goHost').addEventListener('click', () => { renderDeck(); show('setup'); });

  function textFromName(name) {
    return name.replace(/\.[a-z0-9]+$/i, '').replace(/^\d+[_\-\s.]+/, '').trim();
  }
  function shrink(file) {
    return new Promise((resolve, reject) => {
      const url = URL.createObjectURL(file);
      const im = new Image();
      im.onload = () => {
        const MAX = 560; // 拡大表示でも見られるように少し大きめ
        const s = Math.min(1, MAX / Math.max(im.naturalWidth, im.naturalHeight));
        const c = document.createElement('canvas');
        c.width = Math.max(1, Math.round(im.naturalWidth * s));
        c.height = Math.max(1, Math.round(im.naturalHeight * s));
        const ctx = c.getContext('2d');
        ctx.fillStyle = '#fff'; ctx.fillRect(0, 0, c.width, c.height);
        ctx.drawImage(im, 0, 0, c.width, c.height);
        let q = 0.75, data = c.toDataURL('image/jpeg', q);
        while (data.length > 110000 && q > 0.35) { q -= 0.1; data = c.toDataURL('image/jpeg', q); }
        URL.revokeObjectURL(url);
        resolve(data);
      };
      im.onerror = () => { URL.revokeObjectURL(url); reject(new Error('bad image')); };
      im.src = url;
    });
  }
  async function addFiles(list) {
    const files = [...list].filter((f) => /^image\//.test(f.type) || /\.(png|jpe?g|webp|gif)$/i.test(f.name))
      .sort((a, b) => a.name.localeCompare(b.name, 'ja', { numeric: true }));
    $('setupMsg').textContent = files.length ? `読み込み中…（${files.length}枚）` : '画像が見つかりませんでした';
    let bad = 0;
    for (const f of files) {
      try { DECK.push({ name: f.name, text: textFromName(f.name), img: await shrink(f) }); } catch (e) { bad++; }
      renderDeck();
    }
    $('setupMsg').textContent = bad ? `${bad}枚は読み込めませんでした` : '';
  }
  $('files').addEventListener('change', (e) => { addFiles(e.target.files); e.target.value = ''; });
  $('folder').addEventListener('change', (e) => { addFiles(e.target.files); e.target.value = ''; });
  $('clearDeck').addEventListener('click', () => { if (confirm('読み込んだ札を全部消しますか？')) { DECK.length = 0; renderDeck(); } });

  function renderDeck() {
    const ul = $('deckList');
    ul.innerHTML = '';
    DECK.forEach((c, i) => {
      const li = document.createElement('li');
      li.innerHTML = `<img alt=""><input maxlength="80"><button class="del" title="この札を外す">✕</button>`;
      li.querySelector('img').src = c.img;
      const inp = li.querySelector('input');
      inp.value = c.text;
      inp.addEventListener('input', () => { c.text = inp.value; checkDeck(); });
      li.querySelector('.del').addEventListener('click', () => { DECK.splice(i, 1); renderDeck(); });
      ul.appendChild(li);
    });
    checkDeck();
  }
  function checkDeck() {
    const n = DECK.length;
    const size = Number($('boardSize').value);
    $('clearDeck').hidden = !n;
    $('deckInfo').textContent = !n ? '' : n > size
      ? `${n}枚の札を読み込みました。場には ${size}枚を並べて、残りの${n - size}枚は山札にします（取られた場所に1枚ずつ補充）。`
      : `${n}枚の札を読み込みました。全部を場に並べます。`;
    const empty = DECK.some((c) => !c.text.trim());
    $('makeRoom').disabled = n < 2 || empty;
    $('setupMsg').textContent = empty ? '読み札が空の札があります' : $('setupMsg').textContent;
  }
  $('boardSize').addEventListener('change', checkDeck);

  const MODE_INFO = {
    karuta: 'ホストが読んだ札を、参加者が早い者勝ちで取ります。',
    turn: '参加者が順番に札を1枚選んで、答えを声に出して言います。ホストが聞いて正解・不正解を押します（シャッフルは1人3回まで）。',
    solo: '部屋を作らずに、この端末でひとりで遊びます。札を選んで答えを思い浮かべたら「答えを見る」→ 合っていたら⭕。ミス3回でおしまい。何枚答えられるかな？',
  };
  const MODES = ['karuta', 'turn', 'solo'];
  function showModeInfo() {
    const m = $('mode').value;
    $('modeInfo').textContent = MODE_INFO[m] || '';
    $('makeRoom').textContent = m === 'solo' ? 'この札でひとりで始める' : 'この札で部屋を作る';
  }
  $('mode').value = MODES.includes(ls.get('dk.mode', 'karuta')) ? ls.get('dk.mode', 'karuta') : 'karuta';
  $('mode').addEventListener('change', () => { ls.set('dk.mode', $('mode').value); showModeInfo(); });
  showModeInfo();
  $('goSolo').addEventListener('click', () => {
    $('mode').value = 'solo';
    ls.set('dk.mode', 'solo');
    showModeInfo();
    renderDeck();
    show('setup');
  });

  // ================================================================== HOST: ゲーム
  const JUDGE_MS = 350; // 正しい札が届いてから、ほかの人の分を待つ時間（同時押しの判定用）
  const PRELOAD = 3; // 次に補充される札を、先に何枚送っておくか
  const H = {
    bus: null, room: '', players: new Map(), pingN: 0, pings: new Map(),
    deck: '', cards: [], slots: [], reserve: [], cols: 6, round: 0, reading: null, startAt: 0,
    locked: null, passed: new Set(), cands: [], judgeTimer: null,
    cooldownUntil: 0, last: null, started: false, flying: {}, sent: new Set(), flowed: 0,
    // 「順番に答える」用
    mode: 'karuta', order: [], ti: -1, turn: null, turnN: 0, sel: null, over: false, reveal: null,
  };
  function newRoomNo() {
    const u = crypto.getRandomValues(new Uint32Array(1))[0];
    return String(100000 + (u % 900000));
  }
  function medianRtt(p) {
    if (!p || !p.rtts.length) return null;
    const a = [...p.rtts].sort((x, y) => x - y);
    return a[Math.floor(a.length / 2)];
  }
  function scoreList() {
    const r = H.reading != null;
    const turn = H.mode === 'turn';
    return [...H.players.values()].filter((p) => !p.gone)
      .map((p) => ({
        id: p.id, name: p.name, icon: p.icon, score: p.score, passed: r && H.passed.has(p.id), locked: r && H.locked === p.id,
        turn: turn && H.turn === p.id, shuffles: turn ? p.shuffles : undefined,
      }))
      .sort((a, b) => b.score - a.score);
  }
  function sendScores() { if (H.bus) H.bus.send('h', { t: 'scores', list: scoreList() }); }
  function activePlayers() { return [...H.players.values()].filter((p) => !p.gone && now() - p.last < 9000); }
  function winnerText() {
    const list = scoreList();
    if (!list.length || !list[0].score) return '札を取った人はいませんでした';
    const top = list.filter((p) => p.score === list[0].score);
    return `1位は ${top.map((p) => p.icon + p.name).join('・')}（${list[0].score}枚）`;
  }

  $('makeRoom').addEventListener('click', async () => {
    if ($('mode').value === 'solo') { startSolo(); return; }
    H.room = newRoomNo();
    H.players = new Map();
    H.started = false;
    H.mode = $('mode').value === 'turn' ? 'turn' : 'karuta';
    $('modeLabel').textContent = `遊び方：${H.mode === 'turn' ? '順番に答える' : '早取り（カルタ）'}`;
    $('hRoom').textContent = H.room;
    $('lobby').hidden = false;
    $('game').hidden = true;
    renderRoster();
    show('host');
    if (H.bus) H.bus.stop();
    H.bus = new Bus(H.room, 'p', onHostMsg, (ok, text) => {
      $('hConn').textContent = text;
      $('hConn').className = 'conn ' + (ok ? 'ok' : 'ng');
      if (ok) H.bus.send('h', { t: 'who' });
    });
    await H.bus.start();
    clearInterval(H.pingTimer);
    H.pingTimer = setInterval(hostPing, 2500);
    clearInterval(H.rosterTimer);
    H.rosterTimer = setInterval(() => { renderRoster(); checkAllDone(); checkTurn(); }, 2000);
  });

  function hostPing() {
    if (!H.bus) return;
    const n = ++H.pingN;
    H.pings.set(n, now());
    if (H.pings.size > 20) H.pings.delete(H.pings.keys().next().value);
    H.bus.send('h', { t: 'ping', n });
  }

  function deckMeta(to) {
    const reading = H.reading != null;
    return {
      t: 'deck', to, deck: H.deck, n: H.slots.length, cols: H.cols, slots: H.slots,
      reading, round: H.round, since: reading ? now() - H.startAt : 0, locked: H.locked, passed: [...H.passed],
      mode: H.mode, turn: H.turn, turnN: H.turnN, sel: H.sel, rsv: H.reserve.length,
    };
  }

  // 札の画像を少しずつ送る（一度にたくさん送るとブローカーに弾かれやすい）
  const sendQueue = [];
  let sending = false;
  function queueCards(list, front) {
    for (const cid of list) {
      if (!Number.isInteger(cid) || !H.cards[cid]) continue;
      const k = sendQueue.indexOf(cid);
      if (k >= 0) { if (!front) continue; sendQueue.splice(k, 1); }
      if (front) sendQueue.unshift(cid); else sendQueue.push(cid);
    }
    if (!sending) pump();
  }
  async function pump() {
    sending = true;
    while (sendQueue.length && H.bus) {
      const cid = sendQueue.shift();
      const c = H.cards[cid];
      if (c) { await H.bus.send('h', { t: 'card', deck: H.deck, cid, img: c.img }); H.sent.add(cid); }
      $('sendInfo').textContent = sendQueue.length ? `札を送っています…（残り${sendQueue.length}枚）` : '';
      await new Promise((r) => setTimeout(r, 120));
    }
    sending = false;
  }
  function preload() {
    queueCards(H.reserve.slice(0, PRELOAD).filter((cid) => !H.sent.has(cid)));
  }

  function startGame() {
    const size = Number($('boardSize').value);
    const pool = shuffle([...DECK]);
    H.cards = pool.map((c, cid) => ({ cid, text: c.text.trim(), img: c.img }));
    const n = Math.min(size, H.cards.length);
    H.slots = H.cards.slice(0, n).map((c) => c.cid);
    H.reserve = H.cards.slice(n).map((c) => c.cid);
    H.cols = n <= 12 ? 4 : n <= 20 ? 5 : 6;
    H.deck = rid();
    clearTimeout(H.judgeTimer);
    closeZoom(true);
    Object.assign(H, {
      round: 0, reading: null, locked: null, passed: new Set(), cands: [], judgeTimer: null,
      cooldownUntil: 0, last: null, flying: {}, sent: new Set(), flowed: 0, started: true,
      order: H.mode === 'turn' ? shuffle(activePlayers().map((p) => p.id)) : [], ti: -1, turn: null, sel: null, over: false, reveal: null,
    });
    sendQueue.length = 0;
    for (const p of H.players.values()) { p.score = 0; p.shuffles = SHUF_MAX; }
    $('lobby').hidden = true;
    $('game').hidden = false;
    $('hostBoard').innerHTML = '';
    H.bus.send('h', deckMeta());
    queueCards([...H.slots]);
    preload();
    if (H.mode === 'turn') nextTurn(null, null);
    sendScores();
    renderGame();
  }
  $('startGame').addEventListener('click', () => {
    if (!H.players.size && !confirm('まだ誰も入っていません。始めますか？')) return;
    startGame();
  });

  function onHostMsg(m) {
    const p = H.players.get(m.id);
    switch (m.t) {
      case 'hello': {
        if (typeof m.id !== 'string' || !m.id) return;
        const name = String(m.name || '').slice(0, 12) || '名無し';
        const icon = String(m.icon || '🔴').slice(0, 8);
        if (p) { p.name = name; p.icon = icon; p.last = now(); p.gone = false; } else {
          H.players.set(m.id, { id: m.id, name, icon, last: now(), rtts: [], score: 0, shuffles: SHUF_MAX, gone: false });
        }
        if (H.mode === 'turn' && H.started && !H.order.includes(m.id)) H.order.push(m.id); // 途中参加は最後の順番
        H.bus.send('h', { t: 'welcome', to: m.id });
        if (H.started) H.bus.send('h', deckMeta(m.id));
        sendScores();
        renderRoster();
        if (H.started) { checkTurn(); renderGame(); }
        break;
      }
      case 'pong': {
        if (!p) return;
        const sent = H.pings.get(m.n);
        if (sent != null) { p.rtts.push(now() - sent); if (p.rtts.length > 7) p.rtts.shift(); }
        p.last = now(); p.gone = false;
        break;
      }
      case 'need': {
        if (!p || m.deck !== H.deck || !Array.isArray(m.cids)) return;
        // 場にある札と、次に補充される数枚だけ送る（山札の先まで覗けないように）
        const ok = new Set([...H.slots.filter((c) => c != null), ...H.reserve.slice(0, PRELOAD)]);
        queueCards(m.cids.filter((c) => ok.has(c)));
        break;
      }
      case 'take':
        if (!p) return;
        onTake(p, m);
        break;
      case 'pick':
        if (!p || !turnOpen() || p.id !== H.turn || m.n !== H.turnN) return;
        pickCard(m.pos);
        break;
      case 'shuffle':
        // 番の人のシャッフル（1人3回まで。番はそのまま）
        if (!p || !turnOpen() || p.id !== H.turn || m.n !== H.turnN || p.shuffles <= 0 || !H.reserve.length) return;
        p.shuffles -= 1;
        reshuffle(p);
        sendScores();
        break;
      case 'pass':
        if (H.mode === 'turn') return;
        if (!p || H.reading == null || m.r !== H.round || H.passed.has(p.id)) return;
        H.passed.add(p.id);
        sendScores();
        renderGame();
        checkAllDone();
        break;
      case 'bye':
        if (p) {
          p.gone = true;
          renderRoster();
          sendScores();
          checkAllDone();
          if (turnOpen() && H.turn === p.id) { H.last = { kind: 'skip', name: p.name, icon: p.icon }; nextTurn('skip', p.id); }
          if (H.started) renderGame();
        }
        break;
      default:
    }
  }

  function onTake(p, m) {
    if (H.reading == null || m.r !== H.round) return;
    if (H.locked === p.id || H.passed.has(p.id)) return;
    if (!Number.isInteger(m.pos) || m.pos < 0 || m.pos >= H.slots.length || H.slots[m.pos] == null) return;
    if (typeof m.el !== 'number' || !isFinite(m.el) || m.el < 0) return;
    if (m.pos !== H.reading) {
      // 違う札：お手つき。この人は、ほかの人が札をタップするまで取れない（前にお手つきした人は解除）
      H.locked = p.id;
      H.bus.send('h', { t: 'lock', r: H.round, id: p.id, pos: m.pos });
      sendScores();
      renderGame();
      checkAllDone();
      return;
    }
    if (H.locked && H.locked !== p.id) H.locked = null; // ほかの人がタップしたので解除
    const rtt = medianRtt(p);
    H.cands.push({ id: p.id, time: m.el + (rtt != null ? rtt / 2 : 0) });
    if (!H.judgeTimer) H.judgeTimer = setTimeout(award, JUDGE_MS);
  }

  // 場の pos が空いたら、山札から1枚補充する。山札がなければ歯抜けにする
  function refill(pos) {
    if (H.reserve.length) {
      const cid = H.reserve.shift();
      H.slots[pos] = cid;
      if (!H.sent.has(cid)) queueCards([cid], true);
      preload();
      return cid;
    }
    H.slots[pos] = null;
    return null;
  }

  function endRound(cool) {
    clearTimeout(H.judgeTimer); H.judgeTimer = null;
    H.reading = null; H.cands = []; H.locked = null; H.passed = new Set();
    H.cooldownUntil = now() + cool;
    setTimeout(renderGame, cool + 30);
  }

  function checkEnd(delay) {
    if (H.slots.some((c) => c != null)) return;
    const deck = H.deck;
    setTimeout(() => { if (H.bus && H.deck === deck) H.bus.send('h', { t: 'end', deck, text: winnerText() }); }, delay);
  }

  function award() {
    H.judgeTimer = null;
    if (H.reading == null || !H.cands.length) return;
    H.cands.sort((a, b) => a.time - b.time);
    const win = H.players.get(H.cands[0].id);
    if (!win) { H.cands = []; return; }
    const pos = H.reading;
    const cid = H.slots[pos];
    const card = H.cards[cid];
    win.score += 1;
    H.last = { kind: 'take', text: card.text, name: win.name, icon: win.icon };
    const from = slotRect($('hostBoard').children[pos]);
    const next = refill(pos);
    H.bus.send('h', { t: 'taken', deck: H.deck, r: H.round, pos, by: win.id, cid, next, text: card.text });
    endRound(900);
    H.flying[win.id] = (H.flying[win.id] || 0) + 1;
    sendScores();
    renderGame();
    const target = $('scoreboard').querySelector(`.sc[data-id="${cssId(win.id)}"] .pile`);
    flyCard(from, target, card.img, () => {
      H.flying[win.id] = Math.max(0, (H.flying[win.id] || 1) - 1);
      renderScores($('scoreboard'), scoreList(), null, H.flying, win.id);
    });
    checkEnd(1200);
  }

  // 流れ：答えを見せて、その札は誰のものにもならない
  function flow(why) {
    if (H.reading == null || H.judgeTimer) return;
    const pos = H.reading;
    const cid = H.slots[pos];
    const card = H.cards[cid];
    H.flowed += 1;
    H.last = { kind: 'flow', text: card.text, why };
    const next = refill(pos);
    H.bus.send('h', { t: 'flow', deck: H.deck, r: H.round, pos, cid, next, text: card.text, why });
    endRound(2300);
    sendScores();
    renderGame();
    checkEnd(2400);
  }

  // 全員がパスしたか、残りがお手つき中の人だけになったら流す
  function checkAllDone() {
    if (H.reading == null || H.judgeTimer) return;
    const act = activePlayers();
    if (!act.length) return;
    if (!act.every((p) => H.passed.has(p.id) || H.locked === p.id)) return;
    flow(act.every((p) => H.passed.has(p.id)) ? 'pass' : 'stuck');
  }

  // ------------------------------------------------------------------ 「順番に答える」
  const cardsLeft = () => H.slots.some((c) => c != null);
  // いま番の人が操作できる状態か（正解・不正解の直後の間は止める）
  function turnOpen() { return H.mode === 'turn' && H.started && !H.over && !H.reveal && cardsLeft() && now() >= H.cooldownUntil; }

  // 次の人の番にする。抜けた人・反応がない人は飛ばす。what/prev は直前のできごと（参加者の画面に出す）
  function nextTurn(what, prev) {
    if (H.mode !== 'turn' || !H.bus) return;
    const act = new Set(activePlayers().map((p) => p.id));
    for (const id of act) if (!H.order.includes(id)) H.order.push(id);
    const len = H.order.length;
    let found = -1;
    for (let k = 1; k <= len; k++) {
      const idx = (H.ti + k + len) % len;
      if (act.has(H.order[idx])) { found = idx; break; }
    }
    if (found >= 0) H.ti = found;
    H.turn = found >= 0 ? H.order[found] : null;
    H.turnN += 1;
    H.sel = null;
    H.bus.send('h', { t: 'turn', deck: H.deck, n: H.turnN, id: H.turn, what, prev, rsv: H.reserve.length });
    sendScores();
    renderGame();
  }
  // 番の人がいないまま止まっていたら（全員抜けた後に誰か来たなど）、番を回す
  function checkTurn() {
    if (H.mode === 'turn' && H.turn == null && turnOpen() && activePlayers().length) nextTurn(null, null);
  }

  function pickCard(pos) {
    if (!Number.isInteger(pos) || pos < 0 || pos >= H.slots.length || H.slots[pos] == null) return;
    H.sel = pos;
    H.bus.send('h', { t: 'sel', deck: H.deck, n: H.turnN, pos });
    renderGame();
  }

  function judge(ok) {
    if (!turnOpen() || H.turn == null || H.sel == null) return;
    const p = H.players.get(H.turn);
    const pos = H.sel;
    const cid = H.slots[pos];
    if (!p || cid == null) return;
    const card = H.cards[cid];
    const deck = H.deck;
    H.sel = null;
    let cool;
    if (ok) {
      // 正解：札をいったん大きく見せる。画面のどこかをタップしたら、山へ飛ばして次の人の番へ
      p.score += 1;
      H.last = { kind: 'take', text: card.text, name: p.name, icon: p.icon };
      const next = refill(pos);
      H.bus.send('h', { t: 'taken', deck, r: H.round, pos, by: p.id, cid, next, text: card.text });
      H.flying[p.id] = (H.flying[p.id] || 0) + 1;
      H.reveal = { pid: p.id };
      openZoom({
        src: card.img, head: `⭕ ${p.icon}${p.name} 正解！`, ans: card.text,
        foot: cardsLeft() ? '画面のどこかをタップすると、次の人の番になります' : '画面のどこかをタップすると、結果発表',
        onClose: (from) => {
          if (H.deck !== deck) return;
          const target = $('scoreboard').querySelector(`.sc[data-id="${cssId(p.id)}"] .pile`);
          flyCard(from, target, card.img, () => {
            H.flying[p.id] = Math.max(0, (H.flying[p.id] || 1) - 1);
            renderScores($('scoreboard'), scoreList(), null, H.flying, p.id);
          });
          H.reveal = null;
          if (H.over) { renderGame(); return; }
          if (cardsLeft()) nextTurn('take', p.id);
          else { H.turn = null; checkEnd(900); renderGame(); }
        },
      });
      cool = 0;
    } else {
      H.last = { kind: 'miss', text: card.text, name: p.name, icon: p.icon };
      H.bus.send('h', { t: 'wrong', deck, n: H.turnN, pos, id: p.id });
      const d = $('hostBoard').children[pos];
      if (d) { d.classList.remove('miss'); void d.offsetWidth; d.classList.add('miss'); setTimeout(() => d.classList.remove('miss'), 450); }
      cool = 1000;
      setTimeout(() => { if (H.deck === deck && !H.over) nextTurn('miss', p.id); }, cool);
    }
    H.cooldownUntil = now() + cool;
    setTimeout(renderGame, cool + 30);
    sendScores();
    renderGame();
  }

  function skipTurn() {
    if (!turnOpen() || H.turn == null) return;
    const p = H.players.get(H.turn);
    H.last = { kind: 'skip', name: p ? p.name : '', icon: p ? p.icon : '' };
    nextTurn('skip', H.turn);
  }

  // 場の札と山札を全部混ぜて、配り直す（番の人はそのまま、選んでいた札は取り消し）
  // by: シャッフルした参加者（ホストが押したときは なし）
  function reshuffle(by) {
    if (!turnOpen()) return;
    const pool = shuffle([...H.slots.filter((c) => c != null), ...H.reserve]);
    const n = H.slots.length;
    H.slots = Array.from({ length: n }, (_, i) => (i < pool.length ? pool[i] : null));
    H.reserve = pool.slice(n);
    H.sel = null;
    H.last = by ? { kind: 'shuffle', name: by.name, icon: by.icon } : { kind: 'shuffle' };
    queueCards(H.slots.filter((c) => c != null && !H.sent.has(c)), true);
    preload();
    H.bus.send('h', Object.assign(deckMeta(), { note: 'shuffle', by: by ? by.id : null }));
    renderGame();
  }

  function finishGame() {
    if (H.mode !== 'turn' || !H.started || H.over || !cardsLeft()) return;
    if (!confirm('ゲームをここでおしまいにしますか？')) return;
    H.over = true;
    H.turn = null;
    H.sel = null;
    H.bus.send('h', { t: 'end', deck: H.deck, text: winnerText() });
    sendScores();
    renderGame();
  }
  $('reshuffle').addEventListener('click', () => {
    if (confirm('場の札と山札を全部混ぜて、並べ直しますか？')) reshuffle(null);
  });
  $('finishGame').addEventListener('click', finishGame);

  function turnBoxHTML() {
    const L = H.last;
    const lastLine = !L ? ''
      : L.kind === 'take' ? `⭕ ${esc(L.icon)}${esc(L.name)} が「${esc(L.text)}」を取りました`
        : L.kind === 'miss' ? `❌ ${esc(L.icon)}${esc(L.name)} は不正解（「${esc(L.text)}」は場に残ります）`
          : L.kind === 'skip' ? `⏭ ${esc(L.icon)}${esc(L.name)} の番を飛ばしました`
            : L.kind === 'shuffle' ? (L.name ? `🔀 ${esc(L.icon)}${esc(L.name)} がシャッフル` : '🔀 札を混ぜて並べ直しました') : '';
    const order = H.order.map((id) => H.players.get(id)).filter((p) => p && !p.gone)
      .map((p) => `<span class="${p.id === H.turn ? 'cur' : ''}">${esc(p.icon)}${esc(p.name)}<small>🔀あと${p.shuffles}</small></span>`)
      .join('<i>→</i>');
    let s = lastLine ? `<div class="sub last">${lastLine}</div>` : '';
    if (H.turn == null) {
      s += '<div class="now">参加者を待っています</div>';
    } else {
      const p = H.players.get(H.turn);
      const cooling = now() < H.cooldownUntil;
      s += `<div class="now">🎯 ${esc(p.icon)}${esc(p.name)} の番</div>`;
      if (H.sel != null) {
        const card = H.cards[H.slots[H.sel]];
        s += `<div class="pick"><img alt="" id="pickImg" title="大きく見る" src="${card.img}"><div><div class="small">選んだ札の答え</div><div class="ans">${esc(card.text)}</div>`
          + '<button class="mini" id="pickZoom">🔍 大きく見る</button></div></div>';
      } else {
        s += `<div class="sub">${cooling ? '次の人に回しています…' : '札を選ぶのを待っています…（下の場をタップして代わりに選ぶこともできます）'}</div>`;
      }
      const dis = H.sel == null || cooling ? ' disabled' : '';
      s += `<div class="row judge"><button class="ok" id="judgeOk"${dis}>⭕ 正解</button><button class="ng" id="judgeNg"${dis}>❌ 不正解</button></div>`
        + `<div class="row"><button class="mini" id="skipTurn"${cooling ? ' disabled' : ''}>⏭ この人を飛ばす</button></div>`;
    }
    if (order) s += `<div class="order">順番：${order}</div>`;
    return s;
  }

  function readCard(pos) {
    if (H.reading != null || H.slots[pos] == null || now() < H.cooldownUntil) return;
    H.round += 1;
    H.reading = pos;
    H.startAt = now();
    H.locked = null;
    H.passed = new Set();
    H.cands = [];
    H.bus.send('h', { t: 'read', deck: H.deck, r: H.round });
    sendScores();
    renderGame();
  }
  $('randomRead').addEventListener('click', () => {
    const left = H.slots.map((c, i) => (c == null ? -1 : i)).filter((i) => i >= 0);
    if (left.length && H.reading == null) readCard(left[Math.floor(Math.random() * left.length)]);
  });
  function cancelRead() {
    if (H.reading == null) return;
    clearTimeout(H.judgeTimer); H.judgeTimer = null;
    H.bus.send('h', { t: 'cancel', r: H.round });
    H.reading = null; H.cands = []; H.locked = null; H.passed = new Set();
    sendScores();
    renderGame();
  }

  function renderGame() {
    if (!H.started) return;
    renderScores($('scoreboard'), scoreList(), null, H.flying);
    const onBoard = H.slots.filter((c) => c != null).length;
    const reserve = H.reserve.length;
    const turnMode = H.mode === 'turn';
    $('leftCount').textContent = `場に${onBoard}枚・山札${reserve}枚`;
    const cooling = now() < H.cooldownUntil;
    $('karutaTools').hidden = turnMode;
    $('turnTools').hidden = !turnMode;
    const box = $('readBox');
    if (turnMode && onBoard && !H.over) {
      box.className = 'readbox turnbox' + (H.sel != null ? ' active' : '');
      box.innerHTML = turnBoxHTML();
      if ($('judgeOk')) {
        $('judgeOk').addEventListener('click', () => judge(true));
        $('judgeNg').addEventListener('click', () => judge(false));
        $('skipTurn').addEventListener('click', skipTurn);
      }
      if ($('pickZoom')) {
        const z = () => { const c = H.cards[H.slots[H.sel]]; if (c) openZoom({ src: c.img, ans: c.text, foot: 'タップで閉じる' }); };
        $('pickZoom').addEventListener('click', z);
        $('pickImg').addEventListener('click', z);
      }
      $('reshuffle').disabled = cooling || !!H.reveal;
      $('finishGame').disabled = false;
    } else if (turnMode) {
      box.className = 'readbox';
      box.innerHTML = `<div class="now">🎉 おしまい！ ${esc(winnerText())}</div>`
        + (onBoard ? `<div class="sub">場に${onBoard}枚・山札${reserve}枚が残りました</div>` : '')
        + '<button class="mini" id="again">同じ札でもう一回</button>';
      $('again').addEventListener('click', startGame);
      $('reshuffle').disabled = true;
      $('finishGame').disabled = true;
    } else if (H.reading != null) {
      const card = H.cards[H.slots[H.reading]];
      const names = (ids) => ids.map((id) => H.players.get(id)).filter(Boolean).map((x) => `${esc(x.icon)}${esc(x.name)}`).join('、');
      const passed = names([...H.passed]);
      const locked = H.locked ? names([H.locked]) : '';
      box.className = 'readbox active';
      box.innerHTML = `<div class="now">📢「${esc(card.text)}」</div>`
        + '<div class="sub">読み中… 参加者が取るのを待っています</div>'
        + (locked ? `<div class="sub">❌ お手つき中：${locked}</div>` : '')
        + (passed ? `<div class="sub">🙅 パス：${passed}</div>` : '')
        + '<div class="row"><button class="mini" id="flowRead">⏭ 流す（答えを見せる）</button>'
        + '<button class="mini" id="cancelRead">↩ 取り消す（一覧に戻す）</button></div>';
      $('flowRead').addEventListener('click', () => flow('host'));
      $('cancelRead').addEventListener('click', cancelRead);
    } else if (!onBoard) {
      box.className = 'readbox';
      box.innerHTML = `<div class="now">🎉 おしまい！ ${esc(winnerText())}</div>`
        + (H.flowed ? `<div class="sub">流れた札：${H.flowed}枚</div>` : '')
        + '<button class="mini" id="again">同じ札でもう一回</button>';
      $('again').addEventListener('click', startGame);
    } else {
      const L = H.last;
      box.className = 'readbox';
      const head = !L ? '<div class="now">読む札を選んでね</div>'
        : L.kind === 'take' ? `<div class="now">${esc(L.icon)}${esc(L.name)} が「${esc(L.text)}」を取りました</div>`
          : `<div class="now">「${esc(L.text)}」は流れました（${esc(FLOW_WHY[L.why] || '')}）</div>`;
      const sub = !L ? '選んでから声に出して読む → 参加者が取ります' : cooling ? '場を整えています…' : '次に読む札を選んでね';
      box.innerHTML = `${head}<div class="sub">${sub}</div>`;
    }

    const ul = $('readList');
    ul.innerHTML = '';
    H.slots.forEach((cid, i) => {
      if (cid == null) return;
      const c = H.cards[cid];
      const li = document.createElement('li');
      li.innerHTML = '<button><img alt=""><span></span></button>';
      li.querySelector('img').src = c.img;
      li.querySelector('span').textContent = c.text;
      const b = li.querySelector('button');
      b.disabled = H.reading != null || cooling;
      b.addEventListener('click', () => readCard(i));
      ul.appendChild(li);
    });
    $('randomRead').disabled = H.reading != null || cooling || !onBoard;

    // 場（「順番に答える」では参加者と同じ並びで、答えも出す）
    const hb = $('hostBoard');
    hb.classList.toggle('small-board', !turnMode);
    hb.classList.toggle('turn-board', turnMode);
    hb.style.setProperty('--cols', turnMode ? H.cols : Math.max(H.cols, 6));
    let fresh = false;
    if (hb.children.length !== H.slots.length) {
      hb.innerHTML = '';
      fresh = true;
      for (let i = 0; i < H.slots.length; i++) {
        const d = document.createElement('div');
        d.className = 'k';
        d.addEventListener('click', () => { if (H.mode === 'turn' && H.turn != null && turnOpen()) pickCard(i); });
        hb.appendChild(d);
      }
    }
    [...hb.children].forEach((d, i) => {
      const cid = H.slots[i];
      paintSlot(d, cid, cid == null ? null : H.cards[cid].img, fresh);
      d.classList.toggle('answer', H.reading === i);
      d.classList.toggle('sel', turnMode && H.sel === i && cid != null);
      let cap = d.querySelector('.cap');
      if (turnMode && cid != null) {
        if (!cap) { cap = document.createElement('span'); cap.className = 'cap'; d.appendChild(cap); }
        cap.textContent = H.cards[cid].text;
      } else if (cap) cap.remove();
    });
  }

  function renderRoster() {
    if ($('host').hidden) return;
    const ps = activePlayers();
    $('pCount').textContent = `${ps.length}人`;
    const ul = $('roster');
    ul.innerHTML = ps.length ? '' : '<li class="muted">まだ誰もいません。部屋番号を参加者に伝えてね。</li>';
    for (const p of ps) {
      const li = document.createElement('li');
      li.innerHTML = `${av(p.icon)}<span></span>`;
      li.querySelector('span').textContent = p.name;
      ul.appendChild(li);
    }
  }

  $('closeRoom').addEventListener('click', () => {
    if (!confirm('部屋を閉じますか？参加者はつながらなくなります。')) return;
    const b = H.bus;
    H.bus = null;
    if (b) { b.send('h', { t: 'closed' }); setTimeout(() => b.stop(), 400); }
    clearInterval(H.pingTimer);
    clearInterval(H.rosterTimer);
    closeZoom(true);
    H.started = false;
    show('home');
  });

  // ================================================================== ひとりで挑戦（通信なし・この端末だけ）
  const S = {
    cards: [], slots: [], reserve: [], cols: 4, sel: null, score: 0, miss: 0, shuffles: SHUF_MAX,
    t0: 0, tEnd: 0, done: false, timer: null, flying: 0, best: null, key: '', gen: 0, verdict: null,
  };
  const fmtTime = (ms) => { const t = Math.max(0, Math.floor(ms / 1000)); return `${Math.floor(t / 60)}:${String(t % 60).padStart(2, '0')}`; };
  // 自己ベストは「同じ札の組み合わせ」ごとに、この端末に保存する
  function deckKey(texts) {
    let h = 0;
    for (const ch of [...texts].sort().join('\n')) h = (h * 31 + ch.codePointAt(0)) >>> 0;
    return `dk.best.${texts.length}.${h.toString(36)}`;
  }

  function startSolo() {
    const size = Number($('boardSize').value);
    S.cards = shuffle([...DECK]).map((c, cid) => ({ cid, text: c.text.trim(), img: c.img }));
    const n = Math.min(size, S.cards.length);
    S.slots = S.cards.slice(0, n).map((c) => c.cid);
    S.reserve = S.cards.slice(n).map((c) => c.cid);
    S.cols = n <= 12 ? 4 : n <= 20 ? 5 : 6;
    Object.assign(S, {
      sel: null, score: 0, miss: 0, shuffles: SHUF_MAX, t0: now(), tEnd: 0, done: false, flying: 0,
      key: deckKey(S.cards.map((c) => c.text)), gen: S.gen + 1, verdict: null,
    });
    S.best = ls.get(S.key, null);
    closeZoom(true);
    $('soloBoard').innerHTML = '';
    $('sResult').hidden = true;
    clearInterval(S.timer);
    S.timer = setInterval(soloTick, 500);
    soloTick();
    show('solo');
    soloStatus('札を選んでね');
    renderSolo();
  }
  function soloTick() { $('sTime').textContent = fmtTime((S.done ? S.tEnd : now()) - S.t0); }
  function soloStatus(text, cls) { $('sStatus').textContent = text; $('sStatus').className = 'status' + (cls ? ' ' + cls : ''); }

  function renderSolo(bump) {
    const b = $('soloBoard');
    b.style.setProperty('--cols', S.cols);
    let fresh = false;
    if (b.children.length !== S.slots.length) {
      b.innerHTML = '';
      fresh = true;
      for (let i = 0; i < S.slots.length; i++) {
        const d = document.createElement('div');
        d.className = 'k';
        d.addEventListener('pointerdown', (e) => { e.preventDefault(); soloTap(i); });
        b.appendChild(d);
      }
    }
    [...b.children].forEach((d, i) => {
      const cid = S.slots[i];
      paintSlot(d, cid, cid == null ? null : S.cards[cid].img, fresh);
      d.classList.toggle('sel', S.sel === i && cid != null);
    });
    b.classList.toggle('myturn', !S.done);
    const shown = Math.max(0, S.score - S.flying);
    $('sPile').innerHTML = pileHTML(shown, true, bump);
    $('sCount').textContent = shown;
    $('sLife').textContent = '❤️'.repeat(Math.max(0, MISS_MAX - S.miss)) + '🖤'.repeat(Math.min(MISS_MAX, S.miss));
    $('sLeft').textContent = `場に${S.slots.filter((c) => c != null).length}枚・山札${S.reserve.length}枚`;
    const btn = $('sShuffle');
    btn.disabled = S.done || S.shuffles <= 0 || !S.reserve.length;
    btn.innerHTML = `🔀<br>シャッフル<small>${S.shuffles > 0 ? `あと${S.shuffles}回` : '使い切り'}</small>`;
    const picked = S.sel != null && !S.done;
    $('sActs').hidden = !picked;
    $('sHint').hidden = picked;
    $('sHint').textContent = S.done ? 'おしまい！' : '札を選んでね';
  }

  function soloTap(i) {
    if (S.done || zoomState || S.slots[i] == null) return;
    S.sel = i;
    if (navigator.vibrate) navigator.vibrate(15);
    soloStatus('答えを思い浮かべたら「答えを見る」');
    renderSolo();
  }
  $('sZoom').addEventListener('click', () => {
    const cid = S.sel == null ? null : S.slots[S.sel];
    if (cid != null) openZoom({ src: S.cards[cid].img, foot: 'タップで閉じる' });
  });
  $('sReveal').addEventListener('click', () => {
    if (S.sel == null || S.done) return;
    const pos = S.sel;
    const cid = S.slots[pos];
    if (cid == null) return;
    const card = S.cards[cid];
    S.verdict = null;
    const pick = (ok) => { S.verdict = ok; closeZoom(); };
    openZoom({
      src: card.img, head: '答えは…', ans: card.text, tap: false,
      actions: [{ label: '⭕ 合ってた', cls: 'ok', fn: () => pick(true) }, { label: '❌ ちがった', cls: 'ng', fn: () => pick(false) }],
      onClose: (from) => { if (S.verdict != null) soloAfter(pos, cid, S.verdict, from); },
    });
  });

  // 自己判定のあと：正解なら山へ、まちがいならライフが減る。どちらも札は場から外れて補充
  function soloAfter(pos, cid, ok, from) {
    const card = S.cards[cid];
    const gen = S.gen;
    S.sel = null;
    S.slots[pos] = null;
    if (ok) {
      S.score += 1;
      S.flying += 1;
      soloStatus(`⭕ 正解！「${card.text}」`, 'go');
      flyCard(from, $('sPile').querySelector('.pile'), card.img, () => {
        if (S.gen !== gen) return;
        S.flying = Math.max(0, S.flying - 1);
        renderSolo(true);
      });
    } else {
      S.miss += 1;
      if (navigator.vibrate) navigator.vibrate([40, 40, 40]);
      soloStatus(S.miss >= MISS_MAX ? `❌ 「${card.text}」でした…` : `❌ 「${card.text}」でした（あと${MISS_MAX - S.miss}回ミスでおしまい）`, 'miss');
    }
    renderSolo();
    setTimeout(() => {
      if (S.gen !== gen) return;
      if (S.reserve.length) S.slots[pos] = S.reserve.shift();
      renderSolo();
      if (S.miss >= MISS_MAX) soloEnd('miss');
      else if (!S.slots.some((c) => c != null)) soloEnd('clear');
    }, 500);
  }

  function soloEnd(why) {
    S.done = true;
    S.tEnd = now();
    clearInterval(S.timer);
    soloTick();
    const time = S.tEnd - S.t0;
    const best = S.best;
    const isBest = S.score > 0 && (!best || S.score > best.score || (S.score === best.score && time < best.time));
    if (isBest) ls.set(S.key, { score: S.score, time });
    const box = $('sResult');
    box.innerHTML = `<div class="rh">${why === 'clear' ? '🎉 全部答えた！クリア！' : `💥 ミス${MISS_MAX}回でおしまい！`}</div>`
      + `<div class="rs"><b>${S.score}</b>枚 正解</div>`
      + `<div class="rt">答えた札 ${S.score + S.miss}枚・タイム ${fmtTime(time)}</div>`
      + (isBest ? '<div class="rb">🏆 自己ベスト更新！</div>'
        : best ? `<div class="rt">自己ベスト：${best.score}枚（${fmtTime(best.time)}）</div>` : '')
      + '<div class="row"><button class="primary" id="soloAgain">もう一回</button><button class="mini" id="soloBack">札を選び直す</button></div>';
    box.hidden = false;
    $('soloAgain').addEventListener('click', startSolo);
    $('soloBack').addEventListener('click', () => show('setup'));
    soloStatus('おしまい！', 'go');
    renderSolo();
    box.scrollIntoView({ behavior: reduceMotion ? 'auto' : 'smooth', block: 'center' });
  }

  $('sShuffle').addEventListener('click', () => {
    if (S.done || S.shuffles <= 0 || !S.reserve.length || zoomState) return;
    if (!confirm(`場の札と山札を混ぜて、並べ直しますか？（シャッフルはあと${S.shuffles}回）`)) return;
    S.shuffles -= 1;
    const pool = shuffle([...S.slots.filter((c) => c != null), ...S.reserve]);
    const n = S.slots.length;
    S.slots = Array.from({ length: n }, (_, i) => (i < pool.length ? pool[i] : null));
    S.reserve = pool.slice(n);
    S.sel = null;
    soloStatus('🔀 シャッフルしました。札を選んでね');
    renderSolo();
  });
  $('soloQuit').addEventListener('click', () => {
    if (!S.done && !confirm('ここでやめますか？（記録は残りません）')) return;
    S.done = true;
    S.gen += 1;
    clearInterval(S.timer);
    closeZoom(true);
    show('setup');
  });
})();
