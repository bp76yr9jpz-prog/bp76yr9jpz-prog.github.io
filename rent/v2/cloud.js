/* 租号计时 · 云同步增强模块（GitHub 私有库 + 端侧 AES-GCM 加密）
 * 仅卖家后台运行；买家只读链接页(?p=)不加载同步。
 * 钥匙(PAT)与同步密码只保存在当前浏览器 localStorage，不写入页面源码/仓库。
 */
(function () {
  'use strict';

  function factory() {
    var CFG_KEY = 'rent_cloud_cfg_v1';
    var TOMB_KEY = 'rent_cloud_tomb_v1';
    var SNAP_KEY = 'rent_cloud_snap_v1';
    var LEDGER_KEY = 'rent_simple_v1';
    var DEFAULT_OWNER = 'bp76yr9jpz-prog';
    var DEFAULT_REPO = 'rent-data';
    var DEFAULT_PATH = 'ledger.enc.json';
    var DEVICE = 'd' + Math.random().toString(36).slice(2, 8);
    var PULL_MS = 30000, PUSH_DELAY = 2200;

    var applyingRemote = false;
    var pushTimer = null, inflight = null, dirty = false;
    var lastSha = null, lastOkAt = 0, lastErr = '';
    var keyCache = { pass: null, salt: null, key: null };

    function b64FromBytes(buf) {
      var u = new Uint8Array(buf), s = '';
      for (var i = 0; i < u.length; i++) s += String.fromCharCode(u[i]);
      return btoa(s);
    }
    function bytesFromB64(b64) {
      var clean = String(b64).replace(/[^A-Za-z0-9+/=]/g, '');
      var bin = atob(clean), u = new Uint8Array(bin.length);
      for (var i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i);
      return u;
    }
    function utf8ToB64(str) { return b64FromBytes(new TextEncoder().encode(str)); }
    function b64ToUtf8(b64) { return new TextDecoder().decode(bytesFromB64(b64)); }
    function randBytes(n) { var u = new Uint8Array(n); crypto.getRandomValues(u); return u; }
    function now() { return Date.now(); }
    function wait(ms) { return new Promise(function (r) { setTimeout(r, ms); }); }

    function orderTime(o) {
      return Number(o && (o.updatedAt || o.endAt || o.createdAt || o.startAt)) || 0;
    }
    function stableSig(o) {
      var c = {};
      Object.keys(o || {}).forEach(function (k) { if (k !== 'updatedAt') c[k] = o[k]; });
      return JSON.stringify(c);
    }

    function deriveKey(pass, saltBytes) {
      return crypto.subtle.importKey('raw', new TextEncoder().encode(pass), 'PBKDF2', false, ['deriveKey'])
        .then(function (base) {
          return crypto.subtle.deriveKey(
            { name: 'PBKDF2', salt: saltBytes, iterations: 150000, hash: 'SHA-256' },
            base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
        });
    }
    function getKey(pass, saltB64) {
      if (keyCache.pass === pass && keyCache.salt === saltB64 && keyCache.key)
        return Promise.resolve(keyCache.key);
      return deriveKey(pass, bytesFromB64(saltB64)).then(function (k) {
        keyCache = { pass: pass, salt: saltB64, key: k };
        return k;
      });
    }
    function encryptJson(pass, obj, saltBytes) {
      saltBytes = saltBytes || randBytes(16);
      var iv = randBytes(12);
      var saltB64 = b64FromBytes(saltBytes);
      return getKey(pass, saltB64).then(function (key) {
        return crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv }, key,
          new TextEncoder().encode(JSON.stringify(obj)));
      }).then(function (ct) {
        return {
          alg: 'PBKDF2-SHA256/AES-GCM', it: 150000,
          salt: saltB64, iv: b64FromBytes(iv), ct: b64FromBytes(ct)
        };
      });
    }
    function decryptJson(pass, env) {
      return getKey(pass, env.salt).then(function (key) {
        return crypto.subtle.decrypt(
          { name: 'AES-GCM', iv: bytesFromB64(env.iv) },
          key, bytesFromB64(env.ct));
      }).then(function (buf) { return JSON.parse(new TextDecoder().decode(buf)); });
    }

    function readJSON(key, fallback) {
      try { var v = JSON.parse(localStorage.getItem(key)); return v == null ? fallback : v; }
      catch (e) { return fallback; }
    }
    function getTombs() { var t = readJSON(TOMB_KEY, []); return Array.isArray(t) ? t : []; }
    function setTombs(t) { localStorage.setItem(TOMB_KEY, JSON.stringify(t || [])); }
    function getSnap() { var s = readJSON(SNAP_KEY, {}); return (s && typeof s === 'object') ? s : {}; }
    function setSnap(s) { localStorage.setItem(SNAP_KEY, JSON.stringify(s || {})); }
    function buildSnap(orders) {
      var s = {};
      (orders || []).forEach(function (o) { if (o && o.id) s[o.id] = stableSig(o); });
      return s;
    }

    function baselineIfFirst() {
      if (localStorage.getItem(SNAP_KEY)) return;
      var orders = window.orders || [];
      orders.forEach(function (o) {
        if (!o.updatedAt) o.updatedAt = o.createdAt || o.startAt || now();
      });
      setSnap(buildSnap(orders));
      try { localStorage.setItem(LEDGER_KEY, JSON.stringify(orders)); } catch (e) {}
    }

    function markLocalChanges() {
      if (applyingRemote) return;
      var snap = getSnap();
      var tmap = {};
      getTombs().forEach(function (t) { if (t && t.id) tmap[t.id] = Number(t.at) || 0; });
      var seen = {};
      (window.orders || []).forEach(function (o) {
        if (!o || !o.id) return;
        seen[o.id] = 1;
        var sig = stableSig(o);
        if (snap[o.id] !== sig) {
          o.updatedAt = now();
          snap[o.id] = stableSig(o);
        }
      });
      Object.keys(snap).forEach(function (id) {
        if (!seen[id]) {
          tmap[id] = Math.max(tmap[id] || 0, now());
          delete snap[id];
        }
      });
      setSnap(snap);
      setTombs(Object.keys(tmap).map(function (id) { return { id: id, at: tmap[id] }; }));
      dirty = true;
    }

    function mergeState(localOrders, localTombs, remote) {
      remote = remote || {};
      var rOrders = Array.isArray(remote.orders) ? remote.orders : [];
      var rTombs = Array.isArray(remote.tombstones) ? remote.tombstones : [];

      var tombs = {};
      (localTombs || []).concat(rTombs).forEach(function (t) {
        if (t && t.id) tombs[t.id] = Math.max(tombs[t.id] || 0, Number(t.at) || 0);
      });

      var map = {};
      (localOrders || []).concat(rOrders).forEach(function (o) {
        if (!o || !o.id) return;
        var cur = map[o.id];
        if (!cur || orderTime(o) >= orderTime(cur)) map[o.id] = o;
      });

      var kept = [];
      Object.keys(map).forEach(function (id) {
        var o = map[id], ot = orderTime(o), td = tombs[id] || 0;
        if (td && td >= ot) return;
        if (td && ot > td) delete tombs[id];
        if (!o.updatedAt) o.updatedAt = ot || now();
        kept.push(o);
      });

      var tombArr = Object.keys(tombs).map(function (id) { return { id: id, at: tombs[id] }; });
      return { orders: kept, tombstones: tombArr };
    }

    function sameState(aOrders, b) {
      if (!b) return false;
      if ((aOrders || []).length !== (b.orders || []).length) return false;
      return JSON.stringify(buildSnap(aOrders)) === JSON.stringify(buildSnap(b.orders));
    }

    function applyRemote(merged) {
      applyingRemote = true;
      try {
        window.orders = merged.orders;
        localStorage.setItem(LEDGER_KEY, JSON.stringify(merged.orders));
        setTombs(merged.tombstones);
        setSnap(buildSnap(merged.orders));
      } catch (e) {}
      applyingRemote = false;
      if (window.mode === 'admin' && typeof window.renderAll === 'function') {
        try { window.renderAll(); } catch (e) {}
      }
    }

    function getCfg() {
      var c = readJSON(CFG_KEY, null);
      if (!c) return null;
      c.owner = c.owner || DEFAULT_OWNER;
      c.repo = c.repo || DEFAULT_REPO;
      c.path = c.path || DEFAULT_PATH;
      return (c.token && c.pass) ? c : null;
    }
    function saveCfg(c) { localStorage.setItem(CFG_KEY, JSON.stringify(c)); }

    function gh(c, method, urlPath, body) {
      var url = 'https://api.github.com/repos/' + c.owner + '/' + c.repo +
        '/contents/' + urlPath.split('/').map(encodeURIComponent).join('/');
      return fetch(url, {
        method: method,
        headers: {
          Authorization: 'Bearer ' + c.token,
          Accept: 'application/vnd.github+json',
          'X-GitHub-Api-Version': '2022-11-28',
          'Content-Type': 'application/json'
        },
        body: body ? JSON.stringify(body) : undefined
      }).then(function (resp) {
        if (resp.status === 404 && method === 'GET') return null;
        if (resp.status === 204) return {};
        return resp.json().catch(function () { return {}; }).then(function (j) {
          if (!resp.ok) {
            var e = new Error((j && j.message) || ('HTTP ' + resp.status));
            e.status = resp.status;
            e.ghMessage = j && j.message;
            throw e;
          }
          return j;
        });
      });
    }

    function pullCloud(c) {
      return gh(c, 'GET', c.path).then(function (file) {
        if (!file || !file.content) return { sha: null, env: null, data: null };
        var env;
        try { env = JSON.parse(b64ToUtf8(file.content)); }
        catch (e) { throw new Error('云端文件不是有效的加密台账'); }
        return decryptJson(c.pass, env).then(function (data) {
          return { sha: file.sha, env: env, data: data };
        });
      });
    }

    function friendlyError(e) {
      if (!e) return '同步失败';
      if (e.status === 401 || e.status === 403)
        return '钥匙无效、过期，或没给 rent-data 仓库 Contents 读写权限';
      if (e.status === 404)
        return '找不到 rent-data 私有库，或这把钥匙没授权该仓库';
      if (e.status === 409) return '云端有更新，正在重试合并';
      if (/解密|decrypt|OperationError/i.test(e.message || ''))
        return '同步密码不对（或云端数据损坏）';
      if (/Failed to fetch|NetworkError|load failed/i.test(e.message || ''))
        return '网络连不上 GitHub，记录已存本机，会自动重试';
      return e.message || '同步失败';
    }

    function setStatus(kind, text) {
      lastErr = kind === 'err' ? text : '';
      var pill = document.getElementById('csPill');
      var st = document.getElementById('csStatus');
      if (pill) {
        pill.className = 'cs-pill ' + kind;
        if (kind === 'syncing') pill.textContent = '☁ 同步中…';
        else if (kind === 'ok') pill.textContent = '☁ 已同步 ' + fmtTime(lastOkAt);
        else if (kind === 'err') pill.textContent = '☁ 同步异常';
        else pill.textContent = '☁ 开启云同步';
      }
      if (st) {
        st.className = 'cs-status ' + kind;
        st.textContent = text || (kind === 'ok'
          ? '多设备自动同步已开启，上次成功 ' + fmtTime(lastOkAt)
          : kind === 'err' ? text : '尚未配置');
      }
    }
    function fmtTime(ts) {
      if (!ts) return '--:--';
      var d = new Date(ts), p = function (n) { return n < 10 ? '0' + n : '' + n; };
      return p(d.getHours()) + ':' + p(d.getMinutes());
    }

    function push(c, round) {
      round = round || 0;
      setStatus('syncing');
      return pullCloud(c).then(function (r) {
        var merged = mergeState(window.orders || [], getTombs(), r.data);
        applyRemote(merged);
        var payload = {
          v: 1, orders: merged.orders, tombstones: merged.tombstones,
          updatedAt: now(), device: DEVICE
        };
        var saltBytes = r.env ? bytesFromB64(r.env.salt) : null;
        return encryptJson(c.pass, payload, saltBytes).then(function (env) {
          var body = {
            message: 'sync ledger ' + new Date().toISOString(),
            content: utf8ToB64(JSON.stringify(env))
          };
          if (r.sha) body.sha = r.sha;
          return gh(c, 'PUT', c.path, body).then(function (put) {
            lastSha = (put && put.content && put.content.sha) || r.sha;
            lastOkAt = now(); dirty = false;
            setStatus('ok');
            return put;
          });
        });
      }).catch(function (e) {
        if (e && e.status === 409 && round < 3) {
          return wait(900).then(function () { return push(c, round + 1); });
        }
        setStatus('err', friendlyError(e));
        throw e;
      });
    }

    function pullOnly(c) {
      if (inflight) return inflight;
      inflight = gh(c, 'GET', c.path).then(function (file) {
        if (!file) { lastSha = null; return; }
        if (file.sha === lastSha) return;
        return pullCloud(c).then(function (r) {
          lastSha = r.sha;
          var merged = mergeState(window.orders || [], getTombs(), r.data);
          if (!sameState(window.orders, merged)) applyRemote(merged);
          lastOkAt = now();
          if (!dirty) setStatus('ok');
        });
      }).catch(function (e) {
        if (!dirty) setStatus('err', friendlyError(e));
      }).then(function () { inflight = null; });
      return inflight;
    }

    function schedulePush(delay) {
      var c = getCfg();
      if (!c) return;
      dirty = true;
      clearTimeout(pushTimer);
      var waitMs = delay == null ? PUSH_DELAY : delay;
      (function tick() {
        pushTimer = setTimeout(function () {
          if (inflight) { waitMs = 800; tick(); return; }
          inflight = push(c).catch(function () {}).then(function () { inflight = null; });
        }, waitMs);
      })();
    }

    function manualSync() {
      var c = readJSON(CFG_KEY, null);
      var tokenEl = document.getElementById('csToken');
      var passEl = document.getElementById('csPass');
      if (tokenEl && tokenEl.value.trim()) c = Object.assign(c || {}, { token: tokenEl.value.trim() });
      if (passEl && passEl.value) c = Object.assign(c || {}, { pass: passEl.value });
      if (!c || !c.token || !c.pass) { setStatus('err', '请先粘贴 GitHub 钥匙并设置同步密码'); return; }
      if (c.pass.length < 6) { setStatus('err', '同步密码至少 6 位，并在所有设备上使用同一个'); return; }
      c.owner = DEFAULT_OWNER; c.repo = DEFAULT_REPO; c.path = DEFAULT_PATH;
      saveCfg(c);
      keyCache = { pass: null, salt: null, key: null };
      dirty = true;
      inflight = push(c).then(function () {
        closeModal();
        if (window.toast) window.toast('云同步已开启');
        startTimers();
      }).catch(function () {}).then(function () { inflight = null; });
    }

    function restoreFromCloud() {
      var c = getCfg();
      if (!c) { openModal(); return; }
      if (!confirm('用云端台账覆盖本机当前数据？建议先「导出备份」。')) return;
      setStatus('syncing', '正在从云端取回…');
      pullCloud(c).then(function (r) {
        if (!r.data) { setStatus('err', '云端还没有台账'); return; }
        var orders = Array.isArray(r.data.orders) ? r.data.orders : [];
        applyingRemote = true;
        window.orders = orders;
        localStorage.setItem(LEDGER_KEY, JSON.stringify(orders));
        setTombs(r.data.tombstones || []);
        setSnap(buildSnap(orders));
        applyingRemote = false;
        lastSha = r.sha; lastOkAt = now(); dirty = false;
        if (window.renderAll) window.renderAll();
        setStatus('ok', '已用云端数据覆盖本机');
        if (window.toast) window.toast('已从云端恢复 ' + orders.length + ' 条');
      }).catch(function (e) { setStatus('err', friendlyError(e)); });
    }

    function installHook() {
      if (window.__csHooked || typeof window.save !== 'function') return;
      window.__csHooked = true;
      var origSave = window.save;
      window.save = function () {
        if (!applyingRemote) { try { markLocalChanges(); } catch (e) {} }
        var ret = origSave.apply(this, arguments);
        if (getCfg()) schedulePush();
        return ret;
      };
    }

    var timersStarted = false;
    function startTimers() {
      if (timersStarted) return;
      timersStarted = true;
      var c = getCfg();
      if (!c) return;
      baselineIfFirst();
      pullOnly(c);
      setInterval(function () {
        var cc = getCfg();
        if (!cc) return;
        if (dirty && !inflight) {
          inflight = push(cc).catch(function () {}).then(function () { inflight = null; });
        } else if (!inflight) {
          pullOnly(cc);
        }
      }, PULL_MS);
      document.addEventListener('visibilitychange', function () {
        if (!document.hidden && getCfg() && !inflight) pullOnly(getCfg());
      });
      window.addEventListener('online', function () {
        var cc = getCfg();
        if (cc && dirty && !inflight) {
          inflight = push(cc).catch(function () {}).then(function () { inflight = null; });
        }
      });
    }

    var CSS =
      '.cs-bar{display:flex;justify-content:flex-end;margin:-4px 2px 12px}' +
      '.cs-pill{border:1px solid var(--line,#F0E7D8);background:var(--card,#fff);color:var(--muted,#8A8175);' +
      'border-radius:999px;padding:6px 13px;font-size:12px;font-family:inherit;cursor:pointer}' +
      '.cs-pill.ok{background:#EDF3E7;color:var(--olive,#3F5E34);border-color:transparent;font-weight:700}' +
      '.cs-pill.err{background:#F9E7E1;color:var(--soft-red,#B9503A);border-color:transparent;font-weight:700}' +
      '.cs-pill.syncing{background:#F4ECDD;color:var(--amber,#D98A1F);border-color:transparent}' +
      '.cs-mask{position:fixed;inset:0;background:rgba(46,42,36,.42);display:none;align-items:flex-end;' +
      'justify-content:center;z-index:50;padding:18px 12px 26px}' +
      '.cs-mask.show{display:flex}' +
      '.cs-modal{background:var(--card,#fff);border-radius:24px;max-width:520px;width:100%;padding:20px 18px 18px;' +
      'max-height:88vh;overflow:auto;box-shadow:0 30px 70px -30px rgba(60,40,20,.6)}' +
      '.cs-mh{display:flex;align-items:center;justify-content:space-between;margin-bottom:6px}' +
      '.cs-mh b{font-size:16px}' +
      '.cs-x{border:0;background:none;font-size:24px;line-height:1;color:var(--muted);cursor:pointer;font-family:inherit}' +
      '.cs-status{font-size:12.5px;border-radius:13px;padding:9px 12px;margin:8px 0 4px;background:var(--cream,#FBF7EF);color:var(--muted)}' +
      '.cs-status.ok{background:#EDF3E7;color:var(--olive,#3F5E34)}' +
      '.cs-status.err{background:#F9E7E1;color:var(--soft-red,#B9503A)}' +
      '.cs-modal label{display:block;font-size:12.5px;color:var(--muted);margin:13px 0 6px}' +
      '.cs-modal input{width:100%;padding:12px 14px;border-radius:14px;border:1px solid var(--line,#F0E7D8);' +
      'background:var(--field,#FDFBF6);font-size:14px;outline:none;font-family:inherit}' +
      '.cs-modal input:focus{border-color:var(--clay,#E45A32);background:#fff}' +
      '.cs-repo{font-size:11.5px;color:var(--muted);margin:10px 2px 2px;word-break:break-all}' +
      '.cs-repo b{color:var(--olive,#3F5E34)}' +
      '.cs-btn{width:100%;border:0;border-radius:999px;padding:13px;font-size:15px;font-weight:700;' +
      'font-family:inherit;cursor:pointer;margin-top:14px}' +
      '.cs-btn.primary{background:var(--clay,#E45A32);color:#fff;box-shadow:0 16px 30px -16px rgba(228,90,50,.9)}' +
      '.cs-row{display:flex;gap:9px;margin-top:9px}' +
      '.cs-row button{flex:1;border:1px solid var(--line,#F0E7D8);background:var(--field,#FDFBF6);' +
      'border-radius:999px;padding:10px;font-size:12.5px;font-family:inherit;cursor:pointer;color:var(--ink)}' +
      '.cs-help{margin-top:15px;font-size:12.5px;color:#6E6557}' +
      '.cs-help summary{cursor:pointer;font-weight:700;color:var(--ink)}' +
      '.cs-help ol{margin:9px 0 0;padding-left:20px;line-height:1.85}' +
      '.cs-note{font-size:11.5px;color:var(--muted);line-height:1.7;margin-top:13px;' +
      'border-top:1px dashed var(--line,#F0E7D8);padding-top:11px}';

    function openModal() {
      var mask = document.getElementById('csMask');
      if (!mask) return;
      var c = getCfg() || readJSON(CFG_KEY, {});
      var t = document.getElementById('csToken'), p = document.getElementById('csPass');
      if (t) t.value = (c && c.token) || '';
      if (p) p.value = (c && c.pass) || '';
      setStatus(lastErr ? 'err' : (lastOkAt ? 'ok' : 'off'),
        lastErr || (lastOkAt ? '' : '钥匙和同步密码只保存在本浏览器；换手机/电脑时填同一套即可。'));
      mask.classList.add('show');
    }
    function closeModal() {
      var mask = document.getElementById('csMask');
      if (mask) mask.classList.remove('show');
    }

    function injectUI() {
      if (document.getElementById('csPill')) return;
      var style = document.createElement('style');
      style.textContent = CSS;
      document.head.appendChild(style);

      var bar = document.createElement('div');
      bar.className = 'cs-bar';
      bar.innerHTML = '<button id="csPill" class="cs-pill">☁ 开启云同步</button>';
      var brand = document.querySelector('.brand');
      if (brand && brand.parentNode) brand.parentNode.insertBefore(bar, brand.nextSibling);
      else document.body.insertBefore(bar, document.body.firstChild);

      var mask = document.createElement('div');
      mask.id = 'csMask';
      mask.className = 'cs-mask';
      mask.innerHTML =
        '<div class="cs-modal">' +
          '<div class="cs-mh"><b>云同步设置</b><button class="cs-x" id="csX" aria-label="关闭">×</button></div>' +
          '<div id="csStatus" class="cs-status"></div>' +
          '<label>GitHub 专用钥匙（PAT）</label>' +
          '<input id="csToken" type="password" autocomplete="off" placeholder="github_pat_ 开头">' +
          '<label>同步密码（自己设定，所有设备填同一个）</label>' +
          '<input id="csPass" type="password" autocomplete="new-password" placeholder="至少 6 位，用于加密台账">' +
          '<div class="cs-repo">加密存储位置：<b>' + DEFAULT_OWNER + '/' + DEFAULT_REPO + '/' + DEFAULT_PATH + '</b>（私有仓库，GitHub 上也是密文）</div>' +
          '<button class="cs-btn primary" id="csSave">保存并立即同步</button>' +
          '<div class="cs-row">' +
            '<button id="csPull">立即拉取</button>' +
            '<button id="csRestore">用云端覆盖本机</button>' +
          '</div>' +
          '<details class="cs-help"><summary>怎么获取 GitHub 钥匙？</summary>' +
            '<ol>' +
              '<li>浏览器登录 GitHub，点右上角头像 → <b>Settings</b>；手机端请先勾选「桌面版网站」。</li>' +
              '<li>拉到最底 <b>Developer settings</b> → <b>Personal access tokens</b> → <b>Fine-grained tokens</b> → <b>Generate new token</b>。</li>' +
              '<li>Repository access 只选 <b>' + DEFAULT_REPO + '</b>；Repository permissions 里把 <b>Contents</b> 设为 <b>Read and write</b>，生成后复制 <b>github_pat_</b> 开头的字符串。</li>' +
              '<li>粘贴到上面并设置同步密码。钥匙可随时在 GitHub 同一页面吊销；到期后重新生成即可。</li>' +
            '</ol>' +
          '</details>' +
          '<div class="cs-note">钥匙与同步密码仅保存在当前浏览器，不会写进网页源码或仓库。' +
            '同步密码无法找回：忘记后云端密文不能解密，但本机记录仍在，可重新设密码覆盖云端。</div>' +
        '</div>';
      document.body.appendChild(mask);

      document.getElementById('csPill').addEventListener('click', openModal);
      document.getElementById('csX').addEventListener('click', closeModal);
      mask.addEventListener('click', function (e) { if (e.target === mask) closeModal(); });
      document.getElementById('csSave').addEventListener('click', manualSync);
      document.getElementById('csPull').addEventListener('click', function () {
        var c = getCfg();
        if (!c) { openModal(); return; }
        setStatus('syncing');
        pullCloud(c).then(function (r) {
          lastSha = r.sha;
          var merged = mergeState(window.orders || [], getTombs(), r.data);
          applyRemote(merged); lastOkAt = now(); dirty = true;
          setStatus('ok', '已拉取并合并云端记录');
          schedulePush(400);
        }).catch(function (e) { setStatus('err', friendlyError(e)); });
      });
      document.getElementById('csRestore').addEventListener('click', restoreFromCloud);

      setStatus(lastErr ? 'err' : (lastOkAt ? 'ok' : 'off'),
        lastErr || (lastOkAt ? '' : '钥匙和同步密码只保存在本浏览器；换设备填同一套即可。'));
    }

    function boot() {
      try {
        if (new URLSearchParams(location.search).get('p')) return;
      } catch (e) {}
      function start() {
        baselineIfFirst();
        installHook();
        injectUI();
        var c = getCfg();
        if (c) { startTimers(); }
      }
      if (document.readyState === 'loading')
        document.addEventListener('DOMContentLoaded', start);
      else start();
    }

    return {
      boot: boot,
      _test: {
        mergeState: mergeState, encryptJson: encryptJson, decryptJson: decryptJson,
        stableSig: stableSig, orderTime: orderTime
      }
    };
  }

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = factory();
  } else {
    window.__RENT_CLOUD__ = factory();
    window.__RENT_CLOUD__.boot();
  }
})();
