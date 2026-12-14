/* 共用解鎖（每個 App 各自一把鑰匙，同一組解鎖碼）：加密 App（一試地圖、案件追蹤、契約審閱）在主畫面版沒有鑰匙時，輸入一次「解鎖碼」即可。
   解鎖碼經 PBKDF2-SHA256（60 萬次）推導，解開 /apps/kw.json 裡包起來的鑰匙；鑰匙只存在這支手機。 */
(function () {
  const norm = s => String(s || '').toLowerCase().replace(/[^0-9a-z]/g, '');
  const b64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
  async function open(code, app) {
    const r = await fetch('/apps/kw.json', { cache: 'no-cache' }); if (!r.ok) throw new Error('讀不到解鎖資料，請確認網路');
    const w = await r.json(); const enc = new TextEncoder();
    const base = await crypto.subtle.importKey('raw', enc.encode(norm(code)), 'PBKDF2', false, ['deriveKey']);
    const dk = await crypto.subtle.deriveKey({ name: 'PBKDF2', salt: b64(w.salt), iterations: w.iter, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
    try { const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64(w.iv), additionalData: enc.encode('unlock') }, dk, b64(w.ct)); const t = new TextDecoder().decode(pt); if (t[0] !== '{') return t; const m = JSON.parse(t); if (!m[app]) throw new Error('這組解鎖碼不含此 App'); return m[app]; }
    catch (e) { throw new Error(e.message && e.message.includes('App') ? e.message : '解鎖碼不對，請再確認一次'); }
  }
  function ask(title) {
    return new Promise(res => {
      const d = document.createElement('div');
      d.style.cssText = 'position:fixed;inset:0;z-index:9999;background:rgba(0,0,0,.45);display:flex;align-items:center;justify-content:center;padding:20px;font:16px -apple-system,"PingFang TC",sans-serif';
      d.innerHTML = '<form style="background:var(--card,#fff);color:var(--lab,#000);border-radius:16px;padding:20px;width:100%;max-width:340px;box-shadow:0 10px 40px rgba(0,0,0,.25)">' +
        '<div style="font-weight:700;font-size:18px;margin-bottom:4px">解鎖' + (title ? '「' + title + '」' : '') + '</div>' +
        '<div style="font-size:13.5px;opacity:.7;margin-bottom:12px">輸入解鎖碼（12 碼，可含或不含 -）。只需輸入一次，之後這支手機會記住。</div>' +
        '<input autocomplete="off" autocapitalize="off" autocorrect="off" spellcheck="false" inputmode="text" placeholder="xxxx-xxxx-xxxx" style="width:100%;font:18px ui-monospace,Menlo,monospace;letter-spacing:1px;padding:12px;border-radius:10px;border:1px solid rgba(120,120,128,.35);background:transparent;color:inherit;box-sizing:border-box">' +
        '<div class="m" style="min-height:20px;font-size:13px;color:#e5484d;margin:8px 0 4px"></div>' +
        '<div style="display:flex;gap:8px"><button type="button" class="c" style="flex:1;padding:11px;border-radius:10px;border:0;background:rgba(120,120,128,.16);color:inherit;font:inherit">取消</button>' +
        '<button style="flex:1;padding:11px;border-radius:10px;border:0;background:#2f6bff;color:#fff;font:inherit;font-weight:700">解鎖</button></div></form>';
      document.body.appendChild(d);
      const f = d.querySelector('form'), i = d.querySelector('input'), m = d.querySelector('.m');
      setTimeout(() => i.focus(), 50);
      d.querySelector('.c').onclick = () => { d.remove(); res(null); };
      f.onsubmit = async ev => {
        ev.preventDefault(); if (norm(i.value).length < 12) { m.textContent = '解鎖碼是 12 碼'; return; }
        m.style.color = 'inherit'; m.textContent = '解鎖中…';
        try { const k = await open(i.value, title); d.remove(); res(k); } catch (e) { m.style.color = '#e5484d'; m.textContent = e.message; }
      };
    });
  }
  window.KeyUnlock = { ask, open };
})();
