// nodusDNS: saving without reloading the page.
// Without JavaScript the forms work anyway (classic redirect).
{
  // translations of the texts below (the page puts them in data-t)
  const T = JSON.parse(document.body.dataset.t || '{}');
  const tr = (s) => T[s] || s;
  const toast = document.getElementById('toast');
  let tt;
  const show = (msg, bad) => {
    if (!msg) return;
    toast.textContent = msg;
    toast.className = 'show' + (bad ? ' err' : '');
    clearTimeout(tt);
    tt = setTimeout(() => { toast.className = bad ? 'err' : ''; }, 3500);
  };

  // tooltips (data-tip): on mouse hover, with the Tab key or on touch
  const tip = document.createElement('div');
  tip.id = 'tip';
  tip.setAttribute('role', 'tooltip');
  tip.hidden = true;
  document.body.appendChild(tip);
  let tipOn = null;
  const tipShow = el => {
    tipOn = el;
    tip.textContent = el.dataset.tip;
    tip.hidden = false;
    const r = el.getBoundingClientRect(), t = tip.getBoundingClientRect();
    const x = Math.min(Math.max(8, r.left + r.width / 2 - t.width / 2), innerWidth - t.width - 8);
    let y = r.top - t.height - 8;
    if (y < 8) y = r.bottom + 8;
    tip.style.left = x + 'px';
    tip.style.top = y + 'px';
  };
  const tipHide = () => { tipOn = null; tip.hidden = true; };
  document.addEventListener('pointerover', e => {
    const el = e.target.closest && e.target.closest('[data-tip]');
    if (el && e.pointerType !== 'touch') tipShow(el);
  });
  document.addEventListener('pointerout', e => {
    if (tipOn && (!e.relatedTarget || !tipOn.contains(e.relatedTarget))) tipHide();
  });
  document.addEventListener('focusin', e => { if (e.target.dataset && e.target.dataset.tip) tipShow(e.target); });
  document.addEventListener('focusout', tipHide);
  document.addEventListener('click', e => { // touch: opens and closes
    const el = e.target.closest && e.target.closest('[data-tip]');
    if (!el) { tipHide(); return; }
    if (tipOn === el) tipHide(); else tipShow(el);
  });
  document.addEventListener('keydown', e => { if (e.key === 'Escape') tipHide(); });
  addEventListener('scroll', tipHide, { passive: true });

  // fields being filled in: the page refresh must not
  // empty them. Key = form + name, with a number if repeated.
  const fields = root => {
    const out = new Map();
    root.querySelectorAll('form').forEach(f => [...f.elements].forEach(el => {
      if (!el.name || 'autosubmit' in el.dataset || !el.matches('input:not([type=hidden]):not([type=file]), textarea, select')) return;
      const k = f.getAttribute('action') + '|' + el.name + '|' + (/^(radio|checkbox)$/.test(el.type) ? el.value : '');
      let n = 0;
      while (out.has(k + '|' + n)) n++;
      out.set(k + '|' + n, el);
    }));
    return out;
  };
  const isBox = el => /^(radio|checkbox)$/.test(el.type);
  const dirty = el => isBox(el) ? el.checked !== el.defaultChecked
    : el.tagName === 'SELECT' ? el.selectedIndex !== Math.max(0, [...el.options].findIndex(o => o.defaultSelected))
    : el.value !== el.defaultValue;
  const keepFields = (cur, next, sent) => {
    const to = fields(next);
    fields(cur).forEach((el, k) => {
      const n = to.get(k);
      if (!n || el.form === sent || (el.form.id === 'recform' && cur.querySelector('tr.editing')) || !dirty(el)) return;
      if (isBox(el)) n.checked = el.checked; else n.value = el.value;
    });
    const a = document.activeElement;
    if (!a || !cur.contains(a)) return () => {};
    const k = [...fields(cur)].find(([, el]) => el === a);
    const n = k && to.get(k[0]);
    if (!n) return () => {};
    let s = null;
    try { s = [a.selectionStart, a.selectionEnd]; } catch { /* type without selection */ }
    return () => {
      n.focus({ preventScroll: true });
      try { if (s && s[0] !== null) n.setSelectionRange(...s); } catch { /* same */ }
    };
  };

  // reloads only the content (<main>) of the current page;
  // sent = form just saved, the only one to empty
  const refresh = async sent => {
    if (tipOn) return; // do not hide the tooltip being read
    // record being edited or file chosen: the automatic refresh waits
    if (!sent && (document.querySelector('tr.editing') || [...document.querySelectorAll('main input[type=file]')].some(el => el.files.length))) return;
    const r = await fetch(location.pathname + location.search, { headers: { 'X-Fetch': '1' } });
    if (r.status === 401) { location.href = '/login?next=' + encodeURIComponent(location.pathname); return; }
    if (!r.ok) return;
    const doc = new DOMParser().parseFromString(await r.text(), 'text/html');
    const m = doc.querySelector('main');
    if (m) {
      const cur = document.querySelector('main');
      const refocus = keepFields(cur, m, sent);
      cur.replaceWith(m);
      wire();
      refocus();
    }
  };

  // editor of the local zone records: fields by type and "Edit"
  const recFields = { MX: ['prio'], SRV: ['prio', 'weight', 'port'], CAA: ['prio'], HTTPS: ['prio'], SVCB: ['prio'], URI: ['prio', 'weight'] };
  const recHelp = {
    A: tr('IPv4 address, e.g. 10.0.0.2'), AAAA: tr('IPv6 address, e.g. fd00::2'),
    CNAME: tr('Alias: a name in the zone (e.g. nas) or a full name (e.g. www.example.com).'),
    MX: tr('Mail server: priority (lower = preferred) and server name.'),
    TXT: tr('Free text, e.g. v=spf1 -all. Quotes are not needed.'),
    SRV: tr('Name like _sip._tcp; priority, weight, port and target.'),
    CAA: tr('E.g. issue letsencrypt.org, issuewild ;, iodef mailto:you@example.com. Priority = flag (0).'),
    PTR: tr('Full name for an address, in reverse zones (e.g. 22.29.10.in-addr.arpa).'),
    ALIAS: tr('Like an alias but also allowed on @: the server answers with the target\'s IPs, refreshed every hour.'),
    HTTPS: tr('Priority 1, then target and parameters, e.g. . alpn=h2,h3 ipv4hint=10.0.0.2 (the dot = this name).'),
    SVCB: tr('Priority, target and parameters, e.g. nas port=8443.'),
    TLSA: tr('Name like _443._tcp.nas; value: usage selector type hash, e.g. 3 1 1 ab12…'),
    SSHFP: tr('Value: algorithm type hash, e.g. 4 2 ab12… (ssh-keygen -r name computes it).'),
    URI: tr('Name like _http._tcp; priority, weight and address, e.g. https://nas.home/'),
  };
  const wireRecForm = () => {
    const f = document.getElementById('recform');
    if (!f) return;
    const el = n => f.elements.namedItem(n);
    const title = document.getElementById('rec-title');
    const help = document.getElementById('rec-help');
    const btn = f.querySelector('button:not([type])');
    const cancel = f.querySelector('[data-cancel]');
    const sync = () => {
      const t = el('type').value;
      for (const k of ['prio', 'weight', 'port']) {
        f.querySelector('.f-' + k).hidden = !(recFields[t] || []).includes(k);
      }
      help.textContent = recHelp[t] || '';
      const alt = /^(A|AAAA|CNAME|ALIAS)$/.test(t);
      const ipOpt = el('ext').querySelector('[value=ip]');
      ipOpt.disabled = !alt;
      if (!alt && el('ext').value === 'ip') el('ext').value = 'hide';
      f.querySelector('.f-extip').hidden = el('ext').value !== 'ip';
    };
    const reset = () => {
      f.reset(); el('id').value = '0';
      title.textContent = tr('Add record'); btn.textContent = tr('Add'); cancel.hidden = true;
      document.querySelectorAll('tr.editing').forEach(tr => tr.classList.remove('editing'));
      sync();
    };
    el('type').addEventListener('change', sync);
    el('ext').addEventListener('change', sync);
    cancel.addEventListener('click', reset);
    document.querySelectorAll('[data-edit]').forEach(b => b.addEventListener('click', () => {
      reset();
      const d = b.dataset;
      for (const k of ['id', 'host', 'type', 'value', 'prio', 'weight', 'port', 'ttl', 'ext', 'extip']) el(k).value = d[k];
      title.textContent = tr('Edit record'); btn.textContent = tr('Save'); cancel.hidden = false;
      b.closest('tr').classList.add('editing');
      sync();
      f.scrollIntoView({ behavior: 'smooth', block: 'center' });
      el('value').focus();
    }));
    sync();
  };

  // detected devices: "Add" (or the choice from the list) fills the form
  const wirePick = () => {
    const f = document.getElementById('devform');
    if (!f) return;
    const fill = d => {
      f.elements.namedItem('mac').value = d.mac;
      f.elements.namedItem('nets').value = d.ip;
    };
    document.querySelectorAll('[data-pick]').forEach(b => b.addEventListener('click', () => {
      fill(b.dataset);
      const n = f.elements.namedItem('name');
      n.value = b.dataset.name.split('.')[0];
      f.scrollIntoView({ behavior: 'smooth', block: 'center' });
      n.focus({ preventScroll: true });
    }));
    const s = document.querySelector('[data-pick-select]');
    if (s) s.addEventListener('change', () => { if (s.selectedIndex > 0) fill(s.selectedOptions[0].dataset); });
  };

  // profile: "Inherited" tells what applies now, even before saving
  const wireInherit = () => {
    const net = document.querySelector('main input[name=network]');
    if (!net) return;
    const sync = () => document.querySelectorAll('.svc option[data-on]').forEach(o => {
      const s = o.closest('.svc'), on = net.checked && 'net' in s.dataset;
      o.textContent = on ? o.dataset.on : o.dataset.off;
      s.classList.toggle('net', on);
    });
    net.addEventListener('change', sync);
    sync();
  };

  // live query log: the rows arrive already in HTML, the newest goes on top;
  // with "merge" the repeated ones stay in one row with a counter
  let live = null;
  const wireLive = () => {
    if (live) { live.close(); live = null; }
    const note = document.querySelector('[data-live]');
    if (!note) return;
    const body = document.querySelector('table.hist tbody');
    const btn = document.querySelector('[data-live-pause]');
    const merge = 'merge' in note.dataset;
    const byKey = new Map();
    let paused = false, waiting = [];
    const put = rows => {
      for (const x of rows) {
        const tb = document.createElement('tbody');
        tb.innerHTML = x.html; // escaped by the server
        const row = tb.firstElementChild;
        if (merge) {
          const old = byKey.get(x.key);
          if (old) {
            const n = old.n + 1, c = row.querySelector('.times');
            c.textContent = '×' + n;
            c.hidden = false;
            old.row.remove();
            old.n = n; old.row = row;
          } else byKey.set(x.key, { n: 1, row });
        }
        body.prepend(row);
      }
      while (body.rows.length > 500) {
        const row = body.lastElementChild;
        byKey.delete(row.dataset.key);
        row.remove();
      }
    };
    const es = live = new EventSource(note.dataset.live);
    es.addEventListener('start', e => { // also when it connects again
      body.replaceChildren(); byKey.clear(); waiting = [];
      put(JSON.parse(e.data));
      note.textContent = tr('Live: the newest requests are at the top.');
    });
    es.addEventListener('rows', e => {
      const rows = JSON.parse(e.data);
      if (!paused) { put(rows); return; }
      waiting = waiting.concat(rows).slice(-5000);
      btn.textContent = tr('Resume') + ' (' + waiting.length + ')';
    });
    es.addEventListener('off', () => { es.close(); note.textContent = tr('The query log was turned off.'); });
    es.onerror = () => {
      note.textContent = es.readyState === EventSource.CLOSED ? tr('Live view closed: reload the page.') : tr('Connection lost, trying again…');
    };
    btn.addEventListener('click', () => {
      paused = !paused;
      btn.textContent = paused ? tr('Resume') : tr('Pause');
      if (!paused) { put(waiting); waiting = []; }
    });
  };

  const wire = () => {
    wireLive();
    wirePick();
    wireInherit();
    // switches and choices that save at once
    document.querySelectorAll('[data-autosubmit]').forEach(el => {
      el.addEventListener('change', () => el.form.requestSubmit());
    });
    wireRecForm();
    const main = document.querySelector('main');
    clearInterval(window.__poll);
    // choices that show only the relevant fields (e.g. certificate provider)
    const prov = main.querySelectorAll('input[type=radio][name=provider]');
    if (prov.length) {
      const sync = () => {
        const v = (main.querySelector('input[name=provider]:checked') || {}).value;
        main.querySelectorAll('[data-show-for]').forEach(el => { el.hidden = !el.dataset.showFor.split(' ').includes(v); });
      };
      prov.forEach(el => el.addEventListener('change', sync));
      sync();
    }
    const up = main.querySelector('[data-updated]');
    if (up) up.textContent = tr('updated at') + ' ' + new Date().toLocaleTimeString();
    const rl = main.querySelector('[data-reload]');
    const every = Number(main.dataset.refresh || (rl && rl.dataset.reload) || 0);
    if (every > 0) window.__poll = setInterval(() => { if (!document.hidden) refresh(); }, every * 1000);
  };

  document.addEventListener('submit', async e => {
    const f = e.target;
    if (f.method.toLowerCase() !== 'post') return;
    if ('nofetch' in f.dataset) { // the answer is another page
      if (f.dataset.confirm && !confirm(f.dataset.confirm)) e.preventDefault();
      return;
    }
    e.preventDefault();
    if (f.dataset.confirm && !confirm(f.dataset.confirm)) return; // already translated by the page
    const fd = new FormData(f, e.submitter);
    const btn = f.querySelector('button');
    if (btn) btn.disabled = true;
    try {
      const multi = f.enctype === 'multipart/form-data';
      const r = await fetch(e.submitter && e.submitter.hasAttribute('formaction') ? e.submitter.formAction : f.action, {
        method: 'POST',
        headers: multi ? { 'X-Fetch': '1' } : { 'X-Fetch': '1', 'Content-Type': 'application/x-www-form-urlencoded' },
        body: multi ? fd : new URLSearchParams(fd),
      });
      const j = await r.json();
      if (j.login) { location.href = '/login?next=' + encodeURIComponent(location.pathname); return; }
      show(j.msg, !j.ok);
      if (j.ok) await refresh(f);
      else if (f.querySelector('[data-autosubmit]')) await refresh(); // the switch goes back as it was
      else if (btn) btn.disabled = false; // not saved: the fields stay as written
    } catch (err) {
      show(tr('Cannot reach the server'), true);
      if (btn) btn.disabled = false;
    }
  });

  // "Copy" buttons (it also works on http, where clipboard is missing)
  document.addEventListener('click', async e => {
    const b = e.target.closest('[data-copy]');
    if (!b) return;
    const t = b.dataset.copy;
    try {
      await navigator.clipboard.writeText(t);
    } catch {
      const ta = document.createElement('textarea');
      ta.value = t; document.body.appendChild(ta); ta.select();
      document.execCommand('copy'); ta.remove();
    }
    show(tr('Copied:') + ' ' + t);
  });

  const qs = new URLSearchParams(location.search);
  const first = qs.get('msg');
  if (first) {
    show(first, qs.get('err') === '1');
    history.replaceState(null, '', location.pathname);
  }
  wire();
}
