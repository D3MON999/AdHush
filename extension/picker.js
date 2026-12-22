// Element picker: highlight on hover, click to choose, then confirm to add `host##selector`
// as a AdHush user rule. Injected on demand; a second injection while active is a no-op.
(() => {
  if (window.__adhushPicker) return;
  window.__adhushPicker = true;

  const host = location.hostname.replace(/^www\./, '');
  const root = document.createElement('div');
  root.style.cssText = 'all:initial;position:fixed;inset:0;z-index:2147483647;pointer-events:none';
  const shadow = root.attachShadow({ mode: 'closed' });
  shadow.innerHTML = `<style>
    .box { position: fixed; border: 2px solid #10b981; background: rgba(16,185,129,.18); pointer-events: none; transition: all .05s; }
    .bar { position: fixed; left: 50%; bottom: 18px; transform: translateX(-50%); pointer-events: auto; font: 13px/1.4 system-ui, "Segoe UI", sans-serif;
      background: #19201d; color: #e6ece9; border-radius: 10px; padding: 10px 12px; box-shadow: 0 6px 24px rgba(0,0,0,.35); display: flex; gap: 8px; align-items: center; max-width: 92vw; }
    input { flex: 1; min-width: 260px; font: 12px ui-monospace, Consolas, monospace; padding: 6px 8px; border-radius: 6px; border: 1px solid #2b3531; background: #111614; color: #e6ece9; }
    button { font: inherit; padding: 6px 12px; border-radius: 6px; border: 1px solid #2b3531; background: transparent; color: inherit; cursor: pointer; }
    button.go { background: #34d399; color: #042f2b; border-color: #34d399; font-weight: 600; }
    .n { color: #95a39c; white-space: nowrap; }
  </style><div class="box" hidden></div>
  <div class="bar"><span class="n">Click an element to block it</span><input hidden spellcheck="false"><button class="up" hidden title="Select parent">▲</button><button class="go" hidden>Block</button><button class="x">Cancel</button></div>`;
  document.documentElement.append(root);
  const box = shadow.querySelector('.box');
  const input = shadow.querySelector('input');
  const count = shadow.querySelector('.n');
  const go = shadow.querySelector('.go');
  const up = shadow.querySelector('.up');
  let picked = null;

  // Many sites build class names like "css-1x2y3z", "sc-1i43xsx-0" or "iHjIXt" that change with every
  // update, and a rule made of them would stop working. Prefer names a person wrote.
  function looksGenerated(name) {
    if (/\d{3,}/.test(name) || /^(css|sc|jsx|jss|svelte|emotion|styles?)-/.test(name) || /-sc-|__[\w-]*[0-9][\w-]*$/.test(name)) return true;
    return name.split(/[-_]+/).some((w) => {
      const digits = (w.match(/\d/g) || []).length;
      const switches = (w.match(/[a-z][A-Z]|[A-Z]{2}[a-z]/g) || []).length;
      return (w.length >= 5 && digits >= 2 && /[a-z]/i.test(w) && !/^[a-z]+\d+$/i.test(w)) || (w.length <= 8 && w.length >= 5 && switches >= 2 && !/^[A-Za-z][a-z]+([A-Z][a-z]+)*$/.test(w));
    });
  }
  const STATE = /^(active|hover|focus|open|opened|show|shown|visible|selected|current|loaded|loading|lazyloaded|is-.*|has-.*)$/;
  // Attributes sites use to name a part of the page; these outlive redesigns.
  const NAMING = ['data-testid', 'data-test-id', 'data-test', 'data-qa', 'data-component', 'data-module', 'data-a-target', 'data-ad-slot', 'data-ad-unit', 'aria-label', 'name'];

  const cssEscape = (s) => (window.CSS?.escape ? CSS.escape(s) : s.replace(/[^\w-]/g, '\\$&'));
  // What names this one element: an attribute, else classes. '' if nothing about it is lasting.
  function namePart(n) {
    for (const a of NAMING) {
      const v = n.getAttribute(a);
      if (v && v.length <= 60 && !/\d{3,}|["\\\n<{}]/.test(v)) return `[${a}="${v}"]`;
    }
    return [...n.classList].filter((c) => !looksGenerated(c) && !STATE.test(c)).slice(0, 3).map((c) => '.' + cssEscape(c)).join('');
  }

  // Short, lasting selector: id if unique, else tag + name, walking up until it is unique.
  function selectorFor(el) {
    const parts = [];
    for (let n = el; n && n.nodeType === 1 && n !== document.documentElement; n = n.parentElement) {
      if (n.id && !looksGenerated(n.id) && document.querySelectorAll('#' + cssEscape(n.id)).length === 1) {
        parts.unshift('#' + cssEscape(n.id));
        break;
      }
      let part = n.localName;
      const name = namePart(n);
      if (name) part += name;
      else if (n.parentElement) {
        const same = [...n.parentElement.children].filter((c) => c.localName === n.localName);
        if (same.length > 1) part += `:nth-of-type(${same.indexOf(n) + 1})`;
      }
      parts.unshift(part);
      if (document.querySelectorAll(parts.join(' > ')).length === 1) break;
    }
    return parts.join(' > ');
  }

  function outline(el) {
    if (!el) return (box.hidden = true);
    const r = el.getBoundingClientRect();
    Object.assign(box.style, { left: r.left + 'px', top: r.top + 'px', width: r.width + 'px', height: r.height + 'px' });
    box.hidden = false;
  }

  function matches(sel) {
    try { return document.querySelectorAll(sel).length; } catch { return -1; }
  }

  function choose(el) {
    picked = el;
    input.value = selectorFor(el);
    input.hidden = go.hidden = false;
    up.hidden = !el.parentElement || el.parentElement === document.body;
    preview();
  }

  function preview() {
    const n = matches(input.value);
    count.textContent = n < 0 ? 'Invalid selector' : `${n} element${n === 1 ? '' : 's'}`;
    go.disabled = n <= 0;
    const first = n > 0 ? document.querySelector(input.value) : null;
    outline(first);
  }

  const onMove = (e) => { if (!picked) outline(document.elementFromPoint(e.clientX, e.clientY)); };
  const onClick = (e) => {
    if (picked || e.composedPath().includes(root)) return;
    e.preventDefault();
    e.stopPropagation();
    const el = document.elementFromPoint(e.clientX, e.clientY);
    if (el && el !== document.body && el !== document.documentElement) choose(el);
  };
  const onKey = (e) => { if (e.key === 'Escape') stop(); };
  function stop() {
    document.removeEventListener('mousemove', onMove, true);
    document.removeEventListener('click', onClick, true);
    document.removeEventListener('keydown', onKey, true);
    root.remove();
    window.__adhushPicker = false;
  }
  document.addEventListener('mousemove', onMove, true);
  document.addEventListener('click', onClick, true);
  document.addEventListener('keydown', onKey, true);

  input.oninput = preview;
  up.onclick = () => picked?.parentElement && choose(picked.parentElement);
  shadow.querySelector('.x').onclick = stop;
  go.onclick = async () => {
    const selector = input.value.trim();
    go.disabled = true;
    const r = await chrome.runtime.sendMessage({ type: 'block', host, selector });
    if (!r?.ok) {
      count.textContent = r?.error || 'Failed';
      go.disabled = false;
      return;
    }
    // The rule is saved. Hide it here too, in case the browser refused the style (background.js).
    document.querySelectorAll(selector).forEach((el) => el.style.setProperty('display', 'none', 'important'));
    stop();
  };
})();
