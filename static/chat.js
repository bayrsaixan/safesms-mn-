(() => {
  const get = id => document.getElementById('gem-' + id);
  const root = get('chat'), open = get('open'), panel = get('panel');
  const form = get('form'), input = get('input'), log = get('log');
  const submit = form.querySelector('button');
  let turns = [], pending = null;

  function bubble(text, kind = '') {
    const el = document.createElement('p');
    el.className = kind;
    el.textContent = text;
    log.append(el);
    log.scrollTop = log.scrollHeight;
    return el;
  }
  function toggle(show) {
    panel.hidden = !show;
    open.hidden = show;
    open.setAttribute('aria-expanded', String(show));
    (show ? input : open).focus();
  }
  function update() {
    submit.disabled = !!pending || !input.value.trim();
  }
  function reset() {
    pending?.abort();
    pending = null;
    turns = [];
    input.value = '';
    log.replaceChildren();
    bubble('Сайн уу! Би Gemini AI байна. Юу асуух вэ?');
    update();
  }
  open.onclick = () => toggle(true);
  get('close').onclick = () => toggle(false);
  get('reset').onclick = () => { reset(); input.focus(); };
  root.addEventListener('keydown', e => {
    if (e.key === 'Escape') toggle(false);
    if (e.target === input && e.key === 'Enter' && !e.shiftKey && !e.isComposing) {
      e.preventDefault();
      form.requestSubmit();
    }
  });
  input.oninput = update;
  form.onsubmit = async e => {
    e.preventDefault();
    const message = input.value.trim();
    if (!message || pending) return;
    const controller = new AbortController();
    pending = controller;
    const timer = setTimeout(() => controller.abort(), 35000);
    const sent = bubble(message, 'mine');
    const status = bubble('Хариулж байна…', 'notice');
    input.value = '';
    update();
    input.focus();
    try {
      const res = await fetch('/api/chat', {
        method: 'POST', headers: {'Content-Type':'application/json'},
        body: JSON.stringify({message, history: turns}), signal: controller.signal
      });
      const data = await res.json();
      if (pending !== controller) return;
      if (!res.ok || !data.reply) {
        status.textContent = typeof data.detail === 'string' ? data.detail : 'Асуултаа дахин шалгаарай.';
        if (!input.value) { input.value = message; sent.remove(); }
        return;
      }
      status.remove();
      bubble(data.reply);
      turns.push({question: message, answer: data.reply.slice(0,3500)});
      turns = turns.slice(-5);
    } catch {
      if (pending !== controller) return;
      status.textContent = 'Холболт тасарлаа. Дахин оролдоорой.';
      if (!input.value) { input.value = message; sent.remove(); }
    } finally {
      clearTimeout(timer);
      if (pending === controller) { pending = null; update(); }
    }
  };
  reset();
  fetch('/api/chat/status', {cache:'no-store'}).then(r => r.json())
    .then(data => { root.hidden = !data.enabled; }).catch(() => {});
})();
