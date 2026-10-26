(() => {
  const form = document.getElementById('caseMessageForm');
  if (!form || typeof window.io !== 'function') return;
  const caseId = Number(form.dataset.caseId);
  const notice = document.getElementById('caseLiveNotice');
  const dirtyForms = new Set();
  document.querySelectorAll('form').forEach((item) => {
    item.addEventListener('input', () => dirtyForms.add(item));
    item.addEventListener('change', () => dirtyForms.add(item));
  });

  const socket = window.io({ transports: ['websocket', 'polling'] });
  socket.on('connect', () => socket.emit('case:join', caseId, (result) => {
    if (!result?.ok) {
      notice.hidden = false;
      notice.textContent = 'Live case updates are unavailable for this case.';
    }
  }));
  socket.on('case:updated', (update) => {
    notice.hidden = false;
    const audit = update.audit;
    notice.textContent = audit
      ? `Live update: ${audit.actor} recorded ${audit.action.toLowerCase()} (${audit.entity_type}).`
      : 'A live update was recorded for this case.';
    if (dirtyForms.size) {
      const refresh = document.createElement('button');
      refresh.type = 'button';
      refresh.className = 'cyber-btn cyber-btn-secondary cyber-btn-sm mt-2';
      refresh.textContent = 'Refresh case to view update';
      refresh.addEventListener('click', () => window.location.reload(), { once: true });
      notice.append(' ', refresh);
      return;
    }
    window.setTimeout(() => window.location.reload(), 900);
  });
})();
