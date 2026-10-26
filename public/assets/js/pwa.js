(() => {
  if (!('serviceWorker' in navigator)) return;
  const start = () => navigator.serviceWorker.register('/sw.js')
    .catch((error) => console.error('FEMIS offline shell registration failed:', error));
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', start, { once: true });
  } else {
    start();
  }
})();
