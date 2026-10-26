/* ══════════════════════════════════════════════════════════════════════════════
   FEMIS – Client-side JavaScript
   ══════════════════════════════════════════════════════════════════════════════ */

// Auto-dismiss alerts after 5 seconds
document.querySelectorAll('.cyber-alert-success, .cyber-alert-info').forEach(alertElement => {
  setTimeout(() => {
    alertElement.style.transition = 'opacity 0.4s ease, transform 0.4s ease';
    alertElement.style.opacity = '0';
    alertElement.style.transform = 'translateY(-10px)';
    setTimeout(() => alertElement.remove(), 400);
  }, 5000);
});

// File input label update
document.querySelectorAll('.file-input-wrapper input[type="file"]').forEach(input => {
  input.addEventListener('change', function () {
    const wrapper = this.closest('.file-input-wrapper');
    const textEl = wrapper.querySelector('.file-text');
    if (this.files.length > 0) {
      textEl.textContent = this.files[0].name;
      wrapper.style.borderColor = 'var(--cyber-cyan)';
      wrapper.style.background = 'rgba(0, 240, 255, 0.08)';
    }
  });
});

// Close cyber-modal on overlay click
document.querySelectorAll('.cyber-modal-overlay').forEach(overlay => {
  overlay.addEventListener('click', function (e) {
    if (e.target === this) {
      if (this.id === 'pwdModal') {
        closePasswordModal();
      } else {
        this.classList.remove('active');
        this.setAttribute('aria-hidden', 'true');
      }
    }
  });
});

const sidebar = document.getElementById('appSidebar');
const sidebarToggle = document.querySelector('[data-sidebar-toggle]');
const sidebarScrim = document.querySelector('[data-sidebar-close]');

function setSidebarOpen(isOpen) {
  if (!sidebar || !sidebarToggle) return;
  sidebar.classList.toggle('open', isOpen);
  sidebarScrim?.classList.toggle('active', isOpen);
  sidebarToggle.setAttribute('aria-expanded', String(isOpen));
  sidebarToggle.setAttribute('aria-label', isOpen ? 'Close navigation menu' : 'Open navigation menu');
}

sidebarToggle?.addEventListener('click', () => {
  setSidebarOpen(sidebarToggle.getAttribute('aria-expanded') !== 'true');
});
sidebarScrim?.addEventListener('click', () => setSidebarOpen(false));

const passwordModal = document.getElementById('pwdModal');
let passwordModalTrigger;

function closePasswordModal() {
  if (!passwordModal) return;
  passwordModal.classList.remove('active');
  passwordModal.setAttribute('aria-hidden', 'true');
  passwordModalTrigger?.focus();
}

document.querySelectorAll('[data-open-password]').forEach(button => {
  button.addEventListener('click', () => {
    if (!passwordModal) return;
    passwordModalTrigger = button;
    passwordModal.classList.add('active');
    passwordModal.setAttribute('aria-hidden', 'false');
    passwordModal.querySelector('input[type="password"]')?.focus();
  });
});
document.querySelectorAll('[data-close-password]').forEach(button => {
  button.addEventListener('click', closePasswordModal);
});

// Escape closes active dialogs and the mobile navigation drawer.
document.addEventListener('keydown', function (e) {
  if (e.key === 'Escape') {
    document.querySelectorAll('.cyber-modal-overlay.active').forEach(cyberModal => {
      if (cyberModal.id === 'pwdModal') {
        closePasswordModal();
      } else {
        cyberModal.classList.remove('active');
        cyberModal.setAttribute('aria-hidden', 'true');
      }
    });
    setSidebarOpen(false);
  }

  if (e.key === 'Tab' && passwordModal?.classList.contains('active')) {
    const focusable = [...passwordModal.querySelectorAll('button, input, select, textarea, a[href], [tabindex]:not([tabindex="-1"])')]
      .filter(element => !element.disabled);
    const first = focusable[0];
    const last = focusable[focusable.length - 1];
    if (e.shiftKey && document.activeElement === first) {
      e.preventDefault();
      last?.focus();
    } else if (!e.shiftKey && document.activeElement === last) {
      e.preventDefault();
      first?.focus();
    }
  }
});

// Confirm dangerous actions
document.querySelectorAll('[data-confirm]').forEach(el => {
  el.addEventListener('click', function (e) {
    if (!confirm(this.dataset.confirm)) {
      e.preventDefault();
    }
  });
});

// Table row hover highlight animation
document.querySelectorAll('table tbody tr').forEach(row => {
  row.style.cursor = 'pointer';
  const link = row.querySelector('a[href]');
  if (link) {
    row.addEventListener('click', function (e) {
      if (e.target.closest('button, a, select, input, form')) return;
      window.location.href = link.href;
    });
  }
});

// Sidebar active state on page load (fallback)
const currentPath = window.location.pathname;
document.querySelectorAll('.cyber-nav-item[href]').forEach(item => {
  if (item.getAttribute('href') === currentPath) {
    item.classList.add('active');
  }
});

// Mobile sidebar close on navigation
document.querySelectorAll('.cyber-sidebar .cyber-nav-item, .sidebar .cyber-nav-item').forEach(item => {
  item.addEventListener('click', () => {
    setSidebarOpen(false);
  });
});
