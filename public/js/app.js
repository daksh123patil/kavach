(function () {
  'use strict';

  function formatBytes(bytes) {
    if (bytes < 1024) return bytes + ' B';
    var units = ['KB', 'MB', 'GB'];
    var val = bytes;
    for (var i = 0; i < units.length; i++) {
      val /= 1024;
      if (val < 1024 || i === units.length - 1) return val.toFixed(1) + ' ' + units[i];
    }
    return bytes + ' B';
  }

  function formatMMSS(totalSeconds) {
    var s = Math.max(0, Math.floor(totalSeconds));
    var mins = Math.floor(s / 60);
    var secs = s % 60;
    return String(mins).padStart(2, '0') + ':' + String(secs).padStart(2, '0');
  }

  // Dark / Light Theme Switcher
  function syncThemeButtons(theme) {
    document.querySelectorAll('[data-theme-toggle]').forEach(function (btn) {
      var label = btn.querySelector('.theme-label');
      if (label) {
        label.textContent = theme === 'dark' ? 'Light' : 'Dark';
      }
      btn.setAttribute(
        'aria-label',
        theme === 'dark' ? 'Switch to light mode' : 'Switch to dark mode'
      );
    });
  }

  var initialTheme = document.documentElement.getAttribute('data-theme') || 'dark';
  syncThemeButtons(initialTheme);

  document.querySelectorAll('[data-theme-toggle]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var current = document.documentElement.getAttribute('data-theme') || 'dark';
      var next = current === 'dark' ? 'light' : 'dark';
      document.documentElement.setAttribute('data-theme', next);
      try {
        localStorage.setItem('sfv-theme', next);
      } catch (e) {}
      syncThemeButtons(next);
    });
  });

  // Dismiss flash banners
  document.querySelectorAll('.flash-close').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var el = btn.closest('.flash');
      if (el) el.remove();
    });
  });

  // Show / Hide password buttons
  document.querySelectorAll('.toggle-pw').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var input = document.getElementById(btn.getAttribute('data-target'));
      if (!input) return;
      var showing = input.type === 'text';
      input.type = showing ? 'password' : 'text';
      btn.textContent = showing ? 'Show' : 'Hide';
    });
  });

  // Friendly password strength feedback
  document.querySelectorAll('input[data-strength-output]').forEach(function (input) {
    var out = document.getElementById(input.getAttribute('data-strength-output'));
    var minLen = parseInt(input.getAttribute('data-min-length') || '10', 10);
    if (!out) return;

    input.addEventListener('input', function () {
      var val = input.value;
      out.classList.remove('hint-ok', 'hint-warn');
      if (val.length === 0) {
        out.textContent = 'Use at least ' + minLen + ' characters.';
        return;
      }
      if (val.length < minLen) {
        out.textContent = val.length + ' of ' + minLen + ' characters — add a few more.';
        out.classList.add('hint-warn');
        return;
      }
      var variety = 0;
      if (/[a-z]/.test(val)) variety++;
      if (/[A-Z]/.test(val)) variety++;
      if (/[0-9]/.test(val)) variety++;
      if (/[^A-Za-z0-9]/.test(val)) variety++;
      if (val.length >= 16 && variety >= 3) {
        out.textContent = 'Very strong password (' + val.length + ' characters).';
      } else if (val.length >= 13 || variety >= 3) {
        out.textContent = 'Strong password (' + val.length + ' characters).';
      } else {
        out.textContent = 'Good start (' + val.length + ' characters) — longer is even safer.';
      }
      out.classList.add('hint-ok');
    });
  });

  // Account creation loading feedback
  var registerBtn = document.getElementById('register-submit');
  if (registerBtn && registerBtn.form) {
    registerBtn.form.addEventListener('submit', function () {
      if (registerBtn.form.checkValidity()) {
        registerBtn.disabled = true;
        registerBtn.textContent = 'Setting up your private locks…';
      }
    });
  }

  // Drag & drop upload feedback
  var dropzone = document.getElementById('dropzone');
  var fileInput = document.getElementById('file-input');
  var fileLabel = document.getElementById('file-label');
  var fileMeta = document.getElementById('file-meta');
  var uploadWarning = document.getElementById('upload-warning');
  var uploadBtn = document.getElementById('upload-btn');

  if (dropzone && fileInput) {
    var maxMb = parseInt(dropzone.getAttribute('data-max-mb') || '25', 10);
    var maxBytes = maxMb * 1024 * 1024;

    function updateSelectedFile() {
      var file = fileInput.files && fileInput.files[0];
      if (uploadWarning) {
        uploadWarning.classList.add('hidden');
        uploadWarning.textContent = '';
      }
      if (uploadBtn) uploadBtn.disabled = false;

      if (!file) {
        if (fileLabel) fileLabel.textContent = 'Add a private file (click or drag here)';
        if (fileMeta) {
          fileMeta.textContent =
            'Up to ' + maxMb + ' MB. Both the file and its name are locked automatically.';
        }
        return;
      }

      if (fileLabel) fileLabel.textContent = file.name;
      if (fileMeta) fileMeta.textContent = formatBytes(file.size) + ' ready to lock and save.';

      if (file.size > maxBytes) {
        if (uploadWarning) {
          uploadWarning.textContent =
            'This file is larger than the ' + maxMb + ' MB limit (' + formatBytes(file.size) + ').';
          uploadWarning.classList.remove('hidden');
        }
        if (uploadBtn) uploadBtn.disabled = true;
      }
    }

    fileInput.addEventListener('change', updateSelectedFile);
    ['dragenter', 'dragover'].forEach(function (name) {
      dropzone.addEventListener(name, function () {
        dropzone.classList.add('is-dragover');
      });
    });
    ['dragleave', 'drop'].forEach(function (name) {
      dropzone.addEventListener(name, function () {
        dropzone.classList.remove('is-dragover');
      });
    });
  }

  // Modal helpers
  function openModal(id) {
    var el = document.getElementById(id);
    if (el) el.classList.remove('hidden');
  }

  function closeModal(id) {
    var el = document.getElementById(id);
    if (el) el.classList.add('hidden');
  }

  document.querySelectorAll('[data-close-modal]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      closeModal(btn.getAttribute('data-close-modal'));
    });
  });

  document.querySelectorAll('.modal-backdrop').forEach(function (backdrop) {
    backdrop.addEventListener('click', function (evt) {
      if (evt.target === backdrop) backdrop.classList.add('hidden');
    });
  });

  document.addEventListener('keydown', function (evt) {
    if (evt.key === 'Escape') {
      document.querySelectorAll('.modal-backdrop').forEach(function (el) {
        el.classList.add('hidden');
      });
    }
  });

  // Delete file confirmation modal
  var deleteForm = document.getElementById('delete-form');
  var deleteName = document.getElementById('delete-filename');
  document.querySelectorAll('.delete-btn').forEach(function (btn) {
    btn.addEventListener('click', function () {
      if (deleteForm) deleteForm.setAttribute('action', btn.getAttribute('data-delete-url'));
      if (deleteName) deleteName.textContent = btn.getAttribute('data-file-name') || 'this file';
      openModal('delete-modal');
    });
  });

  // Delete user confirmation modal (Admin)
  var deleteUserForm = document.getElementById('delete-user-form');
  var deleteUserName = document.getElementById('delete-user-name');
  var deleteUserFiles = document.getElementById('delete-user-files');
  document.querySelectorAll('.delete-user-btn').forEach(function (btn) {
    btn.addEventListener('click', function () {
      if (deleteUserForm) deleteUserForm.setAttribute('action', btn.getAttribute('data-delete-url'));
      if (deleteUserName) deleteUserName.textContent = btn.getAttribute('data-user-name') || 'this user';
      if (deleteUserFiles) deleteUserFiles.textContent = btn.getAttribute('data-file-count') || '0';
      openModal('delete-user-modal');
    });
  });

  // Security Details Inspector Modal
  var inspectBody = document.getElementById('inspect-body');
  var inspectSubtitle = document.getElementById('inspect-subtitle');

  function appendRow(grid, label, value, mono) {
    var row = document.createElement('div');
    row.className = 'inspect-row';
    var k = document.createElement('div');
    k.className = 'inspect-key';
    k.textContent = label;
    var v = document.createElement('div');
    v.className = 'inspect-val' + (mono ? ' mono' : '');
    v.textContent = value;
    row.appendChild(k);
    row.appendChild(v);
    grid.appendChild(row);
  }

  document.querySelectorAll('.inspect-btn').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var url = btn.getAttribute('data-inspect-url');
      var fileName = btn.getAttribute('data-file-name') || 'Locked file';
      if (inspectSubtitle) inspectSubtitle.textContent = fileName;
      if (inspectBody) inspectBody.textContent = 'Checking file seal…';
      openModal('inspect-modal');

      fetch(url, { credentials: 'same-origin' })
        .then(function (resp) {
          if (!resp.ok) throw new Error('HTTP ' + resp.status);
          return resp.json();
        })
        .then(function (data) {
          if (!inspectBody) return;
          inspectBody.textContent = '';
          var grid = document.createElement('div');
          grid.className = 'inspect-grid';
          appendRow(
            grid,
            'Safety Status',
            (data.status === 'verified' ? 'SAFE & INTACT — ' : 'ALERT — ') + data.status_detail,
            false
          );
          appendRow(grid, 'Stored Reference', data.file_id, true);
          appendRow(grid, 'Locked Size', data.cipher_size_human + ' (' + data.cipher_size + ' bytes)', false);
          appendRow(grid, 'Added (UTC)', data.created_at, true);
          appendRow(grid, 'File Fingerprint (SHA-256)', data.cipher_sha256, true);
          appendRow(grid, 'Content Nonce', data.content_nonce, true);
          appendRow(grid, 'Name Nonce', data.meta_nonce, true);
          appendRow(grid, 'Locked File Key', data.wrapped_key_bytes + ' bytes · ' + data.wrapped_key_preview, true);
          appendRow(grid, 'Digital Seal', data.signature_bytes + ' bytes · ' + data.signature_preview, true);
          appendRow(grid, 'Password Protection', data.algorithms.kdf, false);
          appendRow(grid, 'File Encryption', data.algorithms.content, false);
          appendRow(grid, 'Key Locking', data.algorithms.key_wrap, false);
          appendRow(grid, 'Tamper Check', data.algorithms.signature, false);
          inspectBody.appendChild(grid);
        })
        .catch(function () {
          if (inspectBody) {
            inspectBody.textContent = 'Could not load details. Your session may have locked.';
          }
        });
    });
  });

  // Live auto-lock timer
  var timerEl = document.getElementById('session-timer');
  var timerVal = document.getElementById('timer-value');
  if (timerEl && timerVal) {
    var remaining = parseInt(timerEl.getAttribute('data-remaining') || '600', 10);
    var statusUrl = timerEl.getAttribute('data-status-url');
    var timeoutUrl = timerEl.getAttribute('data-timeout-url');
    var ticks = 0;

    function draw() {
      timerVal.textContent = formatMMSS(remaining);
      if (remaining <= 60) {
        timerEl.classList.add('timer-warn');
      } else {
        timerEl.classList.remove('timer-warn');
      }
    }

    draw();
    window.setInterval(function () {
      remaining = Math.max(0, remaining - 1);
      draw();
      ticks++;
      if (remaining <= 0) {
        window.location.href = timeoutUrl;
        return;
      }
      if (ticks % 30 === 0 && statusUrl) {
        fetch(statusUrl, { credentials: 'same-origin' })
          .then(function (r) {
            return r.json();
          })
          .then(function (d) {
            if (!d.authenticated) {
              window.location.href = timeoutUrl;
            } else if (typeof d.remaining_seconds === 'number') {
              remaining = d.remaining_seconds;
              draw();
            }
          })
          .catch(function () {});
      }
    }, 1000);
  }
})();
