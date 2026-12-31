/*
 * Spamfilter – helper scripts for the user interface.
 *
 * Important: the page sends a Content-Security-Policy without
 * "unsafe-inline". The browser therefore blocks inline scripts and inline
 * event handlers (onchange, onsubmit …). That is why all interactions live
 * in a file of their own and are bound through data attributes:
 *
 *
 *   select[data-autosubmit]            -> the form is submitted on change
 *   form[data-confirm="Text"]          -> confirmation prompt before submitting
 *   .folder-pick[data-target][data-value] -> copy a folder into a form field
 *
 * The interface remains usable without JavaScript: the mailbox drop-down has
 * a visible "Switch" button, and actions that need confirmation state their
 * consequence in the text.
 */
(function () {
    'use strict';

    function start(callback) {
        if (document.readyState === 'loading') {
            document.addEventListener('DOMContentLoaded', callback);
        } else {
            callback();
        }
    }

    var texts = JSON.parse(document.body.getAttribute('data-texts') || '{}');

    start(function () {
        // 10) Language switch
        var langSwitcher = document.getElementById('lang-switcher');
        if (langSwitcher) {
            langSwitcher.addEventListener('change', function () {
                var form = langSwitcher.closest('form');
                if (form) {
                    form.submit();
                }
            });
        }

        // 11) Theme (light / dark)
        var themeToggle = document.getElementById('theme-toggle');
        var currentTheme = localStorage.getItem('spamfilter_theme')
            || (window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');

        function applyTheme(theme) {
            document.documentElement.setAttribute('data-theme', theme);
        }

        applyTheme(currentTheme);

        if (themeToggle) {
            themeToggle.addEventListener('click', function () {
                var currentTheme = document.documentElement.getAttribute('data-theme') || 'light';
                var newTheme = (currentTheme === 'dark') ? 'light' : 'dark';
                applyTheme(newTheme);
                localStorage.setItem('spamfilter_theme', newTheme);
            });
        }
        // 1) Select fields that submit their form automatically.
        Array.prototype.forEach.call(document.querySelectorAll('select[data-autosubmit]'), function (select) {
            select.addEventListener('change', function () {
                var form = select.closest('form');
                if (form) {
                    form.submit();
                }
            });
        });

        // Save existing text as a file (recovery codes).
        Array.prototype.forEach.call(document.querySelectorAll('[data-download-text]'), function (button) {
            button.hidden = false;
            button.addEventListener('click', function () {
                // The browser normalizes line endings in the attribute; restore CRLF for Windows.
                var text = button.getAttribute('data-download-text').replace(/\r?\n/g, '\r\n');
                var blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
                var url = URL.createObjectURL(blob);
                var link = document.createElement('a');
                link.href = url;
                link.download = button.getAttribute('data-download-name');
                document.body.appendChild(link);
                link.click();
                link.remove();
                window.setTimeout(function () {
                    URL.revokeObjectURL(url);
                }, 1000);
            });
        });

        // 2) Confirmation prompt before submitting forms.
        Array.prototype.forEach.call(document.querySelectorAll('form[data-confirm]'), function (form) {
            form.addEventListener('submit', function (event) {
                if (!window.confirm(form.getAttribute('data-confirm'))) {
                    event.preventDefault();
                }
            });
        });

        // 3) Folder buttons in mailbox management.
        Array.prototype.forEach.call(document.querySelectorAll('.folder-pick'), function (button) {
            button.addEventListener('click', function () {
                var scope = button.closest('main') || document;
                var target = button.getAttribute('data-target');
                var field = scope.querySelector('[name="' + target + '"]');
                if (!field) {
                    return;
                }

                var value = button.getAttribute('data-value');
                if (field.tagName === 'SELECT') {
                    var found = false;
                    for (var i = 0; i < field.options.length; i++) {
                        if (field.options[i].value === value) {
                            field.selectedIndex = i;
                            found = true;
                            break;
                        }
                    }
                    if (!found) {
                        var option = document.createElement('option');
                        option.value = value;
                        option.text = value;
                        field.appendChild(option);
                        field.value = value;
                    }
                } else {
                    field.value = value;
                }

                field.style.outline = '3px solid #2563eb';
                window.setTimeout(function () {
                    field.style.outline = '';
                }, 1200);

                if (field.scrollIntoView) {
                    field.scrollIntoView({ block: 'center', behavior: 'smooth' });
                }
            });
        });

        // 4) Back-to-top button
        var backToTopBtn = document.querySelector('.back-to-top');

        if (backToTopBtn) {
            window.addEventListener('scroll', function () {
                backToTopBtn.classList.toggle('is-visible', window.scrollY > 300);
            });
            backToTopBtn.addEventListener('click', function () {
                window.scrollTo({ top: 0, behavior: 'smooth' });
            });
        }

        // 5) Passkey sign-in (WebAuthn)
        Array.prototype.forEach.call(document.querySelectorAll('[data-passkey-login]'), function (root) {
            var button = root.querySelector('[data-passkey-login-button]');
            var status = root.querySelector('[data-passkey-status]');
            if (!button) {
                return;
            }
            button.addEventListener('click', function () {
                if (!window.PublicKeyCredential || !navigator.credentials) {
                    if (status) {
                        status.textContent = texts.passkey_insecure;
                    }
                    return;
                }
                button.disabled = true;
                if (status) {
                    status.textContent = texts.passkey_request;
                }
                var userField = document.getElementById('username');
                postPasskey(root, 'login_options', { username: userField ? userField.value : '' }).then(function (data) {
                    return navigator.credentials.get({ publicKey: decodeRequestOptions(data.options) });
                }).then(function (credential) {
                    return postPasskey(root, 'login_verify', { credential: encodeCredential(credential) });
                }).then(function (result) {
                    if (result && result.redirect) {
                        window.location.href = result.redirect;
                    } else {
                        window.location.reload();
                    }
                }).catch(function (error) {
                    button.disabled = false;
                    if (status) {
                        status.textContent = passkeyErrorMessage(error);
                    }
                });
            });
        });

        // 6) Passkey registration (WebAuthn)
        Array.prototype.forEach.call(document.querySelectorAll('[data-passkey-register]'), function (root) {
            var button = root.querySelector('[data-passkey-register-button]');
            var status = root.querySelector('[data-passkey-status]');
            if (!button) {
                return;
            }
            button.addEventListener('click', function () {
                if (!window.PublicKeyCredential || !navigator.credentials) {
                    if (status) {
                        status.textContent = texts.passkey_insecure;
                    }
                    return;
                }
                var labelField = root.querySelector('[name="passkey_label"]');
                var label = labelField ? labelField.value : '';
                button.disabled = true;
                if (status) {
                    status.textContent = texts.passkey_create;
                }
                postPasskey(root, 'register_options', {}).then(function (data) {
                    return navigator.credentials.create({ publicKey: decodeCreationOptions(data.options) });
                }).then(function (credential) {
                    return postPasskey(root, 'register_verify', {
                        credential: encodeCredential(credential),
                        label: label
                    });
                }).then(function () {
                    // No reload(): after a form it would be submitted again.
                    window.location.replace(window.location.pathname);
                }).catch(function (error) {
                    button.disabled = false;
                    if (status) {
                        status.textContent = passkeyErrorMessage(error);
                    }
                });
            });
        });

        // 7) Mobile navigation (hamburger menu)
        Array.prototype.forEach.call(document.querySelectorAll('[data-nav-toggle]'), function (button) {
            var header = button.closest('header') || document;
            var nav = header.querySelector('nav.nav');
            if (!nav) {
                return;
            }
            button.addEventListener('click', function () {
                var open = nav.classList.toggle('is-open');
                button.setAttribute('aria-expanded', open ? 'true' : 'false');
            });
            Array.prototype.forEach.call(nav.querySelectorAll('a'), function (link) {
                link.addEventListener('click', function () {
                    nav.classList.remove('is-open');
                    button.setAttribute('aria-expanded', 'false');
                });
            });
        });

        // 8) Turn tables into cards on narrow screens
        Array.prototype.forEach.call(document.querySelectorAll('main table'), function (table) {
            var rows = Array.prototype.slice.call(table.rows);
            if (rows.length === 0) {
                return;
            }
            var headerRow = rows[0];
            var headers = Array.prototype.slice.call(headerRow.cells);
            var hasHeaders = headers.length > 0 && headers.every(function (cell) {
                return cell.tagName === 'TH';
            });
            if (!hasHeaders) {
                return;
            }

            var labels = headers.map(function (cell) {
                return (cell.textContent || '').replace(/\s+/g, ' ').trim();
            });

            for (var r = 1; r < rows.length; r++) {
                var cells = rows[r].cells;
                for (var c = 0; c < cells.length; c++) {
                    var cell = cells[c];
                    if (cell.tagName !== 'TD' || cell.colSpan > 1) {
                        continue;
                    }
                    if (!cell.hasAttribute('data-label')) {
                        cell.setAttribute('data-label', labels[c] || '');
                    }
                }
            }

            table.classList.add('responsive');
            // Without <thead> the header row has to be marked itself so that it disappears on mobile.
            headerRow.classList.add('table-head');
            if (table.parentNode && !table.parentNode.classList.contains('table-wrap')) {
                var wrap = document.createElement('div');
                wrap.className = 'table-wrap';
                table.parentNode.insertBefore(wrap, table);
                wrap.appendChild(table);
            }
        });
    });

    // 9) Rule editing
    Array.prototype.forEach.call(document.querySelectorAll('[data-rule-edit]'), function (button) {
        button.addEventListener('click', function () {
            var rule = JSON.parse(button.getAttribute('data-rule-edit'));
            editRule(rule);
        });
    });

    var resetBtn = document.getElementById('rule-reset');
    if (resetBtn) {
        resetBtn.addEventListener('click', function () {
            resetForm();
        });
    }

    window.editRule = function(rule) {
        var form = document.getElementById('rule-form');
        if (!form) return;

        document.getElementById('rule-form-title').innerText = texts.rule_edit + ' #' + rule.id;
        document.getElementById('rule-id').value = rule.id;
        document.getElementById('rule-kind').value = rule.kind;
        document.getElementById('rule-pattern').value = rule.pattern;
        document.getElementById('rule-field').value = rule.field;
        document.getElementById('rule-scope').value = rule.scope;
        // Disabled mailboxes cannot be selected; the existing assignment of a
        // rule must still not get lost when saving.
        var select = document.getElementById('rule-mailbox-id');
        Array.prototype.forEach.call(select.querySelectorAll('option[data-inactive]'), function (o) { o.remove(); });
        select.value = rule.mailbox_id || 0;
        if (select.value !== String(rule.mailbox_id || 0)) {
            var option = new Option('#' + rule.mailbox_id, rule.mailbox_id, false, true);
            option.setAttribute('data-inactive', '1');
            select.add(option);
        }
        document.getElementById('rule-points').value = rule.points;
        document.getElementById('rule-action').value = rule.action;
        document.getElementById('rule-hard').checked = (rule.hard == 1);
        document.getElementById('rule-submit').innerText = texts.rule_update;
        var resetBtn = document.getElementById('rule-reset');
        if (resetBtn) resetBtn.style.display = 'inline-block';

        window.scrollTo(0, form.offsetTop);
    };

    window.resetForm = function() {
        document.getElementById('rule-form-title').innerText = texts.rule_new;
        document.getElementById('rule-form').reset();
        document.getElementById('rule-id').value = '0';
        document.getElementById('rule-submit').innerText = texts.rule_create;
        var resetBtn = document.getElementById('rule-reset');
        if (resetBtn) resetBtn.style.display = 'none';
    };

    function passkeyErrorMessage(error) {
        if (error && error.name === 'NotAllowedError') {
            return texts.passkey_aborted;
        }
        if (error && error.message) {
            return error.message;
        }
        return texts.passkey_failed;
    }

    function postPasskey(root, action, fields) {
        var body = new URLSearchParams();
        body.append('_csrf', root.getAttribute('data-passkey-csrf') || '');
        body.append('action', action);
        Object.keys(fields).forEach(function (key) {
            body.append(key, fields[key]);
        });
        return fetch(root.getAttribute('data-passkey-endpoint') || 'passkey.php', {
            method: 'POST',
            credentials: 'same-origin',
            headers: { 'Content-Type': 'application/x-www-form-urlencoded;charset=UTF-8' },
            body: body.toString()
        }).then(function (response) {
            return response.json().catch(function () {
                return { ok: false, error: texts.bad_response };
            });
        }).then(function (data) {
            if (!data || !data.ok) {
                throw new Error((data && data.error) || texts.passkey_failed);
            }
            return data;
        });
    }

    function base64UrlToBuffer(value) {
        if (!value) {
            return new ArrayBuffer(0);
        }
        if (typeof value !== 'string') {
            if (value instanceof ArrayBuffer) {
                return value;
            }
            if (ArrayBuffer.isView(value)) {
                return value.buffer;
            }
            if (Array.isArray(value)) {
                return new Uint8Array(value).buffer;
            }
            value = String(value);
        }
        var base64 = value.replace(/-/g, '+').replace(/_/g, '/');
        while (base64.length % 4) {
            base64 += '=';
        }
        var binary = window.atob(base64);
        var bytes = new Uint8Array(binary.length);
        for (var i = 0; i < binary.length; i++) {
            bytes[i] = binary.charCodeAt(i);
        }
        return bytes.buffer;
    }

    function bufferToBase64Url(buffer) {
        if (!buffer) {
            return '';
        }
        var bytes = new Uint8Array(buffer);
        var binary = '';
        for (var i = 0; i < bytes.length; i++) {
            binary += String.fromCharCode(bytes[i]);
        }
        return window.btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    }

    function decodeDescriptor(descriptor) {
        var result = {
            type: descriptor.type,
            id: base64UrlToBuffer(descriptor.id)
        };
        if (descriptor.transports) {
            result.transports = descriptor.transports;
        }
        return result;
    }

    function decodeCreationOptions(options) {
        var publicKey = {
            challenge: base64UrlToBuffer(options.challenge),
            rp: options.rp,
            user: {
                id: base64UrlToBuffer(options.user.id),
                name: options.user.name,
                displayName: options.user.displayName
            },
            pubKeyCredParams: options.pubKeyCredParams || [],
            attestation: options.attestation || 'none'
        };
        if (options.timeout) {
            publicKey.timeout = options.timeout;
        }
        if (options.authenticatorSelection) {
            publicKey.authenticatorSelection = options.authenticatorSelection;
        }
        if (options.excludeCredentials) {
            publicKey.excludeCredentials = options.excludeCredentials.map(decodeDescriptor);
        }
        return publicKey;
    }

    function decodeRequestOptions(options) {
        var publicKey = {
            challenge: base64UrlToBuffer(options.challenge),
            rpId: options.rpId,
            allowCredentials: (options.allowCredentials || []).map(decodeDescriptor),
            userVerification: options.userVerification || 'preferred'
        };
        if (options.timeout) {
            publicKey.timeout = options.timeout;
        }
        return publicKey;
    }

    function encodeCredential(credential) {
        var response = credential.response;
        var encoded = {
            id: credential.id,
            rawId: bufferToBase64Url(credential.rawId),
            type: credential.type,
            response: {},
            clientExtensionResults: credential.getClientExtensionResults ? credential.getClientExtensionResults() : {}
        };
        if (response.clientDataJSON) {
            encoded.response.clientDataJSON = bufferToBase64Url(response.clientDataJSON);
        }
        if (response.attestationObject) {
            encoded.response.attestationObject = bufferToBase64Url(response.attestationObject);
        }
        if (response.authenticatorData) {
            encoded.response.authenticatorData = bufferToBase64Url(response.authenticatorData);
        }
        if (response.signature) {
            encoded.response.signature = bufferToBase64Url(response.signature);
        }
        if (response.userHandle) {
            encoded.response.userHandle = bufferToBase64Url(response.userHandle);
        }
        if (typeof response.getTransports === 'function') {
            encoded.response.transports = response.getTransports();
        }
        return JSON.stringify(encoded);
    }
})();
