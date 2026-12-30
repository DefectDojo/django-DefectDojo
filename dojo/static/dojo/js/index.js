/* ============================================================
   Bootstrap JS replacement shims (vanilla JS)
   Replaces bootstrap.min.js for: dropdowns, collapses, tooltips
   ============================================================ */

/* ---- Dropdown shim ----
   Handles [data-toggle="dropdown"] by toggling .open on parent.
   Bootstrap CSS rule  .open > .dropdown-menu { display: block }  does the rest.
   Also fires jQuery events (show/shown/hide/hidden.bs.dropdown) so existing
   table-responsive overflow handlers keep working.
*/
(function () {
    function fireJQueryEvent(el, name) {
        if (typeof jQuery !== 'undefined') {
            jQuery(el).trigger(name);
        }
    }

    function closeAllDropdowns(except) {
        document.querySelectorAll('.open:not(.flatpickr-calendar)').forEach(function (el) {
            if (el !== except) {
                el.classList.remove('open');
                fireJQueryEvent(el, 'hide.bs.dropdown');
                fireJQueryEvent(el, 'hidden.bs.dropdown');
            }
        });
    }

    document.addEventListener('click', function (e) {
        var toggle = e.target.closest('[data-toggle="dropdown"]');
        if (toggle) {
            e.preventDefault();
            e.stopPropagation();
            var parent = toggle.closest('.dropdown, .btn-group, .dropup') || toggle.parentElement;
            var wasOpen = parent.classList.contains('open');

            // Close all other open dropdowns
            closeAllDropdowns(parent);

            if (wasOpen) {
                parent.classList.remove('open');
                fireJQueryEvent(parent, 'hide.bs.dropdown');
                fireJQueryEvent(parent, 'hidden.bs.dropdown');
            } else {
                parent.classList.add('open');
                fireJQueryEvent(parent, 'show.bs.dropdown');
                fireJQueryEvent(parent, 'shown.bs.dropdown');
            }
            return;
        }

        // Clicks inside an open dropdown menu (e.g. selecting options in the
        // bulk edit form) must not collapse the menu. Only clicks outside any
        // open dropdown — or on a submit button, which navigates anyway —
        // should close it.
        if (e.target.closest('.open > .dropdown-menu')) return;

        // Click outside any dropdown → close all
        closeAllDropdowns(null);
    });

    // Escape key closes dropdowns
    document.addEventListener('keydown', function (e) {
        if (e.key === 'Escape') closeAllDropdowns(null);
    });

    /* jQuery plugin surface. Templates call $(el).dropdown('toggle') from inline
       onclick handlers, which bootstrap.min.js used to provide; without it jQuery
       raises "$(...).dropdown is not a function" and the handler dies. Route the
       call through the same open/close logic as a real click.

       The receiver differs per call site: the toggle itself (#dropdownMenu2), the
       .dropdown container (#test-pulldown), or the .dropdown-menu (#related_actions_N).
       closest() matches the element itself as well as its ancestors, so one lookup
       resolves all three to the element that carries .open.
    */
    if (typeof jQuery !== 'undefined') {
        jQuery.fn.dropdown = function (action) {
            return this.each(function () {
                var parent = this.closest('.dropdown, .btn-group, .dropup');
                if (!parent) return;
                var isOpen = parent.classList.contains('open');
                var open = action === 'show' ? true : (action === 'hide' ? false : !isOpen);
                if (open === isOpen) return;
                if (open) {
                    closeAllDropdowns(parent);
                    parent.classList.add('open');
                    fireJQueryEvent(parent, 'show.bs.dropdown');
                    fireJQueryEvent(parent, 'shown.bs.dropdown');
                } else {
                    parent.classList.remove('open');
                    fireJQueryEvent(parent, 'hide.bs.dropdown');
                    fireJQueryEvent(parent, 'hidden.bs.dropdown');
                }
            });
        };
    }
})();

/* ---- OS promo banner dismiss ----
   Persist the dismissal per-user (the form carries csrfmiddlewaretoken) and
   hide the banner instantly. Degrades to a normal form POST when JS is off.
*/
document.addEventListener('submit', function (e) {
    var form = e.target.closest('.os-message-dismiss-form');
    if (!form) return;
    e.preventDefault();
    var banner = form.closest('.announcement-banner');
    if (banner) {
        banner.style.transition = 'opacity 0.2s';
        banner.style.opacity = '0';
        setTimeout(function () { banner.remove(); }, 200);
    }
    fetch(form.action, {
        method: 'POST',
        body: new FormData(form),
        headers: { 'X-Requested-With': 'XMLHttpRequest' },
        credentials: 'same-origin',
    });
});

/* ---- GitHub star prompt ----
   Record the user's answer and hide the prompt. "Star on GitHub" lets the form
   submit normally into a new tab (the view records it and redirects to GitHub);
   "Later" / close is sent in the background. Degrades to plain POSTs without JS.
*/
document.addEventListener('submit', function (e) {
    var form = e.target.closest('.github-star-prompt-form');
    if (!form) return;
    var prompt = document.getElementById('github-star-prompt');
    if (prompt) {
        // Hide now, remove later: a form detached during its own submit event is not submitted.
        prompt.style.display = 'none';
        setTimeout(function () { prompt.remove(); }, 0);
    }
    if (form.classList.contains('github-star-prompt-star-form')) return;
    e.preventDefault();
    fetch(form.getAttribute('action'), {
        method: 'POST',
        body: new FormData(form),
        headers: { 'X-Requested-With': 'XMLHttpRequest' },
        credentials: 'same-origin',
    }).catch(function () {});  // best effort: the prompt simply shows again later
});

/* ---- Collapse shim ----
   Handles [data-toggle="collapse"] by toggling .in on the target element.
   CSS in tailwind.css:  .collapse { display:none }  .collapse.in { display:block }
*/
/* Animate a collapse target open/closed by sliding its height between 0 and
   its natural size, then settling to auto (open) or display:none via .in
   (closed). Falls back to an instant toggle when reduced motion is requested. */
function animateCollapse(target, toggle) {
    if (target._ddCollapsing) return;  // ignore clicks while mid-animation
    var willOpen = !target.classList.contains('in');
    if (toggle) toggle.setAttribute('aria-expanded', willOpen ? 'true' : 'false');

    if (window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
        target.classList.toggle('in', willOpen);
        return;
    }

    var DURATION = 250;
    var finished = false;
    target._ddCollapsing = true;

    if (willOpen) target.classList.add('in');     // make it measurable / visible

    // Animate height AND vertical padding together, so the panel collapses all
    // the way to 0 instead of stalling at the panel-body's padding "floor".
    var cs = getComputedStyle(target);
    var padTop = cs.paddingTop, padBottom = cs.paddingBottom;
    // In border-box (Tailwind's default) the height property already includes
    // padding, so animate to the full scrollHeight; only subtract in content-box.
    var fullH = cs.boxSizing === 'border-box'
        ? target.scrollHeight
        : target.scrollHeight - parseFloat(padTop) - parseFloat(padBottom);
    var contentH = fullH + 'px';
    var collapsed = { height: '0px', paddingTop: '0px', paddingBottom: '0px' };
    var expanded = { height: contentH, paddingTop: padTop, paddingBottom: padBottom };
    var from = willOpen ? collapsed : expanded;
    var to = willOpen ? expanded : collapsed;

    target.style.overflow = 'hidden';
    target.style.height = from.height;
    target.style.paddingTop = from.paddingTop;
    target.style.paddingBottom = from.paddingBottom;
    void target.offsetHeight;                     // force reflow so the transition runs
    target.style.transition = 'height ' + DURATION + 'ms ease, padding ' + DURATION + 'ms ease';
    target.style.height = to.height;
    target.style.paddingTop = to.paddingTop;
    target.style.paddingBottom = to.paddingBottom;

    function done() {
        if (finished) return;
        finished = true;
        if (!willOpen) target.classList.remove('in');  // hide before clearing styles
        target.style.transition = '';
        target.style.height = '';
        target.style.paddingTop = '';
        target.style.paddingBottom = '';
        target.style.overflow = '';
        target._ddCollapsing = false;
        target.removeEventListener('transitionend', onEnd);
    }
    function onEnd(ev) { if (ev.target === target && ev.propertyName === 'height') done(); }
    target.addEventListener('transitionend', onEnd);
    setTimeout(done, DURATION + 80);          // fallback if transitionend doesn't fire
}

document.addEventListener('click', function (e) {
    var toggle = e.target.closest('[data-toggle="collapse"]');
    if (!toggle) return;

    // Don't prevent default for links with real href (non-collapse)
    var targetSel = toggle.getAttribute('data-target')
                  || toggle.getAttribute('href');
    if (!targetSel || targetSel === '#') return;

    e.preventDefault();

    // Handle comma-separated targets (rare but possible)
    targetSel.split(',').forEach(function (sel) {
        sel = sel.trim();
        if (!sel) return;
        var target = document.querySelector(sel);
        if (target) {
            animateCollapse(target, toggle);
        }
    });
});

/* ---- Tooltip / Popover jQuery shims ----
   Replace Bootstrap tooltip/popover plugins with lightweight implementations.
   For has-popover elements, CSS ::after shows data-content on hover.
*/
(function waitForJQuery() {
    if (typeof jQuery === 'undefined') {
        // jQuery not loaded yet (unlikely since it's in <head>), retry
        return setTimeout(waitForJQuery, 50);
    }

    // $.fn.tooltip — Bootstrap-compatible shim replacing both Bootstrap and jQuery UI tooltip.
    // Supports: init (no-arg or options), 'show', 'hide', 'destroy', 'fixTitle'
    // Always override — jQuery UI tooltip doesn't support Bootstrap's string-action API.
    (function () {
        var TOOLTIP_CLASS = 'dd-tooltip';

        function createTooltipEl(text) {
            var tip = document.createElement('div');
            tip.className = TOOLTIP_CLASS;
            tip.textContent = text;
            tip.style.cssText =
                'position:absolute;z-index:1070;background:#333;color:#fff;' +
                'border-radius:4px;padding:4px 8px;font-size:12px;line-height:1.4;' +
                'white-space:nowrap;pointer-events:none;opacity:0;transition:opacity .15s;';
            document.body.appendChild(tip);
            return tip;
        }

        function positionTooltip(el, tip, placement) {
            var rect = el.getBoundingClientRect();
            tip.style.display = 'block';
            tip.style.opacity = '1';
            var tw = tip.offsetWidth, th = tip.offsetHeight;
            var gap = 6;
            if (placement === 'bottom') {
                tip.style.top = (rect.bottom + window.scrollY + gap) + 'px';
                tip.style.left = (rect.left + window.scrollX + rect.width / 2 - tw / 2) + 'px';
            } else if (placement === 'left') {
                tip.style.top = (rect.top + window.scrollY + rect.height / 2 - th / 2) + 'px';
                tip.style.left = (rect.left + window.scrollX - tw - gap) + 'px';
            } else if (placement === 'right') {
                tip.style.top = (rect.top + window.scrollY + rect.height / 2 - th / 2) + 'px';
                tip.style.left = (rect.right + window.scrollX + gap) + 'px';
            } else {
                // default: top
                tip.style.top = (rect.top + window.scrollY - th - gap) + 'px';
                tip.style.left = (rect.left + window.scrollX + rect.width / 2 - tw / 2) + 'px';
            }
        }

        function initTooltip(el, opts) {
            if (el._ddTooltip) return; // already initialized
            var placement = (opts && opts.placement) || el.getAttribute('data-placement') || 'top';
            // Save title and remove native tooltip to avoid double display
            var title = el.getAttribute('title') || el.getAttribute('data-original-title') || '';
            if (el.getAttribute('title')) {
                el.setAttribute('data-original-title', title);
                el.removeAttribute('title');
            }
            el._ddTooltip = { placement: placement, tip: null };
            el._ddTooltipShow = function () {
                var text = el.getAttribute('data-original-title') || '';
                if (!text) return;
                if (!el._ddTooltip.tip) {
                    el._ddTooltip.tip = createTooltipEl(text);
                } else {
                    el._ddTooltip.tip.textContent = text;
                }
                positionTooltip(el, el._ddTooltip.tip, el._ddTooltip.placement);
            };
            el._ddTooltipHide = function () {
                if (el._ddTooltip && el._ddTooltip.tip) {
                    el._ddTooltip.tip.style.opacity = '0';
                    el._ddTooltip.tip.style.display = 'none';
                }
            };
            el.addEventListener('mouseenter', el._ddTooltipShow);
            el.addEventListener('mouseleave', el._ddTooltipHide);
        }

        jQuery.fn.tooltip = function (action) {
            if (typeof action === 'object' || action === undefined) {
                // Init
                var opts = action || {};
                return this.each(function () { initTooltip(this, opts); });
            }
            return this.each(function () {
                var el = this;
                if (action === 'show') {
                    if (!el._ddTooltip) initTooltip(el, {});
                    if (el._ddTooltipShow) el._ddTooltipShow();
                } else if (action === 'hide') {
                    if (el._ddTooltipHide) el._ddTooltipHide();
                } else if (action === 'destroy') {
                    if (el._ddTooltip && el._ddTooltip.tip) {
                        el._ddTooltip.tip.remove();
                    }
                    if (el._ddTooltipShow) el.removeEventListener('mouseenter', el._ddTooltipShow);
                    if (el._ddTooltipHide) el.removeEventListener('mouseleave', el._ddTooltipHide);
                    // Restore native title
                    var orig = el.getAttribute('data-original-title');
                    if (orig) {
                        el.setAttribute('title', orig);
                        el.removeAttribute('data-original-title');
                    }
                    delete el._ddTooltip;
                    delete el._ddTooltipShow;
                    delete el._ddTooltipHide;
                } else if (action === 'fixTitle') {
                    // Re-read title attr (may have been changed by JS) into data-original-title
                    var t = el.getAttribute('title');
                    if (t) {
                        el.setAttribute('data-original-title', t);
                        el.removeAttribute('title');
                    }
                }
            });
        };
    })();

    // $.fn.popover — lightweight shim that shows/hides data-content
    if (!jQuery.fn.popover) {
        jQuery.fn.popover = function (action) {
            return this.each(function () {
                var el = this;
                var content = el.getAttribute('data-content');
                if (!content) return;
                // CSS already shows data-content on a hovered or focused .has-popover
                // (see .has-popover[data-content]:hover::after). Drawing this box too
                // put two copies of the same text on screen.
                if (el.classList.contains('has-popover')) return;

                if (action === 'show') {
                    // Create or show the popover element
                    var pop = el._ddPopover;
                    if (!pop) {
                        pop = document.createElement('div');
                        pop.className = 'dd-popover';
                        pop.textContent = content;
                        pop.style.cssText =
                            'position:absolute;z-index:1070;background:#fff;border:1px solid #ccc;' +
                            'border-radius:4px;padding:6px 10px;font-size:12px;box-shadow:0 2px 6px rgba(0,0,0,.15);' +
                            'white-space:nowrap;pointer-events:none;';
                        if (el.getAttribute('data-html') === 'true') {
                            pop.style.whiteSpace = 'pre';
                        }
                        document.body.appendChild(pop);
                        el._ddPopover = pop;
                    }
                    // Position near the element
                    var rect = el.getBoundingClientRect();
                    var placement = el.getAttribute('data-placement') || 'right';
                    pop.style.display = 'block';
                    if (placement === 'right') {
                        pop.style.top = (rect.top + window.scrollY + rect.height / 2 - 14) + 'px';
                        pop.style.left = (rect.right + window.scrollX + 6) + 'px';
                    } else if (placement === 'left') {
                        pop.style.top = (rect.top + window.scrollY + rect.height / 2 - 14) + 'px';
                        pop.style.left = (rect.left + window.scrollX - pop.offsetWidth - 6) + 'px';
                    } else if (placement === 'top') {
                        pop.style.top = (rect.top + window.scrollY - pop.offsetHeight - 6) + 'px';
                        pop.style.left = (rect.left + window.scrollX + rect.width / 2 - pop.offsetWidth / 2) + 'px';
                    } else {
                        pop.style.top = (rect.bottom + window.scrollY + 6) + 'px';
                        pop.style.left = (rect.left + window.scrollX + rect.width / 2 - pop.offsetWidth / 2) + 'px';
                    }
                } else if (action === 'hide') {
                    if (el._ddPopover) el._ddPopover.style.display = 'none';
                } else if (action === 'destroy') {
                    if (el._ddPopover) {
                        el._ddPopover.remove();
                        el._ddPopover = null;
                    }
                }
            });
        };
    }

    // $.fn.highlight — no-op shim (jquery-highlight plugin removed)
    // Templates still call $('body').highlight(term); this prevents errors.
    if (!jQuery.fn.highlight) {
        jQuery.fn.highlight = function () { return this; };
    }

    // $.cookie — read-only shim (jquery-cookie plugin removed). Pages opened
    // from search results still read the "highlight" cookie with it; without
    // it they threw "$.cookie is not a function" and stopped running their
    // other scripts.
    if (!jQuery.cookie) {
        jQuery.cookie = function (name) {
            var match = document.cookie.split('; ').find(function (part) {
                return part.indexOf(name + '=') === 0;
            });
            if (!match) return undefined;
            try { return decodeURIComponent(match.slice(name.length + 1).replace(/\+/g, ' ')); } catch (e) { return undefined; }
        };
    }

})();


/* ============================================================
   Vanilla JS initialization (no jQuery dependency)
   ============================================================ */
document.addEventListener('DOMContentLoaded', function () {

    // ---- Popovers written with data-html="true" ----
    // The CSS tooltip and the popover shim both show data-content as plain
    // text. Turn the <br> of these popovers into line breaks and drop their
    // <b> tags; anything else, such as markup in an endpoint or a title,
    // stays literal text.
    // A popover's title was its Bootstrap heading. Left as a native title it
    // opened a second, browser-drawn tooltip (with raw markup in it) beside the
    // CSS one, so it becomes the CSS tooltip's first line instead.
    document.querySelectorAll('.has-popover[data-content][title], .has-popover[data-content][data-original-title]').forEach(function (el) {
        var heading = (el.getAttribute('title') || el.getAttribute('data-original-title') || '');
        // Parse into a <template>, never a plain element: a title can hold
        // user-supplied markup (finding template titles, for one), and markup
        // parsed into a document-owned element runs handlers such as
        // <img onerror>. Template content is inert, so this only strips tags.
        var holder = document.createElement('template');
        holder.innerHTML = heading;
        heading = holder.content.textContent.replace(/\s+/g, ' ').trim();
        el.removeAttribute('title');
        el.removeAttribute('data-original-title');
        if (!heading) return;
        var content = el.getAttribute('data-content');
        if (content.indexOf(heading) === 0) return;
        var sep = el.getAttribute('data-html') === 'true' ? '<br>' : ': ';
        el.setAttribute('data-content', heading + sep + content);
    });
    document.querySelectorAll('.has-popover[data-html="true"][data-content]').forEach(function (el) {
        var text = el.getAttribute('data-content')
            .replace(/<\/?b>/gi, '')
            .split(/<br\s*\/?>/i)
            .map(function (line) { return line.replace(/\s+/g, ' ').trim(); })
            .filter(Boolean)
            .join('\n');
        el.setAttribute('data-content', text);
    });

    // ---- Accessibility: make .has-popover help icons keyboard-focusable ----
    document.querySelectorAll('.has-popover[data-content]').forEach(function (el) {
        if (!el.hasAttribute('tabindex')) el.setAttribute('tabindex', '0');
        if (!el.hasAttribute('role')) el.setAttribute('role', 'img');
        if (!el.getAttribute('aria-label') && el.getAttribute('data-content')) {
            el.setAttribute('aria-label', el.getAttribute('data-content'));
        }
    });

    // ---- Back-to-top button ----
    var toTop = document.createElement('a');
    toTop.id = 'toTop';
    toTop.title = 'Back to Top';
    toTop.setAttribute('aria-label', 'Back to Top');
    toTop.className = 'btn btn-primary btn-circle';
    toTop.innerHTML = '<i class="fa-solid fa-arrow-up fa-fw"></i>';
    toTop.style.display = 'none';
    document.body.appendChild(toTop);

    window.addEventListener('scroll', function () {
        toTop.style.display = window.scrollY > 300 ? '' : 'none';
    });

    toTop.addEventListener('click', function (e) {
        e.preventDefault();
        window.scrollTo({ top: 0, behavior: 'smooth' });
    });

    // ---- File upload auto-submit ----
    document.querySelectorAll('form#replace_risk_file input[type="file"], div.controls.file input').forEach(function (el) {
        el.addEventListener('change', function () {
            this.closest('form').submit();
        });
    });

    // ---- Accept all findings checkboxes ----
    document.querySelectorAll('a.accept-all-findings').forEach(function (el) {
        el.addEventListener('click', function (e) {
            e.preventDefault();
            document.querySelectorAll('ul#id_accepted_findings input').forEach(function (cb) {
                cb.checked = true;
            });
        });
    });

    // ---- Alert auto-dismiss (fade out after 20s) ----
    setTimeout(function () {
        document.querySelectorAll('.alert-dismissible:not(.announcement-banner)').forEach(function (el) {
            el.classList.add('fade-out');
            setTimeout(function () { el.remove(); }, 350);
        });
    }, 20000);

    // ---- Auto-focus first form field ----
    var content = document.getElementById('base-content');
    if (content) {
        var form = content.querySelector('form');
        if (form) {
            var focusable = form.querySelector(
                'input:not([type=hidden]):not([type=submit]):not([type=checkbox]):not(.datepicker), select, textarea'
            );
            // Skip filter inputs, quick-add inputs, and specific textareas
            if (focusable &&
                !focusable.closest('.filters') &&
                focusable.id !== 'id_entry' &&
                focusable.id !== 'quick_add_finding' &&
                focusable.tagName !== 'BUTTON') {
                focusable.focus();
            }
        }
    }

    // ---- Progress crumbs smooth scroll ----
    var progressCrumbs = document.getElementById('progress-crumbs');
    if (progressCrumbs) {
        progressCrumbs.addEventListener('click', function (e) {
            var link = e.target.closest('a');
            if (link) {
                e.preventDefault();
                var href = link.getAttribute('href');
                var target = document.querySelector(href);
                if (target) {
                    window.scrollTo({
                        top: target.offsetTop - 55,
                        behavior: 'smooth'
                    });
                }
            }
        });
    }

    // ---- Flatpickr datepicker init ----
    if (typeof flatpickr !== 'undefined') {
        flatpickr('.datepicker', { dateFormat: 'Y-m-d', allowInput: true });
    }

    // ---- Re-initialize third-party plugins after htmx content swaps ----
    document.body.addEventListener('htmx:afterSwap', function (evt) {
        // Re-init datepickers in swapped content
        var pickers = evt.detail.target.querySelectorAll('.datepicker');
        if (pickers.length && typeof flatpickr !== 'undefined') {
            flatpickr(pickers, { dateFormat: 'Y-m-d', allowInput: true });
        }
        // Re-init DataTables in swapped content
        var tables = evt.detail.target.querySelectorAll('table.dataTable');
        if (tables.length && typeof jQuery !== 'undefined' && jQuery.fn.DataTable) {
            tables.forEach(function (t) { jQuery(t).DataTable(); });
        }
    });
});

$.fn.serializeObject = function()
{
    var o = {};
    var a = this.serializeArray();
    $.each(a, function() {
        if (o[this.name] !== undefined && o[this.name] != 'csrfmiddlewaretoken') {
            if (!o[this.name].push) {
                o[this.name] = [o[this.name]];
            }
            o[this.name].push(this.value || '');
        } else {
            o[this.name] = this.value || '';
        }
    });
    return o;
};

//methods removed in django 3.1. we copy them here to keep this popup thing working
// but this definately needs a rework, but with UI v2 in the works this is acceptable
function id_to_windowname(text) {
    text = text.replace(/\./g, '__dot__');
    text = text.replace(/\-/g, '__dash__');
    return text;
}

function windowname_to_id(text) {
    text = text.replace(/__dot__/g, '.');
    text = text.replace(/__dash__/g, '-');
    return text;
}

function emptyEndpoints(win) {
    var name = windowname_to_id(win.name);
    var elem = document.getElementById(name);
    if (elem) elem.innerHTML = '';
}

function html_unescape(text) {
    // Unescape a string that was escaped using django.utils.html.escape.
    text = text.replace(/&lt;/g, '<');
    text = text.replace(/&gt;/g, '>');
    text = text.replace(/&quot;/g, '"');
    text = text.replace(/&#39;/g, "'");
    text = text.replace(/&amp;/g, '&');
    return text;
}

function dismissAddAnotherPopupDojo(win, newId, newRepr) {
    // newId and newRepr are expected to have previously been escaped by
    // django.utils.html.escape.
    newId = html_unescape(newId);
    newRepr = html_unescape(newRepr);
    var name = windowname_to_id(win.name);
    var elem = document.getElementById(name);
    var o;
    if (elem) {
        var elemName = elem.nodeName.toUpperCase();
        if (elemName === 'SELECT') {
            var existing = elem.querySelector("option[value='" + newId + "']");
            if (!existing) {
                o = new Option(newRepr, newId);
                elem.options[elem.options.length] = o;
                o.selected = true;
            } else {
                existing.selected = true;
            }
        } else if (elemName === 'INPUT') {
            if (elem.className.indexOf('vManyToManyRawIdAdminField') !== -1 && elem.value) {
                elem.value += ',' + newId;
            } else {
                elem.value = newId;
            }
        }
    } else {
        var toId = name + "_to";
        o = new Option(newRepr, newId);
        SelectBox.add_to_cache(toId, o);
        SelectBox.redisplay(toId);
    }
}

// punchcard() function moved to metrics.js (Chart.js bubble chart)

function togglePassVisibility() {
    var passwdInput = document.getElementById("id_password");
    var toggleBox = document.getElementById("toggleBox");

    // swap password
    if (passwdInput.type === "password") {
        passwdInput.type = "text";
        toggleBox.innerHTML = "<i class='fa-solid fa-eye-slash'></i>\
        <span>Hide Password</span>";
    } else {
        passwdInput.type = "password";
        toggleBox.innerHTML = "<i class='fa-solid fa-eye'></i>\
        <span>Show Password</span>";
    }
}


// Parse a string that contains HTML to retrieve value from the HTML tag or Attribute, returning only a TEXT version.
// The htmlTagAttributValye is optional, and if supplied, then this function will look within the HTML tag attributes to
// return the value. Example htmlTagAttributValye ( data-content=****** )
// This function is used in the product.html,  view_product_details adn engagements_all for proper DataTables exports.
function getDojoExportValueFromTag(htmlString, tag, htmlTagAttribValue){
    parser = new DOMParser();
    doc = parser.parseFromString(htmlString.toString(), "text/html");
    var tags = doc.getElementsByTagName(tag.toString());
    var l = tags.length;
    var tagsValueArray = [];
    var exportValue = "";
    if (htmlTagAttribValue) {
        for (i = 0; i < l; i++) {
            var tempAttribValue = tags[i].getAttribute(htmlTagAttribValue.toString());
            // Only append values if they are not null, empty or NaN
            if (tempAttribValue) {
                tagsValueArray.push(tempAttribValue);
            }
        }
        exportValue = tagsValueArray;
    }
    else {
        if (l >= 1) {
            // Iterate through all HTML tags and append the return values to the array
            for (i = 0; i < l; i++) {
                tagsValueArray.push(tags[i].textContent);
            }
            exportValue = tagsValueArray;
        }
    else {
        exportValue = htmlString;
    }}

    // Replace by a space any HTML tags that might still be in the string
    return exportValue.toString().replace(/<\/?[^>]+(>|$)/g, " ");
}

generateGUID = (typeof(window.crypto) != 'undefined' &&
                typeof(window.crypto.getRandomValues) != 'undefined') ?
    function() {
        // If we have a cryptographically secure PRNG, use that
        // https://stackoverflow.com/questions/6906916/collisions-when-generating-uuids-in-javascript
        var buf = new Uint16Array(8);
        window.crypto.getRandomValues(buf);
        var S4 = function(num) {
            var ret = num.toString(16);
            while(ret.length < 4){
                ret = "0"+ret;
            }
            return ret;
        };
        return (S4(buf[0])+S4(buf[1])+"-"+S4(buf[2])+"-"+S4(buf[3])+"-"+S4(buf[4])+"-"+S4(buf[5])+S4(buf[6])+S4(buf[7]));
    }

    :

    function() {
        // Otherwise, just use Math.random
        // https://stackoverflow.com/questions/105034/how-to-create-a-guid-uuid-in-javascript/2117523#2117523
        return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, function(c) {
            var r = Math.random()*16|0, v = c == 'x' ? r : (r&0x3|0x8);
            return v.toString(16);
        });
    };

    var absolutePath = function(href) {
        var link = document.createElement("a");
        link.href = href;
        return link.href;
    }

function clear_form(form){
    var formEl = (form instanceof HTMLElement) ? form : form[0]; // Handle both DOM and jQuery
    formEl.querySelectorAll('input, select, textarea').forEach(function(el) {
        switch(el.type) {
            case 'number':
            case 'password':
            case 'select-one':
            case 'text':
            case 'textarea':
                el.value = '';
                break;
            case 'checkbox':
            case 'radio':
                el.checked = false;
                break;
            case 'select-multiple':
                // Clear select2 widgets (requires jQuery for select2 API)
                if (typeof jQuery !== 'undefined' && jQuery(el).hasClass('select2-hidden-accessible')) {
                    jQuery(el).data('select2').$container.find('.select2-selection__choice').remove();
                }
                // Clear selected options
                Array.from(el.options).forEach(function(opt) { opt.selected = false; });
                el.dispatchEvent(new Event('change'));
                break;
        }
    });
}


/* Bulk edit: show how many findings are selected next to the Bulk Edit button.
   The pages' own handlers show and hide the bar; this only keeps the count. */
(function () {
    function updateBulkCount() {
        var bar = document.getElementById('bulk_edit_menu');
        if (!bar || !bar.dataset.countLabel) return;
        var count = document.querySelectorAll('input.select_one:checked').length;
        var badge = bar.querySelector('.bulk-count');
        if (!badge) {
            badge = document.createElement('span');
            badge.className = 'bulk-count';
            badge.setAttribute('aria-live', 'polite');
            // Right after the Bulk Edit button when it sits directly in the bar.
            var anchor = bar.querySelector(':scope > .btn-toolbar, :scope > .dropdown-toggle');
            if (anchor) {
                anchor.after(badge);
            } else {
                bar.append(badge);
            }
        }
        badge.textContent = count ? bar.dataset.countLabel.replace('{count}', count) : '';
    }
    document.addEventListener('change', function (e) {
        if (e.target.matches && e.target.matches('input.select_one, #select_all')) setTimeout(updateBulkCount, 0);
    });
    document.addEventListener('click', function (e) {
        if (e.target.matches && e.target.matches('input.select_one, #select_all')) setTimeout(updateBulkCount, 0);
    });
    document.addEventListener('DOMContentLoaded', updateBulkCount);
})();

/* Bulk edit: Cancel closes the menu and leaves the form as it was. */
document.addEventListener('click', function (e) {
    var cancel = e.target.closest && e.target.closest('[data-bulk-cancel]');
    if (!cancel) return;
    var holder = cancel.closest('.dropdown, .btn-group, .dropup, #bulk_edit_menu');
    if (holder) holder.classList.remove('open');
    var toggle = holder && holder.querySelector('.dropdown-toggle');
    if (toggle) {
        toggle.setAttribute('aria-expanded', 'false');
        toggle.focus();
    }
}, true); // capture: the findings list stops clicks inside .dropdown-menu from bubbling

/* Collapsible sidebar: a narrow icon rail. The rail keeps its width; each
   icon names itself in a tooltip. An icon with a submenu shows it in a flyout
   beside the rail on hover (ArrowRight or ArrowDown from the keyboard, a first
   tap on touch), and clicking the icon opens the submenu's first page. The
   choice is kept in localStorage; base.html applies it before paint. */
(function () {
    var KEY = 'dd-sidebar-collapsed';
    var root = document.documentElement;
    var OPEN_DELAY = 80;
    var CLOSE_DELAY = 250;

    var sidebar, tip, flyout;
    var flyoutFor = null; // the rail link whose submenu is in the flyout
    var openTimer = null;
    var closeTimer = null;

    function isCollapsed() {
        return root.classList.contains(KEY);
    }

    function sync(button) {
        var collapsed = isCollapsed();
        var label = collapsed ? button.dataset.labelExpand : button.dataset.labelCollapse;
        button.setAttribute('aria-expanded', collapsed ? 'false' : 'true');
        button.setAttribute('aria-label', label);
        button.removeAttribute('title'); // the rail tooltip names it; a title would show a second one
        var text = button.querySelector('span');
        if (text) text.textContent = label;
    }

    // A top-level rail link: a direct nav link, a submenu's parent link, or the toggle.
    function railLink(el) {
        if (!sidebar || !el || !el.closest) return null;
        var link = el.closest('#dd-sidebar nav a, #dd-sidebar-toggle');
        if (!link || !sidebar.contains(link)) return null;
        if (link.closest('div[x-data] > div')) return null; // an inline submenu entry
        return link;
    }

    function submenuOf(link) {
        var group = link.parentElement;
        if (!group || !group.matches('div[x-data]')) return null;
        var menu = link.nextElementSibling;
        return menu && menu.tagName === 'DIV' ? menu : null;
    }

    function labelOf(link) {
        var span = link.querySelector('span');
        var text = span ? span.textContent : link.getAttribute('aria-label');
        return (text || '').trim();
    }

    function firstPage(link) {
        var menu = submenuOf(link);
        var first = menu && menu.querySelector('a[href]');
        return first ? first.getAttribute('href') : null;
    }

    function railItems() {
        return Array.prototype.filter.call(
            sidebar.querySelectorAll('nav a, #dd-sidebar-toggle'),
            function (a) { return railLink(a) === a; }
        );
    }

    function besideRail(el, link, alignTop) {
        var rail = sidebar.getBoundingClientRect();
        var rect = link.getBoundingClientRect();
        var top = alignTop ? rect.top - 6 : rect.top + rect.height / 2 - el.offsetHeight / 2;
        top = Math.max(8, Math.min(top, window.innerHeight - el.offsetHeight - 8));
        var rtl = getComputedStyle(sidebar).direction === 'rtl'; // the rail sits on the right
        el.style.left = (rtl ? rail.left - 8 - el.offsetWidth : rail.right + 8) + 'px';
        el.style.top = top + 'px';
    }

    function showTip(link) {
        var label = labelOf(link);
        if (!label || flyoutFor === link) return;
        tip.textContent = label;
        besideRail(tip, link, false);
        tip.classList.add('is-shown');
    }

    function hideTip() {
        tip.classList.remove('is-shown');
    }

    function closeFlyout(refocus) {
        clearTimeout(openTimer);
        clearTimeout(closeTimer);
        if (!flyoutFor) return;
        var link = flyoutFor;
        flyoutFor = null;
        link.classList.remove('dd-rail-open');
        link.setAttribute('aria-expanded', 'false');
        flyout.classList.remove('is-shown');
        flyout.hidden = true;
        if (refocus) link.focus();
    }

    function openFlyout(link, focusFirst) {
        var menu = submenuOf(link);
        if (!menu) return;
        clearTimeout(closeTimer);
        if (flyoutFor === link) {
            if (focusFirst) focusIn(0);
            return;
        }
        closeFlyout(false);
        hideTip();
        flyout.textContent = '';
        var title = document.createElement('div');
        title.className = 'dd-rail-flyout-title';
        title.textContent = labelOf(link);
        flyout.appendChild(title);
        flyout.setAttribute('aria-label', labelOf(link));
        Array.prototype.forEach.call(menu.children, function (child) {
            if (child.tagName === 'A') {
                var a = document.createElement('a');
                a.href = child.getAttribute('href');
                a.textContent = child.textContent.trim();
                flyout.appendChild(a);
            } else if (child.tagName === 'DIV') {
                flyout.appendChild(document.createElement('hr'));
            }
        });
        flyoutFor = link;
        link.classList.add('dd-rail-open');
        link.setAttribute('aria-expanded', 'true');
        flyout.hidden = false;
        besideRail(flyout, link, true);
        flyout.classList.add('is-shown');
        if (focusFirst) focusIn(0);
    }

    function flyoutLinks() {
        return flyout.querySelectorAll('a');
    }

    function focusIn(index) {
        var links = flyoutLinks();
        if (links.length) links[(index + links.length) % links.length].focus();
    }

    function scheduleClose() {
        clearTimeout(openTimer);
        clearTimeout(closeTimer);
        closeTimer = setTimeout(function () { closeFlyout(false); }, CLOSE_DELAY);
    }

    function build() {
        tip = document.createElement('div');
        tip.className = 'dd-rail-tip';
        tip.setAttribute('aria-hidden', 'true');
        document.body.appendChild(tip);

        flyout = document.createElement('div');
        flyout.className = 'dd-rail-flyout';
        flyout.setAttribute('role', 'group');
        flyout.hidden = true;
        document.body.appendChild(flyout);

        railItems().forEach(function (link) {
            if (submenuOf(link)) {
                link.setAttribute('aria-haspopup', 'true');
                link.setAttribute('aria-expanded', 'false');
            }
        });

        // Hover: a submenu icon opens its flyout, any other icon shows its tooltip.
        sidebar.addEventListener('mouseover', function (e) {
            if (!isCollapsed()) return;
            var link = railLink(e.target);
            if (!link) return;
            if (submenuOf(link)) {
                clearTimeout(closeTimer);
                clearTimeout(openTimer);
                openTimer = setTimeout(function () { openFlyout(link, false); }, flyoutFor ? 0 : OPEN_DELAY);
            } else {
                if (flyoutFor) scheduleClose();
                showTip(link);
            }
        });
        sidebar.addEventListener('mouseout', function (e) {
            if (!isCollapsed()) return;
            var link = railLink(e.target);
            if (!link || link.contains(e.relatedTarget)) return;
            hideTip();
            if (submenuOf(link)) scheduleClose();
        });
        flyout.addEventListener('mouseenter', function () { clearTimeout(closeTimer); });
        flyout.addEventListener('mouseleave', scheduleClose);

        // Keyboard focus names the icon too.
        sidebar.addEventListener('focusin', function (e) {
            if (!isCollapsed()) return;
            var link = railLink(e.target);
            if (link && link !== flyoutFor) showTip(link);
        });
        sidebar.addEventListener('focusout', hideTip);

        // Touch has no hover, so the first tap on a submenu icon shows its flyout.
        var lastPointer = 'mouse';
        document.addEventListener('pointerdown', function (e) { lastPointer = e.pointerType; }, true);

        // Clicking (or Enter on) a submenu icon opens the submenu's first page
        // instead of toggling the hidden inline submenu. Capture phase, so
        // Alpine's own toggle never runs.
        document.addEventListener('click', function (e) {
            if (!isCollapsed()) return;
            var link = railLink(e.target);
            if (link && submenuOf(link)) {
                e.preventDefault();
                e.stopPropagation();
                clearTimeout(openTimer);
                var touchFirstTap = lastPointer === 'touch' && e.detail !== 0 && flyoutFor !== link;
                var href = firstPage(link);
                if (touchFirstTap || !href) {
                    openFlyout(link, false);
                } else if (e.metaKey || e.ctrlKey || e.shiftKey || e.button === 1) {
                    window.open(href, '_blank', 'noopener');
                } else {
                    window.location.assign(href);
                }
                return;
            }
            if (flyoutFor && !flyout.contains(e.target)) closeFlyout(false);
        }, true);

        flyout.addEventListener('keydown', function (e) {
            var links = Array.prototype.slice.call(flyoutLinks());
            var at = links.indexOf(document.activeElement);
            if (e.key === 'Escape') {
                e.preventDefault();
                closeFlyout(true);
            } else if (e.key === 'ArrowDown') {
                e.preventDefault();
                focusIn(at + 1);
            } else if (e.key === 'ArrowUp') {
                e.preventDefault();
                focusIn(at - 1);
            } else if (e.key === 'Tab') {
                // The flyout sits at the end of <body>: hand focus back to the rail.
                var owner = flyoutFor;
                if (e.shiftKey && at === 0) {
                    e.preventDefault();
                    closeFlyout(true);
                } else if (!e.shiftKey && at === links.length - 1) {
                    e.preventDefault();
                    var items = railItems();
                    var next = items[items.indexOf(owner) + 1];
                    closeFlyout(false);
                    (next || owner).focus();
                }
            }
        });
        sidebar.addEventListener('keydown', function (e) {
            if (!isCollapsed()) return;
            var link = railLink(e.target);
            if (e.key === 'Escape' && flyoutFor) {
                e.preventDefault();
                closeFlyout(true);
            } else if ((e.key === 'ArrowRight' || e.key === 'ArrowDown') && link && submenuOf(link)) {
                // From the keyboard, the arrow keys open the submenu.
                e.preventDefault();
                openFlyout(link, true);
            }
        });

        sidebar.addEventListener('scroll', function () { hideTip(); closeFlyout(false); }, { passive: true });
        window.addEventListener('resize', function (e) {
            if (!e.isTrusted) return; // the toggle's own re-measure nudge
            hideTip();
            closeFlyout(false);
        });
    }

    document.addEventListener('DOMContentLoaded', function () {
        sidebar = document.getElementById('dd-sidebar');
        var button = document.getElementById('dd-sidebar-toggle');
        if (!sidebar || !button) return;
        build();
        sync(button);
        button.addEventListener('click', function () {
            var collapsed = root.classList.toggle(KEY);
            try { localStorage.setItem(KEY, collapsed ? '1' : '0'); } catch (e) {}
            hideTip();
            closeFlyout(false);
            sync(button);
            if (collapsed) showTip(button);
            // Let the page's tables and charts re-measure the wider content area.
            setTimeout(function () { window.dispatchEvent(new Event('resize')); }, 220);
        });
    });
})();

/* List toolbars: the page links that sit above a list move into the top row
   of its card, beside the DataTables Columns, Export and Search controls, and
   that row sticks under the top bar while the list scrolls. A sticky row
   needs a card that does not scroll, so sideways scrolling moves from the
   card (.table-responsive) to a wrapper around the table alone. */
(function () {
    'use strict';
    // Django admin's jquery.init.js later calls jQuery.noConflict(true), which drops the global on form pages.
    var jQuery = window.jQuery;

    function nextTable(node) {
        var tables = document.querySelectorAll('table');
        for (var i = 0; i < tables.length; i++) {
            if (tables[i].closest('.dd-sticky-head')) continue; // a header copy, not a list
            if (node.compareDocumentPosition(tables[i]) & Node.DOCUMENT_POSITION_FOLLOWING) return tables[i];
        }
        return null;
    }

    // Sideways scroll on the table alone, so the card around it can let a row stick.
    function scrollTableAlone(table) {
        var wrap = table.parentElement;
        if (!wrap.classList.contains('dd-table-scroll')) {
            wrap = document.createElement('div');
            wrap.className = 'dd-table-scroll';
            table.parentElement.insertBefore(wrap, table);
            wrap.appendChild(table);
        }
        var card = wrap.closest('.table-responsive');
        if (card) card.classList.add('dd-sticky-host');
    }

    function toolbarFor(table) {
        // With DataTables the bar leads its container (its CSS is scoped to it);
        // otherwise it sits just before the table, or before the table's scroll wrapper.
        var dt = table.closest('.dt-container');
        var anchor = dt ? dt.firstChild : (table.closest('.dd-table-scroll') || table);
        var host = dt || anchor.parentElement;
        var bar = host.querySelector(':scope > .dd-list-toolbar');
        if (!bar) {
            bar = document.createElement('div');
            bar.className = 'dd-list-toolbar';
            bar.innerHTML = '<div class="dd-list-tools"></div><div class="dd-list-paging"></div>';
            host.insertBefore(bar, anchor);
        }
        return bar;
    }

    function adoptDataTable(table) {
        var container = table.closest('.dt-container');
        if (!container || table.closest('.modal')) return;
        var controls = Array.prototype.filter.call(
            container.querySelectorAll('.dt-buttons, .dt-search'),
            function (el) { return !table.contains(el); }
        );
        scrollTableAlone(table);
        if (!controls.length) return;
        var bar = toolbarFor(table);
        stickyHead(table, bar);
        var tools = bar.querySelector('.dd-list-tools');
        controls.forEach(function (el) {
            var cell = el.parentElement;
            tools.appendChild(el);
            compactSearch(el);
            // Newer DataTables layouts leave an empty row behind.
            var row = cell && cell.closest('.dt-layout-row');
            if (row && !row.querySelector('.dt-layout-cell *')) row.remove();
        });
    }

    // The search label becomes the box's placeholder (the label stays for
    // screen readers), so the box sits on the same row as the buttons.
    function compactSearch(el) {
        if (el.classList.contains('dt-buttons')) {
            // Narrow toolbars show these buttons as icons, so each keeps its name as a tooltip.
            el.querySelectorAll('.dt-button').forEach(function (b) {
                if (!b.title) b.title = b.textContent.replace(/[▼\s]+$/, '').trim();
            });
            return;
        }
        if (!el.classList.contains('dt-search')) return;
        var label = el.querySelector('label');
        var input = el.querySelector('input');
        if (!label || !input) return;
        // "Filter this page": it narrows the rows already shown, which is not
        // what the search box in the top bar does, so it must not read the same.
        var name = document.body.getAttribute('data-dd-filter-label') || label.textContent.replace(/[:\s]+$/, '');
        input.placeholder = name;
        label.textContent = name;
        label.classList.add('sr-only');
        el.classList.add('dd-list-filter');
    }

    // Each page number learns how far it is from the current page, so a
    // narrow toolbar can drop the far ones (CSS) instead of wrapping.
    function markPageDistance(nav) {
        var items = nav.querySelectorAll('.pagination > li');
        var current = nav.querySelector('.pagination > li.active');
        var cur = current ? parseInt(current.textContent, 10) : NaN;
        items.forEach(function (li) {
            var n = parseInt(li.textContent.trim(), 10);
            if (li.querySelector('.btn-group')) return;
            if (!isNaN(n) && /^\d+$/.test(li.textContent.trim())) {
                li.dataset.ddDist = isNaN(cur) ? 0 : Math.min(Math.abs(n - cur), 9);
            } else if (li.textContent.trim() === '...') {
                li.dataset.ddDist = 9;
            }
        });
    }

    function adoptPaging(nav) {
        var table = nextTable(nav);
        if (!table || table.closest('.modal')) return;
        if (!nav.querySelector('li')) {
            // One page: no links to show, and no empty toolbar for them.
            var lone = nav.parentElement;
            nav.remove();
            if (lone && !lone.children.length && !lone.textContent.trim()) lone.remove();
            if (!table.closest('.dt-container')) scrollTableAlone(table);
            return;
        }
        var bar = toolbarFor(table);
        var holder = nav.parentElement;
        nav.classList.remove('pull-right');
        bar.querySelector('.dd-list-paging').appendChild(nav);
        markPageDistance(nav);
        if (holder && !holder.children.length && !holder.textContent.trim()) holder.remove();
        if (!table.closest('.dt-container')) scrollTableAlone(table);
        stickyHead(table, bar);
    }

    /* The column headers follow the toolbar down the page. The table scrolls
       sideways inside its own wrapper, so its real header cannot stick to the
       page; a copy hangs under the toolbar once the real one has scrolled
       away, keeps its columns' widths and sideways position, and hands every
       click (sorting, select all) to the real header. */
    function pathTo(root, node) {
        var path = [];
        while (node && node !== root) {
            path.unshift(Array.prototype.indexOf.call(node.parentElement.children, node));
            node = node.parentElement;
        }
        return node === root ? path : null;
    }

    function follow(root, path) {
        var node = root;
        for (var i = 0; node && i < path.length; i++) node = node.children[path[i]];
        return node;
    }

    function stickyHead(table, bar) {
        var thead = table.tHead;
        var wrap = table.closest('.dd-table-scroll');
        if (!thead || !wrap || table.dataset.ddStickyHead) return;
        table.dataset.ddStickyHead = '1';

        var menuOpen = false;
        var holder = document.createElement('div');
        holder.className = 'dd-sticky-head';
        holder.hidden = true;
        var copy = document.createElement('table');
        holder.appendChild(copy);
        bar.appendChild(holder);

        function rebuild() {
            copy.className = table.className + ' dd-sticky-head-table';
            copy.textContent = '';
            var head = thead.cloneNode(true);
            head.querySelectorAll('[id]').forEach(function (el) { el.removeAttribute('id'); });
            head.querySelectorAll('a, button, input, select, textarea, [tabindex]').forEach(function (el) {
                el.setAttribute('tabindex', '-1');
            });
            copy.appendChild(head);
            copy.setAttribute('aria-hidden', 'true');
            measure();
        }

        function measure() {
            var real = thead.querySelectorAll('tr');
            var mine = copy.tHead ? copy.tHead.querySelectorAll('tr') : [];
            copy.style.width = table.getBoundingClientRect().width + 'px';
            for (var r = 0; r < real.length && r < mine.length; r++) {
                mine[r].style.height = real[r].getBoundingClientRect().height + 'px';
                for (var c = 0; c < real[r].cells.length && c < mine[r].cells.length; c++) {
                    var w = real[r].cells[c].getBoundingClientRect().width + 'px';
                    var cell = mine[r].cells[c];
                    cell.style.width = w;
                    cell.style.minWidth = w;
                    cell.style.maxWidth = w;
                }
            }
            var barBox = bar.getBoundingClientRect();
            var wrapBox = wrap.getBoundingClientRect();
            holder.style.left = (wrapBox.left - barBox.left) + 'px';
            holder.style.width = wrap.clientWidth + 'px';
            holder.scrollLeft = wrap.scrollLeft;
        }

        function place() {
            var barBottom = bar.getBoundingClientRect().bottom;
            var headBox = thead.getBoundingClientRect();
            // Whatever the page scrolls into view (a focused row, a link to an
            // anchor) lands below the stuck bars, not under them.
            var stack = parseFloat(getComputedStyle(bar).top) + bar.offsetHeight + headBox.height;
            document.documentElement.style.setProperty('--dd-sticky-stack', Math.round(stack) + 'px');
            var tableBottom = table.getBoundingClientRect().bottom;
            // While a menu of the real header is open, the copy steps aside so it never covers it.
            var show = !menuOpen && headBox.top < barBottom && tableBottom > barBottom + headBox.height;
            if (show && holder.hidden) {
                holder.hidden = false;
                measure();
            } else if (!show) {
                holder.hidden = true;
            }
        }

        var ticking = false;
        function onScroll() {
            if (ticking) return;
            ticking = true;
            requestAnimationFrame(function () { ticking = false; place(); });
        }

        wrap.addEventListener('scroll', function () { holder.scrollLeft = wrap.scrollLeft; }, { passive: true });
        window.addEventListener('scroll', onScroll, { passive: true });
        window.addEventListener('resize', function () { if (!holder.hidden) measure(); place(); });

        holder.addEventListener('click', function (e) {
            var cell = e.target.closest('th, td');
            if (!cell || !copy.contains(cell)) return;
            var path = pathTo(copy.tHead, e.target);
            var target = path && follow(thead, path);
            if (!target) return;
            e.preventDefault();
            e.stopPropagation();
            if (target.closest('.dropdown-toggle, .dropdown')) {
                // A menu in the header opens where it lives: bring the real header back first.
                window.scrollBy(0, thead.getBoundingClientRect().top - bar.getBoundingClientRect().bottom);
            }
            target.click();
        });

        if (window.jQuery) {
            jQuery(table).on('draw.dt column-visibility.dt column-sizing.dt', function () {
                setTimeout(function () { rebuild(); place(); }, 0);
            });
            // Select all and other header controls change state in place.
            jQuery(thead).on('change', function () { rebuild(); });
            jQuery(thead).on('shown.bs.dropdown', function () { menuOpen = true; place(); })
                .on('hidden.bs.dropdown', function () { menuOpen = false; place(); });
        }
        rebuild();
        place();
        // The bars settle after this runs (the title bar is adopted later, fonts
        // load): keep the scroll padding right before anyone scrolls.
        window.addEventListener('load', place);
        if (window.ResizeObserver) new ResizeObserver(function () { place(); }).observe(bar);
        setTimeout(place, 0);
    }

    /* A list's title bar (the card heading with its title, Export and
       Filters) sticks above the toolbar. It is either the table card's own
       heading or the separate card just above it, which then joins the table
       card with no gap between them. A title card taller than a third of the
       screen (filters open) stays put, so it never hides the list. */
    function visiblePrev(el) {
        var prev = el.previousElementSibling;
        while (prev && (prev.tagName === 'SCRIPT' || prev.tagName === 'STYLE' || !prev.offsetHeight)) {
            prev = prev.previousElementSibling;
        }
        return prev;
    }

    var titled = [];

    function adoptTitle(table) {
        if (table.closest('.modal, .dd-sticky-head')) return;
        var card = table.closest('.panel');
        if (!card || card.dataset.ddTitled) return;
        var title = null;
        var own = card.firstElementChild;
        if (own && own.classList.contains('panel-heading')) {
            title = own;
        } else {
            var prev = visiblePrev(card);
            if (prev && prev.classList.contains('panel') && prev.parentElement === card.parentElement &&
                    prev.querySelector(':scope > .panel-heading') && !prev.querySelector('table')) {
                title = prev;
                prev.classList.add('dd-title-card');
                card.classList.add('dd-joined');
            }
        }
        if (!title) return;
        card.dataset.ddTitled = '1';
        title.classList.add('dd-sticky-title');
        titled.push({ card: card, title: title });
        sizeTitle(card, title);
        // Filters and other sections in a title card open and close.
        if (window.ResizeObserver) new ResizeObserver(function () { sizeTitle(card, title); }).observe(title);
    }

    function sizeTitle(card, title) {
        var tooTall = title.offsetHeight > window.innerHeight / 3;
        title.classList.toggle('dd-no-stick', tooTall);
        card.style.setProperty('--dd-title-h', (tooTall ? 0 : title.offsetHeight) + 'px');
    }

    function sizeTitles() {
        titled.forEach(function (t) { sizeTitle(t.card, t.title); });
    }

    function adoptAll() {
        document.querySelectorAll('.dt-container table.dataTable:not(.dd-sticky-head-table)').forEach(adoptDataTable);
        document.querySelectorAll('nav.dd-paging-top').forEach(adoptPaging);
        // A list is a table with a header row (some lists keep theirs in the body) or a toolbar.
        document.querySelectorAll('table').forEach(function (t) {
            if (t.tHead || t.closest('.dd-sticky-host') || (t.rows[0] && t.rows[0].querySelector('th'))) adoptTitle(t);
        });
        adoptBulkBar();
    }

    // The bulk edit bar (Bulk Edit, the selected count, merge and delete)
    // leads the toolbar of the list it acts on, so it sticks with it.
    function adoptBulkBar() {
        var bulk = document.getElementById('bulk_edit_menu');
        if (!bulk || bulk.closest('.dd-list-toolbar')) return;
        // The first list after it whose rows can be selected.
        var table = Array.prototype.find.call(document.querySelectorAll('.dd-table-scroll > table'), function (t) {
            return (bulk.compareDocumentPosition(t) & Node.DOCUMENT_POSITION_FOLLOWING) && t.querySelector('tbody input.select_one');
        });
        if (!table) return;
        var tools = toolbarFor(table).querySelector('.dd-list-tools');
        bulk.classList.add('dd-bulk-in-toolbar');
        tools.insertBefore(bulk, tools.firstChild);
    }

    window.addEventListener('resize', sizeTitles);

    if (window.jQuery) {
        // DataTables builds its controls in the page's ready handlers, after ours.
        jQuery(document).on('init.dt', function (e, settings) {
            if (settings && settings.nTable) {
                adoptDataTable(settings.nTable);
                adoptTitle(settings.nTable);
            }
            document.querySelectorAll('nav.dd-paging-top').forEach(function (nav) {
                if (nav.closest('.dd-list-toolbar')) return;
                if (nextTable(nav) === (settings && settings.nTable)) adoptPaging(nav);
            });
        });
    }
    // After the page's own ready handlers have built their tables.
    if (window.jQuery) jQuery(function () { setTimeout(adoptAll, 0); });
    window.addEventListener('load', adoptAll);
})();


/* Every dropdown stays on screen: one that would run past an edge of the
   window slides back inside it, and one wider than the window is narrowed.
   A menu inside a table that scrolls sideways would be clipped by it, so it
   is pinned to the window under its button instead, and follows the button
   while the page or the table scrolls. Positions come from layout boxes, not
   from the menu's own box, which is mid-animation (scaled) when it opens. */
(function () {
    // Django admin's jquery.init.js later calls jQuery.noConflict(true), which drops the global on form pages.
    var jQuery = window.jQuery;
    var MARGIN = 8;
    var pinned = [];

    function clear(menu) {
        ['position', 'top', 'left', 'right', 'bottom', 'max-width'].forEach(function (p) { menu.style.removeProperty(p); });
    }

    function fit(menu) {
        if (!menu || !menu.offsetWidth) return;
        var holder = menu.parentElement;
        var toggle = holder.querySelector('[data-toggle="dropdown"]') || holder;
        var vw = document.documentElement.clientWidth;
        clear(menu);
        if (menu.offsetWidth > vw - 2 * MARGIN) menu.style.maxWidth = (vw - 2 * MARGIN) + 'px';
        var width = menu.offsetWidth;
        if (holder.closest('.dd-table-scroll')) {
            var t = toggle.getBoundingClientRect();
            var left = menu.classList.contains('dropdown-menu-right') ? t.right - width : t.left;
            left = Math.max(MARGIN, Math.min(left, vw - MARGIN - width));
            var top = t.bottom + 2;
            if (top + menu.offsetHeight > window.innerHeight - MARGIN && t.top - menu.offsetHeight - 2 > MARGIN) {
                top = t.top - menu.offsetHeight - 2;
            }
            menu.style.position = 'fixed';
            menu.style.top = top + 'px';
            menu.style.left = left + 'px';
            menu.style.right = 'auto';
            if (pinned.indexOf(menu) < 0) pinned.push(menu);
            return;
        }
        var base = (menu.offsetParent || holder).getBoundingClientRect().left;
        var leftNow = base + menu.offsetLeft;
        var shift = 0;
        if (leftNow + width > vw - MARGIN) shift = vw - MARGIN - (leftNow + width);
        if (leftNow + shift < MARGIN) shift = MARGIN - leftNow;
        if (shift) {
            menu.style.left = (menu.offsetLeft + shift) + 'px';
            menu.style.right = 'auto';
        }
    }

    var frame = 0;
    function refit() {
        if (frame) return;
        frame = requestAnimationFrame(function () {
            frame = 0;
            pinned = pinned.filter(function (m) { return m.parentElement && m.parentElement.classList.contains('open'); });
            pinned.forEach(fit);
        });
    }

    if (window.jQuery) {
        jQuery(document).on('shown.bs.dropdown', function (e) {
            fit(e.target && e.target.querySelector(':scope > .dropdown-menu'));
        }).on('hidden.bs.dropdown', function (e) {
            var menu = e.target && e.target.querySelector(':scope > .dropdown-menu');
            if (menu) clear(menu);
        });
    }
    window.addEventListener('scroll', refit, true);
    window.addEventListener('resize', function () {
        document.querySelectorAll('.open > .dropdown-menu').forEach(fit);
    });
})();


/* A list hides the columns that hold nothing on the page it shows, so the data
   that is there fits. A cell counts as empty when it is blank, "N.A.", "None" or
   "-", or one of the values its header lists in data-dd-blank (a Known Exploited
   column that says "No" on every row). The hidden columns stay in the Columns
   menu, and once someone chooses columns there, their choice is kept and this
   stops deciding for that list. */
(function () {
    'use strict';
    // Django admin's jquery.init.js later calls jQuery.noConflict(true), which drops the global on form pages.
    var jQuery = window.jQuery;
    // DataTables itself loads later, with the page's own scripts.
    if (!window.jQuery) return;

    var BLANK = ['', 'n.a.', 'n/a', 'none', '-', '\u2014'];

    function key(table) {
        return 'dd-columns-chosen:' + location.pathname + '#' + (table.id || '');
    }

    function chosen(table) {
        try { return localStorage.getItem(key(table)) === '1'; } catch (e) { return false; }
    }

    function remember(table) {
        try { localStorage.setItem(key(table), '1'); } catch (e) { /* private mode */ }
    }

    function isBlank(cell, extra) {
        if (cell.querySelector('img, svg, input, select, .fa-check, .fa-circle-check')) return false;
        var text = (cell.textContent || '').replace(/\s+/g, ' ').trim().toLowerCase();
        return BLANK.indexOf(text) !== -1 || extra.indexOf(text) !== -1;
    }

    function fit(table) {
        var api = jQuery(table).DataTable();
        if (!api.rows().count() || chosen(table)) return;
        table.dataset.ddFitting = '1';
        var changed = false;
        api.columns().every(function () {
            var head = this.header();
            if (!head || head.classList.contains('noVis')) return;
            var extra = (head.getAttribute('data-dd-blank') || '').toLowerCase().split('|').map(function (v) { return v.trim(); }).filter(Boolean);
            var cells = this.nodes().toArray();
            var empty = cells.length > 0 && cells.every(function (cell) { return isBlank(cell, extra); });
            if (this.visible() === empty) {
                this.visible(!empty, false);
                changed = true;
            }
        });
        if (changed) api.columns.adjust().draw(false);
        delete table.dataset.ddFitting;
    }

    function setUp(table) {
        if (!table || table.dataset.ddFitSetUp) return;
        // Only lists that offer the Columns menu, so a hidden column can be brought back.
        var holder = table.closest('.dt-container');
        if (!holder || !holder.querySelector('.buttons-colvis')) return;
        table.dataset.ddFitSetUp = '1';
        fit(table);
        jQuery(table).on('column-visibility.dt', function () {
            // A change this script did not make came from the Columns menu.
            if (!table.dataset.ddFitting) remember(table);
        });
    }

    // Tables built after this script: their buttons come just after the table.
    jQuery(document).on('init.dt', function (e, settings) {
        var table = settings && settings.nTable;
        if (table) setTimeout(function () { setUp(table); }, 0);
    });
    // Tables built before it.
    jQuery(function () {
        setTimeout(function () {
            if (jQuery.fn.dataTable) jQuery.fn.dataTable.tables().forEach(setUp);
        }, 0);
    });
})();


/* Detail tables (an asset's Metadata, an engagement's CI/CD details) list
   every field, set or not. Two or more rows whose value is only "Not set"
   fold into one line that shows them on request, so the values that are set
   are what the eye lands on. */
(function () {
    'use strict';

    function fold(table) {
        if (table.dataset.ddUnsetFolded) return;
        var rows = Array.prototype.filter.call(table.querySelectorAll(':scope > tbody > tr'), function (row) {
            var value = row.cells[row.cells.length - 1];
            if (row.cells.length < 2 || !value) return false;
            var unset = value.querySelector('.dd-unset');
            return unset && value.textContent.trim() === unset.textContent.trim();
        });
        if (rows.length < 2) return;
        table.dataset.ddUnsetFolded = '1';

        // A label column's width is often set on the first row only.
        var first = table.querySelector(':scope > tbody > tr > td');
        var width = first && first.style.width;

        var body = document.body.dataset;
        var showText = (body.ddUnsetShow || 'Show {count} fields that are not set').replace('{count}', rows.length);
        var hideText = body.ddUnsetHide || 'Hide fields that are not set';

        var summary = document.createElement('tr');
        summary.className = 'dd-unset-summary';
        var cell = document.createElement('td');
        cell.colSpan = rows[0].cells.length;
        var button = document.createElement('button');
        button.type = 'button';
        button.className = 'dd-unset-toggle';
        button.setAttribute('aria-expanded', 'false');
        button.textContent = showText;
        cell.appendChild(button);
        summary.appendChild(cell);
        rows[rows.length - 1].parentNode.appendChild(summary);

        function set(open) {
            rows.forEach(function (row) { row.hidden = !open; });
            button.textContent = open ? hideText : showText;
            button.setAttribute('aria-expanded', String(open));
            if (width) {
                var visible = table.querySelector(':scope > tbody > tr:not([hidden]) > td');
                if (visible && !visible.style.width) visible.style.width = width;
            }
        }
        button.addEventListener('click', function () {
            set(button.getAttribute('aria-expanded') !== 'true');
        });
        set(false);
    }

    function foldAll() {
        document.querySelectorAll('.dd-unset').forEach(function (unset) {
            var table = unset.closest('table');
            if (table) fold(table);
        });
    }

    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', foldAll);
    else foldAll();
})();
