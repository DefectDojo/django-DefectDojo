/* Import and reimport scan pages: a search box filters the scan type list,
   and only the chosen scanner's description is shown, under the field. The
   native select stays the control, so forms and browser tests use it as-is. */
(function () {
    'use strict';

    function descriptions() {
        var node = document.getElementById('scan-type-descriptions');
        var map = {};
        if (!node) return map;
        try {
            JSON.parse(node.textContent).forEach(function (pair) { map[pair[0]] = pair[1]; });
        } catch (e) { /* leave the map empty: the full list below still has them */ }
        return map;
    }

    function ready(fn) {
        if (document.readyState !== 'loading') fn();
        else document.addEventListener('DOMContentLoaded', fn);
    }

    function setupFilter(select, form, onPick) {
        var all = Array.prototype.map.call(select.options, function (o) {
            return { value: o.value, label: o.textContent };
        });
        var search = document.createElement('input');
        search.type = 'search';
        search.className = 'form-control scan-type-filter';
        search.placeholder = form.dataset.placeholder || '';
        search.setAttribute('aria-label', form.dataset.placeholder || '');
        search.setAttribute('aria-controls', select.id);
        search.autocomplete = 'off';
        var empty = document.createElement('p');
        empty.className = 'help-block scan-type-empty';
        empty.textContent = form.dataset.noResults || '';
        empty.hidden = true;
        select.parentElement.insertBefore(search, select);
        select.parentElement.insertBefore(empty, select.nextSibling);

        function render(term) {
            var current = select.value;
            var words = term.toLowerCase().split(/\s+/).filter(Boolean);
            var matches = all.filter(function (o) {
                var label = o.label.toLowerCase();
                return words.every(function (w) { return label.indexOf(w) !== -1; });
            });
            select.textContent = '';
            matches.forEach(function (o) {
                var opt = document.createElement('option');
                opt.value = o.value;
                opt.textContent = o.label;
                select.appendChild(opt);
            });
            empty.hidden = matches.length > 0;
            select.hidden = matches.length === 0;
            // While filtering, show the matches as an open list.
            select.size = words.length ? Math.max(2, Math.min(matches.length, 8)) : 0;
            if (matches.some(function (o) { return o.value === current; })) {
                select.value = current;
            } else if (matches.length) {
                select.value = matches[0].value;
                onPick();
            }
        }

        search.addEventListener('input', function () { render(search.value.trim()); });
        search.addEventListener('keydown', function (e) {
            if (e.key === 'ArrowDown' && !select.hidden) {
                e.preventDefault();
                select.focus();
            } else if (e.key === 'Enter') {
                e.preventDefault(); // pick, don't submit the form
                search.value = '';
                render('');
                select.focus();
            }
        });
        select.addEventListener('change', function () {
            if (search.value) {
                search.value = '';
                render('');
            }
        });
    }

    ready(function () {
        var form = document.querySelector('form[data-scan-type]');
        if (!form) return;
        var map = descriptions();
        var select = document.getElementById('id_scan_type');

        var note = document.createElement('p');
        note.className = 'help-block scan-type-desc';
        note.id = 'scan-type-desc';
        note.setAttribute('aria-live', 'polite');

        function show() {
            var text = select && map[select.value];
            note.textContent = text || '';
            note.hidden = !text;
        }

        if (select && select.parentElement) {
            select.parentElement.appendChild(note);
            select.setAttribute('aria-describedby', 'scan-type-desc');
            select.addEventListener('change', show);
            setupFilter(select, form, show);
            show();
        } else if (form.dataset.scanType && map[form.dataset.scanType]) {
            // Reimport: the scan type is fixed by the test, so name it once above the form.
            note.classList.add('scan-type-desc-fixed');
            form.parentElement.insertBefore(note, form);
            var name = document.createElement('strong');
            name.textContent = form.dataset.scanType;
            note.appendChild(name);
            note.appendChild(document.createTextNode(': ' + map[form.dataset.scanType]));
        }
    });
})();
