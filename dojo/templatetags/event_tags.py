import re
from fnmatch import fnmatchcase

from django import forms, template
from django.utils.translation import gettext_lazy as _

register = template.Library()


def _process_field_attributes(field, attr, process):
    # split attribute name and value from 'attr:value' string
    params = attr.split(":", 1)
    attribute = params[0]
    value = params[1] if len(params) == 2 else ""

    # decorate field.as_widget method with updated attributes
    old_as_widget = field.as_widget

    def as_widget(self, widget=None, attrs=None, *, only_initial=False):
        attrs = attrs or {}
        process(widget or self.field.widget, attrs, attribute, value)
        return old_as_widget(widget, attrs, only_initial=only_initial)

    bound_method = type(old_as_widget)
    try:
        field.as_widget = bound_method(as_widget, field, field.__class__)
    except TypeError:  # python 3
        field.as_widget = bound_method(as_widget, field)
    return field


@register.filter
def addcss(field, attr):
    def process(widget, attrs, attribute, value):
        if attrs.get(attribute):
            attrs[attribute] += " " + value
        elif widget.attrs.get(attribute):
            attrs[attribute] = widget.attrs[attribute] + " " + value
        else:
            attrs[attribute] = value

    return _process_field_attributes(field, attr, process)


def field_size(field):
    """
    How much of a form section's row a field takes: "check" (a quarter), "short" (half) or "wide".

    Checkboxes, single selects, dates, numbers and short text sit beside each other; text areas,
    multiple selects, files and long text take the whole row.
    """
    widget = field.field.widget
    if isinstance(widget, forms.CheckboxInput):
        return "check"
    if isinstance(widget, forms.SelectMultiple | forms.CheckboxSelectMultiple | forms.RadioSelect | forms.Textarea | forms.FileInput | forms.URLInput):
        return "wide"
    if isinstance(widget, forms.Select | forms.DateInput | forms.DateTimeInput | forms.TimeInput | forms.NumberInput | forms.EmailInput):
        return "short"
    if isinstance(field.field, forms.DateField | forms.DateTimeField | forms.TimeField | forms.IntegerField | forms.FloatField | forms.DecimalField):
        return "short"
    max_length = getattr(field.field, "max_length", None)
    if type(widget) is forms.TextInput and max_length and max_length <= 150:
        return "short"
    return "wide"


@register.filter
def form_sections(form):
    """
    Split a form's visible fields into titled sections.

    A form that sets ``sections`` (a sequence of ``(title, patterns)``, the patterns being field
    names or shell-style globs) gets one section per entry, in that order, with each field placed
    by the first pattern it matches. Fields no pattern matches, such as ones a plugin adds, go in a
    last section, so none is ever dropped. Sections left without fields are skipped. A form without
    ``sections`` gets a single plain section, which renders exactly as before.
    """
    if not hasattr(form, "visible_fields"):
        # An optional form left out of the context (an empty string in the template).
        return []
    visible = list(form.visible_fields())
    spec = getattr(form, "sections", None)
    if not spec:
        return [{"title": None, "grid": False, "fields": [(field, "") for field in visible]}]

    remaining = visible
    sections = []
    for title, patterns in spec:
        picked = []
        for pattern in patterns:
            picked.extend(field for field in remaining if field not in picked and fnmatchcase(field.name, pattern))
        remaining = [field for field in remaining if field not in picked]
        if picked:
            sections.append({"title": title, "grid": True, "fields": [(field, field_size(field)) for field in picked]})
    if remaining:
        sections.append({"title": _("Other fields") if sections else None, "grid": True, "fields": [(field, field_size(field)) for field in remaining]})
    for number, section in enumerate(sections, start=1):
        section["anchor"] = f"dd-section-{form.prefix or 'form'}-{number}"
    return sections


@register.filter
def is_checkbox(field):
    return isinstance(field.field.widget, forms.CheckboxInput)


@register.filter
def is_multiple_checkbox(field):
    return isinstance(field.field.widget, forms.CheckboxSelectMultiple)


@register.filter
def is_radio(field):
    return isinstance(field.field.widget, forms.RadioSelect)


@register.filter
def is_file(field):
    return isinstance(field.field.widget, forms.FileInput) or \
           isinstance(field, forms.ClearableFileInput)


@register.filter
def is_text(field):
    return isinstance(field.field.widget, forms.TextInput | forms.Textarea)


@register.filter
def sum_dict(d):
    total = 0
    for value in d.values():
        total += value
    return total


@register.filter
def nice_title(title):
    pat = re.compile(r"Finding [0-9][0-9][0-9]:*")
    s = pat.split(title, 2)
    try:
        return s[1]
    except:
        return title
