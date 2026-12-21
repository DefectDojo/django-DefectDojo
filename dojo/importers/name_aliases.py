"""
Accept the Asset / Organization spellings of the import API's Product / Product Type fields.

The v2 import routes name their target with ``product_name`` and ``product_type_name``. The UI, API v3 and
``/api/v2/assets/`` speak of Assets and Organizations, so callers also send ``asset_name`` and
``organization_name``. Those are translated to the existing fields once, at the start of the request, so the
permission classes (which read ``request.data`` before the serializer runs), the serializer and the importer
all see one spelling.
"""
from django.core.exceptions import RequestDataTooBig, TooManyFieldsSent
from django.http import QueryDict
from rest_framework.exceptions import ValidationError
from rest_framework.fields import BooleanField

# alias -> canonical field
IMPORT_NAME_ALIASES = {
    "asset_name": "product_name",
    "organization_name": "product_type_name",
    "close_old_findings_asset_scope": "close_old_findings_product_scope",
}

BOOLEAN_FIELDS = {"close_old_findings_product_scope"}

# endpoint_meta_import names only the Asset
ENDPOINT_META_IMPORT_NAME_ALIASES = {"asset_name": "product_name"}


def _copy_querydict(data: QueryDict) -> QueryDict:
    # QueryDict.copy() deep-copies, and an uploaded file in a multipart body can't be deep-copied
    copy = QueryDict(mutable=True, encoding=data.encoding)
    for key, values in data.lists():
        copy.setlist(key, list(values))
    return copy


def _values(data, key: str) -> list:
    if isinstance(data, QueryDict):
        return data.getlist(key)
    value = data[key]
    return value if isinstance(value, list) else [value]


def _as_bool(value):
    # As BooleanField.to_internal_value reads it
    if isinstance(value, str):
        value = value.strip().lower()
    if isinstance(value, (str, int, bool)):
        if value in BooleanField.TRUE_VALUES:
            return True
        if value in BooleanField.FALSE_VALUES:
            return False
    return value


def _as_read(canonical: str, values: list) -> list:
    # Compare the two spellings as the serializer field reads them: booleans parsed, strings trimmed
    if canonical in BOOLEAN_FIELDS:
        return [_as_bool(value) for value in values]
    return [value.strip() if isinstance(value, str) else value for value in values]


def normalize_import_name_aliases(data, aliases: dict[str, str] = IMPORT_NAME_ALIASES):
    """
    Return ``data`` with each alias field renamed to its canonical field.

    ``data`` is a ``QueryDict`` (form or multipart body) or a ``dict`` (JSON body). It is returned unchanged when
    no alias is present; otherwise a copy is returned and ``data`` itself is left alone. Both spellings of a field
    are accepted when the field reads them as the same value (strings trimmed, booleans parsed), and the canonical
    value is kept. Different values are a ``ValidationError`` naming both fields.
    """
    present = [alias for alias in aliases if alias in data]
    if not present:
        return data

    data = _copy_querydict(data) if isinstance(data, QueryDict) else dict(data)
    errors = {}
    for alias in present:
        canonical = aliases[alias]
        alias_values = _values(data, alias)
        if canonical in data:
            if _as_read(canonical, _values(data, canonical)) != _as_read(canonical, alias_values):
                errors[alias] = [
                    f"{alias} and {canonical} name the same field and were sent with different values. Send one of them.",
                ]
                continue
        elif isinstance(data, QueryDict):
            data.setlist(canonical, alias_values)
        else:
            data[canonical] = data[alias]
        del data[alias]
    if errors:
        raise ValidationError(errors)
    return data


class ImportNameAliasesMixin:

    """
    Translate the alias fields in the request body before any permission class reads it.

    DRF authenticates, then runs ``check_permissions``; the import permission classes resolve the target from
    ``request.data`` there, before the serializer validates. Rewriting ``request._full_data`` here means every
    later reader of ``request.data`` sees the canonical fields.
    """

    import_name_aliases = IMPORT_NAME_ALIASES

    def check_permissions(self, request):
        if request.user and request.user.is_authenticated:
            try:
                data = request.data
            except (TooManyFieldsSent, RequestDataTooBig) as e:
                # DRF leaves request.data empty after a failed parse, so the permission classes would no longer
                # see this error: give the same message they give.
                from dojo.authorization.api_permissions import SCAN_IMPORT_UPLOAD_LIMIT_MESSAGE  # noqa: PLC0415
                raise ValidationError(SCAN_IMPORT_UPLOAD_LIMIT_MESSAGE) from e
            normalized = normalize_import_name_aliases(data, self.import_name_aliases)
            if normalized is not data:
                request._full_data = normalized
        super().check_permissions(request)
