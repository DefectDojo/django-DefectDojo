from crum import get_current_user
from django.forms import ModelChoiceField
from django_tagulous.forms import BaseTagField

from dojo.endpoint.queries import get_authorized_endpoints
from dojo.engagement.queries import get_authorized_engagements
from dojo.finding.queries import get_authorized_findings
from dojo.location.models import Location
from dojo.location.queries import fully_authorized_locations
from dojo.models import Endpoint, Engagement, Finding, Product, Test
from dojo.product.queries import get_authorized_products
from dojo.test.queries import get_authorized_tests

VIEWABLE_TAGGED_OBJECTS = {
    Product.tags.tag_model: lambda: get_authorized_products("view"),
    Engagement.tags.tag_model: lambda: get_authorized_engagements("view"),
    Test.tags.tag_model: lambda: get_authorized_tests("view"),
    Finding.tags.tag_model: lambda: get_authorized_findings("view"),
    Endpoint.tags.tag_model: lambda: get_authorized_endpoints("view"),
    Location.tags.tag_model: fully_authorized_locations,
}


def limit_to_viewable_tags(tags):
    """Keep only the ``tags`` used on at least one object the current user can view."""
    user = get_current_user()
    if tags.model not in VIEWABLE_TAGGED_OBJECTS or (user and user.is_superuser):
        return tags
    viewable = VIEWABLE_TAGGED_OBJECTS[tags.model]()
    return tags.filter(pk__in=viewable.filter(tags__isnull=False).values("tags"))


def limit_tag_choices(form):
    """Apply :func:`limit_to_viewable_tags` to every tag list that ``form`` offers."""
    for field in form.fields.values():
        if isinstance(field, BaseTagField):
            if field.autocomplete_tags is not None:
                field.autocomplete_tags = limit_to_viewable_tags(field.autocomplete_tags)
        elif isinstance(field, ModelChoiceField) and field.queryset is not None:
            field.queryset = limit_to_viewable_tags(field.queryset)
