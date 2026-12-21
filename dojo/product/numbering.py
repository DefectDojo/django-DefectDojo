"""Restricted, product-specific engagement number formats."""

import re

from django.core.exceptions import ValidationError
from django.db import transaction

FORMAT_PATTERN = re.compile(r"[A-Za-z0-9._-]*\{number(?::0(?:1[0-6]|[1-9])d)?\}[A-Za-z0-9._-]*\Z")


def validate_engagement_number_format(value):
    if value and not FORMAT_PATTERN.fullmatch(value):
        msg = "Use one {number} or {number:0Nd} placeholder (width 1 to 16) with letters, digits, periods, underscores, or hyphens."
        raise ValidationError(msg)


def format_engagement_number(value, number):
    validate_engagement_number_format(value)
    return value.format(number=number)


def allocate_engagement_number(product_id):
    """
    Take the next engagement number for a product and return it formatted.

    Returns None when the product has no number format. The format is read
    without a lock first, so products that do not use numbering never take a
    row lock; only numbered products lock the row to bump the counter.
    """
    from dojo.product.models import Product  # noqa: PLC0415 -- lazy import, avoids circular dependency

    if not Product.unfiltered.filter(pk=product_id).values_list("engagement_number_format", flat=True).first():
        return None
    with transaction.atomic():
        product = Product.unfiltered.select_for_update().only("engagement_number_format", "engagement_number_counter").get(pk=product_id)
        # The format can be cleared between the unlocked read and the lock.
        if not product.engagement_number_format:
            return None
        next_number = product.engagement_number_counter + 1
        engagement_number = format_engagement_number(product.engagement_number_format, next_number)
        Product.unfiltered.filter(pk=product_id).update(engagement_number_counter=next_number)
        return engagement_number
