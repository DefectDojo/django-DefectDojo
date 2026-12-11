from django.test import RequestFactory
from django.utils.timezone import now

from dojo.finding_group.views import ListFindingGroups
from dojo.models import (
    Dojo_User,
    Engagement,
    Finding,
    Finding_Group,
    Product,
    Product_Type,
    Test,
    Test_Type,
)

from .dojo_test_case import DojoTestCase


class TestFindingGroupListSort(DojoTestCase):

    """Sorting the finding group list by severity orders every group, not one page."""

    @classmethod
    def setUpTestData(cls):
        user = Dojo_User.objects.create(username="sortuser", is_superuser=True)
        product = Product.objects.create(
            name="Sort Product",
            prod_type=Product_Type.objects.create(name="Sort Product Type"),
            description="Sort product",
        )
        engagement = Engagement.objects.create(
            name="Sort Engagement", product=product, target_start=now(), target_end=now(),
        )
        test = Test.objects.create(
            engagement=engagement,
            test_type=Test_Type.objects.create(name="Sort Test Type"),
            target_start=now(),
            target_end=now(),
        )
        # Each group's severity is its highest finding severity
        groups = {
            "Low group": ["Low"],
            "Critical group": ["Low", "Critical"],
            "Medium group": ["Info", "Medium"],
        }
        for name, severities in groups.items():
            group = Finding_Group.objects.create(name=name, test=test, creator=user)
            group.findings.add(*(
                Finding.objects.create(title=f"{name} {severity}", test=test, reporter=user, severity=severity)
                for severity in severities
            ))

    def sorted_names(self, order):
        request = RequestFactory().get("/finding_group/all", {"o": order})
        groups = ListFindingGroups().get_finding_groups(request, Finding_Group.objects.all())
        return [group.name for group in groups]

    def test_sort_by_severity_highest_first(self):
        self.assertEqual(
            self.sorted_names("numerical_severity"),
            ["Critical group", "Medium group", "Low group"],
        )

    def test_sort_by_severity_lowest_first(self):
        self.assertEqual(
            self.sorted_names("-numerical_severity"),
            ["Low group", "Medium group", "Critical group"],
        )
