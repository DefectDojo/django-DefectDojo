# Regression: the Slack user id cached by the first Slack DM outlived a change of the Slack address, so DMs kept going
# to the old Slack account.
from django.urls import reverse

from dojo.models import User, UserContactInfo

from .dojo_test_case import DojoAPITestCase, versioned_fixtures


@versioned_fixtures
class SlackUserIdCacheTest(DojoAPITestCase):

    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        self.login_as_admin()
        self.user = User.objects.get(username="admin")
        self.contact, _ = UserContactInfo.objects.get_or_create(user=self.user)
        UserContactInfo.objects.filter(pk=self.contact.pk).update(slack_username="old@example.com", slack_user_id="U0OLD")

    def _patch(self, data):
        url = reverse("usercontactinfo-detail", args=(self.contact.pk,))
        response = self.client.patch(url, data, format="json")
        self.assertEqual(200, response.status_code, response.content[:1000])
        return UserContactInfo.objects.get(pk=self.contact.pk)

    def test_a_new_slack_address_drops_the_cached_id(self):
        contact = self._patch({"slack_username": "new@example.com"})
        self.assertEqual(("new@example.com", None), (contact.slack_username, contact.slack_user_id))

    def test_an_unchanged_slack_address_keeps_the_cached_id(self):
        contact = self._patch({"title": "Engineer"})
        self.assertEqual(("old@example.com", "U0OLD"), (contact.slack_username, contact.slack_user_id))

    def test_storing_the_looked_up_id_keeps_it(self):
        contact = UserContactInfo.objects.get(pk=self.contact.pk)
        contact.slack_user_id = "U0NEW"
        contact.save()
        self.assertEqual("U0NEW", UserContactInfo.objects.get(pk=self.contact.pk).slack_user_id)

    def test_an_update_fields_save_of_the_address_drops_the_cached_id(self):
        contact = UserContactInfo.objects.get(pk=self.contact.pk)
        contact.slack_username = "new@example.com"
        contact.save(update_fields=["slack_username"])
        self.assertIsNone(UserContactInfo.objects.get(pk=self.contact.pk).slack_user_id)
