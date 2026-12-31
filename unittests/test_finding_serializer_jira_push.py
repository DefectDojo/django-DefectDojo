from unittest import TestCase
from unittest.mock import Mock, patch

from rest_framework import serializers

from dojo.finding.api.serializer import FindingSerializer


class FindingSerializerJiraPushTest(TestCase):

    """FindingSerializer.update hands its Jira push to push_updated_finding_to_jira, which a subclass can replace."""

    def setUp(self):
        self.finding = Mock()

    def push(self, *, push_to_jira, keep_in_sync, result=(True, "pushed")):
        with (
            patch("dojo.finding.api.serializer.jira_services.is_keep_in_sync", return_value=keep_in_sync),
            patch("dojo.finding.api.serializer.jira_services.push", return_value=result) as push,
        ):
            FindingSerializer().push_updated_finding_to_jira(self.finding, push_to_jira=push_to_jira)
        return push

    def test_pushes_once_when_asked(self):
        push = self.push(push_to_jira=True, keep_in_sync=False)
        push.assert_called_once_with(self.finding, force_sync=True)

    def test_pushes_once_when_kept_in_sync(self):
        push = self.push(push_to_jira=False, keep_in_sync=True)
        push.assert_called_once_with(self.finding, force_sync=True)

    def test_pushes_once_when_asked_and_kept_in_sync(self):
        push = self.push(push_to_jira=True, keep_in_sync=True)
        push.assert_called_once_with(self.finding, force_sync=True)

    def test_does_not_push_otherwise(self):
        push = self.push(push_to_jira=False, keep_in_sync=False)
        push.assert_not_called()

    def test_failed_push_is_a_validation_error(self):
        with self.assertRaises(serializers.ValidationError):
            self.push(push_to_jira=True, keep_in_sync=False, result=(False, "Jira refused"))

    def test_update_calls_the_hook_with_the_requested_push(self):
        class Subclass(FindingSerializer):
            push_updated_finding_to_jira = Mock()

        serializer = Subclass()
        with (
            patch("rest_framework.serializers.ModelSerializer.update", side_effect=lambda instance, _data: instance),
            patch("dojo.finding.api.serializer.locations_enabled", return_value=False),
        ):
            serializer.update(self.finding, {"push_to_jira": True})
        Subclass.push_updated_finding_to_jira.assert_called_once_with(self.finding, push_to_jira=True)
