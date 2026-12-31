import hmac
import json

# from unittest import skip
import logging
from unittest import mock

from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils.dateparse import parse_datetime

import dojo.jira.helper as jira_helper
from dojo.models import Finding, Finding_Group, JIRA_Instance, JIRA_Issue, JIRA_Project, Test, User
from unittests.dojo_test_case import DojoTestCase, versioned_fixtures

logger = logging.getLogger(__name__)


@versioned_fixtures
class JIRAWebhookTest(DojoTestCase):
    fixtures = ["dojo_testdata.json"]

    jira_issue_comment_template_json = {
        "timestamp": 1605117321425,
        "webhookEvent": "comment_created",
        "comment": {
                    "self": "http://www.testjira.com/rest/api/2/issue/2/comment/456843",
                    "id": "456843",
                    "author": {
                        "self": "http://www.testjira.com/rest/api/2/user?username=valentijn",
                        "name": "valentijn",
                        "avatarUrls": {
                            "48x48": "http://www.testjira.com/secure/useravatar?ownerId=valentijn&avatarId=11101",
                            "24x24": "http://www.testjira.com/secure/useravatar?size=small&ownerId=valentijn&avatarId=11101",
                            "16x16": "http://www.testjira.com/secure/useravatar?size=x small&ownerId=valentijn&avatarId=11101",
                            "32x32": "http://www.testjira.com/secure/useravatar?size=medium&ownerId=valentijn&avatarId=11101",
                        },
                        "displayName": "Valentijn Scholten",
                        "active": "true",
                        "timeZone": "Europe/Amsterdam",
                    },
                    "body": "test2",
                    "updateAuthor": {
                        "self": "http://www.testjira.com/rest/api/2/user?username=valentijn",
                        "name": "valentijn",
                        "avatarUrls": {
                            "48x48": "http://www.testjira.com/secure/useravatar?ownerId=valentijn&avatarId=11101",
                            "24x24": "http://www.testjira.com/secure/useravatar?size=small&ownerId=valentijn&avatarId=11101",
                            "16x16": "http://www.testjira.com/secure/useravatar?size=xsmall&ownerId=valentijn&avatarId=11101",
                            "32x32": "http://www.testjira.com/secure/useravatar?size=medium&ownerId=valentijn&avatarId=11101",
                        },
                        "displayName": "Valentijn Scholten",
                        "active": "true",
                        "timeZone": "Europe/Amsterdam",
                    },
                    "created": "2020-11-11T18:55:21.425+0100",
                    "updated": "2020-11-11T18:55:21.425+0100",
        },
    }

    jira_issue_comment_template_json_with_email = {
        "timestamp": 1605117321425,
        "webhookEvent": "comment_created",
        "comment": {
                    "self": "http://www.testjira.com/rest/api/2/issue/2/comment/456843",
                    "id": "456843",
                    "author": {
                        "self": "http://www.testjira.com/rest/api/2/user?username=valentijn",
                        "emailAddress": "darthvaalor@testme.nl",
                        "avatarUrls": {
                            "48x48": "http://www.testjira.com/secure/useravatar?ownerId=valentijn&avatarId=11101",
                            "24x24": "http://www.testjira.com/secure/useravatar?size=small&ownerId=valentijn&avatarId=11101",
                            "16x16": "http://www.testjira.com/secure/useravatar?size=x small&ownerId=valentijn&avatarId=11101",
                            "32x32": "http://www.testjira.com/secure/useravatar?size=medium&ownerId=valentijn&avatarId=11101",
                        },
                        "displayName": "Valentijn Scholten",
                        "active": "true",
                        "timeZone": "Europe/Amsterdam",
                    },
                    "body": "test2",
                    "updateAuthor": {
                        "self": "http://www.testjira.com/rest/api/2/user?username=valentijn",
                        "emailAddress": "darthvaalor@testme.nl",
                        "avatarUrls": {
                            "48x48": "http://www.testjira.com/secure/useravatar?ownerId=valentijn&avatarId=11101",
                            "24x24": "http://www.testjira.com/secure/useravatar?size=small&ownerId=valentijn&avatarId=11101",
                            "16x16": "http://www.testjira.com/secure/useravatar?size=xsmall&ownerId=valentijn&avatarId=11101",
                            "32x32": "http://www.testjira.com/secure/useravatar?size=medium&ownerId=valentijn&avatarId=11101",
                        },
                        "displayName": "Valentijn Scholten",
                        "active": "true",
                        "timeZone": "Europe/Amsterdam",
                    },
                    "created": "2020-11-11T18:55:21.425+0100",
                    "updated": "2020-11-11T18:55:21.425+0100",
        },
    }

    jira_issue_update_template_string = """
{
   "timestamp":1605117321475,
   "webhookEvent":"jira:issue_updated",
   "issue_event_type_name":"issue_commented",
   "user":{
      "self":"https://jira.onpremise.org/rest/api/2/user?username=valentijn",
      "name":"valentijn",
      "emailAddress ":"valentijn.scholten@isaac.nl",
      "avatarUrls":{
         "48x48":"https://jira.onpremise.org/secure/useravatar?ownerId=valentijn&avatarId=11101",
         "24x24":"http s://jira.onpremise.org/secure/useravatar?size=small&ownerId=valentijn&avatarId=11101",
         "16x16":"https://jira.onpremise.org/secure/useravatar?size=xsmall& ownerId=valentijn&avatarId=11101",
         "32x32":"https://jira.onpremise.org/secure/useravatar?size=medium&ownerId=valentijn&avatarId=11101"
      },
      "displayName ":"Valentijn Scholten",
      "active":"true",
      "timeZone":"Europe/Amsterdam"
   },
   "issue":{
      "id":"2",
      "self":"https://jira.onpremise.org/rest/api/2/issue/2 ",
      "key":"ISEC-277",
      "fields":{
         "issuetype":{
            "self":"https://jira.onpremise.org/rest/api/2/issuetype/3",
            "id":"3",
            "description":"A task is some piece o f work that can be assigned to a user. This does not always result in a quotation/estimate, as it is often some task that needs to be performe d in the context of an existing contract. ",
            "iconUrl":"https://jira.onpremise.org/secure/viewavatar?size=xsmall&avatarId=16681&avatarType=issuetype",
            "name":"Task",
            "subtask":false,
            "avatarId":16681
         },
         "project":{
            "self":"https://jira.onpremise.org/rest/api/2/project/13532",
            "id":"13532",
            "key":"ISEC",
            "name":"ISAAC security",
            "projectTypeKey":"software",
            "avatarUrls":{
               "48x48":"https://jira.onpremise.org/secure/projectavatar?avatarId=14803",
               "24x24":"https://jira.onpremise.org/secure/projectavatar?size=small&avatarId=14803",
               "16x16":"https://jira.onpremise.org/secure/projectavatar?size=xsmall&avatarId=14803",
               "32x32":"https://jira.onpremise.org/secure/projectavatar?size=medium&avatarId=14803"
            },
            "projectCategory":{
               "self":"https://jira.onpremise.org/rest/api/2/projectCategory/10032",
               "id":"10032",
               "description":"All internal isaac projects.",
               "name":"isaac internal"
            }
         },
         "fixVersions":[
         ],
         "customfield_11440":"0|y02wb8: ",
                        "resolution":{
                            "self":"http://www.testjira.com/rest/api/2/resolution/11",
                            "id":"11",
                            "description":"Cancelled by the customer.",
                            "name":"Cancelled"
                        },
         "resolutiondate":null,
         "workratio":"-1",
         "lastViewed":"2020-11-11T18:54:32.489+0100",
         "watches":{
            "self":"https://jira.onpremise.org/rest/api/2/issue/ISEC-277/watchers",
            "watchCount":1,
            "isWatching":"true"
         },
         "customfield_10060":[
            "dojo_user(dojo_user)",
            "valentijn(valentijn)"
         ],
         "customfield_10182":null,
         "created":"2019-04-04T15:38:21.248+0200",
         "customfield_12043":null,
         "customfield_10340":null,
         "customfield_10341":null,
         "customfield_12045":null,
         "customfield_10100":null,
         "priority":{
            "self":"https://jira.onpremise.org/rest/api/2/priority/5",
            "iconUrl":"https://jira.onpremise.org/images/icons/priorities/trivial.svg",
            "name":"Trivial (Sev5)",
            "id":"5"
         },
         "customfield_10740":null,
         "labels":[
            "NPM_Test",
            "defect-dojo",
            "security"
         ],
         "timeestimate":null,
         "aggregatetimeoriginalestimate":null,
         "issuelinks":[
         ],
         "assignee":{
            "self":"https://jira.onpremise.org/rest/api/2/user?username=valentijn",
            "name":"valentijn",
            "emailAddress":"valentijn.scholten@isaac.nl",
            "avatarUrls":{
               "48x48":"https://jira.onpremise.org/secure/useravatar?ownerId=valentijn&avatarId=11101",
               "24x24":"https://jira.onpremise.org/secure/useravatar?size=small&ownerId=valentijn&avatarId=11101",
               "16x16":"https://jira.onpremise.org/secure/useravatar?size=xsmall&ownerId=valentijn&avatarId=11101",
               "32x32":"https://jira.onpremise.org/secure/useravatar?size=medium&ownerId=valentijn&avatarId=11101"
            },
            "displayName":"Valentijn Scholten",
            "active":"true",
            "timeZone":"Europe/Amsterdam"
         },
         "updated":"2020-11-11T18:54:32.155+0100",
         "status":{
            "self":"https://jira.onpremise.org/rest/api/2/status/10022",
            "description":"Incoming/New issues.",
            "iconUrl":"https://jira.onpremise.org/isaac_content/icons/isaac_status_new.gif",
            "name":"Closed",
            "id":"10022",
            "statusCategory":{
               "self":"https://jira.onpremise.org/rest/api/2/statuscategory/2",
               "id":2,
               "key":"new",
               "colorName":"blue-gray",
               "name":"To Do"
            }
         },
         "components":[
         ],
         "customfield_10051":"2020-11-11T18:54:32.155+0100",
         "timeoriginalestimate":null,
         "customfield_10052":null,
         "description":"description",
         "customfield_10010":null,
         "timetracking":{
         },
         "attachment":[
         ],
         "aggregatetimeestimate":null,
         "summary":"Regular Expression Denial of Service - (braces, <2.3.1)",
         "creator":{
            "self":"https://jira.onpremise.org/rest/api/2/user?username=dojo_user",
            "name":"dojo_user",
            "key":"dojo_user",
            "emailAddress":"defectdojo@isaac.nl",
            "avatarUrls":{
               "48x48":"https://www.gravatar.com/avatar/9637bfb970eff6176357df615f548f1c?d=mm&s=48",
               "24x24":"https://www.gravatar.com/avatar/9637bfb970eff6176357df615f548f1c?d=mm&s=24",
               "16x16":"https://www.gravatar.com/avatar/9637bfb970eff6176357df615f548f1c?d=mm&s=16",
               "32x32":"https://www.gravatar.com/avatar/9637bfb970eff6176357df615f548f1c?d=mm&s=32"
            },
            "displayName":"Defect Dojo",
            "active":"true",
            "timeZone":"Europe/Amsterdam"
         },
         "subtasks":[
         ],
         "customfield_10240":"9223372036854775807",
         "reporter":{
            "self":"https://jira.onpremise.org/rest/api/2/user?username=dojo_user",
            "name":"dojo_user",
            "key":"dojo_user",
            "emailAddress":"defectdojo@isaac.nl",
            "avatarUrls":{
               "48x48":"https://www.gravatar.com/avatar/9637bfb970eff6176357df615f548f1c?d=mm&s=48",
               "24x24":"https://www.gravatar.com/avatar/9637bfb970eff6176357df615f548f1c?d=mm&s=24",
               "16x16":"https://www.gravatar.com/avatar/9637bfb970eff6176357df615f548f1c?d=mm&s=16",
               "32x32":"https://www.gravatar.com/avatar/9637bfb970eff6176357df615f548f1c?d=mm&s=32"
            },
            "displayName":"Defect Dojo",
            "active":"true",
            "timeZone":"Europe/Amsterdam"
         },
         "aggregateprogress":{
            "progress":0,
            "total":0
         },
         "customfield_10640":"9223372036854775807",
         "customfield_10641":null,
         "environment":null,
         "duedate":null,
         "progress":{
            "progress":0,
            "total":0
         },
         "comment":{
            "comments":[
               {
                  "self":"https://jira.onpremise.org/rest/api/2/issue/2/comment/456841",
                  "id":"456841",
                  "author":{
                     "self":"https://jira.onpremise.org/rest/api/2/user?username=valentijn",
                     "name":"valentijn",
                     "emailAddress":"valentijn.scholten@isaac.nl",
                     "avatarUrls":{
                        "48x48":"https://jira.onpremise.org/secure/useravatar?ownerId=valentijn&avatarId=11101",
                        "24x24":"https://jira.onpremise.org/secure/useravatar?size=small&ownerId=valentijn&avatarId=11101",
                        "16x16":"https://jira.onpremise.org/secure/useravatar?size=xsmall&ownerId=valentijn&avatarId=11101",
                        "32x32":"https://jira.onpremise.org/secure/useravatar?size=medium&ownerId=valentijn&avatarId=11101"
                     },
                     "displayName":"Valentijn Scholten",
                     "active":"true",
                     "timeZone":"Europe/Amsterdam"
                  },
                  "body":"test comment valentijn",
                  "updateAuthor":{
                     "self":"https://jira.onpremise.org/rest/api/2/user?username=valentijn",
                     "name":"valentijn",
                     "emailAddress":"valentijn.scholten@isaac.nl",
                     "avatarUrls":{
                        "48x48":"https://jira.onpremise.org/secure/useravatar?ownerId=valentijn&avatarId=11101",
                        "24x24":"https://jira.onpremise.org/secure/useravatar?size=small&ownerId=valentijn&avatarId=11101",
                        "16x16":"https://jira.onpremise.org/secure/useravatar?size=xsmall&ownerId=valentijn&avatarId=11101",
                        "32x32":"https://jira.onpremise.org/secure/useravatar?size=medium&ownerId=valentijn&avatarId=11101"
                     },
                     "displayName":"Valentijn Scholten",
                     "active":"true",
                     "timeZone":"Europe/Amsterdam"
                  },
                  "created":"2020-11-11T18:54:32.155+0100",
                  "updated":"2020-11-11T18:54:32.155+0100"
               },
               {
                  "self":"https://jira.onpremise.org/rest/api/2/issue/2/comment/456843",
                  "id":"456843",
                  "author":{
                     "self":"https://jira.onpremise.org/rest/api/2/user?username=valentijn",
                     "name":"valentijn",
                     "emailAddress":"valentijn.scholten@isaac.nl",
                     "avatarUrls":{
                        "48x48":"https://jira.onpremise.org/secure/useravatar?ownerId=valentijn&avatarId=11101",
                        "24x24":"https://jira.onpremise.org/secure/useravatar?size=small&ownerId=valentijn&avatarId=11101",
                        "16x16":"https://jira.onpremise.org/secure/useravatar?size=xsmall&ownerId=valentijn&avatarId=11101",
                        "32x32":"https://jira.onpremise.org/secure/useravatar?size=medium&ownerId=valentijn&avatarId=11101"
                     },
                     "displayName":"Valentijn Scholten",
                     "active":"true",
                     "timeZone":"Europe/Amsterdam"
                  },
                  "body":"test2",
                  "updateAuthor":{
                     "self":"https://jira.onpremise.org/rest/api/2/user?username=valentijn",
                     "name":"valentijn",
                     "emailAddress":"valentijn.scholten@isaac.nl",
                     "avatarUrls":{
                        "48x48":"https://jira.onpremise.org/secure/useravatar?ownerId=valentijn&avatarId=11101",
                        "24x24":"https://jira.onpremise.org/secure/useravatar?size=small&ownerId=valentijn&avatarId=11101",
                        "16x16":"https://jira.onpremise.org/secure/useravatar?size=xsmall&ownerId=valentijn&avatarId=11101",
                        "32x32":"https://jira.onpremise.org/secure/useravatar?size=medium&ownerId=valentijn&avatarId=11101"
                     },
                     "displayName":"Valentijn Scholten",
                     "active":"true",
                     "timeZone":"Europe/Amsterdam"
                  },
                  "created":"2020-11-11T18:55:21.425+0100",
                  "updated":"2020-11-11T18:55:21.425+0100"
               }
            ],
            "maxResults":2,
            "total":2,
            "startAt":0
         },
         "worklog":{
            "startAt":0,
            "maxResults":20,
            "total":0,
            "worklogs":[
            ]
         }
      }
   },
   "comment":{
      "self":"https://jira.onpremise.org/rest/api/2/issue/2/comment/456843",
      "id":"456843",
      "author":{
         "self":"https://jira.onpremise.org/rest/api/2/user?username=valentijn",
         "name":"valentijn",
         "emailAddress":"valentijn.scholten@isaac.nl",
         "avatarUrls":{
            "48x48":"https://jira.onpremise.org/secure/useravatar?ownerId=valentijn&avatarId=11101",
            "24x24":"https://jira.onpremise.org/secure/useravatar?size=small&ownerId=valentijn&avatarId=11101",
            "16x16":"https://jira.onpremise.org/secure/useravatar?size=xsmall&ownerId=valentijn&avatarId=11101",
            "32x32":"https://jira.onpremise.org/secure/useravatar?size=medium&ownerId=valentijn&avatarId=11101"
         },
         "displayName":"Valentijn Scholten",
         "active":"true",
         "timeZone":"Europe/Amsterdam"
      },
      "body":"test2",
      "updateAuthor":{
         "self":"https://jira.onpremise.org/rest/api/2/user?username=valentijn",
         "name":"valentijn",
         "emailAddress":"valentijn.scholten@isaac.nl",
         "avatarUrls":{
            "48x48":"https://jira.onpremise.org/secure/useravatar?ownerId=valentijn&avatarId=11101",
            "24x24":"https://jira.onpremise.org/secure/useravatar?size=small&ownerId=valentijn&avatarId=11101",
            "16x16":"https://jira.onpremise.org/secure/useravatar?size=xsmall&ownerId=valentijn&avatarId=11101",
            "32x32":"https://jira.onpremise.org/secure/useravatar?size=medium&ownerId=valentijn&avatarId=11101"
         },
         "displayName":"Valentijn Scholten",
         "active":"true",
         "timeZone":"Europe/Amsterdam"
      },
      "created":"2020-11-11T18:55:21.425+0100",
      "updated":"2020-11-11T18:55:21.425+0100"
   }
}
"""

    def __init__(self, *args, **kwargs):
        DojoTestCase.__init__(self, *args, **kwargs)

    def setUp(self):
        self.correct_secret = "12345"
        self.incorrect_secret = "1234567890"

    def test_webhook_get(self):
        response = self.client.get(reverse("jira_web_hook"))
        self.assertEqual(405, response.status_code, response.content[:1000])

    def test_webhook_jira_disabled(self):
        self.system_settings(enable_jira=False)
        response = self.client.post(reverse("jira_web_hook"))
        self.assertEqual(200, response.status_code, response.content[:1000])

    def test_webhook_disabled(self):
        self.system_settings(enable_jira=False, enable_jira_web_hook=False)
        response = self.client.post(reverse("jira_web_hook"))
        self.assertEqual(200, response.status_code, response.content[:1000])

    def test_webhook_invalid_content_type(self):
        self.system_settings(enable_jira=True, enable_jira_web_hook=True, disable_jira_webhook_secret=True)
        response = self.client.post(reverse("jira_web_hook"))
        # 400 due to incorrect content_type
        self.assertEqual(200, response.status_code, response.content[:1000])

    def test_webhook_secret_disabled_no_secret(self):
        self.system_settings(enable_jira=True, enable_jira_web_hook=True, disable_jira_webhook_secret=True)
        response = self.client.post(reverse("jira_web_hook"))
        # 400 due to incorrect content_type
        self.assertEqual(200, response.status_code, response.content[:1000])

    def test_webhook_secret_disabled_secret(self):
        self.system_settings(enable_jira=True, enable_jira_web_hook=True, disable_jira_webhook_secret=True)
        response = self.client.post(reverse("jira_web_hook_secret", args=(self.incorrect_secret, )))
        # 400 due to incorrect content_type
        self.assertEqual(200, response.status_code, response.content[:1000])

    def test_webhook_secret_enabled_no_secret(self):
        self.system_settings(enable_jira=True, enable_jira_web_hook=True, disable_jira_webhook_secret=False, jira_webhook_secret=self.correct_secret)
        response = self.client.post(reverse("jira_web_hook"))
        self.assertEqual(200, response.status_code, response.content[:1000])

    def test_webhook_secret_enabled_incorrect_secret(self):
        self.system_settings(enable_jira=True, enable_jira_web_hook=True, disable_jira_webhook_secret=False, jira_webhook_secret=self.correct_secret)
        response = self.client.post(reverse("jira_web_hook_secret", args=(self.incorrect_secret, )))
        self.assertEqual(200, response.status_code, response.content[:1000])

    # The secret in the webhook URL was compared with "!=", whose run time depends on how many
    # leading characters match; it is now compared in constant time.
    def test_webhook_secret_is_compared_in_constant_time(self):
        self.system_settings(enable_jira=True, enable_jira_web_hook=True, disable_jira_webhook_secret=False, jira_webhook_secret=self.correct_secret)
        with mock.patch("dojo.jira.views.hmac.compare_digest", wraps=hmac.compare_digest) as compare:
            self.client.post(reverse("jira_web_hook_secret", args=(self.incorrect_secret, )))
        compare.assert_called_once_with(self.incorrect_secret.encode(), self.correct_secret.encode())

    def test_webhook_secret_incorrect_secret_is_rejected(self):
        self.system_settings(enable_jira=True, enable_jira_web_hook=True, disable_jira_webhook_secret=False, jira_webhook_secret=self.correct_secret)
        with self.assertLogs("dojo.jira.views", level="INFO") as logs:
            response = self.client.post(reverse("jira_web_hook_secret", args=(self.incorrect_secret, )))
        self.assertEqual(200, response.status_code, response.content[:1000])
        self.assertIn("Invalid or no secret provided to JIRA Webhook", "\n".join(logs.output))

    def test_webhook_secret_non_ascii_secret_is_rejected_not_an_error(self):
        self.system_settings(enable_jira=True, enable_jira_web_hook=True, disable_jira_webhook_secret=False, jira_webhook_secret=self.correct_secret)
        with self.assertLogs("dojo.jira.views", level="INFO") as logs:
            response = self.client.post(reverse("jira_web_hook_secret", args=("\u00fcn\u00efc\u00f6d\u00e9", )))
        self.assertEqual(200, response.status_code, response.content[:1000])
        self.assertIn("Invalid or no secret provided to JIRA Webhook", "\n".join(logs.output))

    def test_webhook_secret_enabled_no_secret_is_rejected(self):
        self.system_settings(enable_jira=True, enable_jira_web_hook=True, disable_jira_webhook_secret=False, jira_webhook_secret=self.correct_secret)
        with self.assertLogs("dojo.jira.views", level="INFO") as logs:
            response = self.client.post(reverse("jira_web_hook"))
        self.assertEqual(200, response.status_code, response.content[:1000])
        self.assertIn("Invalid or no secret provided to JIRA Webhook", "\n".join(logs.output))

    def test_webhook_secret_enabled_correct_secret(self):
        self.system_settings(enable_jira=True, enable_jira_web_hook=True, disable_jira_webhook_secret=False, jira_webhook_secret=self.correct_secret)
        response = self.client.post(reverse("jira_web_hook_secret", args=(self.correct_secret, )))
        # 400 due to incorrect content_type
        self.assertEqual(200, response.status_code, response.content[:1000])

    def test_webhook_comment_on_finding(self):
        self.system_settings(enable_jira=True, enable_jira_web_hook=True, disable_jira_webhook_secret=False, jira_webhook_secret=self.correct_secret)

        # finding 5 has a JIRA issue in the initial fixture for unit tests with id=2

        jira_issue = JIRA_Issue.objects.get(jira_id=2)
        finding = jira_issue.finding
        notes_count_before = finding.notes.count()

        response = self.client.post(reverse("jira_web_hook_secret", args=(self.correct_secret, )),
                                    self.jira_issue_comment_template_json,
                                    content_type="application/json")

        jira_issue = JIRA_Issue.objects.get(jira_id=2)
        finding = jira_issue.finding
        notes_count_after = finding.notes.count()

        self.assertEqual(200, response.status_code, response.content[:1000])
        self.assertEqual(notes_count_after, notes_count_before + 1)

    # when a note is placed in defect dojo and sent to jira, it will trigger an incoming webhook request
    # we want to ignore that one because the incoming comment from jira is the comment that was placed in dojo
    def test_webhook_comment_on_finding_from_dojo_note(self):
        self.system_settings(enable_jira=True, enable_jira_web_hook=True, disable_jira_webhook_secret=False, jira_webhook_secret=self.correct_secret)

        # finding 5 has a JIRA issue in the initial fixture for unit tests with id=2

        jira_issue = JIRA_Issue.objects.get(jira_id=2)
        finding = jira_issue.finding
        notes_count_before = finding.notes.count()

        body = json.loads(json.dumps(self.jira_issue_comment_template_json))
        body["comment"]["updateAuthor"]["name"] = "defect.dojo"
        body["comment"]["updateAuthor"]["displayName"] = "Defect Dojo"

        response = self.client.post(reverse("jira_web_hook_secret", args=(self.correct_secret, )),
                                  body,
                                  content_type="application/json")

        jira_issue = JIRA_Issue.objects.get(jira_id=2)
        finding = jira_issue.finding
        notes_count_after = finding.notes.count()

        self.assertEqual(200, response.status_code)
        # incoming comment must be ignored
        self.assertEqual(notes_count_after, notes_count_before)

    # when a note is placed in defect dojo and sent to jira, it will trigger an incoming webhook request
    # we want to ignore that one because the incoming comment from jira is the comment that was placed in dojo
    # this time when name is not there, but with email (jira with sso?)
    def test_webhook_comment_on_finding_from_dojo_note_with_email(self):
        self.system_settings(enable_jira=True, enable_jira_web_hook=True, disable_jira_webhook_secret=False, jira_webhook_secret=self.correct_secret)

        jira_issue = JIRA_Issue.objects.get(jira_id=2)
        finding = jira_issue.finding
        notes_count_before = finding.notes.count()

        # modify jira_instance to use email instead of name to perform testj
        jira_instance = jira_helper.get_jira_instance(finding)
        jira_instance.username = "defect.dojo@testme.com"
        jira_instance.save()

        body = json.loads(json.dumps(self.jira_issue_comment_template_json_with_email))
        body["comment"]["updateAuthor"]["emailAddress"] = "defect.dojo@testme.com"
        body["comment"]["updateAuthor"]["displayName"] = "Defect Dojo"

        response = self.client.post(reverse("jira_web_hook_secret", args=(self.correct_secret, )),
                                  body,
                                  content_type="application/json")

        jira_issue = JIRA_Issue.objects.get(jira_id=2)
        finding = jira_issue.finding
        notes_count_after = finding.notes.count()

        # reset jira_instance to use name to avoid confusion for potential later tests
        jira_instance = jira_helper.get_jira_instance(finding)
        jira_instance.username = "defect.dojo"
        jira_instance.save()

        self.assertEqual(200, response.status_code)
        # incoming comment must be ignored
        self.assertEqual(notes_count_after, notes_count_before)

    def test_webhook_comment_on_finding_jira_under_path(self):
        self.system_settings(enable_jira=True, enable_jira_web_hook=True, disable_jira_webhook_secret=False, jira_webhook_secret=self.correct_secret)

        # finding 5 has a JIRA issue in the initial fixture for unit tests with id=2

        body = json.loads(json.dumps(self.jira_issue_comment_template_json))
        body["comment"]["self"] = "http://www.testjira.com/my_little_happy_path_for_jira/rest/api/2/issue/2/comment/456843"

        jira_issue = JIRA_Issue.objects.get(jira_id=2)
        finding = jira_issue.finding
        notes_count_before = finding.notes.count()

        response = self.client.post(reverse("jira_web_hook_secret", args=(self.correct_secret, )),
                                    self.jira_issue_comment_template_json,
                                    content_type="application/json")

        jira_issue = JIRA_Issue.objects.get(jira_id=2)
        finding = jira_issue.finding
        notes_count_after = finding.notes.count()

        self.assertEqual(200, response.status_code, response.content[:1000])
        self.assertEqual(notes_count_after, notes_count_before + 1)

    def test_webhook_comment_on_engagement(self):
        self.system_settings(enable_jira=True, enable_jira_web_hook=True, disable_jira_webhook_secret=False, jira_webhook_secret=self.correct_secret)

        # 333 = engagement
        body = json.loads(json.dumps(self.jira_issue_comment_template_json))
        body["comment"]["self"] = "http://www.testjira.com/rest/api/2/issue/333/comment/456843"

        response = self.client.post(reverse("jira_web_hook_secret", args=(self.correct_secret, )),
                                    body,
                                    content_type="application/json")

        self.assertEqual(200, response.status_code, response.content[:1000])
        self.assertEqual(b"Comment for engagement ignored", response.content)

    def test_webhook_update_engagement(self):
        self.system_settings(enable_jira=True, enable_jira_web_hook=True, disable_jira_webhook_secret=False, jira_webhook_secret=self.correct_secret)

        # 333 = engagement
        body = json.loads(self.jira_issue_update_template_string)
        body["issue"]["id"] = 333

        response = self.client.post(reverse("jira_web_hook_secret", args=(self.correct_secret, )),
                                    body,
                                    content_type="application/json")

        self.assertEqual(200, response.status_code, response.content[:1000])
        self.assertEqual(b"Update for engagement ignored", response.content)

    def test_webhook_comment_no_finding_no_engagement(self):
        self.system_settings(enable_jira=True, enable_jira_web_hook=True, disable_jira_webhook_secret=False, jira_webhook_secret=self.correct_secret)

        # 666 = nothing attached to JIRA_Issue
        body = json.loads(json.dumps(self.jira_issue_comment_template_json))
        body["comment"]["self"] = "http://www.testjira.com/rest/api/2/issue/666/comment/456843"

        response = self.client.post(reverse("jira_web_hook_secret", args=(self.correct_secret, )),
                                    body,
                                    content_type="application/json")

        self.assertEqual(200, response.status_code, response.content[:1000])

    def test_webhook_update_no_finding_no_engagement(self):
        self.system_settings(enable_jira=True, enable_jira_web_hook=True, disable_jira_webhook_secret=False, jira_webhook_secret=self.correct_secret)

        # 666 = nothing attached to JIRA_Issue
        body = json.loads(self.jira_issue_update_template_string)
        body["issue"]["id"] = 999

        response = self.client.post(reverse("jira_web_hook_secret", args=(self.correct_secret, )),
                                    body,
                                    content_type="application/json")

        self.assertEqual(200, response.status_code, response.content[:1000])

    def test_webhook_comment_no_jira_issue_at_all(self):
        self.system_settings(enable_jira=True, enable_jira_web_hook=True, disable_jira_webhook_secret=False, jira_webhook_secret=self.correct_secret)

        # 666 = nothing attached to JIRA_Issue
        body = json.loads(json.dumps(self.jira_issue_comment_template_json))
        body["comment"]["self"] = "http://www.testjira.com/rest/api/2/issue/999/comment/456843"

        response = self.client.post(reverse("jira_web_hook_secret", args=(self.correct_secret, )),
                                    body,
                                    content_type="application/json")

        self.assertEqual(200, response.status_code, response.content[:1000])

    def test_webhook_update_no_jira_issue_at_all(self):
        self.system_settings(enable_jira=True, enable_jira_web_hook=True, disable_jira_webhook_secret=False, jira_webhook_secret=self.correct_secret)

        # 666 = nothing attached to JIRA_Issue
        body = json.loads(self.jira_issue_update_template_string)
        body["issue"]["id"] = 666

        response = self.client.post(reverse("jira_web_hook_secret", args=(self.correct_secret, )),
                                    body,
                                    content_type="application/json")

        self.assertEqual(200, response.status_code, response.content[:1000])

    def test_webhook_unlinked_issue_returns_the_not_linked_message(self):
        self.system_settings(enable_jira=True, enable_jira_web_hook=True, disable_jira_webhook_secret=False, jira_webhook_secret=self.correct_secret)

        # no JIRA_Issue row carries this id at all
        body = json.loads(self.jira_issue_update_template_string)
        body["issue"]["id"] = 999999

        response = self.client.post(reverse("jira_web_hook_secret", args=(self.correct_secret, )),
                                    body,
                                    content_type="application/json")

        self.assertEqual(200, response.status_code, response.content[:1000])
        self.assertEqual(b"JIRA issue 999999 is not linked to a DefectDojo Finding", response.content)

    def test_webhook_failure_does_not_echo_the_request_body(self):
        self.system_settings(enable_jira=True, enable_jira_web_hook=True, disable_jira_webhook_secret=False, jira_webhook_secret=self.correct_secret)

        # "updated" is required by the handler, so dropping it forces the fall-through handler
        body = json.loads(self.jira_issue_update_template_string)
        body["issue"]["fields"].pop("updated")
        body["canary"] = "DO-NOT-ECHO-THIS"

        response = self.client.post(reverse("jira_web_hook_secret", args=(self.correct_secret, )),
                                    body,
                                    content_type="application/json")

        self.assertEqual(200, response.status_code, response.content[:1000])
        self.assertNotIn(b"DO-NOT-ECHO-THIS", response.content)
        self.assertNotIn(b"Original Exception", response.content)

    def test_webhook_issue_updated_extracts_comment(self):
        self.system_settings(enable_jira=True, enable_jira_web_hook=True, disable_jira_webhook_secret=False, jira_webhook_secret=self.correct_secret)

        # finding 5 has a JIRA issue in the initial fixture for unit tests with id=2
        jira_issue = JIRA_Issue.objects.get(jira_id=2)
        finding = jira_issue.finding
        notes_count_before = finding.notes.count()

        body = json.loads(self.jira_issue_update_template_string)
        # Ensure we're targeting the linked issue id
        body["issue"]["id"] = 2

        response = self.client.post(
            reverse("jira_web_hook_secret", args=(self.correct_secret, )),
            body,
            content_type="application/json",
        )

        jira_issue.refresh_from_db()
        finding = jira_issue.finding
        self.assertEqual(200, response.status_code, response.content[:1000])
        self.assertEqual(finding.notes.count(), notes_count_before + 1)

        # Verify the created note content matches expected extraction format
        last_note = finding.notes.order_by("-id").first()
        self.assertIsNotNone(last_note)
        self.assertEqual(last_note.entry, "(Valentijn Scholten (valentijn)): test2")

    # ---- statusCategory guard on the mitigation path ----
    # The webhook payload's issue.fields.resolution used to be the sole
    # signal for whether the Jira issue was closed, which caused several
    # real-world false-mitigations:
    #   (a) Jira workflows where the Reopen transition does not clear
    #       resolution - the issue ends up in status=To-Do with a stale
    #       resolution value, and every webhook mis-mitigated the finding.
    #   (b) Ricochets during DefectDojo's own push to Jira: when a finding
    #       is reopened, the issue.update() and the subsequent transition
    #       fire separate webhooks, and the first one sees the
    #       pre-transition (still-resolved) state.
    # The fix: a webhook only mitigates when BOTH resolution is non-null
    # AND statusCategory.key == "done". These tests lock that in.

    def _update_body_with_status(self, *, status_name, status_category_key):
        body = json.loads(self.jira_issue_update_template_string)
        # Target the JIRA_Issue linked to finding 5 (jira_id=2 in the fixture)
        body["issue"]["id"] = 2
        body["issue"]["fields"]["status"]["name"] = status_name
        body["issue"]["fields"]["status"]["statusCategory"]["key"] = status_category_key
        # The template already carries a non-null resolution ("Cancelled").
        # That is the interesting state: resolution is set but status may or
        # may not actually be "done".
        return body

    def _reset_finding_to_active(self, finding):
        finding.active = True
        finding.is_mitigated = False
        finding.mitigated = None
        finding.mitigated_by = None
        finding.false_p = False
        finding.risk_accepted = False
        finding.save()

    def test_webhook_update_does_not_mitigate_when_status_category_is_new(self):
        """
        Regression: resolution set + statusCategory 'new' must NOT mitigate.

        This is the real-world symptom seen when a Jira Reopen transition
        forgets to clear the resolution field, or when DefectDojo's own
        multi-step push to Jira fires a webhook against the pre-transition
        state during a finding reopen.
        """
        self.system_settings(
            enable_jira=True, enable_jira_web_hook=True,
            disable_jira_webhook_secret=False,
            jira_webhook_secret=self.correct_secret,
        )
        jira_issue = JIRA_Issue.objects.get(jira_id=2)
        finding = jira_issue.finding
        self._reset_finding_to_active(finding)

        body = self._update_body_with_status(
            status_name="To Do", status_category_key="new",
        )
        response = self.client.post(
            reverse("jira_web_hook_secret", args=(self.correct_secret, )),
            body,
            content_type="application/json",
        )
        self.assertEqual(200, response.status_code, response.content[:1000])

        finding.refresh_from_db()
        self.assertTrue(finding.active)
        self.assertFalse(finding.is_mitigated)
        self.assertIsNone(finding.mitigated)
        self.assertIsNone(finding.mitigated_by)

    def test_webhook_update_does_not_mitigate_when_status_category_is_indeterminate(self):
        """Same guard for issues in the 'In Progress' category."""
        self.system_settings(
            enable_jira=True, enable_jira_web_hook=True,
            disable_jira_webhook_secret=False,
            jira_webhook_secret=self.correct_secret,
        )
        jira_issue = JIRA_Issue.objects.get(jira_id=2)
        finding = jira_issue.finding
        self._reset_finding_to_active(finding)

        body = self._update_body_with_status(
            status_name="In Progress", status_category_key="indeterminate",
        )
        response = self.client.post(
            reverse("jira_web_hook_secret", args=(self.correct_secret, )),
            body,
            content_type="application/json",
        )
        self.assertEqual(200, response.status_code, response.content[:1000])

        finding.refresh_from_db()
        self.assertTrue(finding.active)
        self.assertFalse(finding.is_mitigated)

    def test_webhook_update_mitigates_when_status_category_is_done(self):
        """Happy path: a genuinely-closed Jira issue still mitigates its finding."""
        self.system_settings(
            enable_jira=True, enable_jira_web_hook=True,
            disable_jira_webhook_secret=False,
            jira_webhook_secret=self.correct_secret,
        )
        jira_issue = JIRA_Issue.objects.get(jira_id=2)
        finding = jira_issue.finding
        self._reset_finding_to_active(finding)

        body = self._update_body_with_status(
            status_name="Done", status_category_key="done",
        )
        response = self.client.post(
            reverse("jira_web_hook_secret", args=(self.correct_secret, )),
            body,
            content_type="application/json",
        )
        self.assertEqual(200, response.status_code, response.content[:1000])

        finding.refresh_from_db()
        self.assertFalse(finding.active)
        self.assertTrue(finding.is_mitigated)
        self.assertIsNotNone(finding.mitigated)
        self.assertIsNotNone(finding.mitigated_by)
        self.assertEqual(finding.mitigated_by.username, "JIRA")

    def _group_issue(self, jira_id, size):
        """A JIRA issue linked to a group of ``size`` active findings."""
        template = JIRA_Issue.objects.get(jira_id=2).finding
        user = User.objects.get(username="admin")
        group = Finding_Group.objects.create(name=f"Group {jira_id}", test=template.test, creator=user)
        findings = Finding.objects.bulk_create(
            Finding(
                test=template.test, title=f"Grouped {jira_id} {index}", description="grouped", severity="High",
                numerical_severity="S1", reporter=user, active=True, verified=True,
            )
            for index in range(size)
        )
        group.findings.add(*findings)
        JIRA_Issue.objects.create(jira_id=str(jira_id), jira_key=f"GROUP-{jira_id}", finding_group=group)
        return Finding.objects.filter(id__in=[finding.id for finding in findings])

    def _update_group(self, jira_id, status_category_key):
        """The queries one update of the group's issue takes."""
        body = self._update_body_with_status(status_name="Status", status_category_key=status_category_key)
        body["issue"]["id"] = str(jira_id)
        del body["comment"]  # it names another issue
        with CaptureQueriesContext(connection) as captured:
            response = self.client.post(
                reverse("jira_web_hook_secret", args=(self.correct_secret, )), body, content_type="application/json",
            )
        self.assertEqual(b"Success!", response.content)
        self.assertEqual(
            parse_datetime(body["issue"]["fields"]["updated"]),
            JIRA_Issue.objects.get(jira_id=str(jira_id)).jira_change,
        )
        return [query["sql"] for query in captured]

    def _enable_webhook(self):
        self.system_settings(
            enable_jira=True, enable_jira_web_hook=True,
            disable_jira_webhook_secret=False,
            jira_webhook_secret=self.correct_secret,
        )

    def test_webhook_update_that_changes_no_status_costs_the_same_for_any_group_size(self):
        """An open issue that stays open, and a closed one that stays closed, used to cost 7 queries a finding."""
        self._enable_webhook()
        small, large = self._group_issue(9001, 2), self._group_issue(9002, 12)
        self._group_issue(9000, 1)
        self._update_group(9000, "new")  # unmeasured: the first request fills caches

        self.assertEqual(len(self._update_group(9001, "new")), len(self._update_group(9002, "new")))
        self.assertEqual(12, large.filter(active=True, is_mitigated=False).count())

        self._update_group(9001, "done")
        self._update_group(9002, "done")
        self.assertEqual(len(self._update_group(9001, "done")), len(self._update_group(9002, "done")))
        self.assertEqual(2, small.filter(active=False, is_mitigated=True, mitigated_by__username="JIRA").count())
        self.assertEqual(12, large.filter(active=False, is_mitigated=True, mitigated_by__username="JIRA").count())

    def test_webhook_closing_a_group_looks_up_what_its_findings_share_once(self):
        self._enable_webhook()
        findings = self._group_issue(9003, 12)

        queries = self._update_group(9003, "done")

        self.assertEqual(12, findings.filter(active=False, is_mitigated=True).count())
        for table in ("dojo_jira_project", "dojo_jira_instance", "dojo_sla_configuration"):
            with self.subTest(table=table):
                self.assertLess(sum(f'FROM "{table}"' in query for query in queries), 12)
        self.assertEqual(1, sum('UPDATE "dojo_jira_issue"' in query for query in queries))

    def test_webhook_group_classifies_each_finding_by_its_own_products_jira_instance(self):
        """A group is not limited to one test, so what its findings share is not assumed."""
        self._enable_webhook()
        findings = self._group_issue(9004, 2)
        first, second = findings.order_by("id")
        other = Test.objects.exclude(engagement__product=first.test.engagement.product).first()
        findings.filter(id=second.id).update(test=other)
        instance = JIRA_Instance.objects.create(
            url="https://jira.example.com", username="user", password="placeholder",  # noqa: S106
            epic_name_id=1, open_status_key=1, close_status_key=1, false_positive_mapping_resolution="Cancelled",
        )
        JIRA_Project.objects.filter(engagement=other.engagement).delete()
        JIRA_Project.objects.filter(product=other.engagement.product).delete()
        JIRA_Project.objects.create(product=other.engagement.product, jira_instance=instance, project_key="OTHER")

        self._update_group(9004, "done")

        first.refresh_from_db()
        second.refresh_from_db()
        self.assertEqual((False, True), (first.false_p, second.false_p))
        self.assertEqual((False, False), (first.active, second.active))
