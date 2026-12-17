"""Engagement CRUD + RBAC + contract tests for API v3 (OS3b)."""
from __future__ import annotations

import datetime
from unittest import mock

from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.utils import timezone

from dojo.authorization.authorization import user_has_permission
from dojo.authorization.roles_permissions import Permissions
from dojo.engagement.api_v3.schemas import EngagementSlim
from dojo.finding.api_v3 import schemas as finding_schemas
from dojo.location.models import LocationProductReference
from dojo.models import Dojo_User, Engagement, Finding, Product, Product_Type, Test, Test_Type, User
from dojo.url.models import URL

from .base import ApiV3TestCase

_SLIM_KEYS = {
    "id", "name", "engagement_number", "asset", "organization", "lead", "status", "engagement_type",
    "target_start", "target_end", "active", "tags", "created", "updated",
}


class TestApiV3EngagementsRelocation(ApiV3TestCase):

    def test_engagement_slim_is_canonical_single_class(self):
        # OS3b relocated EngagementSlim out of the finding module; the finding module now re-exports
        # the one canonical class (is-identity, mirroring the OS3a relocation pattern -- §12).
        self.assertIs(EngagementSlim, finding_schemas.EngagementSlim)


class TestApiV3EngagementsRead(ApiV3TestCase):

    def test_list_envelope_and_slim_shape(self):
        body = self.get_json("engagements")
        self.assertEqual({"count", "next", "previous", "results"}, set(body) - {"meta"})
        self.assertGreater(body["count"], 0)
        row = body["results"][0]
        self.assertEqual(_SLIM_KEYS, set(row))
        self.assertEqual({"id", "name"}, set(row["asset"]))
        self.assertEqual({"id", "name"}, set(row["organization"]))
        self.assertIsInstance(row["tags"], list)

    def test_detail_adds_heavy_fields(self):
        engagement = Engagement.objects.first()
        detail = self.get_json(f"engagements/{engagement.id}")
        for key in ("description", "version", "first_contacted", "threat_model", "deduplication_on_engagement"):
            self.assertIn(key, detail)

    def test_detail_unknown_is_404_problem(self):
        response = self.client.get(self.v3_url("engagements/99999999"))
        self.assertEqual(404, response.status_code)
        self.assertEqual("application/problem+json", response["Content-Type"])

    def test_expand_asset_inlines_slim(self):
        row = self.get_json("engagements", data={"expand": "asset"})["results"][0]
        self.assertIn("description", row["asset"])
        self.assertIn("lifecycle", row["asset"])

    def test_expand_lead_and_organization(self):
        eng = Engagement.objects.exclude(lead__isnull=True).first()
        if eng is None:
            eng = Engagement.objects.first()
            eng.lead = self.admin
            eng.save()
        row = self.get_json("engagements", data={"expand": "lead,organization", "id__in": eng.id})["results"][0]
        self.assertIn("username", row["lead"])
        self.assertIn("critical_product", row["organization"])

    def test_expand_unknown_relation_is_400(self):
        self.get_json("engagements", data={"expand": "not_a_relation"}, expected=400)


class TestApiV3EngagementsFieldsOptUp(ApiV3TestCase):

    """`?fields=` opt-up into detail fields is uniform across resources (§4.7 Part A) -- engagements."""

    def test_description_absent_from_default_list(self):
        row = self.get_json("engagements")["results"][0]
        self.assertEqual(_SLIM_KEYS, set(row))
        self.assertNotIn("description", row)

    def test_fields_opts_up_into_description(self):
        engagement = Engagement.objects.first()
        engagement.description = "opt-up-engagement-description"
        engagement.save(update_fields=["description"])
        row = next(
            r for r in self.get_json("engagements", data={"fields": "id,name,description", "limit": 250})["results"]
            if r["id"] == engagement.id
        )
        self.assertEqual({"id", "name", "description"}, set(row))
        self.assertEqual("opt-up-engagement-description", row["description"])


class TestApiV3EngagementsFilters(ApiV3TestCase):

    def test_filter_asset(self):
        product_id = Engagement.objects.first().product_id
        body = self.get_json("engagements", data={"asset": product_id, "limit": 250})
        self.assertGreater(body["count"], 0)
        for row in body["results"]:
            self.assertEqual(product_id, row["asset"]["id"])

    def test_filter_status(self):
        eng = Engagement.objects.first()
        body = self.get_json("engagements", data={"status": eng.status, "limit": 250})
        for row in body["results"]:
            self.assertEqual(eng.status, row["status"])

    def test_ordering_by_id(self):
        ids = [r["id"] for r in self.get_json("engagements", data={"o": "id", "limit": 250})["results"]]
        self.assertEqual(ids, sorted(ids))

    def test_unknown_filter_param_is_400(self):
        self.get_json("engagements", data={"not_a_filter": "x"}, expected=400)


class TestApiV3EngagementsPagination(ApiV3TestCase):

    def test_limit_next_previous(self):
        body = self.get_json("engagements", data={"limit": 2, "offset": 2})
        self.assertLessEqual(len(body["results"]), 2)
        self.assertIsNotNone(body["previous"])


class TestApiV3EngagementsQueryCount(ApiV3TestCase):

    def _bulk(self, count: int, start: int) -> None:
        product = Product.objects.first()
        day = datetime.date(2024, 1, 1)
        Engagement.objects.bulk_create([
            Engagement(name=f"qcount engagement {start + i}", product=product, target_start=day, target_end=day)
            for i in range(count)
        ])

    def _query_count(self, params: dict) -> int:
        with CaptureQueriesContext(connection) as ctx:
            response = self.client.get(self.v3_url("engagements"), params)
            self.assertEqual(200, response.status_code, response.content[:500])
        return len(ctx.captured_queries)

    def test_query_count_is_independent_of_row_count(self):
        self._bulk(10, 0)
        first = self._query_count({"limit": 250})
        first_expand = self._query_count({"limit": 250, "expand": "asset.organization"})
        self._bulk(90, 100)
        second = self._query_count({"limit": 250})
        second_expand = self._query_count({"limit": 250, "expand": "asset.organization"})
        self.assertEqual(first, second, f"query count grew (no expand): {first} -> {second}")
        self.assertEqual(first_expand, second_expand, f"query count grew (expand): {first_expand} -> {second_expand}")


class TestApiV3EngagementsWrite(ApiV3TestCase):

    def test_create_returns_product_number(self):
        product = Product.objects.first()
        product.engagement_number_format = "ENG-{number:04d}"
        product.save()
        response = self.client.post(
            self.v3_url("engagements"),
            {"name": "numbered v3 engagement", "asset": product.id,
             "target_start": "2024-01-01", "target_end": "2024-02-01"},
            format="json",
        )
        self.assertEqual(201, response.status_code, response.content[:500])
        self.assertEqual("ENG-0001", response.json()["engagement_number"])

    def test_create_happy_path(self):
        product = Product.objects.first()
        response = self.client.post(
            self.v3_url("engagements"),
            {"name": "v3 created engagement", "asset": product.id,
             "target_start": "2024-01-01", "target_end": "2024-02-01",
             "status": "In Progress", "tags": ["v3"]},
            format="json",
        )
        self.assertEqual(201, response.status_code, response.content[:500])
        body = response.json()
        self.assertEqual("v3 created engagement", body["name"])
        self.assertEqual(product.id, body["asset"]["id"])
        created = Engagement.objects.get(name="v3 created engagement")
        self.assertEqual({"v3"}, {t.name for t in created.tags.all()})

    def test_create_target_start_after_end_is_400(self):
        product = Product.objects.first()
        response = self.client.post(
            self.v3_url("engagements"),
            {"name": "bad dates", "asset": product.id,
             "target_start": "2024-02-01", "target_end": "2024-01-01"},
            format="json",
        )
        self.assertEqual(400, response.status_code)
        self.assertEqual("application/problem+json", response["Content-Type"])

    def test_create_missing_required_is_400(self):
        response = self.client.post(self.v3_url("engagements"), {"name": "no asset"}, format="json")
        self.assertEqual(400, response.status_code)

    def test_create_unknown_field_is_400(self):
        product = Product.objects.first()
        response = self.client.post(
            self.v3_url("engagements"),
            {"asset": product.id, "target_start": "2024-01-01", "target_end": "2024-02-01", "bogus": 1},
            format="json",
        )
        self.assertEqual(400, response.status_code)

    def test_create_nonexistent_asset_is_404(self):
        response = self.client.post(
            self.v3_url("engagements"),
            {"asset": 99999999, "target_start": "2024-01-01", "target_end": "2024-02-01"},
            format="json",
        )
        self.assertEqual(404, response.status_code)

    def test_patch_partial_update(self):
        product = Product.objects.first()
        eng = Engagement.objects.create(
            name="v3 patch engagement", product=product,
            target_start=datetime.date(2024, 1, 1), target_end=datetime.date(2024, 2, 1),
        )
        response = self.client.patch(
            self.v3_url(f"engagements/{eng.id}"), {"name": "renamed"}, format="json",
        )
        self.assertEqual(200, response.status_code, response.content[:500])
        eng.refresh_from_db()
        self.assertEqual("renamed", eng.name)

    def test_delete(self):
        product = Product.objects.first()
        eng = Engagement.objects.create(
            name="v3 delete engagement", product=product,
            target_start=datetime.date(2024, 1, 1), target_end=datetime.date(2024, 2, 1),
        )
        response = self.client.delete(self.v3_url(f"engagements/{eng.id}"))
        self.assertEqual(204, response.status_code)
        self.assertFalse(Engagement.objects.filter(pk=eng.id).exists())


class TestApiV3EngagementsReplace(ApiV3TestCase):

    """PUT full-replace: EngagementReplace (required asset/target_start/target_end); optionals reset."""

    def _make_engagement(self, **kwargs):
        product = Product.objects.first()
        defaults = {
            "name": "v3 put engagement", "product": product,
            "target_start": datetime.date(2024, 1, 1), "target_end": datetime.date(2024, 2, 1),
        }
        defaults.update(kwargs)
        return Engagement.objects.create(**defaults), product

    def test_put_full_replace_resets_omitted_optionals(self):
        eng, product = self._make_engagement(description="old", threat_model=False)
        # PUT without description / threat_model -> nullable resets to None, non-null bool to model
        # default True.
        response = self.client.put(
            self.v3_url(f"engagements/{eng.id}"),
            {"asset": product.id, "target_start": "2024-01-01", "target_end": "2024-02-01"},
            format="json",
        )
        self.assertEqual(200, response.status_code, response.content[:500])
        eng.refresh_from_db()
        self.assertIsNone(eng.description)     # nullable -> reset to None
        self.assertTrue(eng.threat_model)      # NOT NULL bool -> reset to model default True

    def test_put_reassign_asset(self):
        eng, _ = self._make_engagement()
        other = Product.objects.exclude(pk=eng.product_id).first()
        response = self.client.put(
            self.v3_url(f"engagements/{eng.id}"),
            {"asset": other.id, "target_start": "2024-01-01", "target_end": "2024-02-01"},
            format="json",
        )
        self.assertEqual(200, response.status_code, response.content[:500])
        eng.refresh_from_db()
        self.assertEqual(other.id, eng.product_id)

    def test_put_target_start_after_end_is_400(self):
        eng, product = self._make_engagement()
        response = self.client.put(
            self.v3_url(f"engagements/{eng.id}"),
            {"asset": product.id, "target_start": "2024-02-01", "target_end": "2024-01-01"},
            format="json",
        )
        self.assertEqual(400, response.status_code)

    def test_put_missing_required_is_400(self):
        eng, _ = self._make_engagement()
        response = self.client.put(self.v3_url(f"engagements/{eng.id}"), {"name": "no asset"}, format="json")
        self.assertEqual(400, response.status_code)
        self.assertEqual("application/problem+json", response["Content-Type"])

    def test_put_unknown_field_is_400(self):
        eng, product = self._make_engagement()
        response = self.client.put(
            self.v3_url(f"engagements/{eng.id}"),
            {"asset": product.id, "target_start": "2024-01-01", "target_end": "2024-02-01", "bogus": 1},
            format="json",
        )
        self.assertEqual(400, response.status_code)

    def test_put_unauthorized_is_404(self):
        eng, product = self._make_engagement()
        limited = User.objects.create_user(username="v3_eng_put_limited", password="x")  # noqa: S106
        client = self.token_client(user=limited)
        response = client.put(
            self.v3_url(f"engagements/{eng.id}"),
            {"asset": product.id, "target_start": "2024-01-01", "target_end": "2024-02-01"},
            format="json",
        )
        self.assertEqual(404, response.status_code)

    def test_put_visible_but_not_editable_is_403(self):
        eng, product = self._make_engagement()
        with mock.patch("dojo.engagement.api_v3.routes.user_has_permission", return_value=False):
            response = self.client.put(
                self.v3_url(f"engagements/{eng.id}"),
                {"asset": product.id, "target_start": "2024-01-01", "target_end": "2024-02-01"},
                format="json",
            )
        self.assertEqual(403, response.status_code, response.content[:300])


class TestApiV3EngagementsRbac(ApiV3TestCase):

    def setUp(self):
        super().setUp()
        self.limited = User.objects.create_user(username="v3_eng_limited", password="x")  # noqa: S106
        self.member = Dojo_User.objects.create_user(username="v3_eng_member", password="x")  # noqa: S106
        self.engagement = Engagement.objects.first()
        self.product = self.engagement.product
        self.product.authorized_users.add(self.member)

    def test_unauthorized_read_is_404(self):
        client = self.token_client(user=self.limited)
        self.assertEqual(0, self.get_json("engagements", client=client)["count"])
        self.get_json(f"engagements/{self.engagement.id}", client=client, expected=404)

    def test_create_without_asset_add_is_403(self):
        client = self.token_client(user=self.limited)
        response = client.post(
            self.v3_url("engagements"),
            {"asset": self.product.id, "target_start": "2024-01-01", "target_end": "2024-02-01"},
            format="json",
        )
        self.assertEqual(403, response.status_code, response.content[:300])
        self.assertEqual("application/problem+json", response["Content-Type"])

    def test_member_can_view_but_delete_is_403(self):
        # OS legacy RBAC: membership grants view+edit+add, but delete is staff-only -- so the
        # "authorized-to-see-but-not-modify" 403 is demonstrated on delete (§12).
        client = self.token_client(user=self.member)
        self.get_json(f"engagements/{self.engagement.id}", client=client)
        response = client.delete(self.v3_url(f"engagements/{self.engagement.id}"))
        self.assertEqual(403, response.status_code, response.content[:300])


class TestApiV3EngagementsMove(ApiV3TestCase):

    """
    Moving an engagement to another asset (PATCH or PUT ``asset``) does what the v2 update does.

    v2's ``EngagementViewSet.perform_update`` requires ``edit`` on the destination asset as well as
    ``add``, re-homes the locations of the engagement's findings onto the destination and regrades
    both assets. v3 used to check only ``add`` and change the link.
    """

    def setUp(self):
        super().setUp()
        self.product_type = Product_Type.objects.create(name="v3 move pt")
        self.source = Product.objects.create(name="v3 move source", description="s", prod_type=self.product_type)
        self.destination = Product.objects.create(name="v3 move destination", description="d", prod_type=self.product_type)
        now = timezone.now()
        self.engagement = Engagement.objects.create(
            name="v3 move engagement", product=self.source, target_start=now.date(), target_end=now.date(),
        )
        test = Test.objects.create(
            engagement=self.engagement, test_type=Test_Type.objects.first(), target_start=now, target_end=now,
        )
        self.finding = Finding.objects.create(test=test, reporter=self.admin, title="v3 move finding", severity="High")
        url = URL(host="v3-move.example.com")
        url.save()
        self.location = url.location
        self.location.associate_with_finding(finding=self.finding)

    def _move(self, method):
        if method == "patch":
            return self.client.patch(
                self.v3_url(f"engagements/{self.engagement.id}"), {"asset": self.destination.id}, format="json",
            )
        return self.client.put(
            self.v3_url(f"engagements/{self.engagement.id}"),
            {"asset": self.destination.id, "name": "v3 move engagement",
             "target_start": self.engagement.target_start.isoformat(),
             "target_end": self.engagement.target_end.isoformat()},
            format="json",
        )

    def _assert_rehomed(self):
        self.assertTrue(
            LocationProductReference.objects.filter(location=self.location, product=self.destination).exists(),
        )
        self.assertFalse(
            LocationProductReference.objects.filter(location=self.location, product=self.source).exists(),
        )

    def test_patch_move_rehomes_locations_and_regrades_both_assets(self):
        with mock.patch("dojo.engagement.services.schedule_product_grade") as grade:
            response = self._move("patch")
        self.assertEqual(200, response.status_code, response.content[:500])
        self.engagement.refresh_from_db()
        self.assertEqual(self.destination.id, self.engagement.product_id)
        self._assert_rehomed()
        self.assertEqual({self.source.id, self.destination.id}, {c.args[0] for c in grade.call_args_list})

    def test_put_move_rehomes_locations_and_regrades_both_assets(self):
        with mock.patch("dojo.engagement.services.schedule_product_grade") as grade:
            response = self._move("put")
        self.assertEqual(200, response.status_code, response.content[:500])
        self._assert_rehomed()
        self.assertEqual({self.source.id, self.destination.id}, {c.args[0] for c in grade.call_args_list})

    def test_edit_without_a_move_does_no_rehoming(self):
        with mock.patch("dojo.engagement.api_v3.routes.reassign_engagement_product_endpoints") as reassign:
            response = self.client.patch(
                self.v3_url(f"engagements/{self.engagement.id}"),
                {"asset": self.source.id, "name": "renamed, not moved"}, format="json",
            )
        self.assertEqual(200, response.status_code, response.content[:500])
        reassign.assert_not_called()

    def _deny_destination_edit(self):
        # Legacy authorization grants add and edit together, so the destination edit check is driven by
        # denying only Product_Edit on the destination, as a role with add but not edit would.
        real = user_has_permission

        def check(user, obj, permission):
            if obj == self.destination and permission == Permissions.Product_Edit:
                return False
            return real(user, obj, permission)

        return mock.patch("dojo.engagement.api_v3.routes.user_has_permission", side_effect=check)

    def test_move_needs_edit_on_the_destination(self):
        for method in ("patch", "put"):
            with self.subTest(method=method), self._deny_destination_edit(), \
                    mock.patch("dojo.engagement.api_v3.routes.reassign_engagement_product_endpoints") as reassign:
                response = self._move(method)
                self.assertEqual(403, response.status_code, response.content[:500])
                reassign.assert_not_called()
                self.engagement.refresh_from_db()
                self.assertEqual(self.source.id, self.engagement.product_id)
