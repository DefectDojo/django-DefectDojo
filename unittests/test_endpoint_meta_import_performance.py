import re
from collections import Counter

from django.core.files.uploadedfile import SimpleUploadedFile
from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from rest_framework.authtoken.models import Token
from rest_framework.test import APIClient

from dojo.location.models import Location
from dojo.models import DojoMeta
from unittests.dojo_test_case import DojoAPITestCase

# Two value sets, so a pass can change every tag and meta value without inventing new tag names.
VALUES_A = {"team": "red", "env": "prod", "owner": "alice"}
VALUES_B = {"team": "blue", "env": "qa", "owner": "bob"}


def build_csv(hosts, values):
    lines = ["hostname,team,env,owner"]
    lines.extend(f"{host},{values['team']},{values['env']},{values['owner']}" for host in hosts)
    return "\n".join(lines) + "\n"


class EndpointMetaImportQueryCountMixin:

    """
    Regression test for an N+1 on ``POST /api/v2/endpoint_meta_import/``.

    The importer looked up, tagged, saved and wrote metadata for every CSV row one
    query at a time (endpoint lookup, tag read, one get_or_create plus save per meta
    column, a full ``save()`` per endpoint), so a file of a few hundred hosts issued
    thousands of queries. The number of queries must not grow with the number of rows.
    """

    def setUp(self):
        token = Token.objects.get(user__username="admin")
        self.client = APIClient()
        self.client.credentials(HTTP_AUTHORIZATION="Token " + token.key)

    def import_csv(self, content, product=1, *, create_endpoints=True, create_tags=True, create_dojo_meta=True):
        payload = {
            "product": product,
            "create_endpoints": create_endpoints,
            "create_tags": create_tags,
            "create_dojo_meta": create_dojo_meta,
            "file": SimpleUploadedFile("meta.csv", content.encode("utf-8"), content_type="text/csv"),
        }
        response = self.client.post(reverse("endpointmetaimport-list"), payload, format="multipart")
        self.assertEqual(201, response.status_code, response.content[:1000])

    def count_import_queries(self, hosts, values, **kwargs):
        with CaptureQueriesContext(connection) as ctx:
            self.import_csv(build_csv(hosts, values), **kwargs)
        return [query["sql"] for query in ctx.captured_queries]

    def warm_up(self):
        # Make every tag name the passes below use exist first, so the measured passes
        # differ only in row count, not in how many distinct tags they create.
        self.import_csv(build_csv(["warm-a.example.com"], VALUES_A))
        self.import_csv(build_csv(["warm-b.example.com"], VALUES_B))

    def assert_constant(self, small, large, label):
        def shapes(queries):
            # pghistory prefixes writes with a per-request set_config call; compare what follows it.
            stripped = (re.sub(r"^SELECT set_config\(.*?true\);\s*", "", sql, flags=re.DOTALL) for sql in queries)
            numbered = (re.sub(r"\d+", "N", sql) for sql in stripped)
            return Counter(re.sub(r"N(\s*,\s*N)+", "N...", sql)[:200] for sql in numbered)

        extra = (shapes(large) - shapes(small)) + (shapes(small) - shapes(large))
        self.assertEqual(
            len(small),
            len(large),
            f"{label}: endpoint meta import issued {len(small)} queries for 10 hosts and {len(large)} for 40; "
            f"the count must not grow with the number of rows. Differing queries: {dict(extra)}",
        )


class EndpointMetaImportLocationQueryCountTest(EndpointMetaImportQueryCountMixin, DojoAPITestCase):
    fixtures = ["dojo_testdata_locations.json"]

    def test_query_count_does_not_grow_with_rows(self):
        self.warm_up()
        small_hosts = [f"small{i}.example.com" for i in range(10)]
        large_hosts = [f"large{i}.example.com" for i in range(40)]
        # Creating a Location still goes through the URL and product-reference helpers one
        # host at a time, so only passes over existing locations are measured.
        self.import_csv(build_csv(small_hosts + large_hosts, VALUES_A))

        self.assert_constant(
            self.count_import_queries(small_hosts, VALUES_B),
            self.count_import_queries(large_hosts, VALUES_B),
            "update",
        )
        self.assert_constant(
            self.count_import_queries(small_hosts, VALUES_B),
            self.count_import_queries(large_hosts, VALUES_B),
            "unchanged",
        )
        for location in Location.objects.filter(url__host__in=small_hosts + large_hosts):
            self.assertEqual({"team:blue", "env:qa", "owner:bob"}, {tag.name for tag in location.tags.all()})
            self.assertEqual(
                VALUES_B,
                dict(DojoMeta.objects.filter(location=location, location_product_id=1).values_list("name", "value")),
            )

    # Regression: with Locations on, every new host was created one at a time through the URL and
    # product-reference helpers (about 29 queries per host), so a 50-new-host file issued about 1,500
    # queries where the same file with Locations off issues about 115.
    def test_create_query_count_does_not_grow_with_rows(self):
        self.warm_up()
        small_hosts = [f"newsmall{i}.example.com" for i in range(10)]
        large_hosts = [f"newlarge{i}.example.com" for i in range(40)]

        self.assert_constant(
            self.count_import_queries(small_hosts, VALUES_A),
            self.count_import_queries(large_hosts, VALUES_A),
            "create",
        )

        for host in small_hosts + large_hosts:
            locations = Location.objects.filter(url__host=host)
            self.assertEqual(1, locations.count(), host)
            location = locations.get()
            self.assertEqual(
                ["Mitigated"],
                list(location.products.filter(product_id=1).values_list("status", flat=True)),
                host,
            )
            self.assertEqual({"team:red", "env:prod", "owner:alice"}, {tag.name for tag in location.tags.all()}, host)
            self.assertEqual(
                VALUES_A,
                dict(DojoMeta.objects.filter(location=location, location_product_id=1).values_list("name", "value")),
                host,
            )
