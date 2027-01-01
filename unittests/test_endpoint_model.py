import datetime
from unittest import skip
from unittest.mock import patch

import hyperlink
from django.apps import apps
from django.contrib.auth import get_user_model
from django.core.exceptions import ValidationError
from django.utils import timezone

from dojo.endpoint import models as endpoint_models
from dojo.endpoint.models import endpoint_url
from dojo.endpoint.utils import endpoint_get_or_create, remove_broken_endpoint_statuses
from dojo.finding.deduplication import are_locations_duplicates, get_endpoints_as_url
from dojo.models import Endpoint, Endpoint_Status, Engagement, Finding, Product, Product_Type, Test

from .dojo_test_case import DojoTestCase, skip_unless_v2


@skip_unless_v2
class TestEndpointModel(DojoTestCase):

    def test_empty(self):
        endpoint = Endpoint()
        self.assertIsNone(endpoint.protocol)
        self.assertIsNone(endpoint.userinfo)
        self.assertIsNone(endpoint.host)
        self.assertIsNone(endpoint.port)
        self.assertIsNone(endpoint.path)
        self.assertIsNone(endpoint.query)
        self.assertIsNone(endpoint.fragment)
        self.assertIsNone(endpoint.product)

    def test_url_full(self):
        endpoint = Endpoint.from_uri("http://alice@foo.bar:8080/path1/path2?key1=value&no_value_key#fragment1")
        self.assertEqual(endpoint.protocol, "http")
        self.assertEqual(endpoint.userinfo, "alice")
        self.assertEqual(endpoint.host, "foo.bar")
        self.assertEqual(endpoint.port, 8080)
        self.assertEqual(endpoint.path, "path1/path2")  # path begins with '/' but Endpoint store "root-less" path
        self.assertEqual(endpoint.query, "key1=value&no_value_key")
        self.assertEqual(endpoint.fragment, "fragment1")

    def test_truncates_large_attributes(self):
        path = "foo" * 1000
        query = "bar" * 1000
        fragment = "baz" * 1000
        endpoint = Endpoint.from_uri(f"http://alice@foo.bar:8080/{path}?{query}#{fragment}")
        self.assertEqual(len(endpoint.path), 500)
        self.assertEqual(len(endpoint.query), 1000)
        self.assertEqual(len(endpoint.fragment), 500)

    def test_noscheme(self):
        endpoint = Endpoint.from_uri("//" + "localhost:22")
        self.assertIsNone(endpoint.protocol)
        self.assertIsNone(endpoint.userinfo)
        self.assertEqual(endpoint.host, "localhost")
        self.assertEqual(endpoint.port, 22)
        self.assertIsNone(endpoint.path)
        self.assertIsNone(endpoint.query)
        self.assertIsNone(endpoint.fragment)
        self.assertIsNone(endpoint.product)

    def test_paths(self):
        endpoint = Endpoint.from_uri("https://foo.bar")
        self.assertIsNone(endpoint.path)
        endpoint = Endpoint.from_uri("https://foo.bar/")
        self.assertIsNone(endpoint.path)

    def test_ip(self):
        endpoint = Endpoint.from_uri("http://127.0.0.1/")
        self.assertEqual(endpoint.host, "127.0.0.1")
        endpoint = Endpoint(host="127.0.0.1")
        self.assertEqual(endpoint.host, "127.0.0.1")

    def test_less_standard_hosts(self):
        endpoint = Endpoint.from_uri("http://123_server/")
        endpoint.clean()
        endpoint = Endpoint(host="456_desktop")
        endpoint.clean()
        endpoint = Endpoint(host="_invalid._host.com")
        endpoint.clean()

    def test_invalid(self):
        self.assertRaises(ValidationError, Endpoint.from_uri, "http://127.0.0.1:portNo/")
        endpoint = Endpoint.from_uri("http://127.0.0.1:-1/")
        self.assertRaises(ValidationError, endpoint.clean)
        endpoint = Endpoint.from_uri("http://127.0.0.1:66666/")
        self.assertRaises(ValidationError, endpoint.clean)
        endpoint = Endpoint(host="127.0.0.1", port=-1)
        self.assertRaises(ValidationError, endpoint.clean)
        endpoint = Endpoint(host="127.0.0.1", port=66666)
        self.assertRaises(ValidationError, endpoint.clean)

    def test_ports(self):
        # known port
        endpoint = Endpoint.from_uri("http://foo.bar/")
        self.assertEqual(endpoint.port, 80)
        # unknown port
        endpoint = Endpoint.from_uri("this-scheme-is-unknown://foo.bar/")
        self.assertIsNone(endpoint.port)

    def test_spacial_char(self):
        endpoint = Endpoint.from_uri("http://foo.bar/beforeSpace%20afterSpace")
        self.assertEqual(endpoint.path, "beforeSpace afterSpace")
        self.assertEqual(str(endpoint), "http://foo.bar/beforeSpace%20afterSpace")
        endpoint = Endpoint.from_uri("//" + "foo.bar/beforeSpace%20afterSpace")
        self.assertEqual(endpoint.path, "beforeSpace afterSpace")
        self.assertEqual(str(endpoint), "foo.bar/beforeSpace%20afterSpace")

    def test_url_normalize(self):
        endpoint1 = Endpoint.from_uri("HTTP://FOO.BAR/")
        endpoint2 = Endpoint.from_uri("HtTp://foo.BAR/")
        self.assertEqual(endpoint1.protocol, "HTTP")
        self.assertEqual(endpoint1.host, "foo.bar")
        self.assertEqual(str(endpoint1), "http://foo.bar")
        self.assertEqual(endpoint1, endpoint2)

    def test_get_or_create(self):
        _endpoint1, created1 = endpoint_get_or_create(
            protocol="http",
            host="bar.foo",
        )
        self.assertTrue(created1)

        _endpoint2, created2 = endpoint_get_or_create(
            protocol="http",
            host="bar.foo",
        )
        self.assertFalse(created2)

        _endpoint3, created3 = endpoint_get_or_create(
            protocol="http",
            host="bar.foo",
            port=80,
        )
        self.assertFalse(created3)

        _endpoint4, created4 = endpoint_get_or_create(
            protocol="http",
            host="bar.foo",
            port=8080,
        )
        self.assertTrue(created4)

        _endpoint5, created5 = endpoint_get_or_create(
            protocol="https",
            host="bar.foo",
            port=443,
        )
        self.assertTrue(created5)

        _endpoint6, created6 = endpoint_get_or_create(
            protocol="https",
            host="bar.foo",
        )
        self.assertFalse(created6)

        _endpoint7, created7 = endpoint_get_or_create(
            protocol="https",
            host="bar.foo",
            port=8443,
        )
        self.assertTrue(created7)

    def test_equality_without_products(self):
        # Test with all the fields
        e1 = Endpoint(protocol="https", host="localhost", port=5439, path="test", query="param=value")
        e2 = Endpoint(protocol="https", host="localhost", port=5439, path="test", query="param=value")
        e3 = Endpoint(protocol="https", host="localhost", port=5439, path="different", query="param=value")
        # Verify e1 and e2 are actually equal
        self.assertEqual(e1, e2)
        # Verify e1 and e2 are not equal because the path is different
        self.assertNotEqual(e1, e3)

    def test_equality_with_one_product_one_without(self):
        # Define the product
        p = Product.objects.get_or_create(
            name="test product",
            description="test product",
            prod_type=Product_Type.objects.get_or_create(name="test pt")[0],
        )[0]
        e1 = Endpoint(host="localhost")
        e2 = Endpoint(host="localhost", product=p)
        # Verify e1 and e2 are actually equal
        # Since on has a product and the other does not, we cannot use products to aid in equality
        self.assertEqual(e1, e2)

    def test_equality_with_products(self):
        # Define the product
        p1 = Product.objects.get_or_create(
            name="test product 1",
            description="test product",
            prod_type=Product_Type.objects.get_or_create(name="test pt")[0],
        )[0]
        p2 = Product.objects.get_or_create(
            name="test product 2",
            description="test product",
            prod_type=Product_Type.objects.get_or_create(name="test pt")[0],
        )[0]
        # Define the endpoints
        e1 = Endpoint(host="localhost", product=p1)
        e2 = Endpoint(host="localhost", product=p1)
        e3 = Endpoint(host="localhost", product=p2)
        # Verify e1 and e2 are actually equal
        # Since the products match, this should be true
        self.assertEqual(e1, e2)
        # Verify e1 and e2 are not equal
        # Because the products are different, the endpoint objects are not the same
        self.assertNotEqual(e1, e3)

    def test_url_is_normalized_once_per_distinct_url(self):
        # A reimport hashes and compares each endpoint of each matched finding several times, and each
        # __hash__ and __eq__ reads str(). Normalizing is a hyperlink build plus idna, so it runs once
        # per distinct URL however many endpoints carry it and however often they are compared.
        endpoint_url.cache_clear()
        endpoints = [Endpoint(protocol="https", host="once.example.com", path=f"p/{i % 3}") for i in range(30)]
        with patch.object(endpoint_models.hyperlink, "EncodedURL", side_effect=hyperlink.EncodedURL) as built:
            distinct = set(endpoints)
            for endpoint in endpoints:
                self.assertIn(endpoint, distinct)
        self.assertEqual(3, len(distinct))
        self.assertEqual(3, built.call_count)

    def test_str_follows_a_changed_field(self):
        endpoint = Endpoint(protocol="https", host="before.example.com", port=443)
        self.assertEqual("https://before.example.com", str(endpoint))
        endpoint.host = "after.example.com"
        endpoint.port = 8443
        self.assertEqual("https://after.example.com:8443", str(endpoint))
        self.assertNotEqual(Endpoint(protocol="https", host="before.example.com"), endpoint)

    def test_str_of_an_unparseable_endpoint_is_unchanged(self):
        # The fallback for a URL hyperlink rejects joins the parts as given, cached like any other.
        endpoint = Endpoint(protocol="https", host="bad host.example.com", path="a b")
        self.assertEqual("https://bad host.example.com/a b", str(endpoint))
        self.assertEqual("https://bad host.example.com/a b", str(endpoint))

    def test_ipv6_endpoints_as_url(self):
        for endpoint, expected in (
            (Endpoint(host="2001:db8::1"), ("", "2001:db8::1", None, ())),
            (Endpoint(host="2001:db8::1", port=8443), ("", "2001:db8::1", 8443, ())),
            (Endpoint(protocol="https", host="::1", port=8443, path="a/b"), ("https", "::1", 8443, ("a", "b"))),
            (Endpoint(host="fe80::1%eth0"), ("", "fe80::1", None, ())),
            (Endpoint(host="192.0.2.1", port=80), ("", "192.0.2.1", 80, ())),
        ):
            with self.subTest(endpoint=str(endpoint)):
                url = get_endpoints_as_url([endpoint])[0]
                self.assertEqual(expected, (url.scheme, url.host, url.port, url.path))

    def test_findings_with_ipv6_endpoints_are_compared_by_host(self):
        finding, same, other = Finding(), Finding(), Finding()
        finding.unsaved_endpoints = [Endpoint(host="2001:db8::1")]
        same.unsaved_endpoints = [Endpoint(host="2001:db8::1")]
        other.unsaved_endpoints = [Endpoint(host="2001:db8::2")]
        self.assertTrue(are_locations_duplicates(finding, same))
        self.assertFalse(are_locations_duplicates(finding, other))


@skip("Outdated - this class was testing clean-up broken entries in old version of model; new version of model doesn't to store broken entries")
class TestEndpointStatusBrokenModel(DojoTestCase):

    def test_endpoint_status_broken(self):

        self.prod_type = Product_Type.objects.create()
        self.product = Product.objects.create(prod_type=self.prod_type)
        self.engagement = Engagement.objects.create(
            product=self.product,
            target_start=datetime.datetime(2020, 1, 1, tzinfo=timezone.utc),
            target_end=datetime.datetime(2022, 1, 1, tzinfo=timezone.utc),
        )
        self.test = Test.objects.create(
            engagement=self.engagement,
            target_start=datetime.datetime(2020, 1, 1, tzinfo=timezone.utc),
            target_end=datetime.datetime(2022, 1, 1, tzinfo=timezone.utc),
            test_type_id=1,
        )
        user = get_user_model().objects.create().pk
        self.finding = Finding.objects.create(test=self.test, reporter_id=user).pk
        self.endpoint = Endpoint.objects.create(protocol="http", host="foo.bar.eps").pk
        self.another_finding = Finding.objects.create(test=self.test, reporter_id=user).pk
        self.another_endpoint = Endpoint.objects.create(protocol="http", host="bar.foo.eps").pk
        self.endpoint_status = {
            "standard": Endpoint_Status.objects.create(
                date=datetime.datetime(2021, 3, 1, tzinfo=timezone.utc),
                last_modified=datetime.datetime(2021, 4, 1, tzinfo=timezone.utc),
                mitigated=False,
                finding_id=self.finding,
                endpoint_id=self.endpoint,
            ).pk,
            "removed_endpoint": Endpoint_Status.objects.create(
                date=datetime.datetime(2021, 2, 1, tzinfo=timezone.utc),
                last_modified=datetime.datetime(2021, 5, 1, tzinfo=timezone.utc),
                mitigated=True,
                finding_id=self.another_finding,
                endpoint_id=None,
            ).pk,
            "removed_finding": Endpoint_Status.objects.create(
                date=datetime.datetime(2021, 2, 1, tzinfo=timezone.utc),
                last_modified=datetime.datetime(2021, 5, 1, tzinfo=timezone.utc),
                mitigated=True,
                finding_id=None,
                endpoint_id=self.another_endpoint,
            ).pk,
        }

        Finding.objects.get(id=self.finding).endpoint_status.add(
            Endpoint_Status.objects.get(id=self.endpoint_status["standard"]),
        )
        Finding.objects.get(id=self.another_finding).endpoint_status.add(
            Endpoint_Status.objects.get(id=self.endpoint_status["removed_endpoint"]),
        )

        Endpoint.objects.get(id=self.endpoint).endpoint_status.add(
            Endpoint_Status.objects.get(id=self.endpoint_status["standard"]),
        )
        Endpoint.objects.get(id=self.another_endpoint).endpoint_status.add(
            Endpoint_Status.objects.get(id=self.endpoint_status["removed_finding"]),
        )

        remove_broken_endpoint_statuses(apps)

        with self.subTest("Stadnard eps for finding"):
            f = Finding.objects.filter(id=self.finding)
            self.assertEqual(f.count(), 1)
            f = f.first()
            self.assertEqual(f.endpoint_status.count(), 1)
            self.assertEqual(f.endpoint_status.first().pk, self.endpoint_status["standard"])

        with self.subTest("Broken eps for finding"):
            f = Finding.objects.filter(id=self.another_finding)
            self.assertEqual(f.count(), 1)
            f = f.first()
            self.assertEqual(f.endpoint_status.count(), 0)

        with self.subTest("Stadnard eps for endpoint"):
            e = Endpoint.objects.filter(id=self.endpoint)
            self.assertEqual(e.count(), 1)
            e = e.first()
            self.assertEqual(e.endpoint_status.count(), 1)
            self.assertEqual(e.endpoint_status.first().pk, self.endpoint_status["standard"])

        with self.subTest("Broken eps for endpoint"):
            e = Endpoint.objects.filter(id=self.another_endpoint)
            self.assertEqual(e.count(), 1)
            e = e.first()
            self.assertEqual(e.endpoint_status.count(), 0)


@skip_unless_v2
class TestEndpointStatusModel(DojoTestCase):
    fixtures = ["dojo_testdata.json"]

    def test_str(self):
        eps = Endpoint_Status.objects.get(id=1)
        self.assertEqual(str(eps), "'High Impact Test Finding' on 'ftp://localhost'")

    def test_status_evaluation(self):
        ep1 = Endpoint.objects.get(id=4)
        ep2 = Endpoint.objects.get(id=5)
        ep3 = Endpoint.objects.get(id=6)
        ep4 = Endpoint.objects.get(id=7)
        ep5 = Endpoint.objects.get(id=8)

        with self.subTest("Endpoint without statuses"):
            self.assertEqual(ep1.findings_count, 0, ep1.findings.all())
            self.assertEqual(ep1.active_findings_count, 0, ep1.active_findings)
            self.assertFalse(ep1.vulnerable, ep1.active_findings_count)
            self.assertTrue(ep1.mitigated, ep1.active_findings_count)

        with self.subTest("Endpoint with vulnerabilities but all of them are mitigated because of different reasons"):
            self.assertEqual(ep2.findings_count, 4, ep2.findings.all())
            self.assertEqual(ep2.active_findings_count, 1, ep2.active_findings)
            self.assertFalse(ep2.vulnerable, ep2.active_findings_count)
            self.assertTrue(ep2.mitigated, ep2.active_findings_count)

        with self.subTest("Host without vulnerabilities"):
            self.assertEqual(ep1.host_endpoints_count, 2, ep1.host_endpoints)
            self.assertEqual(ep2.host_endpoints_count, 2, ep2.host_endpoints)
            self.assertEqual(ep1.host_findings_count, 4, ep1.host_findings)
            self.assertEqual(ep2.host_findings_count, 4, ep2.host_findings)
            self.assertEqual(ep1.host_active_findings_count, 1, ep1.host_active_findings)
            self.assertEqual(ep2.host_active_findings_count, 1, ep2.host_active_findings)
            self.assertEqual(ep1.host_mitigated_endpoints_count, 1, ep1.host_mitigated_endpoints)
            self.assertEqual(ep2.host_mitigated_endpoints_count, 1, ep2.host_mitigated_endpoints)

        with self.subTest("Endpoint with one vulnerabilitiy but EPS is mitigated"):
            self.assertEqual(ep3.findings_count, 1, ep3.findings.all())
            self.assertEqual(ep3.active_findings_count, 1, ep3.active_findings)
            self.assertFalse(ep3.vulnerable, ep3.active_findings_count)
            self.assertTrue(ep3.mitigated, ep3.active_findings_count)

        with self.subTest("Endpoint with one vulnerability"):
            self.assertEqual(ep4.findings_count, 1, ep4.findings.all())
            self.assertEqual(ep4.active_findings_count, 1, ep4.active_findings)
            self.assertTrue(ep4.vulnerable, ep4.active_findings_count)
            self.assertFalse(ep4.mitigated, ep4.active_findings_count)

        with self.subTest("Endpoint with one vulnerability but finding is mitigated"):
            self.assertEqual(ep5.findings_count, 1, ep5.findings.all())
            self.assertEqual(ep5.active_findings_count, 0, ep5.active_findings)
            self.assertTrue(ep5.vulnerable, ep5.active_findings_count)
            self.assertFalse(ep5.mitigated, ep5.active_findings_count)

        with self.subTest("Host with vulnerabilities"):
            self.assertEqual(ep3.host_endpoints_count, 3, ep3.host_endpoints)
            self.assertEqual(ep4.host_endpoints_count, 3, ep4.host_endpoints)
            self.assertEqual(ep5.host_endpoints_count, 3, ep5.host_endpoints)
            self.assertEqual(ep3.host_findings_count, 2, ep3.host_findings)
            self.assertEqual(ep4.host_findings_count, 2, ep4.host_findings)
            self.assertEqual(ep5.host_findings_count, 2, ep5.host_findings)
            self.assertEqual(ep3.host_active_findings_count, 2, ep3.host_active_findings)
            self.assertEqual(ep4.host_active_findings_count, 2, ep4.host_active_findings)
            self.assertEqual(ep5.host_active_findings_count, 2, ep5.host_active_findings)
            self.assertEqual(ep3.host_mitigated_endpoints_count, 2, ep3.host_mitigated_endpoints)
            self.assertEqual(ep4.host_mitigated_endpoints_count, 2, ep4.host_mitigated_endpoints)
            self.assertEqual(ep5.host_mitigated_endpoints_count, 2, ep5.host_mitigated_endpoints)
