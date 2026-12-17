import dataclasses
import pickle
from unittest.mock import MagicMock

from django.utils import timezone

from dojo.importers.location_manager import LocationManager
from dojo.models import Engagement, Finding, Product, Product_Type, Test, Test_Type
from dojo.tools.locations import LocationAssociationData, LocationData, cpe_strings
from dojo.url.models import URL
from unittests.dojo_test_case import DojoTestCase, skip_unless_v3


class TestLocationDataCodeFactory(DojoTestCase):
    def test_code_factory_identity_keys(self):
        data = LocationData.code(file_path="src/db/queries.py", line=42)
        self.assertEqual("code", data.type)
        self.assertEqual("src/db/queries.py", data.data["file_path"])
        self.assertEqual(42, data.data["line"])

    def test_code_factory_omits_unset_context(self):
        data = LocationData.code(file_path="src/db/queries.py", line=42)
        for key in ("end_line", "snippet", "source_object", "sink_object", "source_file_path", "source_line"):
            self.assertNotIn(key, data.data)

    def test_code_factory_keeps_populated_context(self):
        data = LocationData.code(
            file_path="src/db/queries.py",
            line=42,
            end_line=44,
            snippet='q = f"SELECT * FROM users"',
            source_object="user_id",
            sink_object="execute",
        )
        self.assertEqual(44, data.data["end_line"])
        self.assertEqual('q = f"SELECT * FROM users"', data.data["snippet"])
        self.assertEqual("user_id", data.data["source_object"])
        self.assertEqual("execute", data.data["sink_object"])
        self.assertNotIn("source_file_path", data.data)
        self.assertNotIn("source_line", data.data)

    def test_code_factory_line_none_is_allowed(self):
        data = LocationData.code(file_path="Dockerfile")
        self.assertEqual("Dockerfile", data.data["file_path"])
        self.assertIsNone(data.data["line"])


class TestLocationDataDependencyFactory(DojoTestCase):
    def test_component_type_is_empty_when_the_report_does_not_say(self):
        data = LocationData.dependency(purl="pkg:npm/lodash@4.17.21")
        self.assertEqual("", data.data["component_type"])

    def test_component_type_is_carried_as_the_report_states_it(self):
        data = LocationData.dependency(purl="pkg:huggingface/org/model", component_type="machine-learning-model")
        self.assertEqual("machine-learning-model", data.data["component_type"])
        self.assertEqual("pkg:huggingface/org/model", data.data["purl"])

    def test_cpes_are_empty_when_the_report_names_none(self):
        data = LocationData.dependency(purl="pkg:npm/lodash@4.17.21")
        self.assertEqual([], data.data["cpes"])

    def test_cpes_are_carried_as_given(self):
        cpe = "cpe:2.3:a:lodash:lodash:4.17.21:*:*:*:*:node.js:*:*"
        data = LocationData.dependency(purl="pkg:npm/lodash@4.17.21", cpes=[cpe])
        self.assertEqual([cpe], data.data["cpes"])


class TestCpeStrings(DojoTestCase):
    def test_bare_strings_and_syft_objects_flatten_in_order_without_repeats(self):
        self.assertEqual(
            ["cpe:2.3:a:x:x:1:*:*:*:*:*:*:*", "cpe:2.3:a:y:y:1:*:*:*:*:*:*:*"],
            cpe_strings([
                "cpe:2.3:a:x:x:1:*:*:*:*:*:*:*",
                {"cpe": "cpe:2.3:a:y:y:1:*:*:*:*:*:*:*", "source": "nvd-cpe-dictionary"},
                " cpe:2.3:a:x:x:1:*:*:*:*:*:*:* ",
            ]),
        )

    def test_values_that_are_not_cpes_are_skipped(self):
        self.assertEqual([], cpe_strings([None, "", "  ", 7, {"source": "x"}, {"cpe": None}]))

    def test_a_missing_or_malformed_list_gives_none(self):
        self.assertEqual([], cpe_strings(None))
        self.assertEqual([], cpe_strings("cpe:2.3:a:x:x:1:*:*:*:*:*:*:*"))


@skip_unless_v3
class TestLocationDataCpeFactory(DojoTestCase):
    def test_the_cpe_is_carried_as_the_report_gives_it(self):
        # The consumer normalizes; the factory passes a 2.3 string or a 2.2 URI through untouched.
        for value in ("cpe:2.3:a:Example:Lib:1.0:*:*:*:*:*:*:*", "cpe:/a:example:lib:1.0"):
            with self.subTest(value=value):
                data = LocationData.cpe(cpe=value)
                self.assertEqual("cpe", data.type)
                self.assertEqual({"cpe": value}, data.data)


@skip_unless_v3
class TestGetLocationsHashSymmetry(DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        product_type = Product_Type.objects.create(name="hash symmetry type")
        product = Product.objects.create(name="hash symmetry product", description="hash symmetry", prod_type=product_type)
        engagement = Engagement.objects.create(
            product=product,
            target_start=timezone.now(),
            target_end=timezone.now(),
        )
        cls.test = Test.objects.create(
            engagement=engagement,
            test_type=Test_Type.objects.create(name="hash symmetry scanner"),
            target_start=timezone.now(),
            target_end=timezone.now(),
        )

    def _finding(self):
        return Finding(test=self.test, title="Hash symmetry", severity="Low")

    def test_unsaved_non_url_locations_do_not_enter_the_endpoints_ingredient(self):
        # The saved path filters references to URL locations; the unsaved path
        # must filter the same way or a finding's hash changes across save
        finding = self._finding()
        finding.unsaved_locations = [
            LocationData.dependency(purl="pkg:npm/lodash@4.17.21", purl_type="npm", name="lodash", version="4.17.21"),
        ]
        self.assertEqual("", finding.get_locations())

    def test_unsaved_url_locations_still_hash(self):
        finding = self._finding()
        finding.unsaved_locations = [
            LocationData.url(url="https://example.com/login", host="example.com", protocol="https", path="login"),
        ]
        self.assertIn("example.com", finding.get_locations())

    def test_raw_abstract_location_instances_are_filtered_by_type(self):
        """
        Pin the actual fix: LocationData non-URL entries are already dropped
        by the URL-only LocationManager during cleaning, so only a raw
        AbstractLocation instance (e.g. a plugin's Dependency/CodeLocation
        model object, passed through untyped by make_abstract_locations)
        reaches the hash comprehension — without the type filter it leaks
        into the endpoints ingredient and drifts the pre-save hash.
        """
        dependency_location = MagicMock(spec=URL)
        dependency_location.get_location_type.return_value = "dependency"
        dependency_location.get_location_value.return_value = "pkg:npm/lodash@4.17.21"

        finding = self._finding()
        finding.unsaved_locations = [
            LocationData.url(url="https://example.com/login", host="example.com", protocol="https", path="login"),
            dependency_location,
        ]
        value = finding.get_locations()
        self.assertIn("example.com", value)
        self.assertNotIn("lodash", value)

    def test_mixed_unsaved_locations_hash_only_urls(self):
        finding = self._finding()
        finding.unsaved_locations = [
            LocationData.url(url="https://example.com/login", host="example.com", protocol="https", path="login"),
            LocationData.dependency(purl="pkg:npm/lodash@4.17.21", purl_type="npm", name="lodash", version="4.17.21"),
        ]
        value = finding.get_locations()
        self.assertIn("example.com", value)
        self.assertNotIn("lodash", value)

    def test_url_association_does_not_change_the_endpoints_ingredient(self):
        association = LocationAssociationData.reported_host(hostname="host.example.com", ips=["192.0.2.10"])
        without = self._finding()
        without.unsaved_locations = [LocationData.url(host="host.example.com", protocol="tcp", port=22)]
        with_association = self._finding()
        with_association.unsaved_locations = [
            LocationData.url(host="host.example.com", protocol="tcp", port=22, association=association),
        ]
        self.assertEqual(without.get_locations(), with_association.get_locations())
        self.assertNotIn("192.0.2.10", with_association.get_locations())


class TestReportedHostAssociation(DojoTestCase):
    def test_hostname_and_ips_give_the_reported_host_shape(self):
        association = LocationAssociationData.reported_host(
            hostname=" host.example.com ",
            ips=["192.0.2.10", "2001:DB8:0::1", "192.0.2.10"],
        )
        self.assertEqual("", association.relationship_type)
        self.assertEqual(
            {"reported_host": {"hostname": "host.example.com", "ip": ["192.0.2.10", "2001:db8::1"]}},
            association.relationship_data,
        )

    def test_values_that_are_not_ips_are_skipped(self):
        association = LocationAssociationData.reported_host(
            hostname="host.example.com", ips=["host.example.com", None, "", "192.0.2.10"],
        )
        self.assertEqual(["192.0.2.10"], association.relationship_data["reported_host"]["ip"])

    def test_no_association_without_both_values(self):
        self.assertIsNone(LocationAssociationData.reported_host(hostname="host.example.com", ips=[]))
        self.assertIsNone(LocationAssociationData.reported_host(hostname="host.example.com", ips=["not-an-ip", None]))
        self.assertIsNone(LocationAssociationData.reported_host(hostname=None, ips=["192.0.2.10"]))
        self.assertIsNone(LocationAssociationData.reported_host(hostname="  ", ips=["192.0.2.10"]))

    def test_an_ip_or_a_url_is_not_a_hostname(self):
        self.assertIsNone(LocationAssociationData.reported_host(hostname="192.0.2.11", ips=["192.0.2.10"]))
        self.assertIsNone(LocationAssociationData.reported_host(hostname="2001:db8::2", ips=["192.0.2.10"]))
        self.assertIsNone(
            LocationAssociationData.reported_host(hostname="https://host.example.com", ips=["192.0.2.10"]),
        )


class TestLocationDataUrlAssociation(DojoTestCase):
    def setUp(self):
        super().setUp()
        self.association = LocationAssociationData.reported_host(hostname="host.example.com", ips=["192.0.2.10"])

    def test_url_carries_the_association(self):
        location = LocationData.url(host="host.example.com", association=self.association)
        self.assertIs(self.association, location.association)

    def test_url_has_no_association_by_default_or_when_empty(self):
        self.assertIsNone(LocationData.url(host="host.example.com").association)
        self.assertIsNone(LocationData.url(host="host.example.com", association=LocationAssociationData()).association)

    def test_association_is_not_part_of_equality_or_hashing(self):
        with_association = LocationData.url(host="host.example.com", association=self.association)
        without = LocationData.url(host="host.example.com")
        self.assertEqual(without, with_association)
        self.assertEqual(without.data, with_association.data)
        association_field = next(f for f in dataclasses.fields(LocationData) if f.name == "association")
        self.assertFalse(association_field.compare)
        # The generated __hash__ covers only compared fields; it raises on the unhashable data dict either way.
        self.assertFalse(association_field.hash)
        with self.assertRaises(TypeError):
            hash(without)
        with self.assertRaises(TypeError):
            hash(with_association)

    def test_association_survives_pickling(self):
        location = LocationData.url(host="host.example.com", association=self.association)
        restored = pickle.loads(pickle.dumps(location))
        self.assertEqual(location, restored)
        self.assertEqual(self.association, restored.association)

    def test_make_abstract_locations_attaches_the_association(self):
        with_association, without = LocationManager.make_abstract_locations([
            LocationData.url(host="host.example.com", protocol="tcp", port=22, association=self.association),
            LocationData.url(host="other.example.com", protocol="tcp", port=22),
        ])
        self.assertEqual("host.example.com", with_association.host)
        self.assertEqual(self.association, with_association.get_association_data())
        self.assertFalse(hasattr(without, "_association_data"))
        self.assertFalse(without.get_association_data())

    def test_make_abstract_locations_gives_the_same_location_with_or_without_association(self):
        with_association, without = LocationManager.make_abstract_locations([
            LocationData.url(host="host.example.com", protocol="tcp", port=22, association=self.association),
            LocationData.url(host="host.example.com", protocol="tcp", port=22),
        ])
        with_association.clean()
        without.clean()
        self.assertEqual(without.identity_hash, with_association.identity_hash)
        self.assertEqual(str(without), str(with_association))
