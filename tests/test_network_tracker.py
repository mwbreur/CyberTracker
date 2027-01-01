import contextlib
import io
import os
import re
import tempfile
import unittest

from network_tracker import (
    NetworkHostTracker,
    __version__,
    main,
    normalize_subnet,
    parse_args,
)


class SubnetHostValidationTests(unittest.TestCase):
    def make_tracker(self, subnet):
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        cache_file = os.path.join(temp_dir.name, "hosts.json")
        return NetworkHostTracker(subnet=subnet, cache_file=cache_file)

    def test_normalizes_host_address_to_24(self):
        self.assertEqual(normalize_subnet("192.168.10.42"), "192.168.10.0/24")

    def test_excludes_only_actual_network_and_broadcast_addresses(self):
        tracker = self.make_tracker("192.168.10.0/23")
        self.assertFalse(tracker.is_valid_ip_in_subnet("192.168.10.0"))
        self.assertTrue(tracker.is_valid_ip_in_subnet("192.168.10.1"))
        self.assertTrue(tracker.is_valid_ip_in_subnet("192.168.10.255"))
        self.assertTrue(tracker.is_valid_ip_in_subnet("192.168.11.0"))
        self.assertFalse(tracker.is_valid_ip_in_subnet("192.168.11.255"))
        self.assertFalse(tracker.is_valid_ip_in_subnet("192.168.12.1"))

    def test_point_to_point_and_single_host_subnets_keep_their_hosts(self):
        point_to_point = self.make_tracker("192.0.2.0/31")
        self.assertTrue(point_to_point.is_valid_ip_in_subnet("192.0.2.0"))
        self.assertTrue(point_to_point.is_valid_ip_in_subnet("192.0.2.1"))

        single_host = self.make_tracker("192.0.2.7/32")
        self.assertTrue(single_host.is_valid_ip_in_subnet("192.0.2.7"))

    def test_rejects_malformed_and_wrong_family_addresses(self):
        tracker = self.make_tracker("192.168.10.0/23")
        self.assertFalse(tracker.is_valid_ip_in_subnet("not-an-ip"))
        self.assertFalse(tracker.is_valid_ip_in_subnet("2001:db8::1"))

        # An IPv6 subnet is invalid input for this IPv4 scanner and is
        # rejected outright (see SubnetValidationTests), not scanned.
        with self.assertRaises(ValueError):
            self.make_tracker("2001:db8::/64")


class SubnetValidationTests(unittest.TestCase):
    """Invalid subnets must error clearly, never fall back to 192.168.1.0/24."""

    def test_valid_forms_normalize_visibly(self):
        self.assertEqual(normalize_subnet("192.168.1.0/24"), "192.168.1.0/24")
        self.assertEqual(normalize_subnet(" 192.168.1.0/24 "), "192.168.1.0/24")
        # Host bits are normalized to the network address.
        self.assertEqual(normalize_subnet("192.168.10.42/23"), "192.168.10.0/23")
        # Shorthand forms keep working.
        self.assertEqual(normalize_subnet("192.168.1"), "192.168.1.0/24")
        self.assertEqual(normalize_subnet("192.168.10.42"), "192.168.10.0/24")
        self.assertEqual(normalize_subnet("10.0.0.0/8"), "10.0.0.0/8")
        self.assertEqual(normalize_subnet("192.0.2.7/32"), "192.0.2.7/32")

    def test_invalid_subnets_raise_instead_of_falling_back(self):
        invalid = [
            "",
            "   ",
            "garbage",
            "192.168",
            "192.168.1.2.3",
            "999.168.1.0/24",
            "192.168.1.0/33",
            "192.168.1.0/-1",
            "192.168.1.0/abc",
            "192.168.1.0/",
            "/24",
            "2001:db8::/64",
            "2001:db8::1",
            None,
        ]
        for value in invalid:
            with self.subTest(value=value):
                with self.assertRaises(ValueError) as ctx:
                    normalize_subnet(value)
                # The error must explain the expected format.
                self.assertIn("192.168.1.0/24", str(ctx.exception))

    def test_tracker_rejects_invalid_subnet(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            cache_file = os.path.join(temp_dir, "hosts.json")
            with self.assertRaises(ValueError):
                NetworkHostTracker(subnet="not-a-subnet", cache_file=cache_file)

    def test_cli_rejects_invalid_subnet_without_scanning(self):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            exit_code = main(["--cli", "--subnet", "garbage"])
        self.assertEqual(exit_code, 2)
        self.assertIn("Invalid subnet", stderr.getvalue())


class VersionTests(unittest.TestCase):
    def test_version_is_semver(self):
        self.assertRegex(__version__, r"^\d+\.\d+\.\d+$")

    def test_version_flag_prints_version_and_exits_zero(self):
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            with self.assertRaises(SystemExit) as ctx:
                parse_args(["--version"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertIn(__version__, stdout.getvalue())

    def test_changelog_mentions_current_version(self):
        changelog = os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "CHANGELOG.md",
        )
        with open(changelog, encoding="utf-8") as f:
            self.assertIn(__version__, f.read())


if __name__ == "__main__":
    unittest.main()
