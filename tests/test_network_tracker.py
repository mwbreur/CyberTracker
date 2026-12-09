import os
import tempfile
import unittest

from network_tracker import NetworkHostTracker, normalize_subnet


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

        ipv6_tracker = self.make_tracker("2001:db8::/64")
        self.assertFalse(ipv6_tracker.is_valid_ip_in_subnet("2001:db8::1"))


if __name__ == "__main__":
    unittest.main()
