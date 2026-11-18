import ipaddress
import unittest

from getip.bypass import Route
from getip.bypass_menu import Checked, Target, check_row, dead_split
from getip.style import visible

net = ipaddress.ip_network
HITMOS = Route(net("95.213.245.0/24"), "hitmos.me", "site")
AMO = Route(net("23.111.41.0/24"), "amocrm.ru", "site")
CDN = Route(net("104.16.0.0/13"), "x.ru", "site")


def dead(ip, entry, vpn, blocked=False):
    return Checked(Target(ip, entry.source, "443", entry.source), entry, "dead", None, blocked, vpn)


class DeadSplitTest(unittest.TestCase):
    def test_split(self):
        results = [dead("95.213.245.184", HITMOS, False, blocked=True),
                   dead("104.16.0.1", CDN, True),
                   dead("23.111.41.254", AMO, None),  # через VPN проверить не вышло — совет прежний
                   Checked(Target("1.2.3.4", "y.ru", "443", "y.ru"), Route(net("1.2.3.0/24"), "y.ru", "site"), "ok")]
        helps, nowhere = dead_split(results)
        self.assertEqual(helps, [AMO, CDN])
        self.assertEqual(nowhere, [HITMOS])

    def test_entry_helps_if_any_address_answers_through_vpn(self):
        helps, nowhere = dead_split([dead("95.213.245.184", HITMOS, False), dead("95.213.245.10", HITMOS, True)])
        self.assertEqual((helps, nowhere), ([HITMOS], []))


class CheckRowTest(unittest.TestCase):
    def test_dead_row_explains(self):
        row = visible(check_row(dead("95.213.245.184", HITMOS, False, blocked=True)))
        self.assertIn("мимо VPN не отвечает", row)
        self.assertIn("по имени", row)
        self.assertIn("через VPN тоже не отвечает", row)

    def test_dead_row_without_details(self):
        row = visible(check_row(dead("95.213.245.184", HITMOS, None)))
        self.assertNotIn("через VPN", row)
        self.assertNotIn("по имени", row)
        self.assertNotIn("\n", row)

    def test_ok_row(self):
        c = Checked(Target("1.2.3.4", "y.ru", "443", "y.ru"), HITMOS, "ok", "direct")
        self.assertIn("роутер: напрямую провайдеру", visible(check_row(c)))


if __name__ == "__main__":
    unittest.main()
