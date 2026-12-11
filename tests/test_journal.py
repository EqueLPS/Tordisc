from __future__ import annotations

import unittest

from torsite.journal import ConnectionJournal, FailureJournal, ping_band


class JournalTests(unittest.TestCase):
    def test_aggregates_by_host_and_route(self) -> None:
        journal = ConnectionJournal()
        journal.record("Example.COM.", 443, "direct", when=1000.0)
        journal.record("example.com", 80, "direct", latency_ms=450, when=1001.0)

        records = journal.snapshot()
        self.assertEqual(len(records), 1)
        record = records[0]
        self.assertEqual(record.host, "example.com")
        self.assertEqual(record.route, "direct")
        self.assertEqual(record.count, 2)
        self.assertEqual(record.ports, {80, 443})
        self.assertEqual(record.latency_ms, 450.0)
        self.assertEqual(record.first_seen, 1000.0)
        self.assertEqual(record.last_seen, 1001.0)
        self.assertEqual(journal.total_connections, 2)

    def test_ping_bands(self) -> None:
        self.assertEqual(ping_band(0), "ok")
        self.assertEqual(ping_band(299.9), "ok")
        self.assertEqual(ping_band(300), "warn")
        self.assertEqual(ping_band(999), "warn")
        self.assertEqual(ping_band(1000), "bad")
        self.assertEqual(ping_band(2000), "bad")

    def test_routes_stay_separate(self) -> None:
        journal = ConnectionJournal()
        journal.record("example.com", 443, "direct", when=1.0)
        journal.record("example.com", 443, "tor", when=2.0)

        self.assertEqual(len(journal), 2)
        self.assertEqual(journal.total_connections, 2)
        routes = {record.route for record in journal.snapshot()}
        self.assertEqual(routes, {"direct", "tor"})

    def test_filter_and_recency_sort(self) -> None:
        journal = ConnectionJournal()
        journal.record("a.example.com", 443, "direct", when=1.0)
        journal.record("b.example.com", 443, "tor", when=2.0)
        journal.record("cdn.test", 80, "direct", when=3.0)

        hosts = [record.host for record in journal.snapshot()]
        self.assertEqual(hosts, ["cdn.test", "b.example.com", "a.example.com"])

        filtered = [record.host for record in journal.snapshot("example")]
        self.assertEqual(filtered, ["b.example.com", "a.example.com"])

        self.assertEqual(journal.snapshot("missing"), [])

    def test_clear_and_blank_host(self) -> None:
        journal = ConnectionJournal()
        self.assertIsNone(journal.record("", 443, "tor"))
        journal.record("example.com", 443, "tor")
        journal.clear()
        self.assertEqual(len(journal), 0)
        self.assertEqual(journal.total_connections, 0)
        self.assertEqual(journal.snapshot(), [])

    def test_failure_journal_aggregates(self) -> None:
        journal = FailureJournal()
        journal.record("Example.com", 443, "direct", "таймаут", 20000, when=1.0)
        journal.record("example.com", 443, "direct", "таймаут", 21000, when=2.0)

        self.assertEqual(len(journal), 1)
        self.assertEqual(journal.total_attempts, 2)
        record = journal.snapshot()[0]
        self.assertEqual(record.host, "example.com")
        self.assertEqual(record.port, 443)
        self.assertEqual(record.route, "direct")
        self.assertEqual(record.reason, "таймаут")
        self.assertEqual(record.count, 2)
        self.assertEqual(record.elapsed_ms, 21000.0)
        self.assertEqual(record.last_seen, 2.0)

        journal.record("example.com", 80, "tor", "DNS", 15, when=3.0)
        self.assertEqual(len(journal), 2)
        self.assertEqual(journal.total_attempts, 3)
        self.assertEqual(len(journal.snapshot("dns")), 1)
        self.assertEqual(len(journal.snapshot("example")), 2)
        self.assertEqual(journal.snapshot("missing"), [])

        journal.clear()
        self.assertEqual(len(journal), 0)
        self.assertEqual(journal.total_attempts, 0)

    def test_failure_journal_ignores_blank_host(self) -> None:
        journal = FailureJournal()
        self.assertIsNone(journal.record("", 443, "tor", "ошибка"))
        self.assertEqual(len(journal), 0)


if __name__ == "__main__":
    unittest.main()
