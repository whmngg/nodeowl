import sqlite3
import unittest

from collect_linux import parse_record
from nodeowl import record_events, scan_candidates


class DetectorTest(unittest.TestCase):
    now = 1000
    source = '8.8.8.8'

    def observations(self, stamp):
        return [[stamp, self.source, port] for port in range(40000, 40005)]

    def test_requires_distinct_recent_ports_from_one_public_source(self):
        self.assertEqual(len(list(scan_candidates(self.observations(990), self.now))), 1)
        for rows in (self.observations(399), self.observations(1001), [[990, self.source, 443]] * 10,
                     [[990, f'8.8.8.{i}', 40000 + i] for i in range(5)],
                     [[990, '10.0.0.1', p] for _, _, p in self.observations(990)]):
            with self.subTest(rows=rows):
                self.assertEqual(list(scan_candidates(rows, self.now)), [])

    def test_same_journal_entries_do_not_alert_again(self):
        with sqlite3.connect(':memory:') as db:
            db.execute('CREATE TABLE events(node_id,source,ports,observed)')
            record_events(db, 'test', self.observations(990), 1000)
            record_events(db, 'test', self.observations(990), 1030)
            record_events(db, 'test', self.observations(990), 1700)
            self.assertEqual(db.execute('SELECT count(*) FROM events').fetchone()[0], 1)
            record_events(db, 'test', self.observations(1700), 1701)
            self.assertEqual(db.execute('SELECT count(*) FROM events').fetchone()[0], 2)

    def test_parser_requires_real_timestamp_and_inbound_block_marker(self):
        message = '[UFW BLOCK] IN=eth0 OUT= SRC=2606:4700:4700::1111 PROTO=TCP DPT=443'
        self.assertEqual(parse_record(dict(MESSAGE=message, __REALTIME_TIMESTAMP='123000000')),
                         [123, '2606:4700:4700::1111', 443])
        for invalid in (message.replace('BLOCK', 'ALLOW'), message.replace('OUT=', 'OUT=eth1'),
                        message.replace('IN=eth0', 'IN='), message.replace('PROTO=TCP', 'PROTO=ICMP')):
            self.assertIsNone(parse_record(dict(MESSAGE=invalid, __REALTIME_TIMESTAMP='123000000')))
        self.assertIsNone(parse_record(dict(MESSAGE=message)))


if __name__ == '__main__':
    unittest.main()
