"""Exercise the standalone SVG output in empty and populated views."""

import unittest
from xml.etree import ElementTree

from visualizer import ForensicVisualizer


SVG = "{http://www.w3.org/2000/svg}"


class TimelineTests(unittest.TestCase):
    def test_empty_chart_is_a_standalone_svg_at_requested_dimensions(self):
        for records in ([], [{"highest_protocol": "UDP"}]):
            with self.subTest(records=records):
                root = ElementTree.fromstring(
                    ForensicVisualizer(records).render_tcp_timeline_svg(width=640, height=280)
                )
                self.assertEqual(root.tag, SVG + "svg")
                self.assertEqual(root.get("viewBox"), "0 0 640 280")
                self.assertEqual(root.find(SVG + "text").text, "No TCP sequence data found")
                self.assertEqual(root.findall(SVG + "circle"), [])

    def test_populated_chart_still_draws_packet_points(self):
        records = [{"tcp.seq": 20, "timestamp_sec": 1.0},
                   {"tcp.seq": 30, "timestamp_sec": 2.0}]
        root = ElementTree.fromstring(ForensicVisualizer(records).render_tcp_timeline_svg())
        self.assertEqual(root.tag, SVG + "svg")
        self.assertEqual(len(root.findall(SVG + "circle")), 2)
