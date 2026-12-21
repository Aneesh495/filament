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


    def test_short_capture_uses_the_full_time_axis(self):
        a = {"tcp.seq": 10, "timestamp_sec": 10.0}
        b = {"tcp.seq": 20, "timestamp_sec": 10.0001}
        root = ElementTree.fromstring(ForensicVisualizer([a, b]).render_tcp_timeline_svg())
        self.assertEqual([point.get("cx") for point in root.findall(SVG + "circle")],
                         ["70.0", "770.0"])

    def test_identical_timestamps_use_one_valid_position(self):
        records = [{"tcp.seq": seq, "timestamp_sec": 10.0} for seq in (10, 20)]
        root = ElementTree.fromstring(ForensicVisualizer(records).render_tcp_timeline_svg())
        self.assertEqual([point.get("cx") for point in root.findall(SVG + "circle")],
                         ["70.0", "70.0"])

    def test_missing_or_nonfinite_measurements_do_not_hide_valid_points(self):
        records = [
            {"tcp.seq": 8, "timestamp_sec": float("nan")},
            {"tcp.seq": None, "timestamp_sec": 9.5},
            {"tcp.seq": 10, "timestamp_sec": 10.0},
            {"tcp.seq": 12, "timestamp_sec": float("inf")},
            {"tcp.seq": 20, "timestamp_sec": 11.0},
        ]
        root = ElementTree.fromstring(ForensicVisualizer(records).render_tcp_timeline_svg())
        self.assertEqual([point.get("cx") for point in root.findall(SVG + "circle")],
                         ["70.0", "770.0"])

    def test_only_invalid_measurements_render_the_empty_view(self):
        records = [{"tcp.seq": "missing", "timestamp_sec": 10.0},
                   {"tcp.seq": 10, "timestamp_sec": float("-inf")}]
        root = ElementTree.fromstring(ForensicVisualizer(records).render_tcp_timeline_svg())
        self.assertEqual(root.find(SVG + "text").text, "No TCP sequence data found")
        self.assertEqual(root.findall(SVG + "circle"), [])
