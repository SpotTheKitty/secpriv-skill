# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is licensed under the MIT license found in the
# LICENSE file in the root directory of this source tree.

"""Offline parser and scoring checks; no model calls or benchmark execution."""

import unittest

import evaluate


class OfflineScoringTest(unittest.TestCase):
    def test_parser_uses_final_json_fence(self) -> None:
        text = 'Notes [not JSON].\n```json\n[]\n```\n```json\n[{"line": 7}]\n```'
        self.assertEqual([{"line": 7}], evaluate._extract_json_array(text))

    def test_parser_handles_prose_and_rejects_non_arrays(self) -> None:
        self.assertEqual([], evaluate._extract_json_array("No findings: []"))
        self.assertIsNone(evaluate._extract_json_array('{"line": 7}'))
        self.assertIsNone(evaluate._extract_json_array("No JSON findings"))

    def test_normalization_filters_low_confidence_and_maps_aliases(self) -> None:
        findings = [
            {
                "category": " SQLI ",
                "line": "12",
                "confidence": 0.9,
                "surface": "SECURITY",
                "severity": "high",
                "file": "src/Handler.py",
            },
            {"category": "sqli", "line": 12, "confidence": 0.79},
            "not a finding",
        ]
        self.assertEqual(
            [
                {
                    "category": "sql_injection",
                    "line": 12,
                    "confidence": 0.9,
                    "surface": "security",
                    "severity": "HIGH",
                    "file": "handler.py",
                }
            ],
            evaluate.normalize_findings(findings, {"sqli": "sql_injection"}),
        )

    def test_match_is_one_to_one_and_file_specific(self) -> None:
        expected = [{"category": "sql_injection", "line": 10, "file": "a.py"}]
        finding = {"category": "sql_injection", "line": 10, "file": "a.py"}
        duplicate = evaluate.match_case([finding, finding], expected)
        self.assertEqual((1, 1, 0), (duplicate["tp"], duplicate["fp"], duplicate["fn"]))
        wrong_file = evaluate.match_case([{**finding, "file": "b.py"}], expected)
        self.assertEqual(
            (0, 1, 1), (wrong_file["tp"], wrong_file["fp"], wrong_file["fn"])
        )

    def test_line_tolerance_boundary_and_clean_case(self) -> None:
        expected = [{"category": "sql_injection", "line": 10}]
        at_boundary = {"category": "sql_injection", "line": 20}
        outside = {"category": "sql_injection", "line": 21}
        self.assertEqual(1, evaluate.match_case([at_boundary], expected)["tp"])
        self.assertEqual(0, evaluate.match_case([outside], expected)["tp"])
        self.assertTrue(evaluate.match_case([], [])["tn_case_pass"])
