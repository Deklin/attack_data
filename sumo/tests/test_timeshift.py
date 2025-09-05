#!/usr/bin/env python3
"""
Unit tests for timeshift functionality
"""

import unittest
import json
from datetime import datetime, timedelta, timezone
import sys
import os
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from lib.timeshift import TimeShifter


class TestTimeShifter(unittest.TestCase):
    
    def setUp(self):
        """Set up test fixtures"""
        self.global_config = {
            'enabled': True,
            'mode': 'relative',
            'target': 'now',
            'cache_shifts': True
        }
        self.shifter = TimeShifter(self.global_config)
        
    def test_json_timeshift(self):
        """Test timeshifting JSON events"""
        # Test data with CrowdStrike format
        event = {
            "timestamp": 1605279018654,  # 2020-11-13T15:50:18.654Z
            "ContextTimeStamp": 1605279018.654,
            "event_type": "ProcessRollup2",
            "event_simpleName": "ProcessRollup2"
        }
        
        source_config = {
            "timeshift": {
                "fields": [
                    {"path": "timestamp", "format": "epoch_ms"},
                    {"path": "ContextTimeStamp", "format": "epoch_float"}
                ]
            }
        }
        
        # Process event
        result = self.shifter.process_event(event, source_config, "test-dataset")
        
        # Verify timestamps were shifted to recent time
        self.assertIsInstance(result, dict)
        self.assertIn("timestamp", result)
        self.assertIn("ContextTimeStamp", result)
        
        # Converted timestamps should be recent (within last day)
        new_ts = int(result["timestamp"]) / 1000
        now = datetime.now(timezone.utc).timestamp()
        self.assertLess(abs(now - new_ts), 86400)  # Within 1 day
        
    def test_xml_timeshift(self):
        """Test timeshifting XML events"""
        xml_event = '''<Event><System><Provider Name="Linux-Sysmon" Guid="{ff032593-a8d3-4f13-b0d6-01fc615a0f97}"/><EventID>11</EventID><Version>2</Version><Level>4</Level><Task>11</Task><Opcode>0</Opcode><Keywords>0x8000000000000000</Keywords><TimeCreated SystemTime="2022-02-14T08:43:48.426618000Z"/><EventRecordID>1740070</EventRecordID><Correlation/><Execution ProcessID="1130" ThreadID="1130"/><Channel>Linux-Sysmon/Operational</Channel><Computer>sysmonlinux-tcontreras-attack-range-1898</Computer><Security UserId="0"/></System><EventData><Data Name="RuleName">-</Data><Data Name="UtcTime">2022-02-14 08:43:48.430</Data><Data Name="ProcessGuid">{ec2ab09f-1008-620a-3038-4b2bf3550000}</Data><Data Name="ProcessId">1571</Data><Data Name="Image">/opt/splunkforwarder/bin/splunkd</Data><Data Name="TargetFilename">/opt/splunkforwarder/var/lib/splunk/modinputs/journald/sysmon.checkpoint.tmp.f41a43b49ececb84</Data><Data Name="CreationUtcTime">2022-02-14 08:43:48.430</Data><Data Name="User">root</Data></EventData></Event>'''
        
        source_config = {
            "timeshift": {
                "fields": [
                    {"path": ".//TimeCreated/@SystemTime", "format": "auto"},
                    {"path": ".//Data[@Name='UtcTime']/text()", "format": "%Y-%m-%d %H:%M:%S.%f"}
                ]
            }
        }
        
        # Process XML event
        result = self.shifter.process_event(xml_event, source_config, "test-xml-dataset")
        
        # Verify it's still XML and timestamps were shifted
        self.assertIsInstance(result, str)
        self.assertTrue(result.strip().startswith('<Event>'))
        
        # Parse the result to verify timestamps
        import xml.etree.ElementTree as ET
        root = ET.fromstring(result)
        
        # Check TimeCreated was shifted
        timecreated = root.find('.//TimeCreated')
        self.assertIsNotNone(timecreated)
        system_time = timecreated.get('SystemTime')
        self.assertIsNotNone(system_time)
        
        # Should be recent (2025, not 2022)
        self.assertTrue(system_time.startswith('2025'))
        
    def test_xml_wrapped_timeshift(self):
        """Test timeshifting XML events wrapped in _raw dict"""
        xml_string = '''<Event><System><TimeCreated SystemTime="2021-02-22T22:05:18.664Z"/></System><EventData><Data Name="UtcTime">2021-02-22 22:05:18.664</Data></EventData></Event>'''
        
        event = {"_raw": xml_string}
        
        source_config = {
            "timeshift": {
                "fields": [
                    {"path": ".//TimeCreated/@SystemTime", "format": "auto"},
                    {"path": ".//Data[@Name='UtcTime']/text()", "format": "%Y-%m-%d %H:%M:%S.%f"}
                ]
            }
        }
        
        # Process wrapped XML event
        result = self.shifter.process_event(event, source_config, "test-wrapped-xml")
        
        # Verify structure preserved but timestamps shifted
        self.assertIsInstance(result, dict)
        self.assertIn("_raw", result)
        
        # Parse the XML inside _raw to verify timestamps
        import xml.etree.ElementTree as ET
        root = ET.fromstring(result["_raw"])
        
        timecreated = root.find('.//TimeCreated')
        system_time = timecreated.get('SystemTime')
        
        # Should be shifted to recent time (2025, not 2021)
        self.assertTrue(system_time.startswith('2025'))
        
    def test_windows_xml_with_namespace_timeshift(self):
        """Test timeshifting Windows XML events with namespace"""
        xml_event = '''<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Sysmon" Guid="{5770385F-C22A-43E0-BF4C-06F5698FFBD9}"/><EventID>23</EventID><TimeCreated SystemTime="2021-03-30T16:25:26.837332700Z"/></System><EventData><Data Name="UtcTime">2021-03-30 16:25:26.834</Data></EventData></Event>'''
        
        source_config = {
            "timeshift": {
                "fields": [
                    {"path": ".//{http://schemas.microsoft.com/win/2004/08/events/event}TimeCreated/@SystemTime", "format": "auto"},
                    {"path": ".//{http://schemas.microsoft.com/win/2004/08/events/event}Data[@Name='UtcTime']/text()", "format": "%Y-%m-%d %H:%M:%S.%f"}
                ]
            }
        }
        
        # Process XML event with namespace
        result = self.shifter.process_event(xml_event, source_config, "test-windows-xml")
        
        # Verify it's still XML and timestamps were shifted
        self.assertIsInstance(result, str)
        self.assertTrue('<Event' in result or 'Event' in result)
        
        # Parse the result to verify timestamps (should handle namespace prefixes)
        import xml.etree.ElementTree as ET
        root = ET.fromstring(result)
        
        # Find TimeCreated element (may have namespace prefix)
        timecreated = None
        for elem in root.iter():
            if elem.tag.endswith('}TimeCreated') or elem.tag == 'TimeCreated':
                timecreated = elem
                break
                
        self.assertIsNotNone(timecreated, "TimeCreated element not found")
        system_time = timecreated.get('SystemTime')
        self.assertIsNotNone(system_time, "SystemTime attribute not found")
        
        # Should be shifted to recent time (2025, not 2021)
        self.assertTrue(system_time.startswith('2025'))
        
    def test_aws_json_timeshift(self):
        """Test timeshifting AWS CloudTrail JSON events"""
        event = {
            "eventTime": "2021-02-26T01:35:42Z",
            "eventName": "CreateAccessKey",
            "userIdentity": {
                "sessionContext": {
                    "attributes": {
                        "creationDate": "2021-02-26T01:30:00Z"
                    }
                }
            }
        }
        
        source_config = {
            "timeshift": {
                "fields": [
                    {"path": "eventTime", "format": "auto"},
                    {"path": "userIdentity.sessionContext.attributes.creationDate", "format": "auto"}
                ]
            }
        }
        
        # Process event
        result = self.shifter.process_event(event, source_config, "test-aws")
        
        # Verify timestamps were shifted
        self.assertIsInstance(result, dict)
        self.assertTrue(result["eventTime"].startswith('2025'))
        self.assertTrue(result["userIdentity"]["sessionContext"]["attributes"]["creationDate"].startswith('2025'))
        
    def test_format_preservation(self):
        """Test that timestamp formats are preserved after shifting"""
        # Test different timestamp formats
        test_cases = [
            {
                "name": "epoch_ms",
                "event": {"ts": 1605279018654},
                "config": {"path": "ts", "format": "epoch_ms"},
                "check": lambda x: isinstance(x, str) and x.isdigit()
            },
            {
                "name": "epoch_float", 
                "event": {"ts": 1605279018.654},
                "config": {"path": "ts", "format": "epoch_float"},
                "check": lambda x: isinstance(x, str) and '.' in x
            },
            {
                "name": "iso_with_z",
                "event": {"ts": "2020-11-13T15:50:18.654Z"},
                "config": {"path": "ts", "format": "auto"},
                "check": lambda x: isinstance(x, str) and x.endswith('Z')
            },
            {
                "name": "custom_format",
                "event": {"ts": "2020-11-13 15:50:18.654"},
                "config": {"path": "ts", "format": "%Y-%m-%d %H:%M:%S.%f"},
                "check": lambda x: isinstance(x, str) and ' ' in x and not 'T' in x
            }
        ]
        
        for case in test_cases:
            with self.subTest(format=case["name"]):
                source_config = {"timeshift": {"fields": [case["config"]]}}
                result = self.shifter.process_event(case["event"], source_config, f"test-{case['name']}")
                
                # Verify format preserved
                self.assertTrue(case["check"](result["ts"]), 
                              f"Format not preserved for {case['name']}: {result['ts']}")
                
    def test_cache_consistency(self):
        """Test that timeshift caching produces consistent results"""
        event1 = {"timestamp": 1605279018654}
        event2 = {"timestamp": 1605279078654}  # 1 minute later
        
        source_config = {
            "timeshift": {
                "fields": [{"path": "timestamp", "format": "epoch_ms"}]
            }
        }
        
        # Process both events with same dataset ID
        result1 = self.shifter.process_event(event1, source_config, "test-cache")
        result2 = self.shifter.process_event(event2, source_config, "test-cache")
        
        # Calculate time difference
        ts1 = int(result1["timestamp"])
        ts2 = int(result2["timestamp"])
        diff_ms = ts2 - ts1
        
        # Should preserve the original 1-minute (60000ms) difference
        self.assertEqual(diff_ms, 60000, "Time relationships not preserved with caching")
        
    def test_disabled_timeshift(self):
        """Test that timeshift can be disabled"""
        disabled_config = {
            'enabled': False,
            'mode': 'relative', 
            'target': 'now',
            'cache_shifts': True
        }
        disabled_shifter = TimeShifter(disabled_config)
        
        event = {"timestamp": 1605279018654}
        source_config = {
            "timeshift": {
                "fields": [{"path": "timestamp", "format": "epoch_ms"}]
            }
        }
        
        # Process event with disabled shifter
        result = disabled_shifter.process_event(event, source_config, "test-disabled")
        
        # Event should be unchanged
        self.assertEqual(result, event)

    def test_nested_value_edge_cases(self):
        """Test edge cases in nested value extraction that could cause errors"""
        shifter = TimeShifter({'enabled': True, 'target': 'now'})
        
        # Test cases that previously caused NoneType errors
        edge_cases = [
            # Case 1: None values in nested path
            {
                "event": {"level1": {"level2": None}},
                "path": "level1.level2.level3",
                "expected": None
            },
            # Case 2: Missing intermediate keys
            {
                "event": {"level1": {}},
                "path": "level1.missing.level3", 
                "expected": None
            },
            # Case 3: Non-dict values in path
            {
                "event": {"level1": "string_value"},
                "path": "level1.level2",
                "expected": None
            },
            # Case 4: List indexing
            {
                "event": {"items": [{"ts": "2020-01-01T00:00:00Z"}]},
                "path": "items.0.ts",
                "expected": "2020-01-01T00:00:00Z"
            },
            # Case 5: Invalid list index
            {
                "event": {"items": [{"ts": "2020-01-01T00:00:00Z"}]},
                "path": "items.5.ts",
                "expected": None
            },
            # Case 6: Empty data
            {
                "event": {},
                "path": "missing.path",
                "expected": None
            }
        ]
        
        for i, case in enumerate(edge_cases):
            with self.subTest(case_num=i+1):
                result = shifter._get_nested_value(case["event"], case["path"])
                self.assertEqual(result, case["expected"], 
                               f"Case {i+1} failed: expected {case['expected']}, got {result}")

    def test_malformed_timestamp_handling(self):
        """Test handling of malformed or invalid timestamps"""
        shifter = TimeShifter({'enabled': True, 'target': 'now'})
        
        malformed_cases = [
            # Invalid ISO format
            {"timestamp": "not-a-timestamp"},
            # Partial timestamp
            {"timestamp": "2020-01-01"},
            # Empty timestamp
            {"timestamp": ""},
            # Null timestamp
            {"timestamp": None},
            # Numeric timestamp that's too large
            {"timestamp": 999999999999999999999},
            # Negative timestamp
            {"timestamp": -1}
        ]
        
        source_config = {
            "timeshift": {
                "fields": [{"path": "timestamp", "format": "auto"}]
            }
        }
        
        for i, event in enumerate(malformed_cases):
            with self.subTest(case_num=i+1):
                # Should not crash, should return original event or handle gracefully
                try:
                    result = shifter.process_event(event, source_config, f"test-malformed-{i}")
                    # Verify it returns some result (doesn't crash)
                    self.assertIsNotNone(result)
                    self.assertIsInstance(result, dict)
                except Exception as e:
                    self.fail(f"Malformed timestamp case {i+1} caused unexpected error: {e}")

    def test_xml_parsing_edge_cases(self):
        """Test XML parsing with edge cases and malformed XML"""
        shifter = TimeShifter({'enabled': True, 'target': 'now'})
        
        xml_edge_cases = [
            # Malformed XML
            "<Event><System><TimeCreated SystemTime='2020-01-01T00:00:00Z'/>",  # Unclosed tags
            # Empty XML
            "",
            # XML without target elements
            "<Event><System></System></Event>",
            # XML with namespace but missing target
            "<Event xmlns='http://example.com'><System></System></Event>",
            # Valid XML but wrong structure
            "<Root><Data>content</Data></Root>"
        ]
        
        source_config = {
            "timeshift": {
                "fields": [
                    {"path": ".//TimeCreated/@SystemTime", "format": "auto"}
                ]
            }
        }
        
        for i, xml_content in enumerate(xml_edge_cases):
            with self.subTest(case_num=i+1):
                try:
                    result = shifter.process_event(xml_content, source_config, f"test-xml-edge-{i}")
                    # Should handle gracefully, not crash
                    self.assertIsNotNone(result)
                    self.assertIsInstance(result, str)
                except Exception as e:
                    self.fail(f"XML edge case {i+1} caused unexpected error: {e}")

    def test_large_nested_structure(self):
        """Test performance and handling of deeply nested data structures"""
        shifter = TimeShifter({'enabled': True, 'target': 'now'})
        
        # Create deeply nested structure
        deep_event = {"timestamp": "2020-01-01T00:00:00Z"}
        current = deep_event
        for level in range(10):  # 10 levels deep
            current[f"level_{level}"] = {"data": f"level_{level}_data"}
            current = current[f"level_{level}"]
        
        # Add timestamp at various depths
        current["deep_timestamp"] = "2020-01-01T00:00:00Z"
        
        source_config = {
            "timeshift": {
                "fields": [
                    {"path": "timestamp", "format": "auto"},
                    {"path": "level_0.level_1.level_2.level_3.level_4.level_5.level_6.level_7.level_8.level_9.deep_timestamp", "format": "auto"}
                ]
            }
        }
        
        # Should handle deep nesting without issues
        result = shifter.process_event(deep_event, source_config, "test-deep-nested")
        self.assertIsInstance(result, dict)
        self.assertIn("timestamp", result)

    def test_concurrent_processing_consistency(self):
        """Test that concurrent processing of similar events produces consistent results"""
        shifter = TimeShifter({'enabled': True, 'target': 'now', 'cache_shifts': True})
        
        # Create multiple similar events with different timestamps
        test_events = [
            {"timestamp": 1577836800000, "id": 1},  # 2020-01-01T00:00:00Z
            {"timestamp": 1577836860000, "id": 2},  # 2020-01-01T00:01:00Z  
            {"timestamp": 1577836920000, "id": 3},  # 2020-01-01T00:02:00Z
        ]
        
        # Store original timestamps for comparison
        original_timestamps = [e["timestamp"] for e in test_events]
        
        source_config = {
            "timeshift": {
                "fields": [{"path": "timestamp", "format": "epoch_ms"}]
            }
        }
        
        # Process all events with same dataset ID (should use cache)
        results = []
        for event in test_events.copy():  # Use copy to avoid modifying originals
            result = shifter.process_event(event.copy(), source_config, "test-concurrent")
            results.append(result)
        
        # Verify that all results have shifted timestamps
        for i, result in enumerate(results):
            self.assertIsInstance(result, dict)
            self.assertIn("timestamp", result)
            self.assertIn("id", result)
            self.assertEqual(result["id"], i + 1)  # IDs should be preserved
            
        # Verify time relationships are preserved (60000ms = 1 minute differences)
        if all(isinstance(r["timestamp"], (int, str)) for r in results):
            ts_results = [int(r["timestamp"]) if isinstance(r["timestamp"], str) else r["timestamp"] for r in results]
            original_diffs = [60000, 60000]  # Known 1-minute differences
            result_diffs = [ts_results[1] - ts_results[0], ts_results[2] - ts_results[1]]
            
            self.assertEqual(original_diffs, result_diffs, "Time relationships not preserved in concurrent processing")


if __name__ == '__main__':
    unittest.main()