#!/usr/bin/env python3
"""
Format converters for Attack Data to Sumo Logic
Handles Windows XML events and CrowdStrike JSON
"""

import json
import re
from typing import Dict, List, Any, Optional, Generator
from datetime import datetime
import xml.etree.ElementTree as ET


class FormatConverter:
    """Base converter class with common utilities"""
    
    @staticmethod
    def ensure_json_serializable(obj: Any) -> Any:
        """Ensure object is JSON serializable"""
        if isinstance(obj, datetime):
            return obj.isoformat()
        elif isinstance(obj, bytes):
            return obj.decode('utf-8', errors='ignore')
        elif isinstance(obj, dict):
            return {k: FormatConverter.ensure_json_serializable(v) for k, v in obj.items()}
        elif isinstance(obj, list):
            return [FormatConverter.ensure_json_serializable(item) for item in obj]
        return obj


class WindowsXMLConverter(FormatConverter):
    """Convert Windows Event XML to JSON for Sumo Logic"""
    
    def convert(self, content: str) -> Generator[Dict, None, None]:
        """
        Convert Windows XML events to JSON
        Handles both single events and multiple events in a file
        """
        # Handle multiple events - split on </Event>
        events = []
        
        # Clean up content
        content = content.strip()
        
        # Check if this is a single event or multiple
        if content.startswith('<Event'):
            # XML format - parse as Windows Event XML
            yield from self._parse_xml_events(content)
        else:
            # Might be text format Windows events
            yield from self._parse_text_events(content)
            
    def _parse_xml_events(self, content: str) -> Generator[Dict, None, None]:
        """Parse XML formatted Windows events"""
        # Split on </Event> to handle multiple events
        event_chunks = content.split('</Event>')
        
        for chunk in event_chunks:
            if '<Event' not in chunk:
                continue
                
            # Add closing tag back
            event_xml = chunk + '</Event>'
            
            try:
                # Parse XML
                root = ET.fromstring(event_xml)
                
                # Extract System fields
                event = self._extract_system_fields(root)
                
                # Extract EventData fields
                event_data = self._extract_event_data(root)
                event.update(event_data)
                
                # Extract UserData if present
                user_data = self._extract_user_data(root)
                if user_data:
                    event['UserData'] = user_data
                    
                # Ensure all fields are JSON serializable
                event = self.ensure_json_serializable(event)
                
                yield event
                
            except ET.ParseError as e:
                # If XML parsing fails, try to extract what we can
                print(f"Warning: Failed to parse XML event: {e}")
                yield self._fallback_parse(event_xml)
                
    def _extract_system_fields(self, root: ET.Element) -> Dict:
        """Extract System fields from Windows Event XML"""
        # Define namespace
        ns = {'evt': 'http://schemas.microsoft.com/win/2004/08/events/event'}
        
        # Try with namespace first, then without
        system = root.find('.//evt:System', ns)
        if system is None:
            system = root.find('.//System')
            
        if system is None:
            return {}
            
        event = {}
        
        # Provider - check both with and without namespace
        provider = system.find('./evt:Provider', ns) if system is not None else None
        if provider is None:
            provider = system.find('./Provider')
        if provider is not None:
            event['Provider'] = provider.get('Name', '')
            event['ProviderGuid'] = provider.get('Guid', '')
            
        # EventID
        event_id = system.find('./evt:EventID', ns) if system is not None else None
        if event_id is None:
            event_id = system.find('./EventID')
        if event_id is not None and event_id.text:
            event['EventID'] = event_id.text
            
        # Version, Level, Task, Opcode, Keywords, Channel, Computer
        for field in ['Version', 'Level', 'Task', 'Opcode', 'Keywords', 'Channel', 'Computer']:
            elem = system.find(f'./evt:{field}', ns) if system is not None else None
            if elem is None:
                elem = system.find(f'./{field}')
            if elem is not None and elem.text:
                event[field] = elem.text
                
        # TimeCreated
        time_created = system.find('./evt:TimeCreated', ns) if system is not None else None
        if time_created is None:
            time_created = system.find('./TimeCreated')
        if time_created is not None:
            event['TimeCreated'] = time_created.get('SystemTime', '')
            
        # EventRecordID
        record_id = system.find('./evt:EventRecordID', ns) if system is not None else None
        if record_id is None:
            record_id = system.find('./EventRecordID')
        if record_id is not None and record_id.text:
            event['EventRecordID'] = record_id.text
            
        # Execution
        execution = system.find('./evt:Execution', ns) if system is not None else None
        if execution is None:
            execution = system.find('./Execution')
        if execution is not None:
            event['ProcessID'] = execution.get('ProcessID', '')
            event['ThreadID'] = execution.get('ThreadID', '')
            
        # Security
        security = system.find('./evt:Security', ns) if system is not None else None
        if security is None:
            security = system.find('./Security')
        if security is not None:
            user_id = security.get('UserID')
            if user_id:
                event['UserID'] = user_id
                
        return event
        
    def _extract_event_data(self, root: ET.Element) -> Dict:
        """Extract EventData fields from Windows Event XML"""
        # Define namespace
        ns = {'evt': 'http://schemas.microsoft.com/win/2004/08/events/event'}
        
        # Try with namespace first, then without
        event_data = root.find('.//evt:EventData', ns)
        if event_data is None:
            event_data = root.find('.//EventData')
            
        if event_data is None:
            return {}
            
        data = {}
        
        # Extract named Data elements
        data_elements = event_data.findall('./evt:Data', ns)
        if not data_elements:
            data_elements = event_data.findall('./Data')
            
        for data_elem in data_elements:
            name = data_elem.get('Name')
            value = data_elem.text
            if name:
                data[name] = value if value else ''
                
        # Extract unnamed Data elements (use index)
        unnamed_data = []
        for data_elem in data_elements:
            if not data_elem.get('Name'):
                unnamed_data.append(data_elem.text if data_elem.text else '')
                
        if unnamed_data:
            data['Data'] = unnamed_data
            
        return data
        
    def _extract_user_data(self, root: ET.Element) -> Optional[Dict]:
        """Extract UserData fields if present"""
        user_data = root.find('.//UserData')
        if user_data is None:
            return None
            
        # Convert UserData XML to dict
        result = {}
        for child in user_data:
            tag = child.tag.split('}')[-1] if '}' in child.tag else child.tag
            if child.text:
                result[tag] = child.text
            elif len(child) > 0:
                # Has sub-elements
                result[tag] = {
                    sub.tag.split('}')[-1] if '}' in sub.tag else sub.tag: sub.text
                    for sub in child if sub.text
                }
                
        return result if result else None
        
    def _parse_text_events(self, content: str) -> Generator[Dict, None, None]:
        """Parse text format Windows events (key=value pairs)"""
        events = []
        current_event = {}
        
        for line in content.split('\n'):
            line = line.strip()
            
            if not line:
                if current_event:
                    yield self.ensure_json_serializable(current_event)
                    current_event = {}
                continue
                
            # Parse key=value pairs
            if '=' in line:
                key, value = line.split('=', 1)
                current_event[key.strip()] = value.strip()
            elif line.startswith('LogName='):
                # Start of new event
                if current_event:
                    yield self.ensure_json_serializable(current_event)
                current_event = {'LogName': line.split('=', 1)[1].strip()}
                
        # Don't forget last event
        if current_event:
            yield self.ensure_json_serializable(current_event)
            
    def _fallback_parse(self, content: str) -> Dict:
        """Fallback parser for malformed events"""
        event = {'_raw': content}
        
        # Try to extract basic fields with regex
        patterns = {
            'EventID': r'<EventID[^>]*>(\d+)</EventID>',
            'Computer': r'<Computer>([^<]+)</Computer>',
            'TimeCreated': r'SystemTime=["\']([^"\']+)["\']',
            'Provider': r'Provider Name=["\']([^"\']+)["\']'
        }
        
        for field, pattern in patterns.items():
            match = re.search(pattern, content)
            if match:
                event[field] = match.group(1)
                
        return event


class CrowdStrikeConverter(FormatConverter):
    """Convert CrowdStrike events for Sumo Logic"""
    
    def convert(self, content: str) -> Generator[Dict, None, None]:
        """
        Convert CrowdStrike events to Sumo-friendly JSON
        CrowdStrike logs are already JSON, but we may need to clean/enrich them
        """
        # Process line by line (NDJSON format)
        for line in content.split('\n'):
            line = line.strip()
            if not line:
                continue
                
            try:
                # Parse JSON
                event = json.loads(line)
                
                # Enrich with additional fields
                event = self._enrich_event(event)
                
                # Ensure JSON serializable
                event = self.ensure_json_serializable(event)
                
                yield event
                
            except json.JSONDecodeError as e:
                # If JSON parsing fails, wrap as raw
                print(f"Warning: Failed to parse CrowdStrike JSON: {e}")
                yield {'_raw': line, '_parse_error': str(e)}
                
    def _enrich_event(self, event: Dict) -> Dict:
        """Enrich CrowdStrike event with additional fields"""
        # Add vendor identification
        event['_vendor'] = 'crowdstrike'
        event['_product'] = 'falcon'
        
        # Normalize timestamp if present
        if 'timestamp' in event:
            # CrowdStrike timestamp is in milliseconds
            try:
                ts_ms = int(event['timestamp'])
                event['_time'] = datetime.fromtimestamp(ts_ms / 1000).isoformat()
            except (ValueError, TypeError):
                pass
                
        # Extract key fields for easier searching
        if 'event_simpleName' in event:
            event['_eventType'] = event['event_simpleName']
            
        if 'CommandLine' in event:
            event['_commandLine'] = event['CommandLine']
            
        if 'ImageFileName' in event:
            event['_process'] = event['ImageFileName'].split('\\')[-1] if '\\' in event['ImageFileName'] else event['ImageFileName']
            
        # Add MITRE ATT&CK tags if present
        if 'Tags' in event:
            event['_tags'] = event['Tags'].split(', ') if isinstance(event['Tags'], str) else event['Tags']
            
        return event


class ConverterFactory:
    """Factory to get appropriate converter based on sourcetype"""
    
    CONVERTERS = {
        'xml_to_json': WindowsXMLConverter,
        'none': None  # No conversion needed
    }
    
    SOURCETYPE_MAPPING = {
        # Windows sourcetypes
        'XmlWinEventLog': 'xml_to_json',
        'XmlWinEventLog:Microsoft-Windows-Sysmon/Operational': 'xml_to_json',
        'XmlWinEventLog:Security': 'xml_to_json',
        'XmlWinEventLog:System': 'xml_to_json',
        
        # CrowdStrike sourcetypes (already JSON)
        'crowdstrike:events:sensor': 'none',
        'crowdstrike': 'none'
    }
    
    @classmethod
    def get_converter(cls, sourcetype: str = None, conversion_type: str = None) -> Optional[FormatConverter]:
        """Get appropriate converter for sourcetype or conversion type"""
        # Try direct conversion type first
        if conversion_type:
            converter_class = cls.CONVERTERS.get(conversion_type)
            if converter_class:
                return converter_class()
            elif conversion_type == 'none':
                return None
                
        # Fall back to sourcetype mapping
        if sourcetype:
            conversion = cls.SOURCETYPE_MAPPING.get(sourcetype)
            if conversion:
                converter_class = cls.CONVERTERS.get(conversion)
                if converter_class:
                    return converter_class()
                    
        # For CrowdStrike, use the CrowdStrike converter
        if sourcetype and 'crowdstrike' in sourcetype.lower():
            return CrowdStrikeConverter()
            
        return None
        
    @classmethod
    def needs_conversion(cls, sourcetype: str) -> bool:
        """Check if sourcetype needs conversion"""
        return sourcetype in cls.SOURCETYPE_MAPPING and cls.SOURCETYPE_MAPPING[sourcetype] != 'none'


# Test converters if run directly
if __name__ == '__main__':
    import sys
    
    if len(sys.argv) < 2:
        print("Usage: python converters.py <log_file> [sourcetype]")
        sys.exit(1)
        
    log_file = sys.argv[1]
    sourcetype = sys.argv[2] if len(sys.argv) > 2 else None
    
    # Read file
    with open(log_file, 'r', encoding='utf-8', errors='ignore') as f:
        content = f.read()
        
    # Guess sourcetype from content if not provided
    if not sourcetype:
        if '<Event' in content[:1000]:
            sourcetype = 'XmlWinEventLog'
        elif 'event_simpleName' in content[:1000]:
            sourcetype = 'crowdstrike:events:sensor'
            
    print(f"Testing converter for sourcetype: {sourcetype}")
    
    # Get converter
    converter = ConverterFactory.get_converter(sourcetype)
    if converter:
        print(f"Using converter: {converter.__class__.__name__}")
        events = list(converter.convert(content))
        print(f"Converted {len(events)} events")
        
        # Show first event
        if events:
            print("\nFirst event:")
            print(json.dumps(events[0], indent=2)[:1000])
    else:
        print("No conversion needed or no converter found")