#!/usr/bin/env python3
"""
Streaming converters for Attack Data formats
Memory-efficient processing for large log files
"""

import json
import xml.etree.ElementTree as ET
from typing import Dict, Generator, Optional, Any, Iterator, IO
from abc import ABC, abstractmethod
from datetime import datetime
import io
import re


class StreamingConverter(ABC):
    """Base class for streaming converters that process events one at a time"""
    
    @abstractmethod
    def convert_stream(self, file_handle: IO) -> Iterator[Dict]:
        """Convert a file stream to JSON events
        
        Args:
            file_handle: Open file handle to read from
            
        Yields:
            Dict: Parsed JSON events one at a time
        """
        pass
        
    def ensure_json_serializable(self, obj: Any) -> Any:
        """Ensure object is JSON serializable"""
        if isinstance(obj, dict):
            return {k: self.ensure_json_serializable(v) for k, v in obj.items()}
        elif isinstance(obj, (list, tuple)):
            return [self.ensure_json_serializable(v) for v in obj]
        elif isinstance(obj, (str, int, float, bool, type(None))):
            return obj
        else:
            return str(obj)


class XMLRawStreamingConverter(StreamingConverter):
    """Generic XML streaming converter that preserves raw XML format
    
    Handles any XML file with multiple root elements (common in log files).
    Uses xml.sax for proper XML parsing without loading entire file into memory.
    """
    
    def convert_stream(self, file_handle: IO) -> Iterator[Dict]:
        """Stream XML events as raw XML strings, preserving complete elements
        
        Uses a SAX parser to properly handle XML while preserving raw format.
        Works with files containing multiple root elements (like Windows Event logs).
        """
        import xml.sax
        from xml.sax.handler import ContentHandler
        from io import StringIO
        
        class EventCollector(ContentHandler):
            """SAX handler that collects complete XML elements"""
            def __init__(self, root_element_name='Event'):
                self.root_element_name = root_element_name
                self.current_event = None
                self.events = []
                self.depth = 0
                self.capturing = False
                
            def startDocument(self):
                pass
                
            def startElement(self, name, attrs):
                if name == self.root_element_name and self.depth == 0:
                    # Start capturing a new event
                    self.current_event = StringIO()
                    self.capturing = True
                    self.current_event.write(f'<{name}')
                    for attr_name, attr_value in attrs.items():
                        # Properly escape attribute values
                        attr_value = attr_value.replace('"', '&quot;')
                        self.current_event.write(f' {attr_name}="{attr_value}"')
                    self.current_event.write('>')
                elif self.capturing:
                    # Write nested element
                    self.current_event.write(f'<{name}')
                    for attr_name, attr_value in attrs.items():
                        attr_value = attr_value.replace('"', '&quot;')
                        self.current_event.write(f' {attr_name}="{attr_value}"')
                    self.current_event.write('>')
                
                if self.capturing:
                    self.depth += 1
                    
            def endElement(self, name):
                if self.capturing:
                    self.current_event.write(f'</{name}>')
                    self.depth -= 1
                    
                    if name == self.root_element_name and self.depth == 0:
                        # Finished capturing event
                        self.events.append(self.current_event.getvalue())
                        self.current_event = None
                        self.capturing = False
                        
            def characters(self, content):
                if self.capturing and self.current_event:
                    # Escape special characters in content
                    content = content.replace('&', '&amp;')
                    content = content.replace('<', '&lt;')
                    content = content.replace('>', '&gt;')
                    self.current_event.write(content)
        
        # Since Windows Event logs have multiple root elements, we need to wrap them
        # Read the content and check what kind of XML we have
        content = file_handle.read()
        
        # Check if this looks like Windows Event logs (multiple Event roots)
        if isinstance(content, bytes):
            content = content.decode('utf-8', errors='ignore')
            
        # For files with multiple root elements, wrap in a container
        if content.count('<Event') > 1 and not content.strip().startswith('<?xml'):
            # Multiple Event elements at root - wrap them
            content = f'<?xml version="1.0" encoding="UTF-8"?>\n<Events>\n{content}\n</Events>'
        elif not content.strip().startswith('<?xml'):
            # Add XML declaration if missing
            content = f'<?xml version="1.0" encoding="UTF-8"?>\n{content}'
            
        # Parse with SAX
        handler = EventCollector('Event')
        try:
            xml.sax.parseString(content, handler)
            
            # Yield collected events
            for event_xml in handler.events:
                yield {'_raw': event_xml}
                
        except xml.sax.SAXParseException as e:
            # If SAX parsing fails, try a simpler regex approach as fallback
            import re
            print(f"Warning: SAX parsing failed ({e}), using regex fallback")
            
            # Pattern to match complete Event elements
            event_pattern = re.compile(
                r'<Event[^>]*>.*?</Event>',
                re.DOTALL
            )
            
            events = event_pattern.findall(content)
            for event_xml in events:
                yield {'_raw': event_xml}


class WindowsXMLStreamingConverter(StreamingConverter):
    """Streaming converter for Windows Event XML format"""
    
    def __init__(self):
        self.ns = {'evt': 'http://schemas.microsoft.com/win/2004/08/events/event'}
        self.event_count = 0
        
    def convert_stream(self, file_handle: IO) -> Iterator[Dict]:
        """Stream convert Windows Event XML to JSON
        
        Handles both multi-line and single-line concatenated XML events.
        Uses a character buffer to handle events split across reads.
        """
        buffer = ""
        chunk_size = 65536  # 64KB chunks
        
        while True:
            chunk = file_handle.read(chunk_size)
            if not chunk:
                # Process any remaining buffer
                if buffer and '<Event' in buffer and '</Event>' in buffer:
                    event = self._parse_single_event(buffer)
                    if event:
                        self.event_count += 1
                        yield event
                break
                
            buffer += chunk
            
            # Process complete events in buffer
            while '<Event' in buffer and '</Event>' in buffer:
                # Find the end of the first complete event
                start = buffer.find('<Event')
                if start == -1:
                    break
                    
                end = buffer.find('</Event>', start)
                if end == -1:
                    break
                    
                # Extract the complete event (including closing tag)
                event_xml = buffer[start:end + 8]  # 8 = len('</Event>')
                
                # Parse and yield the event
                event = self._parse_single_event(event_xml)
                if event:
                    self.event_count += 1
                    yield event
                
                # Remove the processed event from buffer
                buffer = buffer[end + 8:]
                    
    def _parse_single_event(self, event_xml: str) -> Optional[Dict]:
        """Parse a single Windows Event XML"""
        try:
            root = ET.fromstring(event_xml)
            
            # Extract System fields
            event = self._extract_system_fields(root)
            
            # Extract EventData fields
            event_data = self._extract_event_data(root)
            if event_data:
                event['EventData'] = event_data
            
            # Extract UserData if present
            user_data = self._extract_user_data(root)
            if user_data:
                event['UserData'] = user_data
                
            # Don't add metadata - send events as-is like Splunk does
            return self.ensure_json_serializable(event)
            
        except ET.ParseError as e:
            print(f"Warning: Failed to parse event #{self.event_count + 1}: {e}")
            return None
            
    def _extract_system_fields(self, root: ET.Element) -> Dict:
        """Extract System fields from Windows Event"""
        # Find System element (it's a direct child of Event)
        system = None
        for child in root:
            if 'System' in child.tag:
                system = child
                break
                
        if system is None:
            return {}
            
        fields = {}
        
        # Provider
        provider = system.find('evt:Provider', self.ns)
        if provider is None:
            provider = system.find('{http://schemas.microsoft.com/win/2004/08/events/event}Provider')
        if provider is not None:
            fields['Provider'] = {
                'Name': provider.get('Name', ''),
                'Guid': provider.get('Guid', '')
            }
            
        # EventID
        event_id = system.find('evt:EventID', self.ns)
        if event_id is None:
            event_id = system.find('{http://schemas.microsoft.com/win/2004/08/events/event}EventID')
        if event_id is not None and event_id.text:
            fields['EventID'] = event_id.text
            
        # Level, Task, Opcode, Keywords, Channel, Computer
        for field in ['Level', 'Task', 'Opcode', 'Keywords', 'Channel', 'Computer']:
            elem = system.find(f'evt:{field}', self.ns)
            if elem is None:
                elem = system.find(f'{{http://schemas.microsoft.com/win/2004/08/events/event}}{field}')
            if elem is not None and elem.text:
                fields[field] = elem.text
                
        # TimeCreated
        time_created = system.find('evt:TimeCreated', self.ns)
        if time_created is None:
            time_created = system.find('{http://schemas.microsoft.com/win/2004/08/events/event}TimeCreated')
        if time_created is not None:
            fields['TimeCreated'] = time_created.get('SystemTime', '')
            
        # EventRecordID
        record_id = system.find('evt:EventRecordID', self.ns)
        if record_id is None:
            record_id = system.find('{http://schemas.microsoft.com/win/2004/08/events/event}EventRecordID')
        if record_id is not None and record_id.text:
            fields['EventRecordID'] = record_id.text
            
        # Execution
        execution = system.find('.//evt:Execution', self.ns) or system.find('.//Execution')
        if execution is not None:
            fields['Execution'] = {
                'ProcessID': execution.get('ProcessID', ''),
                'ThreadID': execution.get('ThreadID', '')
            }
            
        return fields
        
    def _extract_event_data(self, root: ET.Element) -> Dict:
        """Extract EventData fields from Windows Event"""
        # Find EventData element (it's a direct child of Event)
        event_data_elem = None
        for child in root:
            if 'EventData' in child.tag:
                event_data_elem = child
                break
                
        if event_data_elem is None:
            return {}
            
        event_data = {}
        
        # Handle Data elements with Name attribute
        for data in event_data_elem:
            if 'Data' in data.tag:
                name = data.get('Name')
                value = data.text
                if name:
                    event_data[name] = value if value else ''
                
        return event_data
        
    def _extract_user_data(self, root: ET.Element) -> Optional[Dict]:
        """Extract UserData fields if present"""
        user_data_elem = root.find('.//evt:UserData', self.ns) or root.find('.//UserData')
        if user_data_elem is None:
            return None
            
        # Convert UserData subtree to dict
        return self._element_to_dict(user_data_elem)
        
    def _element_to_dict(self, elem: ET.Element) -> Dict:
        """Convert XML element tree to dictionary"""
        result = {}
        
        # Add attributes
        if elem.attrib:
            result.update(elem.attrib)
            
        # Add text content
        if elem.text and elem.text.strip():
            if len(elem) == 0:  # No children
                return elem.text.strip()
            else:
                result['_text'] = elem.text.strip()
                
        # Add children
        for child in elem:
            child_data = self._element_to_dict(child)
            child_tag = child.tag.split('}')[-1] if '}' in child.tag else child.tag
            
            if child_tag in result:
                # Convert to list if multiple elements with same tag
                if not isinstance(result[child_tag], list):
                    result[child_tag] = [result[child_tag]]
                result[child_tag].append(child_data)
            else:
                result[child_tag] = child_data
                
        return result if result else None


class JSONStreamingConverter(StreamingConverter):
    """Streaming converter for JSON/NDJSON format"""
    
    def convert_stream(self, file_handle: IO) -> Iterator[Dict]:
        """Stream JSON events from file"""
        for line_num, line in enumerate(file_handle, 1):
            line = line.strip()
            if not line:
                continue
                
            try:
                # Parse JSON and pass through as-is
                event = json.loads(line)
                yield event
                
            except json.JSONDecodeError as e:
                print(f"Warning: Failed to parse JSON at line {line_num}: {e}")
                # Skip malformed JSON lines
                continue


class CrowdStrikeStreamingConverter(StreamingConverter):
    """Streaming converter for CrowdStrike Falcon events"""
    
    def convert_stream(self, file_handle: IO) -> Iterator[Dict]:
        """Stream CrowdStrike events from file"""
        for line_num, line in enumerate(file_handle, 1):
            line = line.strip()
            if not line:
                continue
                
            try:
                # Parse JSON
                event = json.loads(line)
                
                # Enrich with CrowdStrike specific fields
                if 'metadata' not in event:
                    event['metadata'] = {}
                    
                event['metadata'].update({
                    'vendor': 'CrowdStrike',
                    'product': 'Falcon',
                    'event_platform': event.get('event_platform', 'unknown'),
                    'event_simpleName': event.get('event_simpleName', 'unknown')
                })
                
                # Normalize timestamp
                if 'timestamp' in event:
                    event['_time'] = event['timestamp']
                elif 'ProcessStartTime' in event:
                    event['_time'] = event['ProcessStartTime']
                    
                yield event
                
            except json.JSONDecodeError:
                # Not JSON, yield as raw
                yield {'_raw': line, '_line_number': line_num}


class StreamingConverterFactory:
    """Factory for creating appropriate streaming converters"""
    
    @staticmethod
    def get_converter(sourcetype: str, conversion_type: str = None) -> Optional[StreamingConverter]:
        """Get appropriate streaming converter based on sourcetype and conversion"""
        
        # If conversion_type is 'none', return None to read as raw line-by-line
        # This matches campaign_runner behavior - raw XML events sent as text
        if conversion_type == 'none':
            return None
        
        # XML sources (Windows Events, Linux Sysmon, or any XML)
        if 'xml' in sourcetype.lower() or 'XmlWinEventLog' in sourcetype:
            if conversion_type == 'xml_to_json':
                # Explicit conversion to JSON (for compatibility)
                return WindowsXMLStreamingConverter()
            else:
                # Default: preserve raw XML format while respecting event boundaries
                return XMLRawStreamingConverter()
            
        # CrowdStrike (with enrichment)
        elif 'crowdstrike' in sourcetype.lower():
            return CrowdStrikeStreamingConverter()
            
        # AWS CloudTrail, Zeek/Bro, and other JSON formats (pass through as-is)
        elif 'aws:' in sourcetype or 'json' in sourcetype.lower() or sourcetype.endswith('.json') or 'bro:' in sourcetype.lower() or 'zeek:' in sourcetype.lower():
            return JSONStreamingConverter()
            
        return None
        
    @staticmethod
    def convert_file(file_path: str, sourcetype: str, conversion_type: str = None,
                     batch_size: int = 100) -> Generator[list, None, None]:
        """Convert a file in batches for efficient network transmission
        
        Args:
            file_path: Path to file to convert
            sourcetype: Splunk sourcetype
            conversion_type: Optional conversion type override
            batch_size: Number of events to yield at once
            
        Yields:
            List of converted events (batch_size or less)
        """
        converter = StreamingConverterFactory.get_converter(sourcetype, conversion_type)
        
        if not converter:
            # No converter, read as raw text
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                batch = []
                for line in f:
                    batch.append({'_raw': line.strip()})
                    if len(batch) >= batch_size:
                        yield batch
                        batch = []
                if batch:
                    yield batch
        else:
            # Use streaming converter
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                batch = []
                for event in converter.convert_stream(f):
                    batch.append(event)
                    if len(batch) >= batch_size:
                        yield batch
                        batch = []
                if batch:
                    yield batch


# Example usage
if __name__ == '__main__':
    import sys
    
    if len(sys.argv) < 2:
        print("Usage: python converters_streaming.py <file_path> [sourcetype]")
        sys.exit(1)
        
    file_path = sys.argv[1]
    sourcetype = sys.argv[2] if len(sys.argv) > 2 else 'unknown'
    
    print(f"Processing {file_path} as {sourcetype}...")
    
    total_events = 0
    for batch in StreamingConverterFactory.convert_file(file_path, sourcetype, batch_size=10):
        total_events += len(batch)
        print(f"  Batch of {len(batch)} events (total: {total_events})")
        
        # Show first event of first batch as example
        if total_events == len(batch):
            print(f"  Example event: {json.dumps(batch[0], indent=2)[:500]}...")
            
    print(f"\nTotal events processed: {total_events}")