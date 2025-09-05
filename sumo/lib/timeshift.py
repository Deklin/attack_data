#!/usr/bin/env python3
"""
Time-shifting functionality for Attack Data replay
Shifts old timestamps to recent dates while preserving relative timing
"""

import re
from datetime import datetime, timedelta
from typing import Dict, Any, Optional, List, Union
import xml.etree.ElementTree as ET


class TimeShifter:
    """General-purpose time shifter for event timestamps"""
    
    def __init__(self, global_config: Dict):
        """Initialize with global timeshift configuration"""
        self.enabled = global_config.get('enabled', False)
        self.mode = global_config.get('mode', 'relative')
        self.target = global_config.get('target', 'now')
        self.cache_shifts = global_config.get('cache_shifts', True)
        self.shift_cache = {}  # Cache shift deltas per dataset
        
        # Common timestamp formats
        self.formats = {
            'auto': self._parse_auto,
            'epoch_ms': lambda x: datetime.fromtimestamp(int(x)/1000),
            'epoch_s': lambda x: datetime.fromtimestamp(int(x)),
            'epoch_float': lambda x: datetime.fromtimestamp(float(x)),
            'ISO8601': lambda x: datetime.fromisoformat(x.replace('Z', '+00:00')),
            'ISO8601_NANO': self._parse_iso8601_nano,
        }
        
    def _parse_auto(self, timestamp_str: str) -> datetime:
        """Auto-detect and parse timestamp format"""
        # Try Unix epoch first (all digits)
        if timestamp_str.replace('.', '').isdigit():
            # Detect milliseconds vs seconds
            ts_num = float(timestamp_str)
            if ts_num > 1e11:  # Likely milliseconds
                return datetime.fromtimestamp(ts_num / 1000)
            else:
                return datetime.fromtimestamp(ts_num)
        
        # Try ISO8601 variants
        # Handle nanoseconds by truncating to microseconds
        if 'T' in timestamp_str:
            # Remove timezone for parsing
            ts = timestamp_str.replace('Z', '+00:00')
            
            # Handle nanoseconds (more than 6 decimal places)
            if '.' in ts:
                parts = ts.split('.')
                decimal = parts[1].split('+')[0].split('-')[0]
                if len(decimal) > 6:
                    # Truncate to microseconds
                    ts = parts[0] + '.' + decimal[:6]
                    if '+' in timestamp_str:
                        ts += '+' + timestamp_str.split('+')[1]
                    elif timestamp_str.endswith('Z'):
                        ts += '+00:00'
            
            return datetime.fromisoformat(ts)
        
        # Try space-separated format
        if ' ' in timestamp_str:
            # Common formats like "2020-11-03 15:50:18.654"
            try:
                return datetime.strptime(timestamp_str, "%Y-%m-%d %H:%M:%S.%f")
            except:
                try:
                    return datetime.strptime(timestamp_str, "%Y-%m-%d %H:%M:%S")
                except:
                    pass
        
        raise ValueError(f"Cannot parse timestamp: {timestamp_str}")
    
    def _parse_iso8601_nano(self, timestamp_str: str) -> datetime:
        """Parse ISO8601 with nanosecond precision"""
        # Example: 2020-11-03T15:50:18.664395100Z
        if '.' in timestamp_str:
            parts = timestamp_str.split('.')
            # Take only microseconds (6 digits)
            decimal = parts[1].replace('Z', '')[:6]
            ts = parts[0] + '.' + decimal + '+00:00'
            return datetime.fromisoformat(ts)
        return datetime.fromisoformat(timestamp_str.replace('Z', '+00:00'))
    
    def _parse_custom(self, timestamp_str: str, pattern: str) -> datetime:
        """Parse timestamp with custom strptime pattern"""
        return datetime.strptime(timestamp_str, pattern)
    
    def _get_nested_value(self, data: Union[Dict, ET.Element], path: str) -> Optional[str]:
        """Get value from nested path in dict or XML element"""
        # Handle XML attributes (prefixed with @)
        if path.startswith('@'):
            if isinstance(data, ET.Element):
                return data.get(path[1:])
            return None
            
        # Handle dict paths
        if isinstance(data, dict):
            parts = path.split('.')
            current = data
            for part in parts:
                # Check if current is None or not a dict/list
                if current is None:
                    return None
                if not isinstance(current, (dict, list)):
                    return None
                    
                # Handle wildcards
                if '*' in part:
                    # Simple wildcard support - just get first matching
                    if isinstance(current, dict):
                        pattern = part.replace('*', '.*')
                        for key in current.keys():
                            if re.match(pattern, key):
                                current = current[key]
                                break
                        else:
                            return None
                    else:
                        return None
                elif isinstance(current, dict) and part in current:
                    current = current[part]
                elif isinstance(current, list) and part.isdigit():
                    # Handle list indexing
                    idx = int(part)
                    if 0 <= idx < len(current):
                        current = current[idx]
                    else:
                        return None
                else:
                    return None
            return str(current) if current is not None else None
            
        # Handle XML elements
        if isinstance(data, ET.Element):
            # For XML, path could be XPath-like
            elem = data.find('.//' + path.replace('.', '/'))
            if elem is not None:
                return elem.text
                
        return None
    
    def _extract_xpath_value(self, root: ET.Element, xpath: str) -> Optional[str]:
        """Extract value from XML using XPath expression"""
        try:
            if xpath.endswith('/text()'):
                # Text content XPath
                elements = root.findall(xpath[:-7])  # Remove /text()
                if elements:
                    return elements[0].text
            elif '@' in xpath:
                # Attribute XPath
                attr_path, attr_name = xpath.rsplit('/@', 1)
                elements = root.findall(attr_path)
                if elements:
                    return elements[0].get(attr_name)
            else:
                # Element XPath
                elements = root.findall(xpath)
                if elements:
                    return elements[0].text
        except Exception as e:
            print(f"Warning: XPath extraction failed for '{xpath}': {e}")
        return None
    
    def _set_xpath_value(self, root: ET.Element, xpath: str, value: str):
        """Set value in XML using XPath expression"""
        try:
            if xpath.endswith('/text()'):
                # Text content XPath
                elements = root.findall(xpath[:-7])  # Remove /text()
                if elements:
                    elements[0].text = value
            elif '@' in xpath:
                # Attribute XPath
                attr_path, attr_name = xpath.rsplit('/@', 1)
                elements = root.findall(attr_path)
                if elements:
                    elements[0].set(attr_name, value)
            else:
                # Element XPath
                elements = root.findall(xpath)
                if elements:
                    elements[0].text = value
        except Exception as e:
            print(f"Warning: XPath set failed for '{xpath}': {e}")
    
    def _set_nested_value(self, data: Union[Dict, ET.Element], path: str, value: str):
        """Set value in nested path in dict or XML element"""
        # Handle XML attributes
        if path.startswith('@'):
            if isinstance(data, ET.Element):
                data.set(path[1:], value)
            return
            
        # Handle dict paths
        if isinstance(data, dict):
            parts = path.split('.')
            current = data
            for i, part in enumerate(parts[:-1]):
                if part not in current:
                    current[part] = {}
                current = current[part]
            current[parts[-1]] = value
            
        # Handle XML elements
        if isinstance(data, ET.Element):
            elem = data.find('.//' + path.replace('.', '/'))
            if elem is not None:
                elem.text = value
    
    def calculate_shift_delta(self, events: List[Dict], source_config: Dict) -> timedelta:
        """Calculate the time shift delta for a dataset"""
        if not self.enabled:
            return timedelta(0)
            
        # Find earliest timestamp across all events and fields
        earliest = None
        timeshift_config = source_config.get('timeshift', {})
        fields = timeshift_config.get('fields', [])
        
        for event in events[:100]:  # Sample first 100 events
            for field_config in fields:
                path = field_config['path']
                format_type = field_config.get('format', 'auto')
                
                # Get timestamp value
                ts_str = self._get_nested_value(event, path)
                if not ts_str:
                    continue
                    
                try:
                    # Parse timestamp
                    if format_type in self.formats:
                        ts = self.formats[format_type](ts_str)
                    elif format_type.startswith('%'):
                        # Custom strptime pattern
                        ts = self._parse_custom(ts_str, format_type)
                    else:
                        ts = self._parse_auto(ts_str)
                        
                    # Track earliest
                    if earliest is None or ts < earliest:
                        earliest = ts
                except Exception as e:
                    print(f"Warning: Failed to parse timestamp '{ts_str}' at {path}: {e}")
                    
        if earliest is None:
            return timedelta(0)
            
        # Calculate shift based on mode
        if self.target == 'now':
            # Use UTC now to match most timestamps
            from datetime import timezone
            target_time = datetime.now(timezone.utc)
        else:
            target_time = datetime.fromisoformat(self.target)
            
        # Make earliest timezone-aware if it isn't
        if earliest.tzinfo is None:
            from datetime import timezone
            earliest = earliest.replace(tzinfo=timezone.utc)
            
        # Make target timezone-aware if it isn't
        if target_time.tzinfo is None:
            from datetime import timezone
            target_time = target_time.replace(tzinfo=timezone.utc)
            
        if self.mode == 'relative':
            # Shift to target while preserving relative timing
            return target_time - earliest
        else:
            # Absolute mode - all timestamps become target
            return timedelta(0)  # Not implemented yet
    
    def process_event(self, event: Union[Dict, str], source_config: Dict, dataset_id: str) -> Union[Dict, str]:
        """Process and timeshift a single event (generalized for any format)"""
        if not self.enabled:
            return event
            
        # Handle XML wrapped in dict with _raw key (conversion: none case)
        if isinstance(event, dict) and '_raw' in event:
            xml_string = event['_raw']
            if isinstance(xml_string, str) and xml_string.strip().startswith('<'):
                # Process the XML and update the _raw field
                shifted_xml = self._process_xml_event(xml_string, source_config, dataset_id)
                event['_raw'] = shifted_xml
                return event
            
        # Handle raw XML strings 
        if isinstance(event, str) and event.strip().startswith('<'):
            return self._process_xml_event(event, source_config, dataset_id)
        
        # Handle JSON/dict events
        if isinstance(event, dict):
            return self._process_dict_event(event, source_config, dataset_id)
            
        return event
    
    def _get_shift_delta(self, event_sample: Union[Dict, str], source_config: Dict, dataset_id: str) -> timedelta:
        """Get or calculate shift delta for a dataset"""
        if self.cache_shifts and dataset_id in self.shift_cache:
            return self.shift_cache[dataset_id]
            
        # Calculate shift from first available timestamp
        shift_delta = timedelta(0)
        timeshift_config = source_config.get('timeshift', {})
        fields = timeshift_config.get('fields', [])
        
        for field_config in fields:
            path = field_config['path']
            format_type = field_config.get('format', 'auto')
            
            # Try to get timestamp value
            ts_str = None
            
            # Handle XML wrapped in dict with _raw key
            if isinstance(event_sample, dict) and '_raw' in event_sample:
                xml_string = event_sample['_raw']
                if isinstance(xml_string, str) and xml_string.strip().startswith('<'):
                    try:
                        root = ET.fromstring(xml_string.strip())
                        # Use XPath from config for XML parsing
                        ts_str = self._extract_xpath_value(root, path)
                    except Exception as e:
                        continue
            elif isinstance(event_sample, str) and event_sample.strip().startswith('<'):
                # Raw XML string - use XPath from config
                try:
                    root = ET.fromstring(event_sample.strip())
                    ts_str = self._extract_xpath_value(root, path)
                except Exception as e:
                    continue
            else:
                # Dict/JSON
                ts_str = self._get_nested_value(event_sample, path)
                
            if ts_str:
                try:
                    # Parse timestamp
                    if format_type in self.formats:
                        ts = self.formats[format_type](ts_str)
                    elif format_type.startswith('%'):
                        ts = self._parse_custom(ts_str, format_type)
                    else:
                        ts = self._parse_auto(ts_str)
                        
                    # Calculate shift
                    if self.target == 'now':
                        from datetime import timezone
                        target = datetime.now(timezone.utc)
                    else:
                        target = datetime.fromisoformat(self.target)
                        
                    # Ensure timezone consistency
                    if ts.tzinfo is None:
                        from datetime import timezone
                        ts = ts.replace(tzinfo=timezone.utc)
                    if target.tzinfo is None:
                        from datetime import timezone
                        target = target.replace(tzinfo=timezone.utc)
                        
                    shift_delta = target - ts
                    break  # Use first valid timestamp found
                    
                except Exception as e:
                    print(f"Warning: Failed to calculate timeshift from {path}: {e}")
                    continue
                    
        # Cache the result
        if self.cache_shifts:
            self.shift_cache[dataset_id] = shift_delta
            
        return shift_delta
    
    def _process_dict_event(self, event: Dict, source_config: Dict, dataset_id: str) -> Dict:
        """Process dict/JSON event for timeshifting"""
        shift_delta = self._get_shift_delta(event, source_config, dataset_id)
        if shift_delta == timedelta(0):
            return event
            
        # Apply shift to all configured fields
        timeshift_config = source_config.get('timeshift', {})
        fields = timeshift_config.get('fields', [])
        
        for field_config in fields:
            path = field_config['path']
            format_type = field_config.get('format', 'auto')
            
            ts_str = self._get_nested_value(event, path)
            if not ts_str:
                continue
                
            try:
                # Parse timestamp
                if format_type in self.formats:
                    ts = self.formats[format_type](ts_str)
                elif format_type.startswith('%'):
                    ts = self._parse_custom(ts_str, format_type)
                else:
                    ts = self._parse_auto(ts_str)
                    
                # Apply shift
                new_ts = ts + shift_delta
                
                # Format back to original format
                if format_type == 'epoch_ms':
                    new_value = str(int(new_ts.timestamp() * 1000))
                elif format_type == 'epoch_s':
                    new_value = str(int(new_ts.timestamp()))
                elif format_type == 'epoch_float':
                    new_value = str(new_ts.timestamp())
                elif format_type.startswith('%'):
                    new_value = new_ts.strftime(format_type)
                elif 'ISO' in format_type or format_type == 'auto':
                    # Preserve original format style
                    if 'Z' in ts_str:
                        new_value = new_ts.isoformat().replace('+00:00', 'Z')
                    else:
                        new_value = new_ts.isoformat()
                    # Preserve nanoseconds format if original had it
                    if '.' in ts_str and len(ts_str.split('.')[1].replace('Z', '')) > 6:
                        new_value = new_value.replace('Z', '000Z')
                else:
                    new_value = new_ts.isoformat()
                    
                # Set new timestamp
                self._set_nested_value(event, path, new_value)
                
            except Exception as e:
                print(f"Warning: Failed to shift timestamp at {path}: {e}")
                
        return event
    
    def _process_xml_event(self, xml_string: str, source_config: Dict, dataset_id: str) -> str:
        """Process raw XML string for timeshifting"""
        shift_delta = self._get_shift_delta(xml_string, source_config, dataset_id)
        if shift_delta == timedelta(0):
            return xml_string
            
        try:
            root = ET.fromstring(xml_string.strip())
            
            # Apply timeshift to configured fields using XPath
            timeshift_config = source_config.get('timeshift', {})
            fields = timeshift_config.get('fields', [])
            
            for field_config in fields:
                xpath = field_config['path']
                format_type = field_config.get('format', 'auto')
                
                # Get current timestamp value
                ts_str = self._extract_xpath_value(root, xpath)
                if not ts_str:
                    continue
                    
                try:
                    # Parse timestamp
                    if format_type in self.formats:
                        ts = self.formats[format_type](ts_str)
                    elif format_type.startswith('%'):
                        ts = self._parse_custom(ts_str, format_type)
                    else:
                        ts = self._parse_auto(ts_str)
                        
                    new_ts = ts + shift_delta
                    
                    # Format new timestamp
                    if format_type.startswith('%'):
                        new_value = new_ts.strftime(format_type)
                    elif format_type == 'auto':
                        new_value = new_ts.isoformat().replace('+00:00', 'Z')
                        # Handle nanoseconds for Windows Events
                        if '.' in ts_str and len(ts_str.split('.')[1].replace('Z', '')) > 6:
                            new_value = new_value.replace('Z', '000Z')
                    else:
                        new_value = new_ts.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
                    
                    # Update the XML element
                    self._set_xpath_value(root, xpath, new_value)
                    
                except Exception as e:
                    print(f"Warning: Failed to shift XML timestamp at '{xpath}': {e}")
            
            # Return modified XML string, preserving original namespace format
            result_xml = ET.tostring(root, encoding='unicode')
            
            # Fix namespace prefix issue - convert ns0: back to default namespace
            if 'ns0:' in result_xml and 'xmlns:ns0=' in result_xml:
                # Extract the namespace URI
                import re
                ns_match = re.search(r'xmlns:ns0="([^"]*)"', result_xml)
                if ns_match:
                    namespace_uri = ns_match.group(1)
                    # Replace ns0: prefixes with default namespace
                    result_xml = result_xml.replace(f'<ns0:', '<')
                    result_xml = result_xml.replace(f'</ns0:', '</')
                    result_xml = result_xml.replace(f'xmlns:ns0="{namespace_uri}"', f'xmlns="{namespace_uri}"')
            
            return result_xml
            
        except Exception as e:
            print(f"Warning: Failed to process XML string: {e}")
            return xml_string
    
    def process_windows_xml_event(self, event: Dict, source_config: Dict, dataset_id: str) -> Dict:
        """Special handling for Windows XML events that have been converted to JSON"""
        if not self.enabled:
            return event
            
        # Windows events have special structure after conversion
        # They have System.TimeCreated and EventData fields
        
        # Get or calculate shift delta
        if self.cache_shifts:
            if dataset_id not in self.shift_cache:
                # Calculate based on TimeCreated
                if 'TimeCreated' in event:
                    ts_str = event['TimeCreated']
                    try:
                        ts = self._parse_auto(ts_str)
                        
                        # Get target time with proper timezone
                        if self.target == 'now':
                            from datetime import timezone
                            target = datetime.now(timezone.utc)
                        else:
                            target = datetime.fromisoformat(self.target)
                            
                        # Make sure both have timezones
                        if ts.tzinfo is None:
                            from datetime import timezone
                            ts = ts.replace(tzinfo=timezone.utc)
                        if target.tzinfo is None:
                            from datetime import timezone
                            target = target.replace(tzinfo=timezone.utc)
                            
                        self.shift_cache[dataset_id] = target - ts
                    except Exception as e:
                        print(f"Warning: Failed to calculate timeshift: {e}")
                        self.shift_cache[dataset_id] = timedelta(0)
                else:
                    self.shift_cache[dataset_id] = timedelta(0)
            
            shift_delta = self.shift_cache[dataset_id]
        else:
            shift_delta = timedelta(0)
            
        if shift_delta == timedelta(0):
            return event
            
        # Shift TimeCreated if present
        if 'TimeCreated' in event:
            try:
                ts = self._parse_auto(event['TimeCreated'])
                new_ts = ts + shift_delta
                event['TimeCreated'] = new_ts.isoformat().replace('+00:00', 'Z')
            except:
                pass
                
        # Shift EventData.UtcTime if present  
        if 'EventData' in event and isinstance(event['EventData'], dict):
            if 'UtcTime' in event['EventData']:
                try:
                    ts_str = event['EventData']['UtcTime']
                    # Parse the format "2020-11-03 15:50:18.654"
                    ts = datetime.strptime(ts_str, "%Y-%m-%d %H:%M:%S.%f")
                    new_ts = ts + shift_delta
                    event['EventData']['UtcTime'] = new_ts.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
                except:
                    try:
                        ts = datetime.strptime(ts_str, "%Y-%m-%d %H:%M:%S")
                        new_ts = ts + shift_delta  
                        event['EventData']['UtcTime'] = new_ts.strftime("%Y-%m-%d %H:%M:%S")
                    except:
                        pass
                        
            # Also check for CreationUtcTime
            if 'CreationUtcTime' in event['EventData']:
                try:
                    ts_str = event['EventData']['CreationUtcTime']
                    ts = datetime.strptime(ts_str, "%Y-%m-%d %H:%M:%S.%f")
                    new_ts = ts + shift_delta
                    event['EventData']['CreationUtcTime'] = new_ts.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
                except:
                    pass
                    
        return event
    
    def process_xml_string(self, xml_string: str, source_config: Dict, dataset_id: str) -> str:
        """Process and timeshift a raw XML string event"""
        try:
            # Parse XML
            root = ET.fromstring(xml_string.strip())
            
            # Get or calculate shift delta 
            if self.cache_shifts:
                if dataset_id not in self.shift_cache:
                    # Calculate shift from first timestamp found
                    timecreated = root.find('.//TimeCreated')
                    if timecreated is not None:
                        ts_str = timecreated.get('SystemTime')
                        if ts_str:
                            try:
                                ts = self._parse_auto(ts_str)
                                if self.target == 'now':
                                    from datetime import timezone
                                    target = datetime.now(timezone.utc)
                                else:
                                    target = datetime.fromisoformat(self.target)
                                    
                                if ts.tzinfo is None:
                                    from datetime import timezone
                                    ts = ts.replace(tzinfo=timezone.utc)
                                if target.tzinfo is None:
                                    from datetime import timezone
                                    target = target.replace(tzinfo=timezone.utc)
                                    
                                self.shift_cache[dataset_id] = target - ts
                            except Exception as e:
                                print(f"Warning: Failed to calculate XML timeshift: {e}")
                                self.shift_cache[dataset_id] = timedelta(0)
                    else:
                        self.shift_cache[dataset_id] = timedelta(0)
                        
                shift_delta = self.shift_cache[dataset_id]
            else:
                shift_delta = timedelta(0)
                
            if shift_delta == timedelta(0):
                return xml_string
                
            # Apply timeshift to configured fields
            timeshift_config = source_config.get('timeshift', {})
            fields = timeshift_config.get('fields', [])
            
            for field_config in fields:
                path = field_config['path']
                format_type = field_config.get('format', 'auto')
                
                if path == 'TimeCreated':
                    # Handle System/TimeCreated/@SystemTime
                    timecreated = root.find('.//TimeCreated')
                    if timecreated is not None:
                        ts_str = timecreated.get('SystemTime')
                        if ts_str:
                            try:
                                ts = self._parse_auto(ts_str)
                                new_ts = ts + shift_delta
                                new_value = new_ts.isoformat().replace('+00:00', 'Z')
                                # Handle nanoseconds
                                if '.' in ts_str and len(ts_str.split('.')[1].replace('Z', '')) > 6:
                                    new_value = new_value.replace('Z', '000Z')
                                timecreated.set('SystemTime', new_value)
                            except Exception as e:
                                print(f"Warning: Failed to shift XML TimeCreated: {e}")
                                
                elif path.startswith('EventData.'):
                    # Handle EventData fields like UtcTime, CreationUtcTime
                    field_name = path.split('.', 1)[1]
                    data_elem = root.find(f'.//Data[@Name="{field_name}"]')
                    if data_elem is not None and data_elem.text:
                        try:
                            if format_type in self.formats:
                                ts = self.formats[format_type](data_elem.text)
                            elif format_type.startswith('%'):
                                ts = self._parse_custom(data_elem.text, format_type)
                            else:
                                ts = self._parse_auto(data_elem.text)
                                
                            new_ts = ts + shift_delta
                            
                            # Format back
                            if format_type.startswith('%'):
                                new_value = new_ts.strftime(format_type)
                            else:
                                new_value = new_ts.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
                                
                            data_elem.text = new_value
                        except Exception as e:
                            print(f"Warning: Failed to shift XML {field_name}: {e}")
            
            # Return modified XML string, preserving original namespace format
            result_xml = ET.tostring(root, encoding='unicode')
            
            # Fix namespace prefix issue - convert ns0: back to default namespace
            if 'ns0:' in result_xml and 'xmlns:ns0=' in result_xml:
                # Extract the namespace URI
                import re
                ns_match = re.search(r'xmlns:ns0="([^"]*)"', result_xml)
                if ns_match:
                    namespace_uri = ns_match.group(1)
                    # Replace ns0: prefixes with default namespace
                    result_xml = result_xml.replace(f'<ns0:', '<')
                    result_xml = result_xml.replace(f'</ns0:', '</')
                    result_xml = result_xml.replace(f'xmlns:ns0="{namespace_uri}"', f'xmlns="{namespace_uri}"')
            
            return result_xml
            
        except Exception as e:
            print(f"Warning: Failed to process XML string: {e}")
            return xml_string