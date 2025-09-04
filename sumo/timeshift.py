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
                # Handle wildcards
                if '*' in part:
                    # Simple wildcard support - just get first matching
                    pattern = part.replace('*', '.*')
                    for key in current.keys():
                        if re.match(pattern, key):
                            current = current[key]
                            break
                    else:
                        return None
                elif part in current:
                    current = current[part]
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
        """Process and timeshift a single event"""
        if not self.enabled:
            return event
            
        # Handle XML events (Windows)
        is_xml = False
        if isinstance(event, dict) and len(event) == 1:
            # Check if this is our converted Windows XML
            root_key = list(event.keys())[0]
            if root_key in ['Event', 'Provider', 'System', 'EventData']:
                # This is converted Windows XML
                is_xml = True
        
        # Get or calculate shift delta
        if self.cache_shifts:
            if dataset_id not in self.shift_cache:
                # Need to calculate - use this event as sample
                self.shift_cache[dataset_id] = self.calculate_shift_delta([event], source_config)
            shift_delta = self.shift_cache[dataset_id]
        else:
            shift_delta = self.calculate_shift_delta([event], source_config)
            
        if shift_delta == timedelta(0):
            return event
            
        # Apply shift to all configured fields
        timeshift_config = source_config.get('timeshift', {})
        fields = timeshift_config.get('fields', [])
        
        for field_config in fields:
            path = field_config['path']
            format_type = field_config.get('format', 'auto')
            
            # Get current timestamp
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
                        # Add back nanosecond precision (fake it)
                        new_value = new_value.replace('Z', '000Z')
                else:
                    new_value = new_ts.isoformat()
                    
                # Set new timestamp
                self._set_nested_value(event, path, new_value)
                
            except Exception as e:
                print(f"Warning: Failed to shift timestamp at {path}: {e}")
                
        return event
    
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