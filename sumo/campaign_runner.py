#!/usr/bin/env python3
"""
Campaign Runner - Orchestrates multi-stage APT simulation campaigns
Combines multiple attack techniques with entity normalization and unified timeshifting
"""

import os
import sys
import yaml
import json
import time
import re
import subprocess
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Any, Union, Tuple
from pathlib import Path
from collections import OrderedDict
import hashlib
from tqdm import tqdm

# Add parent directory to path for imports
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sumo.lib.timeshift import TimeShifter
from sumo.lib.converters import StreamingConverterFactory
from sumo.lib.sumo_sender import SumoSender
from sumo.lib.git_lfs import GitLFSHandler


class EntityNormalizer:
    """Normalizes entities across different log types to maintain consistency"""
    
    def __init__(self, entity_config: Dict):
        """Initialize with entity replacement mappings"""
        self.replacements = {}
        self.raw_replacements = {}  # Store original case-sensitive versions
        
        # Build replacement map
        for entity_name, config in entity_config.items():
            if isinstance(config, dict) and 'original' in config:
                originals = config['original'] if isinstance(config['original'], list) else [config['original']]
                replacement = config['replacement']
                
                for original in originals:
                    # Store both lowercase and original versions
                    self.replacements[original.lower()] = replacement
                    self.raw_replacements[original] = replacement
                    
    def normalize_event(self, event: Union[Dict, str]) -> Union[Dict, str]:
        """Normalize entities in a single event"""
        if isinstance(event, str):
            # Handle raw strings (XML, JSON strings)
            return self._normalize_string(event)
        elif isinstance(event, dict):
            # Check if it has _raw field (XML/text wrapped in dict)
            if '_raw' in event:
                # Normalize the raw content and keep the wrapper
                normalized_raw = self._normalize_string(event['_raw'])
                result = event.copy()
                result['_raw'] = normalized_raw
                return result
            else:
                # Handle parsed JSON/dict events
                return self._normalize_dict(event)
        return event
    
    def _normalize_string(self, text: str) -> str:
        """Replace entities in string data"""
        result = text
        
        # First, try raw replacements for exact matches (handles backslashes better)
        for original, replacement in self.raw_replacements.items():
            # For Windows domain\username patterns, we need to be careful
            # The YAML parser will have already converted \\ to \ in some cases
            if '\\' in original or '\\' in replacement:
                # Try both single and double backslash versions
                single_slash = original.replace('\\\\', '\\')
                double_slash = original.replace('\\', '\\\\')
                
                # Replace both variations
                result = result.replace(original, replacement)
                result = result.replace(single_slash, replacement)
                result = result.replace(double_slash, replacement)
            else:
                # Simple string replacement for exact matches
                result = result.replace(original, replacement)
        
        # Then apply case-insensitive replacements with word boundaries
        for original, replacement in self.replacements.items():
            # Skip if it contains backslashes (already handled above)
            if '\\' not in original:
                try:
                    # Use word boundaries for non-path entities
                    pattern = r'\b' + re.escape(original) + r'\b'
                    result = re.sub(pattern, replacement, result, flags=re.IGNORECASE)
                except re.error:
                    # Fallback to simple case-insensitive replacement
                    pattern = re.compile(re.escape(original), re.IGNORECASE)
                    result = pattern.sub(replacement, result)
            
        return result
    
    def _normalize_dict(self, data: Dict) -> Dict:
        """Recursively normalize entities in dict structures"""
        normalized = {}
        
        for key, value in data.items():
            # Normalize the key itself
            norm_key = self._normalize_string(str(key))
            
            # Normalize the value
            if isinstance(value, dict):
                normalized[norm_key] = self._normalize_dict(value)
            elif isinstance(value, list):
                normalized[norm_key] = [
                    self._normalize_dict(item) if isinstance(item, dict)
                    else self._normalize_string(str(item)) if isinstance(item, str)
                    else item
                    for item in value
                ]
            elif isinstance(value, str):
                normalized[norm_key] = self._normalize_string(value)
            else:
                normalized[norm_key] = value
                
        return normalized


class CampaignEvent:
    """Represents a single event in the campaign timeline"""
    
    def __init__(self, timestamp: datetime, technique: str, stage: str, 
                 event_data: Union[Dict, str], source_type: str):
        self.timestamp = timestamp
        self.technique = technique
        self.stage = stage
        self.event_data = event_data
        self.source_type = source_type
        self.campaign_metadata = {}
        
    def add_campaign_context(self, campaign_id: str, campaign_name: str):
        """Add campaign metadata to event"""
        # Use the adjusted campaign timeline timestamp, not the original event timestamp
        self.campaign_metadata = {
            'campaign_id': campaign_id,
            'campaign_name': campaign_name,
            'campaign_stage': self.stage,
            'campaign_technique': self.technique,
            'campaign_timestamp': self.timestamp.isoformat()  # This will be the adjusted time after timeline.add_events()
        }
        
    def to_output(self) -> str:
        """Convert to output format - preserve original format!"""
        if isinstance(self.event_data, dict):
            if '_raw' in self.event_data:
                # This is XML/text wrapped in dict - return just the raw part
                return self.event_data['_raw']
            else:
                # This is parsed JSON - return as JSON string
                return json.dumps(self.event_data)
        elif isinstance(self.event_data, str):
            # Already a raw string
            return self.event_data
        else:
            return str(self.event_data)


class CampaignTimeline:
    """Manages the unified timeline of campaign events"""
    
    def __init__(self):
        self.events: List[CampaignEvent] = []
        self.start_time: datetime = None
        self.current_time: datetime = None
        
    def set_start_time(self, start: Union[str, datetime], duration_hours: float = 24):
        """Set campaign start time
        
        Args:
            start: 'relative' for backdated timeline, or specific datetime
            duration_hours: How long the campaign should span (used for backdating)
        """
        if start == 'relative' or start == 'now':
            # Backdate: Start in the past, end at current time
            end_time = datetime.now(timezone.utc)
            self.start_time = end_time - timedelta(hours=duration_hours)
        elif isinstance(start, str):
            self.start_time = datetime.fromisoformat(start)
        else:
            self.start_time = start
            
        self.current_time = self.start_time
        
    def add_events(self, events: List[CampaignEvent], offset_minutes: int = 0, 
                   time_compression: float = 1.0):
        """Add events to timeline with optional offset and time compression
        
        Args:
            events: List of campaign events to add
            offset_minutes: Minutes from campaign start to begin this stage
            time_compression: Factor to compress/expand time (0.5 = 2x speed, 2.0 = half speed)
        """
        if not events:
            return
            
        base_time = self.start_time + timedelta(minutes=offset_minutes)
        
        # Get the time range of original events
        event_times = [e.timestamp for e in events if e.timestamp]
        if event_times:
            min_time = min(event_times)
            max_time = max(event_times)
            original_duration = (max_time - min_time).total_seconds()
            
            # If duration is too long (>7 days), it's probably from different datasets
            # Cap it to a reasonable stage duration (e.g., 1 hour)
            if original_duration > 7 * 24 * 3600:  # More than 7 days
                original_duration = 3600  # Cap at 1 hour for the stage
        else:
            # No timestamps, distribute evenly over a reasonable period
            min_time = datetime.now(timezone.utc)
            original_duration = len(events) * 10  # 10 seconds per event default
        
        for event in events:
            if event.timestamp and event_times:
                # Calculate relative position in original timeline
                relative_offset = (event.timestamp - min_time).total_seconds()
                # Apply time compression
                compressed_offset = relative_offset * time_compression
                # Set new timestamp
                event.timestamp = base_time + timedelta(seconds=compressed_offset)
            else:
                # No original timestamp, use base time
                event.timestamp = base_time
                
            self.events.append(event)
            
    def get_sorted_timeline(self) -> List[CampaignEvent]:
        """Get all events sorted by timestamp"""
        return sorted(self.events, key=lambda e: e.timestamp)


class CampaignRunner:
    """Main campaign orchestrator"""
    
    def __init__(self, campaign_file: str, output_dir: str = 'sumo/campaign_output', dry_run: bool = False):
        """Initialize with campaign configuration
        
        Args:
            campaign_file: Path to campaign YAML configuration
            output_dir: Directory to save campaign output
            dry_run: If True, generate campaign but don't send to Sumo
        """
        self.campaign_config = self._load_campaign(campaign_file)
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.dry_run = dry_run
        
        # Initialize components
        self.normalizer = EntityNormalizer(
            self.campaign_config['campaign'].get('entities', {})
        )
        
        # Load source configs for proper timeshift configuration
        self.source_configs, self.sourcetype_to_source = self._load_source_configs()
        
        timeshift_config = {
            'enabled': True,
            'mode': 'relative',
            'target': 'now',
            'cache_shifts': False  # Don't cache across techniques
        }
        self.fallback_time_shifter = TimeShifter(timeshift_config)
        
        self.timeline = CampaignTimeline()
        self.time_compression = 1.0  # Will be calculated based on duration_hours if specified
        
        # Track statistics
        self.stats = {
            'techniques_executed': 0,
            'events_generated': 0,
            'stages_completed': 0,
            'errors': 0
        }
        
    def _load_campaign(self, campaign_file: str) -> Dict:
        """Load campaign configuration from YAML"""
        with open(campaign_file, 'r') as f:
            return yaml.safe_load(f)
            
    def _load_source_configs(self) -> Tuple[Dict, Dict]:
        """Load source configurations from config.yaml for timeshift"""
        try:
            with open('sumo/config/config.yaml', 'r') as f:
                config = yaml.safe_load(f)
        except FileNotFoundError:
            print("⚠️  Warning: sumo/config/config.yaml not found, using fallback timeshift")
            return {}, {}
            
        # Build source configs and sourcetype mapping
        source_configs = {}
        sourcetype_to_source = {}
        
        sources = config.get('sumologic', {}).get('collector', {}).get('sources', [])
        for source in sources:
            source_name = source['name']
            source_configs[source_name] = source
            
            # Map sourcetypes to source for timeshift lookup
            for sourcetype in source.get('sourcetype_mappings', []):
                sourcetype_to_source[sourcetype] = source_name
                
        return source_configs, sourcetype_to_source
            
    def run_campaign(self) -> str:
        """Execute the complete campaign"""
        print(f"\n{'='*60}")
        print(f"🎯 Starting Campaign: {self.campaign_config['campaign']['name']}")
        print(f"{'='*60}\n")
        
        campaign = self.campaign_config['campaign']
        timeline_config = campaign.get('timeline', {})
        
        # Handle timeline configuration
        if 'duration_hours' in timeline_config:
            desired_hours = timeline_config['duration_hours']
            
            # Check if stages use percentage-based timing
            uses_percentages = any('timeline_position' in stage for stage in campaign['stages'])
            
            if uses_percentages:
                # With percentage-based timing, no compression needed
                # Stages automatically scale to the duration
                self.time_compression = 1.0
                print(f"📅 Campaign Timeline:")
                print(f"   Duration: {desired_hours:.1f} hours")
                print(f"   Timeline: Percentage-based (stages scale automatically)\n")
            else:
                # Legacy mode: calculate compression from fixed offsets
                max_offset = 0
                for stage in campaign['stages']:
                    offset = stage.get('start_offset', 0)
                    if offset > max_offset:
                        max_offset = offset
                        
                # Calculate compression factor
                original_hours = max_offset / 60.0
                
                if original_hours > 0:
                    self.time_compression = desired_hours / original_hours
                    print(f"📅 Campaign Timeline:")
                    print(f"   Original duration: {original_hours:.1f} hours")
                    print(f"   Target duration: {desired_hours:.1f} hours") 
                    print(f"   Time compression: {self.time_compression:.3f}x\n")
                else:
                    self.time_compression = 1.0
        else:
            # Use configured time_compression or default
            self.time_compression = timeline_config.get('time_compression', 1.0)
        
        # Set campaign start time (backdated if relative)
        self.timeline.set_start_time(
            timeline_config.get('start_time', 'now'),
            duration_hours=timeline_config.get('duration_hours', 24)
        )
        
        # Process each stage
        for stage_idx, stage in enumerate(campaign['stages']):
            self._execute_stage(stage, stage_idx)
            
        # Generate output
        output_file = self._generate_output()
        
        # Print summary
        self._print_summary()
        
        # Send to Sumo if not dry run
        if not self.dry_run:
            events_sent = self._send_to_sumo(output_file)
            if events_sent > 0:
                print(f"\n✅ Successfully sent {events_sent} events to Sumo Logic")
        
        return output_file
        
    def _execute_stage(self, stage: Dict, stage_idx: int):
        """Execute a single campaign stage"""
        stage_name = stage['name']
        
        # Support both timeline_position (percentage) and start_offset (minutes)
        if 'timeline_position' in stage:
            # Calculate offset from percentage
            timeline_config = self.campaign_config['campaign'].get('timeline', {})
            duration_hours = timeline_config.get('duration_hours', 24)
            duration_minutes = duration_hours * 60
            
            # timeline_position is a percentage (0-100)
            percentage = stage['timeline_position']
            start_offset = int((percentage / 100.0) * duration_minutes)
        else:
            # Use legacy start_offset if timeline_position not specified
            start_offset = stage.get('start_offset', 0)
        
        print(f"\n📍 Stage {stage_idx + 1}: {stage_name}")
        if 'timeline_position' in stage:
            print(f"   Starting at: {stage['timeline_position']}% of campaign (+{start_offset} minutes)")
        else:
            print(f"   Starting at: +{start_offset} minutes")
        print(f"   Description: {stage.get('description', 'N/A')}")
        
        # Process techniques in this stage
        technique_events = []
        
        for tech_idx, technique in enumerate(stage['techniques']):
            print(f"\n   → Technique {tech_idx + 1}: {technique['technique_id']}")
            
            # Load and process the dataset
            events = self._process_technique(
                technique, 
                stage_name,
                start_offset
            )
            
            if events:
                technique_events.extend(events)
                self.stats['techniques_executed'] += 1
                self.stats['events_generated'] += len(events)
                
        # Add to timeline with calculated time compression
        if technique_events:
            self.timeline.add_events(technique_events, start_offset, self.time_compression)
            
        self.stats['stages_completed'] += 1
        
    def _process_technique(self, technique: Dict, stage_name: str, 
                          stage_offset: int) -> List[CampaignEvent]:
        """Process a single attack technique"""
        dataset_path = technique['dataset']
        # 0 or missing means no limit
        events_limit = technique.get('events_limit', 0)
        if events_limit == 0:
            events_limit = None  # None means no limit
        technique_id = technique['technique_id']
        
        # Check if dataset exists
        base_path = Path('/Users/steven.berube/git/attack_data')
        full_path = base_path / dataset_path
        
        if not full_path.exists():
            print(f"     ⚠️  Dataset not found: {dataset_path}")
            self.stats['errors'] += 1
            return []
            
        try:
            # Load dataset configuration
            with open(full_path, 'r') as f:
                dataset_config = yaml.safe_load(f)
                
            # Process each log file in dataset
            campaign_events = []
            
            for log_config in dataset_config.get('datasets', []):
                log_path = base_path / log_config['path'].lstrip('/')
                
                # Check if we need to download from LFS
                if not self._check_lfs_file(log_path):
                    continue
                    
                # Determine format and load events
                sourcetype = log_config.get('sourcetype', '')
                
                # Process events with limit
                print(f"     📂 Loading: {log_path.name}")
                events = self._load_events(log_path, sourcetype, events_limit)
                
                if events:
                    # Apply entity normalization with progress bar
                    normalized_events = []
                    for event in tqdm(events, desc=f"     → Normalizing", 
                                     unit=" events", leave=False, 
                                     bar_format='{desc}: {percentage:3.0f}%|{bar}| {n_fmt}/{total_fmt}',
                                     ncols=80):
                        normalized_events.append(self.normalizer.normalize_event(event))
                else:
                    normalized_events = []
                
                # Apply technique-specific entity mappings
                if 'entity_mappings' in technique:
                    normalized_events = self._apply_entity_mappings(
                        normalized_events, 
                        technique['entity_mappings']
                    )
                
                # Create campaign events
                for i, event in enumerate(normalized_events):
                    # Extract original timestamp from event if available
                    original_time = self._extract_event_timestamp(event)
                    
                    # Use original time if found, otherwise create sequential timestamps
                    if original_time:
                        base_time = original_time
                    else:
                        # Create sequential timestamps with small gaps
                        base_time = datetime.now(timezone.utc) + timedelta(seconds=i)
                    
                    campaign_event = CampaignEvent(
                        timestamp=base_time,
                        technique=technique_id,
                        stage=stage_name,
                        event_data=event,
                        source_type=sourcetype
                    )
                    
                    # Don't add campaign context here - will be added after timeline adjustment
                    campaign_events.append(campaign_event)
                    
            print(f"     ✓ Processed {len(campaign_events)} events")
            return campaign_events
            
        except Exception as e:
            print(f"     ❌ Error processing technique: {e}")
            self.stats['errors'] += 1
            return []
            
    def _load_events(self, log_path: Path, sourcetype: str, limit: int = None) -> List:
        """Load events from log file - EXACTLY like replay.py does
        
        Args:
            log_path: Path to log file
            sourcetype: Source type for the log
            limit: Maximum number of events to load (None = no limit)
        """
        events = []
        
        try:
            # Let the converter factory decide based on sourcetype
            # For XML: will use XMLRawStreamingConverter to handle complete events
            # For JSON: will use JSONStreamingConverter 
            # For others: will return None and read line-by-line
            conversion = None  # Let factory decide based on sourcetype
                
            # Load events using the SAME converter as replay.py
            total_lines = 0
            try:
                with open(log_path, 'r') as f:
                    total_lines = sum(1 for _ in f)
            except:
                total_lines = None
                
            # Load with progress indicator (silent for small files)
            show_progress = total_lines and total_lines > 100
            if show_progress:
                pbar = tqdm(total=total_lines, desc="     → Loading", 
                           unit=" lines", leave=False,
                           bar_format='{desc}: {percentage:3.0f}%|{bar}| {n_fmt}/{total_fmt}',
                           ncols=80)
            else:
                pbar = None
            
            # Use the SAME streaming converter as replay.py
            for batch in StreamingConverterFactory.convert_file(
                str(log_path),
                sourcetype,
                conversion,  # 'none' - keep raw format
                batch_size=50
            ):
                for event in batch:
                    # Skip LFS pointer lines that somehow got through
                    if isinstance(event, dict) and '_raw' in event:
                        if 'version https://git-lfs.github.com' in event['_raw']:
                            continue  # Skip LFS pointer
                    # Events come back as dicts with '_raw' field for XML/text
                    # or as parsed JSON dicts for JSON files
                    events.append(event)
                    
                    if pbar:
                        pbar.update(1)
                    
                    # Only apply limit if specified
                    if limit and len(events) >= limit:
                        events = events[:limit]
                        break
                        
                if limit and len(events) >= limit:
                    break
                    
            if pbar:
                pbar.close()
                    
        except Exception as e:
            print(f"     Warning: Could not load {log_path}: {e}")
            
        return events
        
    def _check_lfs_file(self, file_path: Path) -> bool:
        """Check if file needs LFS download
        
        Returns:
            True if file is ready to use, False if it's an LFS pointer that couldn't be downloaded
        """
        if not file_path.exists():
            return False
            
        # Check if it's an LFS pointer
        try:
            with open(file_path, 'rb') as f:
                header = f.read(100)
                if b'version https://git-lfs.github.com' in header:
                    print(f"     📥 Downloading LFS file: {file_path.name}")
                    
                    # Convert absolute path to relative path from git root
                    git_root = Path.cwd()  # Assuming we're running from the git root
                    relative_path = file_path.relative_to(git_root)
                    
                    # Use subprocess for better error handling
                    result = subprocess.run(
                        ['git', 'lfs', 'pull', '--include', str(relative_path)],
                        capture_output=True,
                        text=True,
                        cwd=git_root
                    )
                    
                    # Check if download succeeded
                    if result.returncode != 0:
                        print(f"     ⚠️  Failed to download LFS file: {result.stderr}")
                        return False
                        
                    # Verify file is no longer a pointer after download
                    with open(file_path, 'rb') as f2:
                        new_header = f2.read(100)
                        if b'version https://git-lfs.github.com' in new_header:
                            print(f"     ⚠️  File still appears to be LFS pointer after download")
                            return False
                            
                    return True
        except:
            pass
            
        return file_path.stat().st_size > 200  # Must have real content
        
    def _extract_event_timestamp(self, event: Union[Dict, str]) -> datetime:
        """Extract timestamp from event data"""
        if isinstance(event, dict):
            # Common timestamp fields
            timestamp_fields = ['eventTime', 'TimeCreated', 'timestamp', '_time', 
                              'CreationTime', 'UtcTime', '@timestamp']
            
            for field in timestamp_fields:
                if field in event:
                    try:
                        ts_str = event[field]
                        # Handle various formats
                        if isinstance(ts_str, (int, float)):
                            # Epoch timestamp
                            return datetime.fromtimestamp(ts_str, tz=timezone.utc)
                        elif isinstance(ts_str, str):
                            # ISO format or other string formats
                            if 'T' in ts_str:
                                return datetime.fromisoformat(ts_str.replace('Z', '+00:00'))
                            else:
                                # Try parsing other formats
                                from dateutil import parser
                                return parser.parse(ts_str).replace(tzinfo=timezone.utc)
                    except:
                        continue
                        
                # Check nested fields
                if field == 'EventData' and isinstance(event.get('EventData'), dict):
                    utc_time = event['EventData'].get('UtcTime')
                    if utc_time:
                        try:
                            return datetime.strptime(utc_time, '%Y-%m-%d %H:%M:%S.%f').replace(tzinfo=timezone.utc)
                        except:
                            pass
        
        return None
    
    def _apply_entity_mappings(self, events: List, mappings: Dict) -> List:
        """Apply technique-specific entity mappings"""
        # This would apply additional replacements specific to a technique
        # For now, return as-is
        return events
        
    def _generate_output(self) -> str:
        """Generate campaign output files"""
        campaign_id = self.campaign_config['campaign'].get('id', 'unknown')
        campaign_name = self.campaign_config['campaign']['name']
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        
        # Get sorted timeline
        timeline = self.timeline.get_sorted_timeline()
        
        # Add campaign context to all events now that timeline is adjusted
        for event in timeline:
            event.add_campaign_context(campaign_id, campaign_name)
        
        # Generate unified log file with sourcetype metadata
        output_file = self.output_dir / f"{campaign_id}_{timestamp}.jsonl"
        
        with open(output_file, 'w') as f:
            for event in timeline:
                # Apply timeshift to event content using source config
                raw_output = event.to_output()
                
                # Get timeshift config for this sourcetype
                source_name = self.sourcetype_to_source.get(event.source_type)
                if source_name and source_name in self.source_configs:
                    source_config = self.source_configs[source_name]
                    source_format = source_config.get('format', 'JSON').upper()
                    
                    # Apply timeshift based on source format from config
                    if source_format == 'XML':
                        # XML event - wrap for timeshifter
                        event_dict = {'_raw': raw_output}
                    elif source_format == 'JSON':
                        # JSON event - parse or wrap
                        try:
                            event_dict = json.loads(raw_output)
                        except:
                            event_dict = {'_raw': raw_output}
                    else:
                        # Unknown format - treat as raw text
                        event_dict = {'_raw': raw_output}
                    
                    # Apply timeshift using source-specific config
                    content_time_shifter = TimeShifter({
                        'enabled': True,
                        'mode': 'relative',
                        'target': 'now',
                        'cache_shifts': False
                    })
                    
                    shifted_event = content_time_shifter.process_event(
                        event_dict,
                        source_config,
                        f"campaign-{event.source_type}"
                    )
                    
                    # Extract final output
                    if '_raw' in shifted_event:
                        final_raw = shifted_event['_raw']
                    else:
                        final_raw = json.dumps(shifted_event)
                else:
                    # No source config - use as-is
                    final_raw = raw_output
                
                # Create a wrapper with sourcetype metadata for proper routing
                output_line = {
                    '_sourcetype': event.source_type,
                    '_raw': final_raw
                }
                f.write(json.dumps(output_line) + '\n')
                
        # Generate metadata file
        metadata_file = self.output_dir / f"{campaign_id}_{timestamp}_metadata.yaml"
        
        metadata = {
            'campaign': self.campaign_config['campaign']['name'],
            'campaign_id': campaign_id,
            'execution_time': datetime.now().isoformat(),
            'statistics': self.stats,
            'timeline': {
                'start': timeline[0].timestamp.isoformat() if timeline else None,
                'end': timeline[-1].timestamp.isoformat() if timeline else None,
                'total_events': len(timeline)
            },
            'techniques_used': list(set(e.technique for e in timeline))
        }
        
        with open(metadata_file, 'w') as f:
            yaml.dump(metadata, f, default_flow_style=False)
            
        print(f"\n📄 Output saved to: {output_file}")
        print(f"📊 Metadata saved to: {metadata_file}")
        
        return str(output_file)
        
    def _determine_source(self, event_line: str) -> str:
        """Determine which Sumo source to use based on event content"""
        # Parse the line to check what type it is
        event_str = event_line.lower()
        
        # Check for XML Windows events
        if '<event' in event_str and 'xmlns' in event_str:
            if 'linux' in event_str:
                return 'Linux-Sysmon'
            return 'Windows-Events'
        
        # Try to parse as JSON for other checks
        try:
            event = json.loads(event_line)
            if 'eventVersion' in event and 'awsRegion' in event:
                return 'AWS-CloudTrail'
            elif 'tenantId' in event or 'OrganizationId' in event:
                return 'Office365-Management'
            elif 'event_simpleName' in event:
                return 'CrowdStrike-Falcon'
            elif 'actor' in event and 'outcome' in event:
                return 'Okta-Events'
            elif 'properties' in event and 'tenantId' in event:
                return 'Azure-AD'
        except:
            pass
            
        return 'Windows-Events'  # Default

    def _send_to_sumo(self, output_file: str) -> int:
        """Send campaign events to Sumo Logic
        
        Returns:
            Number of events sent
        """
        if self.dry_run:
            print("\n🔍 DRY RUN - Not sending to Sumo Logic")
            return 0
            
        print("\n📤 Sending campaign to Sumo Logic...")
        
        # Load runtime config for endpoints
        try:
            with open('sumo/config/runtime.yaml', 'r') as f:
                runtime_config = yaml.safe_load(f)
        except FileNotFoundError:
            print("❌ Error: sumo/config/runtime.yaml not found. Run bootstrap.py first.")
            return 0
            
        # Load main config for source configurations
        with open('sumo/config/config.yaml', 'r') as f:
            main_config = yaml.safe_load(f)
            
        # Build sourcetype to source mapping
        sourcetype_to_source = {}
        source_configs = {}
        
        # Get sources from the correct location in config.yaml
        sources = main_config.get('sumologic', {}).get('collector', {}).get('sources', [])
        if not sources:
            # Try alternate location  
            sources = main_config.get('bootstrap', {}).get('sources', [])
            
        print(f"  📊 Loaded {len(sources)} source configurations for timeshift")
            
        for source in sources:
            source_configs[source['name']] = source
            # Map all sourcetypes to this source
            for sourcetype in source.get('sourcetype_mappings', []):
                sourcetype_to_source[sourcetype] = source['name']
            
        # Load and group events by source using sourcetype mapping
        # Events should already be timeshifted in JSONL
        events_by_source = {}
        unknown_sourcetypes = set()
        
        print("  📋 Reading events from JSONL (already timeshifted)")
        
        with open(output_file, 'r') as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                    
                # Parse the wrapper to get sourcetype and raw event
                try:
                    wrapper = json.loads(line)
                    sourcetype = wrapper.get('_sourcetype', '')
                    raw_event = wrapper.get('_raw', line)
                except:
                    # Fallback to raw line if not wrapped
                    raw_event = line
                    sourcetype = ''
                
                # Map sourcetype to Sumo source
                source = None
                if sourcetype:
                    # Try exact match first
                    source = sourcetype_to_source.get(sourcetype)
                    
                    # If no exact match, try partial match
                    if not source:
                        for st_pattern, src_name in sourcetype_to_source.items():
                            if sourcetype.startswith(st_pattern) or st_pattern in sourcetype:
                                source = src_name
                                break
                    
                    if not source:
                        unknown_sourcetypes.add(sourcetype)
                
                # If still no source, use content-based detection as fallback
                if not source:
                    source = self._determine_source(raw_event)
                
                if source not in events_by_source:
                    events_by_source[source] = []
                
                # Events are already timeshifted and entity-normalized in JSONL
                # Just add to appropriate source group
                events_by_source[source].append(raw_event)
        
        # Report unknown sourcetypes
        if unknown_sourcetypes:
            print(f"\n  ⚠️  Unknown sourcetypes (using fallback detection):")
            for st in sorted(unknown_sourcetypes):
                print(f"     - {st}")
                
        # Send to Sumo
        total_sent = 0
        for source_name, source_events in events_by_source.items():
            if source_name not in runtime_config['sources']:
                print(f"  ⚠️  Source {source_name} not configured, skipping {len(source_events)} events")
                continue
                
            endpoint_url = runtime_config['sources'][source_name]['url']
            
            # Send with progress bar
            print(f"\n  📮 Sending to {source_name}...")
            batch_size = 50
            
            pbar = tqdm(total=len(source_events), desc=f"     {source_name}", 
                       unit=" events", bar_format='{l_bar}{bar}| {n_fmt}/{total_fmt} [{elapsed}<{remaining}]')
            
            for i in range(0, len(source_events), batch_size):
                batch = source_events[i:i+batch_size]
                
                # Determine if this is XML or JSON based on first event
                is_xml = batch[0].strip().startswith('<')
                
                if is_xml:
                    # XML events - send as raw XML with newlines
                    payload = '\n'.join(batch)
                    content_type = 'text/plain'
                else:
                    # JSON events - ensure they're proper NDJSON
                    # Parse and re-dump to ensure valid JSON on each line
                    json_lines = []
                    for event_str in batch:
                        try:
                            # Parse and re-dump to ensure valid JSON
                            if event_str.strip():
                                event_obj = json.loads(event_str)
                                json_lines.append(json.dumps(event_obj))
                        except json.JSONDecodeError:
                            # If not valid JSON, keep as-is
                            json_lines.append(event_str)
                    
                    # Send as newline-delimited JSON
                    payload = '\n'.join(json_lines)
                    content_type = 'text/plain'  # NDJSON uses text/plain
                
                # Use the extracted SumoSender module
                try:
                    response = SumoSender.send_raw(
                        endpoint_url, 
                        payload,
                        content_type,
                        timeout=30,
                        max_retries=5,  # More retries for large batches
                        backoff_factor=2
                    )
                    if response.status_code == 200:
                        total_sent += len(batch)
                        pbar.update(len(batch))
                    else:
                        print(f"\n  ❌ Failed to send to {source_name}: {response.status_code}")
                        break
                except Exception as e:
                    print(f"\n  ❌ Error sending to {source_name}: {e}")
                    break
                    
            pbar.close()
            print(f"  ✓ Sent {len(source_events)} events to {source_name}")
                    
        return total_sent
    
    def _print_summary(self):
        """Print campaign execution summary"""
        print(f"\n{'='*60}")
        print("📊 Campaign Execution Summary")
        print(f"{'='*60}")
        print(f"  Stages Completed: {self.stats['stages_completed']}")
        print(f"  Techniques Executed: {self.stats['techniques_executed']}")
        print(f"  Total Events Generated: {self.stats['events_generated']}")
        print(f"  Errors: {self.stats['errors']}")
        
        if self.timeline.events:
            duration = self.timeline.events[-1].timestamp - self.timeline.events[0].timestamp
            print(f"  Campaign Duration: {duration}")
            print(f"  Time Range: {self.timeline.events[0].timestamp.strftime('%Y-%m-%d %H:%M')} to {self.timeline.events[-1].timestamp.strftime('%Y-%m-%d %H:%M')}")


def main():
    """Main entry point"""
    import argparse
    
    parser = argparse.ArgumentParser(description='Run APT simulation campaigns and send to Sumo Logic')
    parser.add_argument('campaign', help='Path to campaign YAML file')
    parser.add_argument('--output', '-o', help='Output directory', 
                       default='sumo/campaign_output')
    parser.add_argument('--dry-run', action='store_true', 
                       help='Generate campaign without sending to Sumo Logic')
    
    args = parser.parse_args()
    
    # Run campaign
    runner = CampaignRunner(args.campaign, args.output, dry_run=args.dry_run)
    output_file = runner.run_campaign()
    
    print(f"\n✅ Campaign execution complete!")
    print(f"   Output: {output_file}")
    
    if args.dry_run:
        print(f"\n📝 DRY RUN - Campaign generated but not sent to Sumo")
        print(f"   To send to Sumo, run without --dry-run flag")


if __name__ == '__main__':
    main()