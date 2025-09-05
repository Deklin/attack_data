#!/usr/bin/env python3
"""
Replay Attack Data to Sumo Logic
Handles Git LFS, format conversion, and batch sending
"""

import os
import sys
import yaml
import json
import time
import argparse
from pathlib import Path
from datetime import datetime
from typing import Dict, Optional

# Import converters from same directory
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib.converters import StreamingConverterFactory
from lib.timeshift import TimeShifter
from lib.git_lfs import GitLFSHandler
from lib.sumo_sender import SumoSender


# GitLFSHandler is now imported from lib.git_lfs


class SumoReplay:
    """Replay Attack Data logs to Sumo Logic"""
    
    def __init__(self, config_file: str = 'sumo/config/config.yaml', runtime_file: str = 'sumo/config/runtime.yaml'):
        """Initialize with configuration and runtime state"""
        self.config_file = config_file
        self.runtime_file = runtime_file
        self.config = self._load_config(config_file)
        self.runtime = self._load_runtime_state(runtime_file)
        self.lfs_handler = GitLFSHandler()
        self.stats = {
            'files_processed': 0,
            'events_sent': 0,
            'events_failed': 0,
            'bytes_sent': 0,
            'start_time': time.time()
        }
        
        # Build sourcetype to source mapping from both config and runtime
        self.sourcetype_map = self._build_sourcetype_map()
        
        # Initialize time shifter
        self.time_shifter = TimeShifter(self.config.get('timeshift', {}))
        
    def _load_config(self, config_file: str) -> Dict:
        """Load configuration from config.yaml"""
        if not Path(config_file).exists():
            print(f"❌ Configuration file not found: {config_file}")
            print("   Run 'python sumo/bootstrap.py' first to setup")
            sys.exit(1)
            
        with open(config_file, 'r') as f:
            return yaml.safe_load(f)
    
    def _load_runtime_state(self, runtime_file: str) -> Dict:
        """Load runtime state from runtime.yaml"""
        if not Path(runtime_file).exists():
            print(f"⚠️  Runtime state file not found: {runtime_file}")
            print("   Run 'python sumo/bootstrap.py' to create resources")
            return {}
            
        with open(runtime_file, 'r') as f:
            return yaml.safe_load(f) or {}
            
    def _build_sourcetype_map(self) -> Dict[str, Dict]:
        """Build mapping of sourcetype to endpoint info from config and runtime state"""
        mapping = {}
        
        # Build from collector.sources in config
        sources = self.config.get('sumologic', {}).get('collector', {}).get('sources', [])
        runtime_sources = self.runtime.get('sources', {})
        
        for source in sources:
            source_name = source['name']
            
            # Get ingestion URL from runtime state
            runtime_info = runtime_sources.get(source_name, {})
            ingestion_url = runtime_info.get('url')
            
            if not ingestion_url:
                print(f"  ⚠️  No ingestion URL for {source_name} - run bootstrap first")
                continue
                
            # Map each sourcetype to this source
            for sourcetype in source.get('sourcetype_mappings', []):
                mapping[sourcetype] = {
                    'name': source['name'],
                    'url': ingestion_url,
                    'category': source.get('category'),
                    'format': source.get('format'),
                    'conversion': source.get('conversion'),
                    'batch_size': source.get('batch_size', 1),
                    'timeshift': source.get('timeshift')  # Include timeshift config
                }
                
        return mapping
        
    def replay_dataset(self, yaml_file: str, dry_run: bool = False, limit: int = None):
        """Replay all datasets from a YAML file"""
        yaml_path = Path(yaml_file)
        
        if not yaml_path.exists():
            print(f"❌ YAML file not found: {yaml_file}")
            return
            
        print(f"\n📂 Processing: {yaml_path.name}")
        print("=" * 60)
        
        # Load metadata
        with open(yaml_path, 'r') as f:
            metadata = yaml.safe_load(f)
            
        # Get dataset info
        dataset_id = metadata.get('id', 'unknown')
        mitre_techniques = metadata.get('mitre_technique', [])
        
        print(f"  ID: {dataset_id}")
        print(f"  MITRE: {', '.join(mitre_techniques) if mitre_techniques else 'None'}")
        print(f"  Datasets: {len(metadata.get('datasets', []))}")
        print()
        
        # Process each dataset
        for dataset in metadata.get('datasets', []):
            self._process_dataset(dataset, metadata, yaml_path, dry_run, limit)
            
    def _process_dataset(self, dataset: Dict, metadata: Dict, yaml_path: Path, 
                        dry_run: bool, limit: Optional[int]):
        """Process a single dataset file"""
        dataset_name = dataset.get('name', 'unknown')
        sourcetype = dataset.get('sourcetype', '')
        dataset_path = dataset.get('path', '')
        
        print(f"  📄 Dataset: {dataset_name}")
        print(f"     Sourcetype: {sourcetype}")
        
        # Find HTTP source for this sourcetype
        source_info = self.sourcetype_map.get(sourcetype)
        if not source_info:
            print(f"     ⚠️  No HTTP source configured for sourcetype: {sourcetype}")
            return
            
        print(f"     Target: {source_info['name']}")
        
        # Resolve file path
        file_path = self._resolve_path(dataset_path, yaml_path)
        if not file_path or not file_path.exists():
            print(f"     ❌ File not found: {dataset_path}")
            return
            
        # Handle Git LFS
        if self.lfs_handler.is_lfs_pointer(file_path):
            if not self.lfs_handler.download_lfs_file(file_path):
                print(f"     ❌ Failed to download LFS file")
                return
                
        # Get file size
        file_size = file_path.stat().st_size
        print(f"     Size: {file_size / (1024*1024):.2f} MB")
        
        if dry_run:
            print(f"     🔍 DRY RUN - would send to {source_info['name']}")
            return
            
        # Process and send events
        events_sent = self._send_file(
            file_path, 
            source_info, 
            sourcetype,
            metadata,
            limit
        )
        
        print(f"     ✓ Sent {events_sent} events")
        self.stats['files_processed'] += 1
        
    def _resolve_path(self, path: str, yaml_path: Path) -> Optional[Path]:
        """Resolve dataset path relative to project root"""
        if path.startswith('/datasets/'):
            # Absolute path from project root
            # Find git root
            git_root = yaml_path.parent
            while not (git_root / '.git').exists() and git_root.parent != git_root:
                git_root = git_root.parent
                
            if (git_root / '.git').exists():
                return git_root / path.lstrip('/')
        else:
            # Relative to YAML file
            return yaml_path.parent / path
            
        return None
        
    def _send_file(self, file_path: Path, source_info: Dict, sourcetype: str,
                   metadata: Dict, limit: Optional[int]) -> int:
        """Stream, convert, and send file to Sumo Logic"""
        url = source_info['url']
        batch_size = source_info.get('batch_size', 1)
        conversion_type = source_info.get('conversion')
        
        events_sent = 0
        errors = 0
        total_batches = 0
        
        # Track time range
        original_min_time = None
        original_max_time = None
        shifted_min_time = None
        shifted_max_time = None
        
        # Generate a unique dataset ID for timeshift caching
        dataset_id = f"{metadata.get('id', 'unknown')}_{file_path.name}"
        
        # Create output file for debugging
        output_dir = Path("sumo/replay_output")
        output_dir.mkdir(exist_ok=True)
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        output_file = output_dir / f"{file_path.stem}_{timestamp}.txt"
        debug_file = output_dir / f"{file_path.stem}_{timestamp}_debug.json"
        
        # Use streaming converter to process file in batches
        print(f"     Streaming with batch size: {batch_size}")
        
        for batch in StreamingConverterFactory.convert_file(
            str(file_path), 
            sourcetype,
            conversion_type,
            batch_size
        ):
            total_batches += 1
            
            # Apply limit if specified
            if limit and events_sent + len(batch) > limit:
                batch = batch[:limit - events_sent]
                print(f"     Limiting to {limit} events total")
                
            # Track original time range (before shift)
            if source_info.get('timeshift') and self.time_shifter.enabled:
                for idx, event in enumerate(batch):
                    timestamp = self._extract_primary_timestamp(event, source_info)
                    if timestamp:
                        if original_min_time is None or timestamp < original_min_time:
                            original_min_time = timestamp
                        if original_max_time is None or timestamp > original_max_time:
                            original_max_time = timestamp
            
            # Apply timeshift if enabled
            if self.time_shifter.enabled and source_info.get('timeshift'):
                for i, event in enumerate(batch):
                    # Special handling for Windows converted events
                    if conversion_type == 'xml_to_json':
                        batch[i] = self.time_shifter.process_windows_xml_event(
                            event, source_info, dataset_id
                        )
                    else:
                        batch[i] = self.time_shifter.process_event(
                            event, source_info, dataset_id
                        )
                
                # Track shifted time range
                for event in batch:
                    timestamp = self._extract_primary_timestamp(event, source_info)
                    if timestamp:
                        if shifted_min_time is None or timestamp < shifted_min_time:
                            shifted_min_time = timestamp
                        if shifted_max_time is None or timestamp > shifted_max_time:
                            shifted_max_time = timestamp
                
            # Prepare payload for sending (and debugging)
            payload, content_type = SumoSender.prepare_payload(batch)
            
            # Save to output file for debugging
            with open(output_file, 'a', encoding='utf-8') as f:
                f.write(f"--- Batch {total_batches} ---\n")
                f.write(payload)
                f.write("\n\n")
            
            # Save debug info
            with open(debug_file, 'a', encoding='utf-8') as f:
                debug_info = {
                    'batch_num': total_batches,
                    'batch_size': len(batch),
                    'content_type': content_type,
                    'payload_size': len(payload),
                    'sourcetype': sourcetype,
                    'conversion': conversion_type,
                    'first_event_type': type(batch[0]).__name__ if batch else None,
                    'has_raw': '_raw' in batch[0] if batch and isinstance(batch[0], dict) else False,
                    'payload_preview': payload[:200] if len(payload) > 200 else payload
                }
                f.write(json.dumps(debug_info, indent=2))
                f.write(",\n")
            
            # Send to Sumo using the extracted sender
            try:
                response = SumoSender.send_batch(
                    url, batch, timeout=30,
                    max_retries=3,  # Standard retries for replay
                    backoff_factor=2
                )
                
                if response.status_code == 200:
                    events_sent += len(batch)
                    self.stats['events_sent'] += len(batch)
                    self.stats['bytes_sent'] += len(payload)
                    
                    # Progress indicator for large files
                    if total_batches % 10 == 0:
                        print(f"       Sent {events_sent} events...")
                else:
                    errors += 1
                    self.stats['events_failed'] += len(batch)
                    if errors <= 3:  # Only show first few errors
                        print(f"     ⚠️  HTTP {response.status_code}: {response.text[:100]}")
                        
            except Exception as e:
                errors += 1
                self.stats['events_failed'] += len(batch)
                if errors <= 3:
                    print(f"     ⚠️  Error sending: {e}")
                    
            # Rate limiting
            if self.config.get('ingestion', {}).get('delay_between_batches'):
                time.sleep(self.config['ingestion']['delay_between_batches'] / 1000)
                
            # Stop if we've hit the limit
            if limit and events_sent >= limit:
                break
                
        # Display time range summary if available  
        if original_min_time and shifted_min_time:
            print(f"     ⏰ Time range: {original_min_time.strftime('%Y-%m-%d %H:%M')} to {original_max_time.strftime('%Y-%m-%d %H:%M')}")
            duration = (original_max_time - original_min_time).total_seconds()
            if duration > 3600:
                print(f"        Duration: {duration/3600:.1f} hours")
            elif duration > 60:
                print(f"        Duration: {duration/60:.1f} minutes")
            else:
                print(f"        Duration: {duration:.1f} seconds")
            
            print(f"        Shifted to: {shifted_min_time.strftime('%Y-%m-%d %H:%M')} to {shifted_max_time.strftime('%Y-%m-%d %H:%M')}")
            shift_days = (shifted_min_time - original_min_time).days
            if shift_days > 0:
                print(f"        Shifted by: {shift_days} days into the future")
        
        # Write summary info to debug file
        if events_sent > 0:
            with open(debug_file, 'a', encoding='utf-8') as f:
                f.write(f'\n{{"summary": {{\n')
                f.write(f'  "total_events": {events_sent},\n')
                f.write(f'  "total_batches": {total_batches},\n')
                f.write(f'  "total_errors": {errors},\n')
                f.write(f'  "output_file": "{output_file.name}",\n')
                f.write(f'  "timestamp": "{datetime.now().isoformat()}"\n')
                f.write(f'}}}}\n')
            
            print(f"     📁 Output saved to: {output_file}")
            print(f"     🔍 Debug info: {debug_file}")
        
        return events_sent
        
    def _extract_primary_timestamp(self, event: Dict, source_info: Dict):
        """Extract the primary timestamp from an event for tracking"""
        from datetime import datetime, timezone
        
        if not source_info.get('timeshift'):
            return None
            
        # Get the first configured timestamp field
        fields = source_info['timeshift'].get('fields', [])
        if not fields:
            return None
            
        first_field = fields[0]
        path = first_field['path']
        format_type = first_field.get('format', 'auto')
        
        # Get the value
        value = self._get_nested_value(event, path)
        if value is None:
            return None
            
        # Parse it
        try:
            if format_type == 'epoch_ms':
                return datetime.fromtimestamp(int(value)/1000, tz=timezone.utc)
            elif format_type == 'epoch_s':
                return datetime.fromtimestamp(int(value), tz=timezone.utc)
            elif format_type == 'epoch_float':
                return datetime.fromtimestamp(float(value), tz=timezone.utc)
            elif format_type == 'auto' or 'ISO' in format_type:
                from dateutil import parser
                dt = parser.parse(value)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                return dt
            elif format_type.startswith('%'):
                dt = datetime.strptime(value, format_type)
                return dt.replace(tzinfo=timezone.utc)
        except Exception as e:
            return None
            
    def _get_nested_value(self, data, path: str):
        """Get value from nested path in dict or XML string"""
        # Handle XML wrapped in dict with _raw key (conversion: none case)
        if isinstance(data, dict) and '_raw' in data:
            xml_string = data['_raw']
            if isinstance(xml_string, str) and xml_string.strip().startswith('<'):
                try:
                    import xml.etree.ElementTree as ET
                    root = ET.fromstring(xml_string.strip())
                    
                    if path == 'TimeCreated':
                        # Handle System/TimeCreated/@SystemTime
                        timecreated = root.find('.//TimeCreated')
                        if timecreated is not None:
                            return timecreated.get('SystemTime')
                    elif path.startswith('EventData.'):
                        # Handle EventData fields
                        field_name = path.split('.', 1)[1]
                        data_elem = root.find(f'.//Data[@Name="{field_name}"]')
                        if data_elem is not None:
                            return data_elem.text
                            
                    return None
                except:
                    return None
        
        # Handle raw XML strings
        if isinstance(data, str) and data.strip().startswith('<'):
            try:
                import xml.etree.ElementTree as ET
                root = ET.fromstring(data.strip())
                
                if path == 'TimeCreated':
                    # Handle System/TimeCreated/@SystemTime
                    timecreated = root.find('.//TimeCreated')
                    if timecreated is not None:
                        return timecreated.get('SystemTime')
                elif path.startswith('EventData.'):
                    # Handle EventData fields
                    field_name = path.split('.', 1)[1]
                    data_elem = root.find(f'.//Data[@Name="{field_name}"]')
                    if data_elem is not None:
                        return data_elem.text
                        
                return None
            except:
                return None
        
        # Handle dict objects
        if not isinstance(data, dict):
            return None
            
        parts = path.split('.')
        current = data
        for part in parts:
            if isinstance(current, dict) and part in current:
                current = current[part]
            else:
                return None
        return current
        
    def print_stats(self):
        """Print replay statistics"""
        duration = time.time() - self.stats['start_time']
        
        print("\n" + "=" * 60)
        print("📊 Replay Statistics")
        print("=" * 60)
        print(f"  Files processed: {self.stats['files_processed']}")
        print(f"  Events sent: {self.stats['events_sent']}")
        print(f"  Events failed: {self.stats['events_failed']}")
        print(f"  Data sent: {self.stats['bytes_sent'] / (1024*1024):.2f} MB")
        print(f"  Duration: {duration:.2f} seconds")
        if duration > 0:
            print(f"  Rate: {self.stats['events_sent'] / duration:.1f} events/sec")


def main():
    parser = argparse.ArgumentParser(
        description='Replay Attack Data logs to Sumo Logic'
    )
    parser.add_argument(
        'yaml_files',
        nargs='+',
        help='YAML dataset files to replay'
    )
    parser.add_argument(
        '-c', '--config',
        default='sumo/config/config.yaml',
        help='Configuration file (default: sumo/config/config.yaml)'
    )
    parser.add_argument(
        '-r', '--runtime',
        default='sumo/config/runtime.yaml',
        help='Runtime state file (default: sumo/config/runtime.yaml)'
    )
    parser.add_argument(
        '-d', '--dry-run',
        action='store_true',
        help='Show what would be sent without sending'
    )
    parser.add_argument(
        '-l', '--limit',
        type=int,
        help='Limit number of events per file'
    )
    parser.add_argument(
        '--lfs-pull',
        action='store_true',
        help='Pre-download all LFS files for specified datasets'
    )
    parser.add_argument(
        '--no-timeshift',
        action='store_true',
        help='Disable timestamp shifting (use original timestamps)'
    )
    
    args = parser.parse_args()
    
    # Pre-download LFS files if requested
    if args.lfs_pull:
        print("📥 Pre-downloading LFS files...")
        for yaml_file in args.yaml_files:
            dataset_dir = Path(yaml_file).parent
            subprocess.run(
                ['git', 'lfs', 'pull', '--include', f"{dataset_dir}/**"],
                cwd=Path(yaml_file).parent.parent.parent
            )
            
    # Initialize replay
    replay = SumoReplay(args.config, args.runtime)
    
    # Override timeshift if --no-timeshift flag is set
    if args.no_timeshift:
        replay.time_shifter.enabled = False
        print("⏰ Timeshifting disabled - using original timestamps")
    elif replay.time_shifter.enabled:
        print(f"⏰ Timeshifting enabled - shifting to {replay.time_shifter.target}")
    
    # Process each YAML file
    for yaml_file in args.yaml_files:
        replay.replay_dataset(yaml_file, args.dry_run, args.limit)
        
    # Print statistics
    replay.print_stats()


if __name__ == '__main__':
    main()