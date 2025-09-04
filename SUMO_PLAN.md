# Sumo Logic Integration Plan for Attack Data

## Executive Summary

This plan outlines the approach to adapt the Splunk Attack Data repository for ingestion into Sumo Logic. The repository contains curated security datasets from various attack techniques organized by MITRE ATT&CK framework. The goal is to create a proof of concept that enables sending these attack datasets to Sumo Logic for security detection development and testing.

## Current State Analysis

### Attack Data Repository
- **Structure**: Datasets organized by MITRE ATT&CK technique IDs (T####.###)
- **Format**: Mix of log formats including:
  - Windows Event Logs (text format with key=value pairs)
  - Sysmon XML logs
  - JSON logs
  - CEF logs (CrowdStrike)
  - Custom text formats
- **Metadata**: YAML files containing dataset metadata and ingestion configuration
- **Size**: >9GB of data using Git LFS

### CSIEM Synthetic Logs Project
- **Capabilities**: 
  - Sumo Logic HTTP Collector integration
  - Multi-format support (JSON, CEF, text)
  - Template-based event generation
  - Batch and individual event ingestion
  - Source configuration management

## Technical Architecture

### Key Components to Build

1. **Sumo Replay Tool** (`bin/replay_sumo.py`)
   - Adaptation of existing `replay.py` for Sumo Logic
   - Parse YAML metadata files
   - Send logs to Sumo HTTP Collectors
   - **Git LFS handler for on-demand file downloads**

2. **Format Converters**
   - XML to JSON converter for Sysmon logs
   - Windows Event Log parser
   - CEF format handler
   - Maintain original event structure and fields

3. **Git LFS Integration**
   - Detect LFS pointer files
   - Download files on-demand during replay
   - Cache downloaded files locally
   - Progress tracking for large downloads

4. **Sumo Configuration**
   - HTTP Collector setup
   - Source categories matching attack techniques
   - Proper metadata tagging

## Implementation Phases

### Phase 1: POC Foundation (Week 1)
1. Create `replay_sumo.py` script
2. Implement basic HTTP Collector integration
3. Support for JSON format logs
4. Test with single dataset

### Phase 2: Format Support (Week 2)
1. Add XML/Sysmon parser
2. Add Windows Event Log parser
3. Add CEF format support
4. Implement format auto-detection

### Phase 3: Metadata & Enrichment (Week 3)
1. Parse YAML metadata for source configuration
2. Add MITRE ATT&CK technique tagging
3. Implement proper timestamp handling
4. Add batch processing optimization

### Phase 4: Production Features (Week 4)
1. Add rate limiting and retry logic
2. Implement progress tracking
3. Add dry-run mode
4. Create documentation

## Technical Details

### Sumo Logic Integration

```python
# Core ingestion approach (based on csiem-synthetic-logs)
class SumoLogIngestionService:
    def __init__(self, collector_url, source_category):
        self.collector_url = collector_url
        self.source_category = source_category
        
    def send_events(self, events, metadata):
        headers = {
            'Content-Type': 'application/json',  # or 'text/plain' for raw logs
            'X-Sumo-Name': metadata.get('source_name'),
            'X-Sumo-Category': self.source_category,
            'X-Sumo-Host': metadata.get('hostname')
        }
        # Batch size of 1 for CEF, configurable for JSON
        # Send with retry logic
```

### Format Conversion Strategy

1. **Sysmon XML → JSON**
   ```python
   def convert_sysmon_to_json(xml_event):
       # Parse XML structure
       # Extract System and EventData fields
       # Create flat JSON structure
       return {
           "EventID": event_id,
           "Computer": computer,
           "TimeCreated": timestamp,
           **event_data_fields
       }
   ```

2. **Windows Event Log → JSON**
   ```python
   def parse_windows_event(event_text):
       # Parse key=value format
       # Handle multi-line messages
       # Create structured JSON
   ```

3. **CEF → Raw Text**
   ```python
   # Send CEF as raw text with proper Content-Type
   # Sumo Logic can parse CEF natively
   ```

### Source Category Mapping

```yaml
# Mapping MITRE techniques to Sumo categories
T1003.001: "security/attack_data/credential_access/lsass_dump"
T1003.002: "security/attack_data/credential_access/sam_dump"
T1003.003: "security/attack_data/credential_access/ntds"
```

## Sourcetype to Sumo Logic Mapping

Based on analysis of 1,093 dataset files with 28 unique sourcetypes:

### Primary Mappings (80% of data)
| Sourcetype | Format | Sumo Parser | HTTP Collector |
|------------|--------|-------------|----------------|
| XmlWinEventLog (59%) | XML | Windows-JSON | windows_events |
| auditd (8%) | Text/KV | Linux-Audit | linux_security |
| sysmon:linux (5%) | XML | Sysmon-JSON | linux_sysmon |
| o365:management:activity (5%) | JSON | O365-App | cloud_saas |
| azure:monitor:aad (4%) | JSON | Azure-App | cloud_azure |

### Bootstrap Configuration

```yaml
# attack_data_sumo_config.yml
sumologic:
  hosted_collector:
    name: "Attack-Data-Collector"
    description: "Collector for Splunk Attack Data ingestion"
    category: "security/attack_data"
    
  http_sources:
    # Windows Events (60% of data - needs XML->JSON conversion)
    windows_events:
      name: "Windows-Security-Events"
      category: "security/attack_data/windows"
      parser: "/Parsers/System/Microsoft/Windows-JSON"
      sourcetypes:
        - XmlWinEventLog
        - MSExchange:Management
      conversion: "xml_to_json"
      
    # Linux Security (13% of data)
    linux_security:
      name: "Linux-Security-Events"  
      category: "security/attack_data/linux"
      parser: "/Parsers/System/Linux/Audit"
      sourcetypes:
        - auditd
        - sysmon:linux
        - linux_secure
      conversion: "sysmon_xml_to_json"
      
    # Cloud/SaaS (15% of data)
    cloud_saas:
      name: "Cloud-SaaS-Events"
      category: "security/attack_data/cloud"
      parser: "JSON"
      sourcetypes:
        - o365:management:activity
        - azure:monitor:aad
        - OktaIM2:log
        - gws:reports:login
        - gsuite:gmail:bigquery
      conversion: "none"
      
    # AWS (included in cloud but separate for parser)
    aws_events:
      name: "AWS-Security-Events"
      category: "security/attack_data/aws"
      parser: "/Parsers/System/AWS/CloudTrail"
      sourcetypes:
        - aws:cloudtrail
        - aws:cloudtrail:lake
        - aws:cloudfront:accesslogs
      conversion: "cloudtrail_ocsf_handler"
      
    # Security Tools
    security_tools:
      name: "Security-Tools-Events"
      category: "security/attack_data/tools"
      parser: "JSON"
      sourcetypes:
        - crowdstrike:events:sensor
        - suricata
        - osquery:results
        - bro:conn:json
        - zscalernss-web
      conversion: "none"
      
    # Network Devices
    network_devices:
      name: "Network-Device-Logs"
      category: "security/attack_data/network"
      parser: "/Parsers/System/Cisco/ASA"
      sourcetypes:
        - cisco:ios
        - cisco:sfw:estreamer
        - cisco:isovalent
        - vmw-syslog
      conversion: "syslog_to_json"

# Format converters needed
converters:
  xml_to_json:
    input: "xml"
    output: "json"
    preserve_fields: true
    flatten_nested: true
    
  sysmon_xml_to_json:
    input: "sysmon_xml"
    output: "json"
    extract_eventdata: true
    normalize_timestamps: true
    
  syslog_to_json:
    input: "syslog"
    output: "json"
    parse_headers: true
    extract_kv_pairs: true
    
  cloudtrail_ocsf_handler:
    input: "json"
    output: "json"
    handle_ocsf: true  # For CloudTrail Lake OCSF format
    
ingestion:
  batch_size: 
    json: 100
    xml: 1  # Process XML one at a time for conversion
    cef: 1  # CEF must be sent individually
  rate_limit: 1000  # events per second
  retry_attempts: 3
```

## POC Implementation Steps

### Step 1: Bootstrap Sumo Logic Infrastructure

```python
#!/usr/bin/env python3
# bin/bootstrap_sumo.py

import requests
import yaml
import json
from typing import Dict, List

class SumoBootstrap:
    """Bootstrap Sumo Logic collectors and sources for Attack Data"""
    
    def __init__(self, access_id, access_key, base_url):
        self.access_id = access_id
        self.access_key = access_key
        self.base_url = base_url
        self.session = requests.Session()
        self.session.auth = (access_id, access_key)
        
    def create_hosted_collector(self) -> str:
        """Create the main hosted collector"""
        collector_config = {
            "collector": {
                "collectorType": "Hosted",
                "name": "Attack-Data-Collector",
                "description": "Collector for Splunk Attack Data ingestion",
                "category": "security/attack_data"
            }
        }
        
        resp = self.session.post(
            f"{self.base_url}/api/v1/collectors",
            json=collector_config
        )
        resp.raise_for_status()
        return resp.json()['collector']['id']
        
    def create_http_source(self, collector_id: str, source_config: Dict) -> Dict:
        """Create an HTTP source for a specific log type"""
        source = {
            "source": {
                "sourceType": "HTTP",
                "name": source_config['name'],
                "category": source_config['category'],
                "messagePerRequest": False,  # One message per request for proper parsing
                "multilineProcessingEnabled": True
            }
        }
        
        resp = self.session.post(
            f"{self.base_url}/api/v1/collectors/{collector_id}/sources",
            json=source
        )
        resp.raise_for_status()
        result = resp.json()['source']
        
        # Return ingestion URL and metadata
        return {
            "name": result['name'],
            "id": result['id'],
            "url": result['url'],
            "category": source_config['category'],
            "sourcetypes": source_config.get('sourcetypes', []),
            "conversion": source_config.get('conversion', 'none')
        }
    
    def bootstrap(self, config_file: str) -> Dict:
        """Bootstrap all collectors and sources from config"""
        with open(config_file) as f:
            config = yaml.safe_load(f)
        
        # Create collector
        print("Creating hosted collector...")
        collector_id = self.create_hosted_collector()
        
        # Create HTTP sources
        sources = {}
        for source_key, source_config in config['sumologic']['http_sources'].items():
            print(f"Creating HTTP source: {source_config['name']}")
            source_info = self.create_http_source(collector_id, source_config)
            sources[source_key] = source_info
            print(f"  URL: {source_info['url']}")
            
        # Save configuration with ingestion URLs
        output_config = {
            "collector_id": collector_id,
            "sources": sources,
            "converters": config.get('converters', {}),
            "ingestion": config.get('ingestion', {})
        }
        
        with open('sumo_attack_data_config.json', 'w') as f:
            json.dump(output_config, f, indent=2)
            
        print(f"\nBootstrap complete! Configuration saved to sumo_attack_data_config.json")
        return output_config

# Usage
if __name__ == "__main__":
    bootstrap = SumoBootstrap(
        access_id="YOUR_ACCESS_ID",
        access_key="YOUR_ACCESS_KEY", 
        base_url="https://api.sumologic.com"
    )
    bootstrap.bootstrap("attack_data_sumo_config.yml")
```

### Step 2: Environment Setup
```bash
# Install dependencies
pip install requests pyyaml xmltodict lxml

# Set environment variables
export SUMO_ACCESS_ID="..."
export SUMO_ACCESS_KEY="..."
export SUMO_BASE_URL="https://api.sumologic.com"

# Run bootstrap to create collectors
python bin/bootstrap_sumo.py
```

### Step 3: Enhanced Replay Script with Format Conversion
```python
#!/usr/bin/env python3
# bin/replay_sumo.py

import os
import yaml
import requests
import json
import xmltodict
import subprocess
from pathlib import Path
from lxml import etree
from typing import Dict, List, Generator

class FormatConverter:
    """Convert various log formats to JSON for Sumo Logic"""
    
    @staticmethod
    def xml_to_json(content: str) -> List[Dict]:
        """Convert Windows XML EventLog to JSON"""
        events = []
        # Parse multiple events from the file
        for event_xml in content.split('</Event>'):
            if '<Event' not in event_xml:
                continue
            event_xml += '</Event>'
            try:
                root = etree.fromstring(event_xml.encode('utf-8'))
                event = {
                    'EventID': root.findtext('.//EventID'),
                    'Computer': root.findtext('.//Computer'),
                    'TimeCreated': root.find('.//TimeCreated').get('SystemTime'),
                    'Provider': root.find('.//Provider').get('Name'),
                    'Level': root.findtext('.//Level'),
                    'Channel': root.findtext('.//Channel')
                }
                # Extract EventData fields
                for data in root.findall('.//Data'):
                    name = data.get('Name')
                    if name:
                        event[name] = data.text
                events.append(event)
            except Exception as e:
                print(f"Error parsing XML event: {e}")
        return events
    
    @staticmethod
    def syslog_to_json(content: str) -> List[Dict]:
        """Convert syslog format to JSON"""
        events = []
        for line in content.split('\n'):
            if not line.strip():
                continue
            # Parse syslog format
            # Example: Nov 10 10:00:00 hostname process[pid]: message
            parts = line.split(' ', 5)
            if len(parts) >= 6:
                event = {
                    'timestamp': ' '.join(parts[:3]),
                    'hostname': parts[3],
                    'process': parts[4],
                    'message': parts[5] if len(parts) > 5 else ''
                }
                events.append(event)
        return events

class GitLFSHandler:
    """Handle Git LFS files - detect pointers and download on-demand"""
    
    @staticmethod
    def is_lfs_pointer(file_path):
        """Check if file is a Git LFS pointer"""
        try:
            with open(file_path, 'rb') as f:
                header = f.read(100)
                return header.startswith(b'version https://git-lfs.github.com/spec/')
        except:
            return False
    
    @staticmethod
    def download_lfs_file(file_path):
        """Download LFS file if it's a pointer"""
        if GitLFSHandler.is_lfs_pointer(file_path):
            print(f"Downloading LFS file: {file_path}")
            # Use git lfs pull for specific file
            result = subprocess.run(
                ['git', 'lfs', 'pull', '--include', str(file_path)],
                capture_output=True,
                text=True
            )
            if result.returncode != 0:
                raise Exception(f"Failed to download LFS file: {result.stderr}")
            return True
        return False

class SumoReplay:
    def __init__(self, config_file='sumo_attack_data_config.json'):
        # Load bootstrapped configuration
        with open(config_file) as f:
            self.config = json.load(f)
        self.lfs_handler = GitLFSHandler()
        self.converter = FormatConverter()
        
        # Map sourcetypes to HTTP sources
        self.sourcetype_map = {}
        for source_key, source_info in self.config['sources'].items():
            for sourcetype in source_info.get('sourcetypes', []):
                self.sourcetype_map[sourcetype] = source_info
        
    def replay_dataset(self, yaml_file):
        # Parse YAML
        with open(yaml_file) as f:
            metadata = yaml.safe_load(f)
            
        # Process each dataset
        for dataset in metadata['datasets']:
            self.send_dataset(dataset, metadata, yaml_file)
            
    def send_dataset(self, dataset, metadata, yaml_file):
        # Get sourcetype and find corresponding HTTP source
        sourcetype = dataset.get('sourcetype', '')
        source_info = self.sourcetype_map.get(sourcetype)
        
        if not source_info:
            print(f"Warning: No HTTP source configured for sourcetype: {sourcetype}")
            return
            
        # Construct file path
        file_path = self._resolve_path(dataset['path'], yaml_file)
        
        # Check and download LFS file if needed
        if self.lfs_handler.is_lfs_pointer(file_path):
            print(f"Detected LFS pointer for {dataset['name']}, downloading...")
            self.lfs_handler.download_lfs_file(file_path)
        
        # Read and convert content based on conversion type
        conversion = source_info.get('conversion', 'none')
        events = self._process_file(file_path, conversion, sourcetype)
        
        # Send to appropriate HTTP source
        print(f"Sending {len(events)} events to {source_info['name']}")
        self._send_to_sumo(events, source_info['url'], metadata)
        
    def _process_file(self, file_path, conversion, sourcetype):
        """Read file and convert format if needed"""
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            content = f.read()
            
        if conversion == 'xml_to_json':
            return self.converter.xml_to_json(content)
        elif conversion == 'syslog_to_json':
            return self.converter.syslog_to_json(content)
        elif sourcetype.endswith(':json') or conversion == 'none':
            # JSON or no conversion needed
            return [json.loads(line) for line in content.split('\n') if line.strip()]
        else:
            # Send as raw text (split by lines)
            return [{'_raw': line} for line in content.split('\n') if line.strip()]
            
    def _send_to_sumo(self, events, url, metadata):
        """Send events to Sumo Logic HTTP source"""
        for event in events:
            # Add metadata
            event['_mitre_technique'] = metadata.get('mitre_technique', [])
            event['_dataset_id'] = metadata.get('id', '')
            
            # Send to Sumo
            response = requests.post(url, json=event)
            if response.status_code != 200:
                print(f"Error sending event: {response.status_code}")
                
    def _resolve_path(self, path, yaml_file):
        """Resolve dataset path relative to project root"""
        if path.startswith('/datasets/'):
            yaml_path = Path(yaml_file).parent
            while not (yaml_path / '.git').exists() and yaml_path.parent != yaml_path:
                yaml_path = yaml_path.parent
            return yaml_path / path.lstrip('/')
        else:
            return Path(yaml_file).parent / path
```

### Step 4: Test with Sample Dataset
```bash
# First run bootstrap to create HTTP collectors
python bin/bootstrap_sumo.py

# Test with single dataset (will auto-download LFS files as needed)
python bin/replay_sumo.py datasets/attack_techniques/T1003.001/atomic_red_team/atomic_red_team.yml

# For selective LFS download (to save bandwidth/time)
git lfs pull --include="datasets/attack_techniques/T1003.001/**"

# Verify in Sumo Logic UI
# Query: _sourceCategory="security/attack_data/*"
# Or specific: _sourceCategory="security/attack_data/windows" EventID=4688
```

## Key Architectural Decisions

### 1. **Multiple HTTP Sources vs Single Source**
- **Decision**: Create separate HTTP sources for each log type
- **Rationale**: Enables proper parser assignment and better data organization
- **Alternative**: Single source with runtime parsing (less efficient)

### 2. **Format Conversion Strategy**
- **Decision**: Convert at ingestion time (XML→JSON, Syslog→JSON)
- **Rationale**: Sumo Logic works best with structured JSON data
- **Trade-off**: Processing overhead vs better searchability

### 3. **Sourcetype Mapping**
- **Decision**: Map Splunk sourcetypes to Sumo HTTP sources via configuration
- **Rationale**: Maintains flexibility while preserving data context
- **Benefit**: Easy to add new sourcetypes without code changes

### 4. **Git LFS Handling**
- **Decision**: On-demand downloading with automatic detection
- **Rationale**: Avoids downloading 9GB+ upfront, improves POC usability
- **Implementation**: Check file headers, download only when needed

## Success Metrics

1. **Format Support**: Successfully parse and send all major log formats
2. **Data Integrity**: Events maintain all fields and structure
3. **Performance**: Ingest 1000+ events per second
4. **Reliability**: <1% failure rate with retry logic
5. **Usability**: Simple CLI interface matching existing replay.py

## Git LFS Handling Strategy

### Automatic Detection and Download
1. **LFS Pointer Detection**: Check file header for Git LFS signature
2. **On-Demand Downloads**: Only download files when needed for replay
3. **Progress Tracking**: Show download progress for large files
4. **Caching**: Keep downloaded files to avoid re-downloading

### Bandwidth Optimization
```bash
# Option 1: Download specific technique datasets
git lfs pull --include="datasets/attack_techniques/T1003.001/**"

# Option 2: Download only during replay (automatic)
# The script will detect and download as needed

# Option 3: Pre-download all data (9GB+)
git lfs pull
```

### Implementation Details
```python
def stream_large_file(file_path, chunk_size=8192):
    """Stream large files to avoid memory issues"""
    with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            yield chunk

def process_with_lfs(dataset_path):
    """Process dataset with LFS awareness"""
    # Check if file is LFS pointer (< 1KB and has LFS header)
    if os.path.getsize(dataset_path) < 1024:
        if is_lfs_pointer(dataset_path):
            # Download the actual file
            download_lfs_file(dataset_path)
    
    # Now process the actual file
    return stream_large_file(dataset_path)
```

## Risk Mitigation

1. **Large Files**: Implement streaming for files >100MB with LFS-aware handling
2. **Rate Limiting**: Add configurable delays between batches
3. **Format Variations**: Build robust parsers with error handling
4. **Git LFS**: Automatic detection and on-demand downloading
5. **Network Issues**: Retry logic for LFS downloads with exponential backoff

## Next Steps

1. Review and approve POC plan
2. Set up Sumo Logic test environment
3. Create development branch
4. Implement Phase 1 POC
5. Test with representative datasets
6. Iterate based on feedback

## Appendix: Key Differences from Splunk

| Aspect | Splunk (Current) | Sumo Logic (Target) |
|--------|-----------------|-------------------|
| Ingestion | HEC with channel ID | HTTP Collector |
| Batching | Configurable | 1 for CEF, batch for JSON |
| Metadata | index, source, sourcetype | sourceCategory, sourceName |
| Format | Flexible | Requires proper Content-Type |
| Authentication | Token | URL contains auth |

## Resources

- [Sumo Logic HTTP Source API](https://help.sumologic.com/docs/send-data/hosted-collectors/http-source/)
- [Attack Data Repository](https://github.com/splunk/attack_data)
- [CSIEM Synthetic Logs](../csiem-synthetic-logs/) - Reference implementation