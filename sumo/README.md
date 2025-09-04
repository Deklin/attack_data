# Sumo Logic Attack Data Integration

This directory contains a proof-of-concept (POC) for ingesting Splunk Attack Data into Sumo Logic, with support for format conversion, time-shifting, and Cloud SIEM integration.

## Directory Structure

```
sumo/
├── lib/                  # Python library modules
│   ├── converters.py     # Format conversion (XML to JSON, etc.)
│   ├── timeshift.py      # Time-shifting functionality
│   ├── git_lfs.py        # Git LFS file handling
│   └── sumo_sender.py    # Sumo Logic HTTP sending logic
├── config/               # Configuration files
│   ├── config.yaml       # Main configuration
│   ├── config.yaml.template  # Configuration template
│   └── runtime.yaml      # Runtime state (auto-generated)
├── campaigns/            # Attack campaign definitions
│   ├── simple_ransomware.yaml
│   ├── apt29_campaign_realistic.yaml
│   └── quick_test.yaml
├── tests/                # Test files
│   ├── test_timeshift.py
│   └── verify_csiem.py
├── campaign_output/      # Campaign execution outputs (gitignored)
├── bootstrap.py          # Bootstrap Sumo Logic resources
├── replay.py             # Replay attack data to Sumo
├── campaign_runner.py    # Run attack campaigns
└── run_campaign.sh       # Interactive campaign runner script

```

## Features

- ✅ **Automatic bootstrapping** of Sumo Logic collectors and HTTP sources with CSIEM configuration
- ✅ **Format conversion** for Windows XML events to JSON with streaming processing
- ✅ **Time-shifting** to make old data appear recent while preserving timing relationships
- ✅ **Native support** for CrowdStrike, AWS CloudTrail, and Okta JSON events
- ✅ **Git LFS handling** with on-demand downloading
- ✅ **Memory-efficient streaming** for processing large files (100MB+)
- ✅ **Time range display** showing original and shifted timestamps
- ✅ **Cloud SIEM integration** with parser configuration
- ✅ **Batch processing** with configurable size and rate limiting
- ✅ **MITRE ATT&CK tagging** preserved in metadata

## Prerequisites

1. **Python 3.8+** with virtual environment support
2. **Git LFS** for downloading large log files
3. **Sumo Logic account** with:
   - Access ID and Access Key for API authentication
   - Permissions to create collectors and HTTP sources
   - Cloud SIEM enabled (optional, for SIEM forwarding)

## Setup

### 1. Virtual Environment

Always use a Python virtual environment:

```bash
# Create virtual environment
python3 -m venv venv

# Activate virtual environment
source venv/bin/activate  # On macOS/Linux
# or
venv\Scripts\activate     # On Windows

# Install dependencies
pip install -r ../bin/requirements.txt
```

### 2. Configuration

Edit `sumo/config/config.yaml` with your Sumo Logic credentials:

```yaml
sumologic:
  # API credentials (required)
  access_id: "your-access-id"
  access_key: "your-access-key"
  base_url: "https://api.sumologic.com/api"  # or your deployment URL
  
  # Collector configuration
  collector:
    name: "Attack Data Collector"
    description: "Collector for Splunk Attack Data POC"
```

### 3. Bootstrap

Create the collector and HTTP sources in Sumo Logic:

```bash
python sumo/bootstrap.py
```

This will:
- Create a hosted collector named "Attack Data Collector"
- Create HTTP sources for each data type:
  - `Windows-Events` for Windows XML events (auto-converts to JSON)
  - `CrowdStrike-Falcon` for CrowdStrike JSON events
  - `AWS-CloudTrail` for AWS audit logs
  - `Okta-SystemLog` for Okta events
- Configure CSIEM forwarding with appropriate parsers
- Save ingestion URLs back to `config.yaml`

## Usage

### Basic Replay

Replay attack data from a dataset YAML file:

```bash
python sumo/replay.py datasets/attack_techniques/T1003.001/atomic_red_team/atomic_red_team.yml
```

### Time-Shifted Replay

By default, time-shifting is enabled to make old data appear recent:

```bash
python sumo/replay.py datasets/attack_techniques/T1003.001/atomic_red_team/atomic_red_team.yml
```

Console output shows time ranges:
```
⏰ Timeshifting enabled - shifting to now

📄 Dataset: windows-sysmon
   ⏰ Time range: 2020-11-03 15:50 to 2021-02-03 21:35
      Duration: 2213.8 hours
      Shifted to: 2025-09-04 17:37 to 2025-12-05 23:22
      Shifted by: 1766 days into the future
   ✓ Sent 7960 events
```

### Disable Time-Shifting

To replay data with original timestamps:

```yaml
# In config.yaml
timeshift:
  enabled: false
```

### Limit Events

Test with a smaller subset:

```bash
# Send only first 100 events
python sumo/replay.py --limit 100 datasets/attack_techniques/T1003.001/atomic_red_team/atomic_red_team.yml
```

## Architecture

### File Structure

```
sumo/
├── README.md        # This documentation
├── config.yaml      # Main configuration with sources and settings
├── bootstrap.py     # Creates Sumo Logic resources
├── replay.py        # Main replay engine
├── converters.py    # Streaming format converters
└── timeshift.py     # Time-shifting module
```

### Data Flow

```
Dataset YAML → Git LFS Check → Download if needed → 
Stream file → Convert format → Time-shift → 
Batch events → Send to Sumo Logic HTTP Source
```

### Components

1. **bootstrap.py** - Creates Sumo Logic resources
   - Creates hosted collector
   - Creates HTTP sources with CSIEM configuration
   - Saves ingestion URLs to config

2. **replay.py** - Main replay engine
   - Reads attack data YAML files
   - Downloads Git LFS files on demand
   - Streams large files efficiently
   - Applies time-shifting
   - Sends to appropriate Sumo Logic source

3. **converters.py** - Format conversion (streaming)
   - `WindowsXMLStreamingConverter` - Converts Windows XML to JSON
   - `JSONStreamingConverter` - Passes through JSON
   - `CrowdStrikeStreamingConverter` - Handles CrowdStrike format

4. **timeshift.py** - Time-shifting module
   - Shifts timestamps while preserving relationships
   - Caches shifts for consistency within datasets
   - Handles multiple timestamp formats

## Configuration Details

### Source Configuration

Each source in `config.yaml` includes:

```yaml
sources:
  - name: Windows-Events
    description: Windows Event Logs in JSON format
    category: csiem/attack_data/windows
    parser_path: /Parsers/System/Microsoft/Sysmon-JSON
    batch_size: 50
    format: XML
    conversion: xml_to_json  # Automatic conversion
    sourcetype_mappings:
      - XmlWinEventLog
      - XmlWinEventLog:Microsoft-Windows-Sysmon/Operational
    timeshift:
      fields:
        - path: "TimeCreated"
          format: "auto"  # Auto-detect ISO8601
        - path: "EventData.UtcTime"
          format: "%Y-%m-%d %H:%M:%S.%f"
```

### Time-Shift Configuration

Time-shifting preserves relative timing while moving events to the present:

```yaml
timeshift:
  enabled: true
  mode: relative  # Preserves time relationships
  target: now     # Shift to current time
  cache_shifts: true  # Consistent shifts per dataset
```

Supported timestamp formats:
- `auto` - Auto-detect ISO8601 variants
- `epoch_ms` - Milliseconds since epoch
- `epoch_s` - Seconds since epoch
- `epoch_float` - Seconds with decimal
- `%Y-%m-%d %H:%M:%S` - strptime format

### CSIEM Integration

Sources are automatically configured for Cloud SIEM:

```yaml
parser_path: /Parsers/System/Microsoft/Sysmon-JSON
```

The bootstrap process sets:
- `_siemForward: true` for CSIEM forwarding
- `_parser` pointing to the appropriate parser

## Supported Data Types

### Windows Events
- **Sourcetypes**: `XmlWinEventLog*`
- **Format**: Automatic XML to JSON conversion
- **Events**: Sysmon, Security, System, PowerShell logs
- **Features**: Preserves all event fields and structure

### CrowdStrike Falcon
- **Sourcetypes**: `crowdstrike:events:sensor`
- **Format**: Native JSON
- **Timestamps**: Milliseconds since epoch
- **Events**: Process rollup, detection summaries

### AWS CloudTrail
- **Sourcetypes**: `aws:cloudtrail`, `aws:cloudtrail:lake`
- **Format**: JSON
- **Timestamps**: eventTime field
- **Events**: API calls, console logins

### Okta
- **Sourcetypes**: `OktaIM2:log`
- **Format**: JSON
- **Timestamps**: published field
- **Events**: System log, authentication events

### Azure AD
- **Sourcetypes**: `azure:monitor:aad`
- **Format**: JSON
- **Timestamps**: time field (ISO8601)
- **Events**: Sign-in logs, audit logs, user activities

### Office 365 Management Activity
- **Sourcetypes**: `o365:management:activity`
- **Format**: JSON
- **Timestamps**: CreationTime field
- **Events**: Azure AD operations, Exchange, SharePoint, Teams activities

## Git LFS Handling

The POC automatically detects and downloads Git LFS files on-demand:

```bash
# Pull specific dataset
git lfs pull --include=datasets/attack_techniques/T1003.001/

# Or pull all (warning: >9GB)
git lfs pull

# Replay will auto-download if needed
python sumo/replay.py datasets/attack_techniques/T1003.001/atomic_red_team/atomic_red_team.yml
```

## Memory Efficiency

- **Streaming Processing**: Large files processed in chunks
- **Batch Sending**: Events sent in configurable batches (default 50)
- **On-Demand Downloads**: Git LFS files downloaded only when needed
- **Character Buffering**: XML parser handles concatenated events efficiently

## Examples

### Campaign Runner

Run multi-stage attack campaigns with unified timeline:

```bash
# Interactive menu to select and run campaigns
./sumo/run_campaign.sh

# Or run directly with Python
python sumo/campaign_runner.py sumo/campaigns/simple_ransomware.yaml

# Dry run to test without sending to Sumo
python sumo/campaign_runner.py sumo/campaigns/simple_ransomware.yaml --dry-run
```

### Replay Multiple Techniques

```bash
# T1003.001 - OS Credential Dumping
python sumo/replay.py datasets/attack_techniques/T1003.001/atomic_red_team/atomic_red_team.yml

# T1055 - Process Injection
python sumo/replay.py datasets/attack_techniques/T1055/process_injection/process_injection.yml

# T1053.005 - Scheduled Task
python sumo/replay.py datasets/attack_techniques/T1053.005/schedule_task/schedule_task.yml
```

### Test with Different Vendors

```bash
# Windows events
python sumo/replay.py datasets/attack_techniques/T1003.001/atomic_red_team/atomic_red_team.yml

# CrowdStrike
python sumo/replay.py datasets/attack_techniques/T1055/crowdstrike/crowdstrike.yml

# AWS CloudTrail
python sumo/replay.py datasets/attack_techniques/T1078/aws_console_login/aws_console_login.yml

# Okta
python sumo/replay.py datasets/attack_techniques/T1110/okta_multiple_accounts_lockout/okta_multiple_accounts_lockout.yml

# Azure AD
python sumo/replay.py datasets/attack_techniques/T1078.004/azuread/azuread.yml

# Office 365
python sumo/replay.py datasets/attack_techniques/T1098/o365_add_app_registration_owner/o365_add_app_registration_owner.yml
```

## Querying in Sumo Logic

After ingestion, query your data:

```sql
-- All attack data across all sources
_sourceCategory="csiem/attack_data/*"

-- All Windows events
_sourceCategory="csiem/attack_data/windows"

-- Specific event ID
_sourceCategory="csiem/attack_data/windows" AND EventID=4688

-- CrowdStrike process events
_sourceCategory="csiem/attack_data/crowdstrike" AND event_simpleName="ProcessRollup2"

-- AWS CloudTrail
_sourceCategory="csiem/attack_data/cloud/aws"

-- Okta events
_sourceCategory="csiem/attack_data/okta"

-- All attack data in last 15 minutes
_sourceCategory="csiem/attack_data/*" 
| timeslice 1m 
| count by _timeslice
```

## Troubleshooting

### No ingestion URLs

If you see "No ingestion URL for source - run bootstrap first":
```bash
python sumo/bootstrap.py
```

### Git LFS files

If files show as pointers:
```bash
# Pull specific dataset
git lfs pull --include=datasets/attack_techniques/T1003.001/
```

### Memory issues with large files

Adjust batch size in config.yaml:
```yaml
sources:
  - name: Windows-Events
    batch_size: 25  # Smaller batches use less memory
```

### Timestamp parsing errors

Check timeshift configuration:
```yaml
timeshift:
  fields:
    - path: "TimeCreated"  # Verify field exists
      format: "auto"       # Try different formats
```

### Bootstrap fails
- Verify API credentials have correct permissions
- Check if collector name already exists
- Ensure Cloud SIEM is enabled for parser paths

### No data appearing in Sumo
- Verify bootstrap completed successfully
- Check ingestion URLs in config.yaml
- Look for HTTP errors in replay output
- Verify source category in Sumo queries

## Development

### Adding New Sources

1. Add source configuration to `config.yaml`:
```yaml
sources:
  - name: New-Source
    description: Description
    category: csiem/attack_data/category
    parser_path: /Parsers/System/Path
    sourcetype_mappings:
      - sourcetype1
      - sourcetype2
```

2. Run bootstrap to create the source:
```bash
python sumo/bootstrap.py
```

3. Add converter if needed in `converters.py`

### Custom Time-Shift Fields

For new data formats, specify timestamp fields:

```yaml
timeshift:
  fields:
    - path: "nested.timestamp.field"
      format: "%Y-%m-%dT%H:%M:%S.%fZ"
    - path: "alternativeTimestamp"
      format: "epoch_ms"
```

## Notes

- Always activate the virtual environment before running scripts
- The POC is designed for testing and demonstration purposes
- Large datasets may take time to process and send
- Rate limiting prevents overwhelming Sumo Logic
- Time-shifting makes old attack data useful for current detection testing
- Cloud SIEM parsers must be configured for proper field extraction