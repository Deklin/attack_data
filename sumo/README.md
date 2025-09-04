# Sumo Logic POC for Attack Data

This POC demonstrates ingesting Splunk Attack Data into Sumo Logic with proper format conversion and Git LFS handling.

## Features

- ✅ **Automatic bootstrapping** of Sumo Logic collectors and HTTP sources
- ✅ **Format conversion** for Windows XML events to JSON
- ✅ **Native support** for CrowdStrike JSON events
- ✅ **Git LFS handling** with on-demand downloading
- ✅ **Batch processing** with rate limiting
- ✅ **MITRE ATT&CK tagging** preserved in events

## Prerequisites

### 1. Set Up Python Virtual Environment

```bash
# Create virtual environment
python3 -m venv venv

# Activate virtual environment
source venv/bin/activate  # On macOS/Linux

# Install dependencies
pip install requests pyyaml lxml
```

### 2. Configure Credentials

Edit `sumo/config.yaml` with your Sumo Logic credentials (already configured for staging).

## Quick Start

### 1. Bootstrap Sumo Logic Infrastructure

Create the collector and HTTP sources:

```bash
# Ensure virtual env is active
source venv/bin/activate

# Run bootstrap
python sumo/bootstrap.py
```

This creates:
- 1 Hosted Collector: `Splunk-Attack-Data-POC` 
- 2 HTTP Sources with unique ingestion URLs:
  - `Windows-Events` for Windows XML events (converts to JSON)
  - `CrowdStrike-Falcon` for CrowdStrike JSON events (native)

The ingestion URLs are saved in `sumo/bootstrap_output.json` for use by the replay script.

### 3. Replay Attack Data

#### Test with a single dataset:
```bash
# Windows Sysmon events (XML format)
python sumo/replay.py datasets/attack_techniques/T1003.001/atomic_red_team/atomic_red_team.yml

# CrowdStrike events (JSON format)  
python sumo/replay.py datasets/attack_techniques/T1197/atomic_red_team/atomic_red_team.yml
```

#### Dry run to see what would be sent:
```bash
python sumo/replay.py --dry-run datasets/attack_techniques/T1003.001/atomic_red_team/atomic_red_team.yml
```

#### Limit events for testing:
```bash
python sumo/replay.py --limit 100 datasets/attack_techniques/T1003.001/atomic_red_team/atomic_red_team.yml
```

## File Structure

```
sumo/
├── README.md              # This file
├── config.yaml           # Main configuration (defines providers, parsers, etc.)
├── endpoints.yaml        # Auto-generated endpoints with ingestion URLs
├── bootstrap.py          # Creates collectors and sources, saves endpoints
├── replay.py            # Replays attack data to Sumo using endpoints
├── converters.py        # Format conversion logic (XML→JSON, etc.)
├── verify_csiem.py      # Verify CSIEM configuration
└── bootstrap_output.json # Legacy output (still created for compatibility)
```

## How It Works

1. **Configuration** (`config.yaml`): Defines providers, parsers, and source settings
2. **Bootstrap** (`bootstrap.py`): Creates Sumo resources and saves endpoints
3. **Endpoints** (`endpoints.yaml`): Contains actual ingestion URLs for each vendor/product
4. **Replay** (`replay.py`): Reads endpoints and sends data to correct URLs based on sourcetype

## Configuration

Edit `sumo/config.yaml` to customize:

- **Collector settings**: Name, description, category
- **Source configurations**: Supported sourcetypes, parsers, batch sizes
- **Conversion settings**: XML to JSON transformation options
- **Rate limiting**: Events per second, delays

## Supported Formats

### Windows Events (60% of data)
- **Sourcetypes**: `XmlWinEventLog*`
- **Format**: XML → JSON conversion
- **Parser**: Windows-JSON
- **Example events**: Process creation, logons, registry changes

### CrowdStrike Falcon (5% of data)
- **Sourcetypes**: `crowdstrike:events:sensor`
- **Format**: Native JSON
- **Parser**: JSON
- **Example events**: Process rollup, detection summaries

## Git LFS Handling

The POC automatically detects and downloads Git LFS files on-demand:

```bash
# Pre-download LFS files for specific datasets
git lfs pull --include="datasets/attack_techniques/T1003.001/**"

# Or let replay.py download automatically
python sumo/replay.py --lfs-pull datasets/attack_techniques/T1003.001/atomic_red_team/atomic_red_team.yml
```

## Querying in Sumo Logic

After ingestion, query your data:

```sql
-- All Windows events
_sourceCategory="security/attack_data/windows"

-- Specific event ID
_sourceCategory="security/attack_data/windows" AND EventID=4688

-- CrowdStrike process events
_sourceCategory="security/attack_data/crowdstrike" AND event_simpleName="ProcessRollup2"

-- By MITRE technique
_mitre_technique="T1003.001"
```

## Testing the POC

1. **Small test** - Single file with limit:
   ```bash
   python sumo/replay.py --limit 10 datasets/attack_techniques/T1003.001/atomic_red_team/atomic_red_team.yml
   ```

2. **Format conversion test** - Verify XML→JSON:
   ```bash
   python sumo/converters.py datasets/attack_techniques/T1003.001/atomic_red_team/windows-sysmon.log XmlWinEventLog
   ```

3. **Dry run** - Check mapping without sending:
   ```bash
   python sumo/replay.py --dry-run datasets/attack_techniques/T1197/atomic_red_team/atomic_red_team.yml
   ```

## Cleanup

To remove created resources:

```bash
python sumo/bootstrap.py --cleanup
```

## Troubleshooting

### Bootstrap fails
- Check environment variables are set correctly
- Verify API credentials have admin permissions
- Check if collector name already exists

### No data appearing in Sumo
- Verify bootstrap completed successfully
- Check `bootstrap_output.json` has valid URLs
- Look for HTTP errors in replay output
- Verify source category in Sumo queries

### LFS download fails
- Ensure Git LFS is installed: `git lfs version`
- Check network connectivity
- Try manual download: `git lfs pull --include=<file>`

### XML conversion errors
- Check log file format (should be valid XML)
- Verify sourcetype mapping in config.yaml
- Test converter directly: `python sumo/converters.py <file>`

## Next Steps

1. **Add more formats**: Extend converters for additional log types
2. **Performance tuning**: Adjust batch sizes and rate limits
3. **Error handling**: Add retry logic and dead letter queue
4. **Monitoring**: Add metrics and alerting
5. **Full dataset**: Remove POC limitations for production use