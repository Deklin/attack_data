# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

This is the Splunk Attack Data repository - a collection of curated security datasets from various attacks. The primary purpose is to provide sample attack data for developing and testing security detections, particularly for Splunk Security Content.

## Key Commands

### Dataset Validation
```bash
# Validate all YAML dataset files against the schema
python bin/validate.py datasets/

# Validate specific directory
python bin/validate.py datasets/attack_techniques/T1003.001/
```

### Replay Attack Data into Splunk
```bash
# Configure bin/replay.yml first with Splunk connection details
# Required environment variables: SPLUNK_HOST, SPLUNK_HEC_TOKEN
python bin/replay.py -c bin/replay.yml

# Or specify dataset directory
python bin/replay.py -d datasets/attack_techniques/T1003.001/
```

### Run ESCU Detections
```bash
# Run Splunk Enterprise Security Content detections against data
python bin/run_escu_detections.py
```

### Find Changed Datasets
```bash
# Find datasets modified in git
python bin/find_changed_datasets.py
```

### Analyze Datasets
```bash
python bin/dataset_analyzer.py
```

## Repository Structure

- **`datasets/`**: Contains all attack data organized by:
  - `attack_techniques/`: MITRE ATT&CK technique IDs (T####.###)
  - `malware/`: Specific malware family datasets
  - `suspicious_behaviour/`: Behavioral detection datasets
  - `apt_simulations/`: APT group simulation data
  - Each dataset folder contains:
    - `.yml` file with metadata (author, date, description, MITRE techniques)
    - `.log` files with actual event data
    - `.json` files for structured data

- **`bin/`**: Python utilities for working with datasets
  - `validate.py`: Validates YAML files against schema
  - `replay.py`: Replays datasets into Splunk
  - `dataset_schema.json`: JSON schema for dataset validation
  - `requirements.txt`: Python dependencies

- **`environments/`**: Documentation about collection environments

## Dataset Schema

All dataset YAML files must conform to the schema defined in `bin/dataset_schema.json`. Required fields:
- `author`: Dataset creator
- `id`: UUID identifier
- `date`: Creation date
- `description`: What the dataset contains
- `environment`: Where it was collected
- `datasets`: Array of log files with `name`, `path`, `source`, `sourcetype`

Optional fields:
- `directory`: Dataset directory name
- `mitre_technique`: Array of MITRE ATT&CK technique IDs

## Git LFS Usage

This repository uses Git LFS for large log files:
```bash
# Pull all data (>9GB)
git lfs pull

# Pull specific dataset
git lfs pull --include=datasets/attack_techniques/T1003.001/

# Pull single file
git lfs pull --include=datasets/attack_techniques/T1003.001/atomic_red_team/windows-sysmon.log
```

## Python Environment Setup

### Virtual Environment (Required)
Always use a Python virtual environment for this project:

```bash
# Create virtual environment
python3 -m venv venv

# Activate virtual environment
source venv/bin/activate  # On macOS/Linux
# or
venv\Scripts\activate     # On Windows

# Install dependencies
pip install -r bin/requirements.txt

# For Sumo Logic POC, also install:
pip install lxml
```

### Python Dependencies
Key dependencies: requests, urllib3, pyyaml, splunk-sdk, gitpython, tqdm, colorama, jsonschema, lxml

### Sumo Logic POC
The Sumo Logic integration code is located in the `sumo/` directory:
- `sumo/config.yaml` - Configuration for Sumo Logic
- `sumo/bootstrap.py` - Creates collectors and HTTP sources
- `sumo/converters.py` - Format conversion (XML to JSON, etc.)
- `sumo/replay.py` - Replays attack data to Sumo Logic
- `sumo/bootstrap_output.json` - Saved ingestion URLs after bootstrap

Always run Sumo Logic scripts from the virtual environment:
```bash
# Ensure virtual env is active
source venv/bin/activate

# Bootstrap Sumo Logic
python sumo/bootstrap.py

# Replay data
python sumo/replay.py datasets/attack_techniques/T1003.001/atomic_red_team/atomic_red_team.yml
```