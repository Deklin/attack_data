#!/bin/bash
# Run APT29 Campaign Simulation
# This script runs a realistic APT29 (Cozy Bear) attack campaign simulation
# spanning 24 hours with entity normalization and sends events to Sumo Logic

set -e  # Exit on error

echo "=========================================="
echo "🎯 APT29 Campaign Runner"
echo "=========================================="
echo

# Get the script directory and project root
SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
PROJECT_ROOT="$( cd "$SCRIPT_DIR/.." && pwd )"

# Change to project root
cd "$PROJECT_ROOT"

# Check if virtual environment exists
if [ ! -d "venv" ]; then
    echo "❌ Error: Virtual environment not found!"
    echo "   Please run from project root: python3 -m venv venv && source venv/bin/activate && pip install -r bin/requirements.txt"
    exit 1
fi

# Activate virtual environment
echo "📦 Activating virtual environment..."
source venv/bin/activate

# Check if bootstrap has been run
if [ ! -f "sumo/runtime.yaml" ]; then
    echo "❌ Error: sumo/runtime.yaml not found!"
    echo "   Please run: python3 sumo/bootstrap.py"
    exit 1
fi

# Parse command line arguments
DRY_RUN=""
if [ "$1" == "--dry-run" ]; then
    DRY_RUN="--dry-run"
    echo "🔍 DRY RUN MODE - Will not send to Sumo Logic"
    echo
fi

# Run the APT29 campaign
echo "🚀 Starting APT29 campaign simulation..."
echo "   Duration: 24 hours (compressed)"
echo "   Events: ~555 across 8 attack stages"
echo "   Entities: Normalized to CONTOSO domain"
echo

python3 sumo/campaign_runner.py sumo/campaigns/apt29_campaign_realistic.yaml $DRY_RUN

echo
echo "=========================================="
echo "✅ APT29 Campaign Complete!"
echo "=========================================="

if [ -z "$DRY_RUN" ]; then
    echo "📊 Events have been sent to Sumo Logic"
    echo "   Check your Sumo Logic instance for:"
    echo "   - Campaign ID: apt29-realistic-001"
    echo "   - Sources: AWS-CloudTrail, Windows-Events, CrowdStrike-Falcon"
else
    echo "📝 Campaign generated locally (not sent to Sumo)"
    echo "   To send to Sumo, run without --dry-run"
fi