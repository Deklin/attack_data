#!/bin/bash
# Campaign Runner - Interactive menu to select and run attack campaigns

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
BLUE='\033[0;34m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Get the directory where this script is located
SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
# Get the project root (parent of sumo directory)
PROJECT_ROOT="$( cd "$SCRIPT_DIR/.." && pwd )"

# Change to project root
cd "$PROJECT_ROOT" || {
    echo -e "${RED}❌ Failed to change to project directory${NC}"
    exit 1
}

# Activate virtual environment
if [ -f "venv/bin/activate" ]; then
    source venv/bin/activate
elif [ -f "../venv/bin/activate" ]; then
    source ../venv/bin/activate
elif [ -f "$PROJECT_ROOT/venv/bin/activate" ]; then
    source "$PROJECT_ROOT/venv/bin/activate"
else
    echo -e "${YELLOW}⚠️  Warning: Virtual environment not found${NC}"
    echo "   Attempting to continue with system Python..."
    # Check if required modules are available
    python3 -c "import yaml, requests" 2>/dev/null || {
        echo -e "${RED}❌ Required Python modules not found${NC}"
        echo "   Please create a virtual environment and install requirements:"
        echo "   python3 -m venv venv"
        echo "   source venv/bin/activate"
        echo "   pip install -r bin/requirements.txt"
        exit 1
    }
fi

clear
echo -e "${BLUE}============================================================${NC}"
echo -e "${BLUE}🎯 Attack Data Campaign Runner${NC}"
echo -e "${BLUE}============================================================${NC}"
echo ""

# List available campaigns
echo -e "${GREEN}📋 Available Campaigns:${NC}"
echo ""

# Dynamically read campaigns from directory
campaigns=()
campaign_names=()
campaign_descs=()

for file in sumo/campaigns/*.yaml; do
    if [ -f "$file" ]; then
        basename_file=$(basename "$file")
        
        # Skip template.yaml
        if [ "$basename_file" = "template.yaml" ]; then
            continue
        fi
        
        # Extract campaign info from YAML
        campaign_name=$(grep -m1 "^  name:" "$file" | cut -d'"' -f2)
        if [ -z "$campaign_name" ]; then
            campaign_name=$(grep -m1 "^  name:" "$file" | sed 's/^  name: //')
        fi
        
        campaign_desc=$(grep -m1 "^  description:" "$file" | cut -d'"' -f2)
        if [ -z "$campaign_desc" ]; then
            campaign_desc=$(grep -m1 "^  description:" "$file" | sed 's/^  description: //')
        fi
        
        # Extract duration
        duration=$(grep -m1 "duration_hours:" "$file" | sed 's/.*duration_hours: *//' | sed 's/ *#.*//')
        if [ -n "$duration" ]; then
            # Convert to readable format
            if (( $(echo "$duration < 1" | bc -l) )); then
                duration_text="$(echo "$duration * 60" | bc | cut -d'.' -f1) minutes"
            else
                duration_text="${duration} hours"
            fi
        else
            duration_text="unknown duration"
        fi
        
        # Count stages
        stage_count=$(grep -c "^\s*- name:" "$file")
        
        campaigns+=("$file")
        campaign_names+=("$campaign_name")
        campaign_descs+=("$campaign_desc (${stage_count} stages, ${duration_text})")
    fi
done

# Display campaigns
for i in "${!campaigns[@]}"; do
    echo -e "  ${YELLOW}$((i+1))${NC}. ${campaign_names[$i]}"
    echo "     ${campaign_descs[$i]}"
    echo ""
done

echo -e "  ${YELLOW}D${NC}. Dry run (generate output without sending to Sumo)"
echo -e "  ${YELLOW}L${NC}. List campaign details"
echo -e "  ${YELLOW}Q${NC}. Quit"
echo ""

# Get user selection
read -p "Select campaign to run (1-${#campaigns[@]}, D, L, or Q): " choice

# Handle quit
if [[ "$choice" == "Q" ]] || [[ "$choice" == "q" ]]; then
    echo -e "${GREEN}Goodbye!${NC}"
    exit 0
fi

# Handle list details
if [[ "$choice" == "L" ]] || [[ "$choice" == "l" ]]; then
    read -p "Enter campaign number for details (1-${#campaigns[@]}): " detail_choice
    if [[ "$detail_choice" -ge 1 ]] && [[ "$detail_choice" -le "${#campaigns[@]}" ]]; then
        campaign_file="${campaigns[$((detail_choice-1))]}"
        echo ""
        echo -e "${BLUE}Campaign Details:${NC}"
        echo "-------------------"
        grep -E "name:|description:|duration_hours:|technique_id:" "$campaign_file" | head -20
        echo ""
        read -p "Press Enter to continue..."
        exec "$0"  # Re-run the script
    else
        echo -e "${RED}Invalid selection${NC}"
        exit 1
    fi
fi

# Determine dry run mode
dry_run=""
if [[ "$choice" == "D" ]] || [[ "$choice" == "d" ]]; then
    dry_run="--dry-run"
    echo ""
    read -p "Select campaign for dry run (1-${#campaigns[@]}): " choice
    echo -e "${YELLOW}🔍 Running in DRY RUN mode - will not send to Sumo Logic${NC}"
fi

# Validate selection
if [[ "$choice" -lt 1 ]] || [[ "$choice" -gt "${#campaigns[@]}" ]]; then
    echo -e "${RED}Invalid selection${NC}"
    exit 1
fi

# Get selected campaign
campaign_file="${campaigns[$((choice-1))]}"
campaign_name="${campaign_names[$((choice-1))]}"

echo ""
echo -e "${BLUE}============================================================${NC}"
echo -e "${GREEN}▶️  Running: $campaign_name${NC}"
echo -e "${BLUE}============================================================${NC}"

# Check if bootstrap has been run
if [ ! -f "sumo/config/runtime.yaml" ]; then
    echo ""
    echo -e "${YELLOW}⚠️  Warning: sumo/config/runtime.yaml not found${NC}"
    echo "   Run bootstrap first: python sumo/bootstrap.py"
    read -p "Continue anyway? (y/n): " confirm
    if [[ "$confirm" != "y" ]]; then
        exit 0
    fi
fi

# Clear previous output
echo ""
read -p "Clear previous campaign output? (y/n): " clear_output
if [[ "$clear_output" == "y" ]]; then
    rm -rf sumo/campaign_output/*
    echo -e "${GREEN}✓ Campaign output cleared${NC}"
fi

# Run the campaign
echo ""
echo -e "${BLUE}Starting campaign...${NC}"
echo ""

if [ -z "$dry_run" ]; then
    # Real run
    python sumo/campaign_runner.py "$campaign_file"
    
    if [ $? -eq 0 ]; then
        echo ""
        echo -e "${GREEN}✅ Campaign completed successfully!${NC}"
        echo ""
        echo "📊 Query in Sumo Logic with:"
        echo "   _sourceCategory=csiem/attack_data/*"
        echo "   | where campaign_id=\"$(grep 'id:' "$campaign_file" | head -1 | awk '{print $2}' | tr -d '\"')\""
        echo "   | timeslice 1m"
        echo "   | count by technique, stage"
    else
        echo ""
        echo -e "${RED}❌ Campaign failed${NC}"
        exit 1
    fi
else
    # Dry run
    python sumo/campaign_runner.py "$campaign_file" --dry-run
    
    echo ""
    echo -e "${YELLOW}📝 Dry run complete - review output in sumo/campaign_output/${NC}"
fi

echo ""
echo -e "${BLUE}============================================================${NC}"
echo -e "${GREEN}Campaign runner finished${NC}"
echo -e "${BLUE}============================================================${NC}"