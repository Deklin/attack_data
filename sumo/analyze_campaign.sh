#!/bin/bash

# ============================================================================
# Campaign Analyzer Script - Analyze datasets and recommend entity replacements
# ============================================================================
# This script analyzes a campaign to extract entities and generate 
# replacement recommendations for creating coherent attack stories.
#
# Usage:
#   ./analyze_campaign.sh                                    # Interactive mode
#   ./analyze_campaign.sh campaigns/simple_ransomware.yaml   # Analyze specific campaign
#   ./analyze_campaign.sh campaigns/apt29_campaign_realistic.yaml --output entities.yaml
#
# ============================================================================

# Color codes for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
MAGENTA='\033[0;35m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color
BOLD='\033[1m'

# Get script directory
SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
REPO_ROOT="$(dirname "$SCRIPT_DIR")"

# Function to print colored headers
print_header() {
    echo ""
    echo -e "${CYAN}============================================================${NC}"
    echo -e "${CYAN}🔍 Campaign Analyzer - Entity Extraction & Recommendations${NC}"
    echo -e "${CYAN}============================================================${NC}"
    echo ""
}

# Function to check prerequisites
check_prerequisites() {
    echo -e "${YELLOW}📋 Checking prerequisites...${NC}"
    
    # Check if Python 3 is installed
    if ! command -v python3 &> /dev/null; then
        echo -e "${RED}❌ Python 3 is not installed${NC}"
        exit 1
    fi
    
    # Check if virtual environment exists
    if [ ! -d "$REPO_ROOT/venv" ]; then
        echo -e "${YELLOW}⚠️  Virtual environment not found. Creating...${NC}"
        python3 -m venv "$REPO_ROOT/venv"
        source "$REPO_ROOT/venv/bin/activate"
        pip install -r "$REPO_ROOT/bin/requirements.txt" --quiet
        pip install lxml --quiet
    else
        source "$REPO_ROOT/venv/bin/activate"
    fi
    
    # Check if campaign_analyzer.py exists
    if [ ! -f "$SCRIPT_DIR/campaign_analyzer.py" ]; then
        echo -e "${RED}❌ campaign_analyzer.py not found${NC}"
        exit 1
    fi
    
    echo -e "${GREEN}✅ Prerequisites satisfied${NC}"
}

# Function to list available campaigns
list_campaigns() {
    echo -e "${BLUE}📁 Available campaigns:${NC}"
    echo ""
    
    for file in "$SCRIPT_DIR/campaigns"/*.yaml; do
        if [ -f "$file" ]; then
            basename_file=$(basename "$file")
            # Skip template.yaml
            if [ "$basename_file" != "template.yaml" ]; then
                # Extract campaign name from YAML
                campaign_name=$(grep -m1 "^  name:" "$file" | cut -d'"' -f2)
                if [ -z "$campaign_name" ]; then
                    campaign_name=$(grep -m1 "^  name:" "$file" | sed 's/^  name: //')
                fi
                
                echo -e "  ${BOLD}$basename_file${NC}"
                if [ -n "$campaign_name" ]; then
                    echo -e "    ${CYAN}→ $campaign_name${NC}"
                fi
                
                # Extract description
                campaign_desc=$(grep -m1 "^  description:" "$file" | cut -d'"' -f2)
                if [ -z "$campaign_desc" ]; then
                    campaign_desc=$(grep -m1 "^  description:" "$file" | sed 's/^  description: //')
                fi
                if [ -n "$campaign_desc" ]; then
                    echo -e "    ${NC}$campaign_desc${NC}"
                fi
                echo ""
            fi
        fi
    done
}

# Function to run analysis
run_analysis() {
    local campaign_file="$1"
    local output_file="$2"
    
    # Check if campaign file exists
    if [ ! -f "$campaign_file" ]; then
        # Try with campaigns/ prefix
        if [ -f "$SCRIPT_DIR/campaigns/$campaign_file" ]; then
            campaign_file="$SCRIPT_DIR/campaigns/$campaign_file"
        else
            echo -e "${RED}❌ Campaign file not found: $campaign_file${NC}"
            exit 1
        fi
    fi
    
    # Get campaign name
    campaign_name=$(grep -m1 "^  name:" "$campaign_file" | cut -d'"' -f2)
    if [ -z "$campaign_name" ]; then
        campaign_name=$(grep -m1 "^  name:" "$campaign_file" | sed 's/^  name: //')
    fi
    
    echo -e "${GREEN}🎯 Analyzing: ${BOLD}$campaign_name${NC}"
    echo -e "${CYAN}📄 File: $(basename "$campaign_file")${NC}"
    echo ""
    
    # Run the analyzer
    if [ -n "$output_file" ]; then
        echo -e "${YELLOW}📊 Running analysis (output will be saved to $output_file)...${NC}"
        python3 "$SCRIPT_DIR/campaign_analyzer.py" "$campaign_file" --output "$output_file"
        
        if [ $? -eq 0 ]; then
            echo ""
            echo -e "${GREEN}✅ Analysis complete!${NC}"
            echo -e "${GREEN}📝 Entity mappings saved to: $output_file${NC}"
            echo ""
            echo -e "${YELLOW}💡 Next steps:${NC}"
            echo -e "  1. Review the generated entity mappings in $output_file"
            echo -e "  2. Copy the mappings to your campaign YAML file"
            echo -e "  3. Adjust replacement values as needed"
            echo -e "  4. Run the campaign: ./run_campaign.sh $campaign_file"
        else
            echo -e "${RED}❌ Analysis failed${NC}"
            exit 1
        fi
    else
        echo -e "${YELLOW}📊 Running analysis...${NC}"
        python3 "$SCRIPT_DIR/campaign_analyzer.py" "$campaign_file"
        
        if [ $? -eq 0 ]; then
            echo ""
            echo -e "${GREEN}✅ Analysis complete!${NC}"
            echo ""
            echo -e "${YELLOW}💡 To save the entity mappings to a file, run:${NC}"
            echo -e "  ./analyze_campaign.sh $(basename "$campaign_file") --output entities.yaml"
        else
            echo -e "${RED}❌ Analysis failed${NC}"
            exit 1
        fi
    fi
}

# Function to show help
show_help() {
    echo -e "${CYAN}Usage:${NC}"
    echo -e "  ./analyze_campaign.sh                           # Interactive mode"
    echo -e "  ./analyze_campaign.sh <campaign.yaml>           # Analyze specific campaign"
    echo -e "  ./analyze_campaign.sh <campaign.yaml> --output <file>  # Save mappings to file"
    echo ""
    echo -e "${CYAN}Examples:${NC}"
    echo -e "  ./analyze_campaign.sh simple_ransomware.yaml"
    echo -e "  ./analyze_campaign.sh apt29_campaign_realistic.yaml --output apt29_entities.yaml"
    echo ""
    echo -e "${CYAN}Available options:${NC}"
    echo -e "  --output, -o <file>    Save entity mappings to specified file"
    echo -e "  --help, -h            Show this help message"
    echo ""
}

# Main script logic
main() {
    cd "$REPO_ROOT"
    
    # Parse command line arguments
    CAMPAIGN_FILE=""
    OUTPUT_FILE=""
    
    while [[ $# -gt 0 ]]; do
        case $1 in
            --output|-o)
                OUTPUT_FILE="$2"
                shift 2
                ;;
            --help|-h)
                print_header
                show_help
                exit 0
                ;;
            *)
                CAMPAIGN_FILE="$1"
                shift
                ;;
        esac
    done
    
    print_header
    check_prerequisites
    echo ""
    
    # If no campaign specified, show interactive menu
    if [ -z "$CAMPAIGN_FILE" ]; then
        # Build array of campaigns
        campaigns=()
        for file in "$SCRIPT_DIR/campaigns"/*.yaml; do
            if [ -f "$file" ]; then
                basename_file=$(basename "$file")
                # Skip template.yaml
                if [ "$basename_file" != "template.yaml" ]; then
                    campaigns+=("$basename_file")
                fi
            fi
        done
        
        # Display numbered list
        echo -e "${BLUE}📁 Available campaigns:${NC}"
        echo ""
        for i in "${!campaigns[@]}"; do
            num=$((i + 1))
            file="${campaigns[$i]}"
            
            # Extract campaign name from YAML
            campaign_name=$(grep -m1 "^  name:" "$SCRIPT_DIR/campaigns/$file" | cut -d'"' -f2)
            if [ -z "$campaign_name" ]; then
                campaign_name=$(grep -m1 "^  name:" "$SCRIPT_DIR/campaigns/$file" | sed 's/^  name: //')
            fi
            
            echo -e "  ${BOLD}[$num]${NC} $file"
            if [ -n "$campaign_name" ]; then
                echo -e "       ${CYAN}→ $campaign_name${NC}"
            fi
            echo ""
        done
        
        echo -e "${YELLOW}📝 Enter campaign number or file name (or 'q' to quit):${NC}"
        read -r campaign_choice
        
        if [ "$campaign_choice" = "q" ] || [ "$campaign_choice" = "quit" ]; then
            echo -e "${CYAN}Goodbye!${NC}"
            exit 0
        fi
        
        # Check if input is a number
        if [[ "$campaign_choice" =~ ^[0-9]+$ ]]; then
            # Select by number
            idx=$((campaign_choice - 1))
            if [ "$idx" -ge 0 ] && [ "$idx" -lt "${#campaigns[@]}" ]; then
                CAMPAIGN_FILE="${campaigns[$idx]}"
            else
                echo -e "${RED}❌ Invalid number: $campaign_choice${NC}"
                exit 1
            fi
        else
            # Use as filename
            CAMPAIGN_FILE="$campaign_choice"
        fi
        
        # Ask if user wants to save output
        echo ""
        echo -e "${YELLOW}💾 Save entity mappings to file? (y/n):${NC}"
        read -r save_choice
        
        if [ "$save_choice" = "y" ] || [ "$save_choice" = "yes" ]; then
            echo -e "${YELLOW}📝 Enter output filename (default: entities.yaml):${NC}"
            read -r output_choice
            
            if [ -z "$output_choice" ]; then
                OUTPUT_FILE="entities.yaml"
            else
                OUTPUT_FILE="$output_choice"
            fi
        fi
    fi
    
    # Run the analysis
    run_analysis "$CAMPAIGN_FILE" "$OUTPUT_FILE"
}

# Run main function
main "$@"