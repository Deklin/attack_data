#!/usr/bin/env python3
"""
SumoCtl Menu - Simple menu-based interface for Sumo Logic attack data control
Fallback interface when terminal doesn't support advanced TUI
"""

import os
import sys
import yaml
import subprocess
from pathlib import Path
from typing import List, Dict, Any
import argparse
from dataclasses import dataclass
from enum import Enum
from datetime import datetime

# Add parent directory to path for imports
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


class Colors:
    # kubectl-style muted colors
    RESET = '\033[0m'
    BOLD = '\033[1m'
    DIM = '\033[2m'
    
    # Primary colors
    WHITE = '\033[0;37m'     # Normal text
    GREEN = '\033[0;32m'     # Success/Running
    YELLOW = '\033[0;33m'    # Warning/Pending  
    RED = '\033[0;31m'       # Error/Failed
    CYAN = '\033[0;36m'      # Info/Headers
    
    # Secondary colors (dimmer)
    GRAY = '\033[0;90m'      # Secondary info
    BLUE = '\033[0;34m'      # Links/references


@dataclass
class Resource:
    name: str
    type: str  # "campaign" or "dataset"
    path: Path
    description: str = ""
    techniques: List[str] = None
    
    def __post_init__(self):
        if self.techniques is None:
            self.techniques = []


class SimpleReplay:
    def __init__(self):
        self.campaigns = []
        self.datasets = []
        self.dry_run = False
        self.sort_mode = "technique"  # "name" or "technique"
        
    def load_resources(self):
        """Load all available campaigns and datasets"""
        # Load campaigns
        campaign_dir = Path("sumo/campaigns")
        if campaign_dir.exists():
            for campaign_file in sorted(campaign_dir.glob("*.yaml")):
                try:
                    with open(campaign_file) as f:
                        data = yaml.safe_load(f)
                        self.campaigns.append(Resource(
                            name=campaign_file.stem,
                            type="campaign",
                            path=campaign_file,
                            description=data.get('description', ''),
                            techniques=self._extract_techniques(data)
                        ))
                except Exception:
                    pass
        
        # Load datasets
        dataset_dir = Path("datasets/attack_techniques")
        if dataset_dir.exists():
            for technique_dir in sorted(dataset_dir.iterdir()):
                if technique_dir.is_dir():
                    for dataset_subdir in sorted(technique_dir.iterdir()):
                        if dataset_subdir.is_dir():
                            yaml_files = list(dataset_subdir.glob("*.yml")) + list(dataset_subdir.glob("*.yaml"))
                            if yaml_files:
                                try:
                                    with open(yaml_files[0]) as f:
                                        data = yaml.safe_load(f)
                                        self.datasets.append(Resource(
                                            name=f"{technique_dir.name}/{dataset_subdir.name}",
                                            type="dataset",
                                            path=yaml_files[0],
                                            description=data.get('description', '')[:60],
                                            techniques=[technique_dir.name]
                                        ))
                                except Exception:
                                    pass
    
    def _extract_techniques(self, campaign_data: Dict) -> List[str]:
        """Extract technique IDs from campaign"""
        techniques = set()
        for stage in campaign_data.get('stages', []):
            for technique in stage.get('techniques', []):
                techniques.add(technique.get('technique_id', ''))
        return sorted(list(techniques))[:5]  # Limit to 5 for display
    
    def _parse_technique_number(self, technique: str) -> tuple:
        """Parse technique ID for sorting (e.g., T1003.001 -> (1003, 1))"""
        if not technique or not technique.startswith('T'):
            return (99999, 999)  # Put non-technique entries at the end
        
        try:
            # Remove the 'T' and split by '.'
            parts = technique[1:].split('.')
            main = int(parts[0]) if parts[0].isdigit() else 99999
            sub = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
            return (main, sub)
        except:
            return (99999, 999)
    
    def sort_resources(self):
        """Sort campaigns and datasets based on current sort mode"""
        if self.sort_mode == "technique":
            # Sort campaigns by first technique
            self.campaigns.sort(key=lambda r: (
                self._parse_technique_number(r.techniques[0]) if r.techniques else (99999, 999),
                r.name.lower()
            ))
            # Sort datasets by technique (from directory name)
            self.datasets.sort(key=lambda r: (
                self._parse_technique_number(r.techniques[0]) if r.techniques else (99999, 999),
                r.name.lower()
            ))
        else:  # name
            self.campaigns.sort(key=lambda r: r.name.lower())
            self.datasets.sort(key=lambda r: r.name.lower())
    
    def print_header(self):
        """Print header - kubectl style"""
        print(f"\n{Colors.CYAN}SUMOCTL - Attack Data Control{Colors.RESET}")
        print(f"{Colors.GRAY}{'─' * 50}{Colors.RESET}")
        if self.dry_run:
            print(f"{Colors.YELLOW}DRY RUN MODE - No data will be sent{Colors.RESET}")
        print()
    
    def print_menu(self):
        """Print main menu"""
        print(f"{Colors.CYAN}Select an option:{Colors.RESET}")
        print(f"  {Colors.BOLD}1{Colors.RESET} - Browse Campaigns ({len(self.campaigns)} available)")
        print(f"  {Colors.BOLD}2{Colors.RESET} - Browse Datasets ({len(self.datasets)} available)")
        print(f"  {Colors.BOLD}3{Colors.RESET} - Search by keyword")
        print(f"  {Colors.BOLD}4{Colors.RESET} - Sort by: {Colors.YELLOW}{self.sort_mode.upper()}{Colors.RESET}")
        print(f"  {Colors.BOLD}5{Colors.RESET} - Toggle dry-run mode (currently: {Colors.YELLOW if self.dry_run else Colors.GREEN}{'ON' if self.dry_run else 'OFF'}{Colors.RESET})")
        print(f"  {Colors.BOLD}q{Colors.RESET} - Quit")
        print()
    
    def list_campaigns(self):
        """List and select campaigns - kubectl style"""
        if not self.campaigns:
            print(f"{Colors.RED}No campaigns found{Colors.RESET}")
            return
        
        print(f"\n{Colors.CYAN}CAMPAIGNS{Colors.RESET}")
        print(f"{Colors.GRAY}{'─' * 70}{Colors.RESET}")
        
        for i, campaign in enumerate(self.campaigns, 1):
            print(f"{i:3}. {Colors.GREEN}{campaign.name:<30}{Colors.RESET}", end="")
            if campaign.techniques:
                techs = ", ".join(campaign.techniques[:3])
                if len(campaign.techniques) > 3:
                    techs += "..."
                print(f" {Colors.GRAY}[{techs}]{Colors.RESET}")
            else:
                print()
            if campaign.description:
                print(f"     {Colors.GRAY}{campaign.description[:60]}{Colors.RESET}")
        
        print(f"\n{Colors.CYAN}Enter number to run (or 'b' to go back):{Colors.RESET} ", end="")
        choice = input().strip()
        
        if choice.lower() == 'b':
            return
        
        try:
            idx = int(choice) - 1
            if 0 <= idx < len(self.campaigns):
                self.run_resource(self.campaigns[idx])
            else:
                print(f"{Colors.RED}Invalid selection{Colors.RESET}")
        except ValueError:
            print(f"{Colors.RED}Invalid input{Colors.RESET}")
    
    def list_datasets(self):
        """List and select datasets with pagination - kubectl style"""
        if not self.datasets:
            print(f"{Colors.RED}No datasets found{Colors.RESET}")
            return
        
        page_size = 20
        page = 0
        total_pages = (len(self.datasets) - 1) // page_size + 1
        
        while True:
            start = page * page_size
            end = min(start + page_size, len(self.datasets))
            
            print(f"\n{Colors.CYAN}DATASETS (Page {page + 1}/{total_pages}){Colors.RESET}")
            print(f"{Colors.GRAY}{'─' * 70}{Colors.RESET}")
            
            for i in range(start, end):
                dataset = self.datasets[i]
                print(f"{i + 1:3}. {Colors.WHITE}{dataset.name:<45}{Colors.RESET}")
                if dataset.description:
                    print(f"     {Colors.GRAY}{dataset.description}{Colors.RESET}")
            
            print(f"\n{Colors.CYAN}Commands:{Colors.RESET}")
            print(f"  Enter number to run | n/→=next page | p/←=prev page | b=back")
            print(f"{Colors.CYAN}Choice:{Colors.RESET} ", end="")
            choice = input().strip().lower()
            
            if choice == 'b':
                return
            elif choice in ['n', '→', 'right'] and page < total_pages - 1:
                page += 1
            elif choice in ['p', '←', 'left'] and page > 0:
                page -= 1
            else:
                try:
                    idx = int(choice) - 1
                    if 0 <= idx < len(self.datasets):
                        self.run_resource(self.datasets[idx])
                        return
                    else:
                        print(f"{Colors.RED}Invalid selection{Colors.RESET}")
                except ValueError:
                    print(f"{Colors.RED}Invalid input{Colors.RESET}")
    
    def search_resources(self):
        """Search for resources - kubectl style"""
        print(f"\n{Colors.CYAN}Enter search term:{Colors.RESET} ", end="")
        search = input().strip().lower()
        
        if not search:
            return
        
        results = []
        
        # Search campaigns
        for campaign in self.campaigns:
            if (search in campaign.name.lower() or 
                search in campaign.description.lower() or
                any(search in t.lower() for t in campaign.techniques)):
                results.append(campaign)
        
        # Search datasets
        for dataset in self.datasets:
            if (search in dataset.name.lower() or 
                search in dataset.description.lower()):
                results.append(dataset)
        
        if not results:
            print(f"{Colors.RED}No results found for '{search}'{Colors.RESET}")
            return
        
        print(f"\n{Colors.CYAN}SEARCH RESULTS ({len(results)} found){Colors.RESET}")
        print(f"{Colors.GRAY}{'─' * 70}{Colors.RESET}")
        
        for i, resource in enumerate(results[:20], 1):  # Limit to 20 results
            type_label = "campaign" if resource.type == "campaign" else "dataset "
            color = Colors.GREEN if resource.type == "campaign" else Colors.WHITE
            print(f"{i:3}. {Colors.GRAY}{type_label:<9}{Colors.RESET} {color}{resource.name:<40}{Colors.RESET}")
            if resource.description:
                print(f"                {Colors.GRAY}{resource.description[:60]}{Colors.RESET}")
        
        if len(results) > 20:
            print(f"\n{Colors.YELLOW}... and {len(results) - 20} more results{Colors.RESET}")
        
        print(f"\n{Colors.CYAN}Enter number to run (or 'b' to go back):{Colors.RESET} ", end="")
        choice = input().strip()
        
        if choice.lower() == 'b':
            return
        
        try:
            idx = int(choice) - 1
            if 0 <= idx < min(len(results), 20):
                self.run_resource(results[idx])
        except ValueError:
            print(f"{Colors.RED}Invalid input{Colors.RESET}")
    
    def run_resource(self, resource: Resource):
        """Execute the selected resource - kubectl style"""
        print(f"\n{Colors.GRAY}{'─' * 70}{Colors.RESET}")
        status = "DRY RUN" if self.dry_run else "RUNNING"
        print(f"{Colors.CYAN}{status}: {resource.type} {resource.name}{Colors.RESET}")
        print(f"{Colors.GRAY}Path: {resource.path}{Colors.RESET}")
        print(f"{Colors.GRAY}{'─' * 70}{Colors.RESET}\n")
        
        if resource.type == "campaign":
            cmd = ["python3", "sumo/campaign_runner.py", str(resource.path)]
            if self.dry_run:
                cmd.append("--dry-run")
        else:
            cmd = ["python3", "sumo/replay.py", str(resource.path)]
            if self.dry_run:
                cmd.append("--dry-run")
        
        print(f"{Colors.CYAN}Command: {' '.join(cmd)}{Colors.RESET}\n")
        print(f"{Colors.YELLOW}Press Enter to continue or Ctrl+C to cancel...{Colors.RESET}")
        input()
        
        try:
            subprocess.run(cmd, check=False)
            print(f"\n{Colors.GREEN}✓ Execution completed{Colors.RESET}")
        except KeyboardInterrupt:
            print(f"\n{Colors.YELLOW}Interrupted by user{Colors.RESET}")
        except Exception as e:
            print(f"{Colors.RED}Error: {e}{Colors.RESET}")
        
        print(f"\n{Colors.CYAN}Press Enter to continue...{Colors.RESET}")
        input()
    
    def run(self):
        """Main loop"""
        self.print_header()
        print(f"{Colors.CYAN}Loading resources...{Colors.RESET}")
        self.load_resources()
        self.sort_resources()  # Initial sort
        
        if not self.campaigns and not self.datasets:
            print(f"{Colors.RED}No resources found. Make sure you're in the attack_data directory.{Colors.RESET}")
            return
        
        while True:
            self.print_header()
            self.print_menu()
            
            choice = input(f"{Colors.CYAN}Choice:{Colors.RESET} ").strip().lower()
            
            if choice == 'q':
                print(f"{Colors.GREEN}Goodbye!{Colors.RESET}")
                break
            elif choice == '1':
                self.list_campaigns()
            elif choice == '2':
                self.list_datasets()
            elif choice == '3':
                self.search_resources()
            elif choice == '4':
                # Toggle sort mode
                self.sort_mode = "technique" if self.sort_mode == "name" else "name"
                self.sort_resources()
                print(f"{Colors.GREEN}Sorting by {self.sort_mode}{Colors.RESET}")
            elif choice == '5':
                self.dry_run = not self.dry_run
                print(f"{Colors.GREEN}Dry-run mode {'enabled' if self.dry_run else 'disabled'}{Colors.RESET}")
            else:
                print(f"{Colors.RED}Invalid choice{Colors.RESET}")


def main():
    parser = argparse.ArgumentParser(description='Simple Interactive Attack Data Replay Tool')
    parser.add_argument('--dry-run', action='store_true', help='Start in dry-run mode')
    args = parser.parse_args()
    
    app = SimpleReplay()
    app.dry_run = args.dry_run
    
    try:
        app.run()
    except KeyboardInterrupt:
        print(f"\n{Colors.YELLOW}Interrupted{Colors.RESET}")
    except Exception as e:
        print(f"{Colors.RED}Error: {e}{Colors.RESET}")
        return 1
    
    return 0


if __name__ == "__main__":
    sys.exit(main())