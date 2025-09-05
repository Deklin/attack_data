#!/usr/bin/env python3
"""
SumoCtl TUI - Simplified version without complex borders
"""

import os
import sys
import yaml
import json
import subprocess
from pathlib import Path
from typing import List, Dict, Any, Union, Tuple
import curses
from datetime import datetime
import argparse
from dataclasses import dataclass
from enum import Enum

# Add parent directory to path for imports
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


class ResourceType(Enum):
    CAMPAIGN = "campaign"
    DATASET = "dataset"


@dataclass
class Resource:
    name: str
    type: ResourceType
    path: Path
    description: str = ""
    techniques: List[str] = None
    metadata: Dict[str, Any] = None
    
    def __post_init__(self):
        if self.techniques is None:
            self.techniques = []
        if self.metadata is None:
            self.metadata = {}


class InteractiveReplay:
    def __init__(self):
        self.resources = []
        self.filtered_resources = []
        self.selected_index = 0
        self.view_offset = 0
        self.search_term = ""
        self.filter_type = None
        self.dry_run = False
        self.sort_mode = "technique"  # "name", "technique", or "type"
        
    def load_resources(self):
        """Load all available campaigns and datasets"""
        # Load campaigns
        campaign_dir = Path("sumo/campaigns")
        if campaign_dir.exists():
            for campaign_file in campaign_dir.glob("*.yaml"):
                try:
                    with open(campaign_file) as f:
                        data = yaml.safe_load(f)
                        resource = Resource(
                            name=campaign_file.stem,
                            type=ResourceType.CAMPAIGN,
                            path=campaign_file,
                            description=data.get('description', ''),
                            techniques=self._extract_techniques_from_campaign(data),
                            metadata=data
                        )
                        self.resources.append(resource)
                except Exception as e:
                    pass
        
        # Load datasets
        dataset_dir = Path("datasets/attack_techniques")
        if dataset_dir.exists():
            for technique_dir in dataset_dir.iterdir():
                if technique_dir.is_dir():
                    for dataset_subdir in technique_dir.iterdir():
                        if dataset_subdir.is_dir():
                            yaml_files = list(dataset_subdir.glob("*.yml")) + list(dataset_subdir.glob("*.yaml"))
                            if yaml_files:
                                try:
                                    with open(yaml_files[0]) as f:
                                        data = yaml.safe_load(f)
                                        resource = Resource(
                                            name=f"{technique_dir.name}/{dataset_subdir.name}",
                                            type=ResourceType.DATASET,
                                            path=yaml_files[0],
                                            description=data.get('description', ''),
                                            techniques=[technique_dir.name],
                                            metadata=data
                                        )
                                        self.resources.append(resource)
                                except Exception as e:
                                    pass
        
        self.filtered_resources = self.resources.copy()
        
    def _extract_techniques_from_campaign(self, campaign_data: Dict) -> List[str]:
        """Extract all technique IDs from a campaign"""
        techniques = set()
        for stage in campaign_data.get('stages', []):
            for technique in stage.get('techniques', []):
                techniques.add(technique.get('technique_id', ''))
        return sorted(list(techniques))
    
    def _parse_technique_number(self, technique: str) -> tuple:
        """Parse technique ID for intelligent sorting"""
        if not technique or not technique.startswith('T'):
            return (99999, 999)
        try:
            parts = technique[1:].split('.')
            main = int(parts[0]) if parts[0].isdigit() else 99999
            sub = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
            return (main, sub)
        except:
            return (99999, 999)
    
    def filter_resources(self):
        """Apply search and type filters"""
        results = self.resources.copy()
        
        if self.search_term:
            search_lower = self.search_term.lower()
            results = [
                r for r in results
                if search_lower in r.name.lower() 
                or search_lower in r.description.lower()
                or any(search_lower in t.lower() for t in r.techniques)
            ]
        
        if self.filter_type:
            results = [r for r in results if r.type == self.filter_type]
        
        # Apply sorting
        if self.sort_mode == "name":
            results.sort(key=lambda r: r.name.lower())
        elif self.sort_mode == "technique":
            results.sort(key=lambda r: (
                self._parse_technique_number(r.techniques[0]) if r.techniques else (99999, 999),
                r.name.lower()
            ))
        elif self.sort_mode == "type":
            results.sort(key=lambda r: (r.type.value, r.name.lower()))
        
        self.filtered_resources = results
        self.selected_index = min(self.selected_index, len(self.filtered_resources) - 1)
        self.selected_index = max(0, self.selected_index)
        
    def run_tui(self, stdscr):
        """Run the terminal UI - simplified version"""
        curses.curs_set(0)  # Hide cursor
        
        # Set background to black
        stdscr.bkgd(' ', curses.color_pair(0))
        
        # Simple color setup - ensure dark background (slightly lighter than pure black)
        if curses.can_change_color():
            # Set to a very dark gray instead of pure black - easier on the eyes
            # Values are 0-1000, so 50-100 gives a subtle dark gray
            curses.init_color(curses.COLOR_BLACK, 50, 50, 50)
        
        curses.init_pair(1, curses.COLOR_WHITE, curses.COLOR_BLACK)
        curses.init_pair(2, curses.COLOR_GREEN, curses.COLOR_BLACK)
        curses.init_pair(3, curses.COLOR_YELLOW, curses.COLOR_BLACK)
        curses.init_pair(4, curses.COLOR_CYAN, curses.COLOR_BLACK)
        curses.init_pair(5, curses.COLOR_WHITE, curses.COLOR_BLUE)  # Selected - white on blue like kubectl
        
        while True:
            stdscr.clear()
            stdscr.bkgd(' ', curses.color_pair(1))  # Set background to black
            height, width = stdscr.getmaxyx()
            
            # Calculate dynamic column widths based on terminal width
            # Minimum widths
            type_width = 10
            tech_width = 20
            
            # Distribute remaining space between name and description
            remaining = width - type_width - tech_width - 6  # 6 for spacing
            if remaining > 80:
                name_width = min(50, remaining // 2)
                desc_width = remaining - name_width
            else:
                name_width = max(20, remaining * 2 // 5)  # 40% for name
                desc_width = max(20, remaining - name_width)  # Rest for description
            
            # Header
            header = "SUMOCTL - Attack Data Control"
            stdscr.addstr(0, 0, header, curses.color_pair(4) | curses.A_BOLD)
            
            # Status line with pagination info
            if self.filtered_resources:
                page_info = f"[{self.selected_index + 1}/{len(self.filtered_resources)}]"
            else:
                page_info = "[0/0]"
            
            status = f"{page_info} Items: {len(self.filtered_resources)}/{len(self.resources)} | Sort: {self.sort_mode}"
            if self.search_term:
                status += f" | Search: '{self.search_term}'"
            if self.filter_type:
                status += f" | Filter: {self.filter_type.value}"
            if self.dry_run:
                status += " | DRY-RUN"
            
            # Right-align terminal size info
            size_info = f"[{width}x{height}]"
            left_status = status[:width - len(size_info) - 1]
            stdscr.addstr(1, 0, left_status, curses.color_pair(3))
            stdscr.addstr(1, width - len(size_info) - 1, size_info, curses.color_pair(3))
            
            # Column headers
            header_fmt = f"{'TYPE':<{type_width}} {'NAME':<{name_width}} {'TECHNIQUES':<{tech_width}} {'DESCRIPTION':<{desc_width}}"
            stdscr.addstr(3, 0, header_fmt[:width-1], curses.A_BOLD)
            stdscr.addstr(4, 0, "-" * (width - 1))
            
            # List items
            list_start = 5
            list_height = height - list_start - 2
            
            # Adjust view offset
            if self.selected_index < self.view_offset:
                self.view_offset = self.selected_index
            elif self.selected_index >= self.view_offset + list_height:
                self.view_offset = self.selected_index - list_height + 1
            
            # Display resources
            for i in range(self.view_offset, min(self.view_offset + list_height, len(self.filtered_resources))):
                if i >= len(self.filtered_resources):
                    break
                    
                resource = self.filtered_resources[i]
                y = list_start + (i - self.view_offset)
                
                # Format row with dynamic widths
                type_str = resource.type.value.upper()[:type_width-1]
                name_str = resource.name[:name_width-1]
                techniques_str = ", ".join(resource.techniques)[:tech_width-1] if resource.techniques else ""
                desc_str = resource.description[:desc_width-1] if resource.description else ""
                
                # Use format string with dynamic widths
                row = f"{type_str:<{type_width}} {name_str:<{name_width}} {techniques_str:<{tech_width}} {desc_str:<{desc_width}}"
                
                # Highlight selected
                if i == self.selected_index:
                    stdscr.addstr(y, 0, row[:width-1], curses.color_pair(5))
                else:
                    color = curses.color_pair(2) if resource.type == ResourceType.CAMPAIGN else curses.color_pair(1)
                    stdscr.addstr(y, 0, row[:width-1], color)
            
            # Help line
            help_text = "↑/↓:Nav PgUp/PgDn:Page Home/End:Jump ⏎:Run /:Search f:Filter s:Sort r:DryRun c:Clear q:Quit"
            if height > 1:
                # Center the help text
                help_x = max(0, (width - len(help_text)) // 2)
                stdscr.addstr(height - 1, help_x, help_text[:width-1], curses.color_pair(4))
            
            stdscr.refresh()
            
            # Handle input
            key = stdscr.getch()
            
            if key == ord('q'):
                break
            elif key == curses.KEY_UP or key == ord('k'):
                if self.selected_index > 0:
                    self.selected_index -= 1
            elif key == curses.KEY_DOWN or key == ord('j'):
                if self.selected_index < len(self.filtered_resources) - 1:
                    self.selected_index += 1
            elif key == curses.KEY_PPAGE:  # Page Up
                self.selected_index = max(0, self.selected_index - list_height)
            elif key == curses.KEY_NPAGE:  # Page Down
                self.selected_index = min(len(self.filtered_resources) - 1, self.selected_index + list_height)
            elif key == curses.KEY_HOME:  # Home
                self.selected_index = 0
            elif key == curses.KEY_END:  # End
                self.selected_index = len(self.filtered_resources) - 1 if self.filtered_resources else 0
            elif key == ord('\n') or key == curses.KEY_ENTER or key == 10:
                if self.filtered_resources and self.selected_index < len(self.filtered_resources):
                    return self.filtered_resources[self.selected_index]
            elif key == ord('/'):
                self.search_prompt(stdscr)
                self.filter_resources()
            elif key == ord('f'):
                self.toggle_filter()
                self.filter_resources()
            elif key == ord('s'):
                self.toggle_sort()
                self.filter_resources()
            elif key == ord('r'):
                self.dry_run = not self.dry_run
            elif key == ord('c'):
                self.search_term = ""
                self.filter_type = None
                self.filter_resources()
                
        return None
    
    def search_prompt(self, stdscr):
        """Simple search prompt"""
        curses.echo()
        stdscr.addstr(0, 0, "Search: ")
        stdscr.refresh()
        search = stdscr.getstr(0, 8, 50)
        self.search_term = search.decode('utf-8')
        curses.noecho()
    
    def toggle_filter(self):
        """Toggle between filter types"""
        if self.filter_type is None:
            self.filter_type = ResourceType.CAMPAIGN
        elif self.filter_type == ResourceType.CAMPAIGN:
            self.filter_type = ResourceType.DATASET
        else:
            self.filter_type = None
    
    def toggle_sort(self):
        """Toggle between sort modes"""
        if self.sort_mode == "technique":
            self.sort_mode = "name"
        elif self.sort_mode == "name":
            self.sort_mode = "type"
        else:
            self.sort_mode = "technique"
    
    def run_resource(self, resource: Resource) -> bool:
        """Execute the selected resource"""
        print(f"\n{'=' * 60}")
        print(f"{'DRY RUN: ' if self.dry_run else ''}Running {resource.type.value}: {resource.name}")
        print(f"Path: {resource.path}")
        print(f"{'=' * 60}\n")
        
        if resource.type == ResourceType.CAMPAIGN:
            cmd = ["python3", "sumo/campaign_runner.py", str(resource.path)]
            if self.dry_run:
                cmd.append("--dry-run")
        else:
            cmd = ["python3", "sumo/replay.py", str(resource.path)]
            if self.dry_run:
                cmd.append("--dry-run")
        
        print(f"Command: {' '.join(cmd)}\n")
        
        try:
            result = subprocess.run(cmd, check=False)
            return result.returncode == 0
        except KeyboardInterrupt:
            print("\n\nInterrupted by user")
            return False
        except Exception as e:
            print(f"Error: {e}")
            return False


def main():
    parser = argparse.ArgumentParser(description='SumoCtl TUI - Simplified')
    parser.add_argument('--dry-run', action='store_true', help='Start in dry-run mode')
    args = parser.parse_args()
    
    app = InteractiveReplay()
    app.dry_run = args.dry_run
    
    print("Loading resources...")
    app.load_resources()
    
    if not app.resources:
        print("No resources found. Make sure you're in the attack_data directory.")
        return 1
    
    app.filter_resources()
    
    try:
        selected = curses.wrapper(app.run_tui)
    except KeyboardInterrupt:
        print("\nCancelled")
        return 0
    
    if selected:
        success = app.run_resource(selected)
        return 0 if success else 1
    else:
        print("\nNo resource selected")
        return 0


if __name__ == "__main__":
    sys.exit(main())