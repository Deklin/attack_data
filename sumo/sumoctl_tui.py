#!/usr/bin/env python3
"""
SumoCtl TUI - Terminal User Interface for Sumo Logic attack data control
Provides kubectl-style navigation for browsing and executing attack campaigns and datasets
"""

import os
import sys
import yaml
import json
import subprocess
from pathlib import Path
from typing import List, Dict, Any, Tuple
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
    TECHNIQUE = "technique"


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
        """Parse technique ID for intelligent sorting (e.g., T1003.001 -> (1003, 1))"""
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
    
    def filter_resources(self):
        """Apply search and type filters"""
        results = self.resources.copy()
        
        # Apply search filter
        if self.search_term:
            search_lower = self.search_term.lower()
            results = [
                r for r in results
                if search_lower in r.name.lower() 
                or search_lower in r.description.lower()
                or any(search_lower in t.lower() for t in r.techniques)
            ]
        
        # Apply type filter
        if self.filter_type:
            results = [r for r in results if r.type == self.filter_type]
        
        # Apply sorting
        if self.sort_mode == "name":
            results.sort(key=lambda r: r.name.lower())
        elif self.sort_mode == "technique":
            # Sort by parsed technique number for intelligent ordering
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
        """Run the terminal UI"""
        # Debug: Write to file since we can't print to screen
        debug_file = open("/tmp/sumoctl_debug.log", "w")
        debug_file.write(f"Starting TUI, resources: {len(self.resources)}, filtered: {len(self.filtered_resources)}\n")
        debug_file.flush()
        
        try:
            curses.curs_set(0)  # Hide cursor
        except:
            pass  # Some terminals don't support cursor hiding
            
        stdscr.nodelay(True)  # Non-blocking input
        stdscr.timeout(100)  # 100ms timeout
        
        # Color pairs - k9s/kubectl style
        try:
            curses.init_pair(1, curses.COLOR_WHITE, curses.COLOR_BLACK)   # Normal text
            curses.init_pair(2, curses.COLOR_GREEN, curses.COLOR_BLACK)   # Success/Running
            curses.init_pair(3, curses.COLOR_YELLOW, curses.COLOR_BLACK)  # Warning/Pending
            curses.init_pair(4, curses.COLOR_RED, curses.COLOR_BLACK)     # Error/Failed
            curses.init_pair(5, curses.COLOR_CYAN, curses.COLOR_BLACK)    # Borders/Frame (dodgerblue)
            curses.init_pair(6, curses.COLOR_WHITE, curses.COLOR_BLUE)    # Selected row (darker bg)
            curses.init_pair(7, curses.COLOR_MAGENTA, curses.COLOR_BLACK) # Numeric keys (fuchsia)
            curses.init_pair(8, curses.COLOR_WHITE, curses.COLOR_BLACK)  # Gray text (using dim attr instead)
        except Exception as e:
            debug_file.write(f"Color init error: {e}\n")
            debug_file.flush()
        
        iteration = 0
        while True:
            try:
                stdscr.clear()
                height, width = stdscr.getmaxyx()
                debug_file.write(f"Iteration {iteration}, Terminal size: {width}x{height}\n")
                debug_file.flush()
                iteration += 1
                
                # Check minimum terminal size
                if height < 10 or width < 80:
                    stdscr.addstr(0, 0, "Terminal too small. Please resize to at least 80x10.")
                    stdscr.refresh()
                    stdscr.getch()
                    continue
                
                # Draw frame border - k9s style
                # Top border
                stdscr.addstr(0, 0, "┌" + "─" * (width - 2) + "┐", curses.color_pair(5))
                # Side borders will be drawn with content
                
                # Header - k9s style
                header = " SumoCtl | Attack Data Control "
                header_x = (width - len(header)) // 2
                stdscr.addstr(0, header_x, header, curses.color_pair(5) | curses.A_BOLD)
                
                # Status/crumb line - k9s style
                status_parts = []
                if self.search_term:
                    status_parts.append(f"Search: '{self.search_term}'")
                if self.filter_type:
                    status_parts.append(f"Filter: {self.filter_type.value}")
                status_parts.append(f"Sort: {self.sort_mode}")
                status_parts.append(f"Items: {len(self.filtered_resources)}/{len(self.resources)}")
                if self.dry_run:
                    status_parts.append("DRY-RUN")
                    
                status = " │ ".join(status_parts)
                stdscr.addstr(1, 0, "│", curses.color_pair(5))
                stdscr.addstr(1, 2, status, curses.color_pair(8))  # Dim gray
                stdscr.addstr(1, width - 1, "│", curses.color_pair(5))
                
                # Separator line
                stdscr.addstr(2, 0, "├" + "─" * (width - 2) + "┤", curses.color_pair(5))
                
                # Column headers
                headers = f" {'TYPE':<10} {'NAME':<40} {'TECHNIQUES':<20} {'DESCRIPTION':<57} "
                stdscr.addstr(3, 0, "│", curses.color_pair(5))
                stdscr.addstr(3, 1, headers, curses.A_BOLD)
                stdscr.addstr(3, width - 1, "│", curses.color_pair(5))
                
                # Resource list  
                list_start = 4
                list_height = height - list_start - 3  # Leave room for bottom border and help
                
                # Adjust view offset to keep selected item visible
                if self.selected_index < self.view_offset:
                    self.view_offset = self.selected_index
                elif self.selected_index >= self.view_offset + list_height:
                    self.view_offset = self.selected_index - list_height + 1
                
                for i in range(self.view_offset, min(self.view_offset + list_height, len(self.filtered_resources))):
                    resource = self.filtered_resources[i]
                    y = list_start + (i - self.view_offset)
                    
                    # Format row
                    type_str = resource.type.value.upper()[:8]
                    name_str = resource.name[:38]
                    techniques_str = ", ".join(resource.techniques)[:18]
                    desc_str = resource.description[:55]
                    
                    row = f" {type_str:<10} {name_str:<40} {techniques_str:<20} {desc_str:<55} "
                    
                    # Draw side borders
                    stdscr.addstr(y, 0, "│", curses.color_pair(5))
                    
                    # Highlight selected row
                    if i == self.selected_index:
                        stdscr.addstr(y, 1, row, curses.color_pair(6))
                    else:
                        # Minimal coloring - k9s style
                        if resource.type == ResourceType.CAMPAIGN:
                            stdscr.addstr(y, 1, row, curses.color_pair(2))  # Green for campaigns
                        else:
                            stdscr.addstr(y, 1, row, curses.color_pair(1))  # White for datasets
                    
                    stdscr.addstr(y, width - 1, "│", curses.color_pair(5))
                
                # Fill empty rows with borders
                for y in range(list_start + min(list_height, len(self.filtered_resources) - self.view_offset), list_start + list_height):
                    stdscr.addstr(y, 0, "│", curses.color_pair(5))
                    stdscr.addstr(y, width - 1, "│", curses.color_pair(5))
                
                # Bottom separator before help
                help_y = height - 2
                stdscr.addstr(help_y - 1, 0, "├" + "─" * (width - 2) + "┤", curses.color_pair(5))
                
                # Help line - k9s style with keyboard shortcuts
                help_items = [
                ("↑↓", "Navigate"),
                ("←→", "Page"),
                ("⏎", "Run"),
                ("/", "Search"),
                ("f", "Filter"),
                ("s", "Sort"),
                ("r", "Dry-run"),
                ("c", "Clear"),
                ("q", "Quit")
                ]
                
                # Draw help with k9s style key highlighting
                stdscr.addstr(help_y, 0, "│ ", curses.color_pair(5))
                x_pos = 2
                for key, desc in help_items:
                    if x_pos + len(key) + len(desc) + 4 < width - 2:  # Make sure we don't exceed width
                        # Draw key in cyan (like k9s)
                        stdscr.addstr(help_y, x_pos, key, curses.color_pair(5) | curses.A_BOLD)
                        x_pos += len(key)
                        stdscr.addstr(help_y, x_pos, ":", curses.color_pair(8) | curses.A_DIM)
                        x_pos += 1
                        stdscr.addstr(help_y, x_pos, desc, curses.color_pair(8) | curses.A_DIM)
                        x_pos += len(desc)
                        if key != "q" and x_pos < width - 10:  # Don't add separator if too close to edge
                            stdscr.addstr(help_y, x_pos, " │ ", curses.color_pair(8) | curses.A_DIM)
                            x_pos += 3
                
                # Fill rest of line and close border
                if width > 1:
                    stdscr.addstr(help_y, width - 1, "│", curses.color_pair(5))
                
                # Bottom border
                stdscr.addstr(help_y + 1, 0, "└" + "─" * (width - 2) + "┘", curses.color_pair(5))
                
                # Refresh the screen to display all changes
                stdscr.refresh()
                
                # Handle input
                key = stdscr.getch()
                
                if key == ord('q'):
                    break
                elif key == curses.KEY_UP or key == ord('k'):
                    self.selected_index = max(0, self.selected_index - 1)
                elif key == curses.KEY_DOWN or key == ord('j'):
                    self.selected_index = min(len(self.filtered_resources) - 1, self.selected_index + 1)
                elif key == curses.KEY_LEFT or key == ord('h'):
                    # Page up (move selection up by page size)
                    self.selected_index = max(0, self.selected_index - list_height)
                elif key == curses.KEY_RIGHT or key == ord('l'):
                    # Page down (move selection down by page size)
                    self.selected_index = min(len(self.filtered_resources) - 1, self.selected_index + list_height)
                elif key == curses.KEY_PPAGE:  # Page Up key
                    self.selected_index = max(0, self.selected_index - list_height)
                elif key == curses.KEY_NPAGE:  # Page Down key
                    self.selected_index = min(len(self.filtered_resources) - 1, self.selected_index + list_height)
                elif key == ord('\n') or key == curses.KEY_ENTER or key == 10:
                    if self.filtered_resources:
                        return self.filtered_resources[self.selected_index]
                elif key == ord('/'):
                    self.search_mode(stdscr)
                    self.filter_resources()
                elif key == ord('f'):
                    self.filter_menu(stdscr)
                    self.filter_resources()
                elif key == ord('c'):
                    self.search_term = ""
                    self.filter_type = None
                    self.filter_resources()
                elif key == ord('r'):
                    self.dry_run = not self.dry_run
                elif key == ord('s'):
                    self.sort_menu(stdscr)
                    self.filter_resources()
                    
            except curses.error as e:
                debug_file.write(f"Curses error: {e}\n")
                debug_file.flush()
                pass  # Ignore curses errors (terminal resize, etc.)
            except Exception as e:
                debug_file.write(f"Unexpected error: {e}\n")
                import traceback
                debug_file.write(traceback.format_exc())
                debug_file.flush()
                # Try to show error on screen
                try:
                    stdscr.addstr(0, 0, f"Error: {str(e)[:50]}")
                    stdscr.refresh()
                except:
                    pass
        
        debug_file.close()
        return None
    
    def search_mode(self, stdscr):
        """Handle search input"""
        curses.echo()
        curses.curs_set(1)
        height, _ = stdscr.getmaxyx()
        stdscr.addstr(height - 1, 0, "Search: ")
        stdscr.refresh()
        
        search_input = stdscr.getstr(height - 1, 8, 50)
        self.search_term = search_input.decode('utf-8')
        
        curses.noecho()
        curses.curs_set(0)
    
    def filter_menu(self, stdscr):
        """Show filter menu"""
        height, width = stdscr.getmaxyx()
        menu_y = height // 2 - 3
        menu_x = width // 2 - 15
        
        options = [
            ("All", None),
            ("Campaigns", ResourceType.CAMPAIGN),
            ("Datasets", ResourceType.DATASET),
        ]
        
        selected = 0
        while True:
            # Draw menu box
            for i in range(6):
                stdscr.addstr(menu_y + i, menu_x, " " * 30)
            stdscr.addstr(menu_y, menu_x, "┌" + "─" * 28 + "┐")
            stdscr.addstr(menu_y + 1, menu_x, "│ Filter by Type:" + " " * 12 + "│")
            
            for i, (label, value) in enumerate(options):
                y = menu_y + 2 + i
                if i == selected:
                    stdscr.addstr(y, menu_x, f"│ > {label:<24} │", curses.A_REVERSE)
                else:
                    stdscr.addstr(y, menu_x, f"│   {label:<24} │")
            
            stdscr.addstr(menu_y + 5, menu_x, "└" + "─" * 28 + "┘")
            stdscr.refresh()
            
            key = stdscr.getch()
            if key == curses.KEY_UP:
                selected = max(0, selected - 1)
            elif key == curses.KEY_DOWN:
                selected = min(len(options) - 1, selected + 1)
            elif key == ord('\n') or key == curses.KEY_ENTER or key == 10:
                self.filter_type = options[selected][1]
                break
            elif key == ord('q') or key == 27:  # ESC
                break
    
    def sort_menu(self, stdscr):
        """Show sort menu"""
        height, width = stdscr.getmaxyx()
        menu_y = height // 2 - 3
        menu_x = width // 2 - 15
        
        options = [
            ("Name", "name"),
            ("Technique", "technique"),
            ("Type", "type"),
        ]
        
        selected = 0
        # Find current selection
        for i, (_, value) in enumerate(options):
            if value == self.sort_mode:
                selected = i
                break
        
        while True:
            # Draw menu box
            for i in range(6):
                stdscr.addstr(menu_y + i, menu_x, " " * 30)
            stdscr.addstr(menu_y, menu_x, "┌" + "─" * 28 + "┐")
            stdscr.addstr(menu_y + 1, menu_x, "│ Sort by:" + " " * 19 + "│")
            
            for i, (label, value) in enumerate(options):
                y = menu_y + 2 + i
                if i == selected:
                    stdscr.addstr(y, menu_x, f"│ > {label:<24} │", curses.A_REVERSE)
                else:
                    stdscr.addstr(y, menu_x, f"│   {label:<24} │")
            
            stdscr.addstr(menu_y + 5, menu_x, "└" + "─" * 28 + "┘")
            stdscr.refresh()
            
            key = stdscr.getch()
            if key == curses.KEY_UP:
                selected = max(0, selected - 1)
            elif key == curses.KEY_DOWN:
                selected = min(len(options) - 1, selected + 1)
            elif key == ord('\n') or key == curses.KEY_ENTER or key == 10:
                self.sort_mode = options[selected][1]
                break
            elif key == ord('q') or key == 27:  # ESC
                break
    
    def run_resource(self, resource: Resource) -> bool:
        """Execute the selected resource"""
        print(f"\n{'=' * 60}")
        print(f"{'DRY RUN: ' if self.dry_run else ''}Running {resource.type.value}: {resource.name}")
        print(f"Path: {resource.path}")
        print(f"{'=' * 60}\n")
        
        if resource.type == ResourceType.CAMPAIGN:
            cmd = [
                "python3", "sumo/campaign_runner.py",
                str(resource.path)
            ]
            if self.dry_run:
                cmd.append("--dry-run")
        else:
            cmd = [
                "python3", "sumo/replay.py",
                str(resource.path)
            ]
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
    parser = argparse.ArgumentParser(description='Interactive Attack Data Replay Tool')
    parser.add_argument('--dry-run', action='store_true', help='Start in dry-run mode')
    args = parser.parse_args()
    
    app = InteractiveReplay()
    app.dry_run = args.dry_run
    
    print("Loading resources...")
    app.load_resources()
    
    if not app.resources:
        print("No resources found. Make sure you're in the attack_data directory.")
        return 1
    
    # Initialize filtered resources
    app.filter_resources()
    
    # Run TUI and get selected resource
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