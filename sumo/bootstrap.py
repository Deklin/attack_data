#!/usr/bin/env python3
"""
Bootstrap Sumo Logic collectors and sources for Attack Data ingestion
Creates HTTP collectors and configures sources with proper CSIEM settings
"""

import os
import sys
import json
import yaml
import requests
from typing import Dict, Optional
from datetime import datetime


class SumoLogicBootstrap:
    def __init__(self, config_file: str = 'sumo/config/config.yaml', runtime_file: str = 'sumo/config/runtime.yaml'):
        """Initialize bootstrap with configuration"""
        self.config_file = config_file
        self.runtime_file = runtime_file
        self.config = self._load_config()
        self.runtime_state = self._load_runtime_state()
        self.session = self._create_session()
        self.created_resources = {
            'collector': None,
            'sources': {}
        }
        
    def _load_config(self) -> Dict:
        """Load configuration from YAML file"""
        with open(self.config_file, 'r') as f:
            return yaml.safe_load(f)
    
    def _load_runtime_state(self) -> Dict:
        """Load runtime state from YAML file if it exists"""
        if os.path.exists(self.runtime_file):
            with open(self.runtime_file, 'r') as f:
                return yaml.safe_load(f) or {}
        return {
            'last_updated': None,
            'collector': {'id': None, 'name': None, 'api_url': None},
            'sources': {}
        }
    
    def _save_runtime_state(self):
        """Save runtime state to YAML file"""
        # Update runtime state with created resources
        self.runtime_state['last_updated'] = datetime.now().isoformat()
        
        if self.created_resources['collector']:
            collector_id = self.created_resources['collector']
            self.runtime_state['collector']['id'] = collector_id
            self.runtime_state['collector']['name'] = self.config['sumologic']['collector']['name']
            self.runtime_state['collector']['api_url'] = f"{self.config['sumologic']['base_url']}/collectors/{collector_id}"
        
        # Update sources
        for source_name, source_data in self.created_resources['sources'].items():
            self.runtime_state['sources'][source_name] = {
                'id': source_data['id'],
                'url': source_data['url'],
                'created_at': source_data.get('created_at', datetime.now().isoformat()),
                'collector_id': self.created_resources['collector']
            }
        
        # Write runtime state with nice formatting
        with open(self.runtime_file, 'w') as f:
            f.write("# Sumo Logic Runtime State\n")
            f.write("# This file contains runtime information created by bootstrap.py\n")
            f.write("# It is separate from config.yaml to keep configuration and runtime state distinct\n")
            f.write("# DO NOT EDIT MANUALLY - this file is managed by bootstrap.py\n\n")
            yaml.dump(self.runtime_state, f, default_flow_style=False, sort_keys=False)
            
        print(f"\n📝 Runtime state saved to: {self.runtime_file}")
            
    def _create_session(self) -> requests.Session:
        """Create authenticated session"""
        session = requests.Session()
        session.auth = (
            self.config['sumologic']['access_id'],
            self.config['sumologic']['access_key']
        )
        session.headers.update({
            'Content-Type': 'application/json',
            'Accept': 'application/json'
        })
        return session
        
    def create_collector(self) -> int:
        """Create or get existing hosted collector"""
        collector_config = self.config['sumologic']['collector']
        
        # Check if collector already exists
        existing_id = collector_config.get('id')
        if existing_id:
            # Verify it exists
            url = f"{self.config['sumologic']['base_url']}/api/v1/collectors/{existing_id}"
            response = self.session.get(url)
            if response.status_code == 200:
                print(f"✓ Collector '{collector_config['name']}' already exists (ID: {existing_id})")
                return existing_id
                
        # Search for collector by name
        url = f"{self.config['sumologic']['base_url']}/api/v1/collectors"
        response = self.session.get(url)
        
        if response.status_code == 200:
            collectors = response.json()['collectors']
            for collector in collectors:
                if collector['name'] == collector_config['name']:
                    collector_id = collector['id']
                    print(f"✓ Collector '{collector_config['name']}' already exists (ID: {collector_id})")
                    return collector_id
                    
        # Create new collector
        payload = {
            'collector': {
                'collectorType': 'Hosted',
                'name': collector_config['name'],
                'description': collector_config.get('description', ''),
                'category': collector_config.get('category', '')
            }
        }
        
        response = self.session.post(url, json=payload)
        
        if response.status_code == 201:
            collector = response.json()['collector']
            collector_id = collector['id']
            print(f"✓ Created collector '{collector_config['name']}' (ID: {collector_id})")
            return collector_id
        else:
            print(f"❌ Failed to create collector: {response.status_code} - {response.text}")
            sys.exit(1)
            
    def create_http_source(self, collector_id: int, source_config: Dict) -> Optional[Dict]:
        """Create or update an HTTP source"""
        source_name = source_config['name']
        
        # Check if source already exists
        existing_source = self._get_existing_source(collector_id, source_name)
        
        if existing_source:
            print(f"  ✓ Source '{source_name}' found")
            # Update parser if needed
            self._update_source_parser(collector_id, existing_source['id'], source_config)
            
            return {
                'id': existing_source['id'],
                'name': source_name,
                'url': existing_source.get('url', ''),
                'category': source_config['category'],
                'format': source_config.get('format', ''),
                'conversion': source_config.get('conversion', ''),
                'batch_size': source_config.get('batch_size', 1),
                'sourcetypes': source_config.get('sourcetype_mappings', [])
            }
            
        # Create new source with CSIEM fields
        fields = {
            "_siemForward": "true"  # Enable CSIEM forwarding
        }
        if source_config.get('parser_path'):
            fields["_parser"] = source_config['parser_path']
            
        payload = {
            "source": {
                "sourceType": "HTTP",
                "name": source_name,
                "description": source_config.get('description', ''),
                "category": source_config['category'],
                "hostName": "attack-data",
                "multilineProcessingEnabled": True,
                "useAutolineMatching": False,
                "fields": fields  # Include CSIEM fields
            }
        }
        
        url = f"{self.config['sumologic']['base_url']}/api/v1/collectors/{collector_id}/sources"
        response = self.session.post(url, json=payload)
        
        if response.status_code == 201:
            source = response.json()['source']
            # The actual ingestion URL is in the response
            ingestion_url = source.get('url', '')
            
            result = {
                'id': source['id'],
                'name': source['name'],
                'url': ingestion_url,  # This is the actual endpoint URL
                'category': source_config['category'],
                'format': source_config.get('format', ''),
                'conversion': source_config.get('conversion', 'none'),
                'sourcetypes': source_config.get('sourcetype_mappings', []),
                'batch_size': source_config.get('batch_size', 1)
            }
            print(f"  ✓ Created source '{source_name}'")
            if ingestion_url:
                print(f"    Ingestion URL: {ingestion_url[:80]}...")
            else:
                print(f"    Source ID: {source['id']}")
            return result
        else:
            print(f"  ❌ Failed to create source: {response.status_code} - {response.text}")
            return None
            
    def _get_existing_source(self, collector_id: int, source_name: str) -> Optional[Dict]:
        """Check if a source already exists"""
        # First check if we have the source_id in config
        sources = self.config.get('sumologic', {}).get('collector', {}).get('sources', [])
        for source in sources:
            if source['name'] == source_name and source.get('source_id'):
                # Verify it exists
                url = f"{self.config['sumologic']['base_url']}/api/v1/collectors/{collector_id}/sources/{source['source_id']}"
                response = self.session.get(url)
                if response.status_code == 200:
                    return response.json()['source']
                    
        # Otherwise search all sources
        url = f"{self.config['sumologic']['base_url']}/api/v1/collectors/{collector_id}/sources"
        response = self.session.get(url)
        
        if response.status_code == 200:
            sources = response.json()['sources']
            for source in sources:
                if source['name'] == source_name:
                    return source
        return None
        
    def _update_source_parser(self, collector_id: int, source_id: int, source_config: Dict):
        """Update source with parser path if different"""
        # Get current source
        url = f"{self.config['sumologic']['base_url']}/api/v1/collectors/{collector_id}/sources/{source_id}"
        response = self.session.get(url)
        
        if response.status_code != 200:
            print(f"    ⚠️  Failed to get source for update: {response.status_code}")
            return
            
        current_source = response.json()['source']
        etag = response.headers.get('etag', '')
        
        # Update fields
        if 'fields' not in current_source:
            current_source['fields'] = {}
            
        current_source['fields']['_siemForward'] = 'true'
        if source_config.get('parser_path'):
            current_source['fields']['_parser'] = source_config['parser_path']
            
        # Send update
        headers = {'If-Match': etag} if etag else {}
        response = self.session.put(url, json={'source': current_source}, headers=headers)
        
        if response.status_code in [200, 201]:
            print(f"    ✓ Updated with parser: {source_config.get('parser_path', 'N/A')}")
        else:
            print(f"    ⚠️  Failed to update: {response.status_code}")
        
    def bootstrap(self) -> Dict:
        """Run the bootstrap process"""
        print("\n🚀 Starting Sumo Logic Bootstrap for Attack Data POC\n")
        print("=" * 60)
        
        # Check for existing resources
        if self._check_existing_resources():
            print("\n✅ Using existing resources from runtime state")
            return self.created_resources
        
        # Create collector
        print("\n📦 Creating Hosted Collector...")
        collector_id = self.create_collector()
        self.created_resources['collector'] = collector_id
        
        # Create HTTP sources from collector.sources
        print("\n🔌 Creating HTTP Sources...")
        sources = self.config.get('sumologic', {}).get('collector', {}).get('sources', [])
        for source_config in sources:
            print(f"\n  Source: {source_config['name']}")
            source = self.create_http_source(collector_id, source_config)
            if source:
                self.created_resources['sources'][source_config['name']] = source
                    
        # Save runtime state instead of updating config
        self._save_runtime_state()
        
        print("\n" + "=" * 60)
        print(f"\n✅ Bootstrap Complete!")
        print(f"   Configuration: {self.config_file}")
        print(f"   Runtime state: {self.runtime_file}")
        print(f"   Collector ID: {collector_id}")
        print(f"   Sources created: {len(self.created_resources['sources'])}")
        
        return self.created_resources
        
    def _check_existing_resources(self) -> bool:
        """Check if resources already exist in runtime state"""
        if not self.runtime_state or not self.runtime_state.get('collector', {}).get('id'):
            return False
            
        print(f"\n📌 Found existing resources in {self.runtime_file}:")
        print(f"   Collector ID: {self.runtime_state['collector']['id']}")
        print(f"   Collector Name: {self.runtime_state['collector']['name']}")
        print(f"   Sources: {len(self.runtime_state.get('sources', {}))}")
        
        response = input("\n   Use existing resources? (y/n): ").strip().lower()
        if response == 'y':
            # Load existing resources
            self.created_resources['collector'] = self.runtime_state['collector']['id']
            for name, data in self.runtime_state.get('sources', {}).items():
                self.created_resources['sources'][name] = {
                    'id': data['id'],
                    'url': data['url']
                }
            return True
        return False
    
            
    def cleanup(self):
        """Remove created resources (for testing)"""
        if not self.created_resources['collector']:
            print("No resources to clean up")
            return
            
        print("\n🧹 Cleaning up resources...")
        
        # Delete collector (will also delete sources)
        url = f"{self.config['sumologic']['base_url']}/api/v1/collectors/{self.created_resources['collector']}"
        response = self.session.delete(url)
        
        if response.status_code == 204:
            print(f"✓ Deleted collector ID {self.created_resources['collector']}")
        else:
            print(f"⚠️  Failed to delete collector: {response.status_code}")


def main():
    import argparse
    
    parser = argparse.ArgumentParser(description='Bootstrap Sumo Logic for Attack Data POC')
    parser.add_argument('--cleanup', action='store_true', help='Remove created resources')
    parser.add_argument('-c', '--config', default='sumo/config.yaml', help='Config file path')
    parser.add_argument('-r', '--runtime', default='sumo/runtime.yaml', help='Runtime state file path')
    args = parser.parse_args()
    
    bootstrap = SumoLogicBootstrap(args.config, args.runtime)
    
    if args.cleanup:
        bootstrap.cleanup()
    else:
        bootstrap.bootstrap()


if __name__ == '__main__':
    main()