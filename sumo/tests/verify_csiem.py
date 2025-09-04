#!/usr/bin/env python3
"""
Verify CSIEM configuration on Sumo Logic sources
"""

import json
import requests
import yaml
from pathlib import Path


def verify_source_config():
    """Check if sources have CSIEM forwarding and parsers configured"""
    
    # Load configuration
    with open('sumo/config/config.yaml', 'r') as f:
        config = yaml.safe_load(f)
    
    # Load bootstrap output
    with open('sumo/bootstrap_output.json', 'r') as f:
        bootstrap = json.load(f)
    
    # Setup session
    session = requests.Session()
    session.auth = (config['sumologic']['access_id'], config['sumologic']['access_key'])
    
    collector_id = bootstrap['collector_id']
    
    print("\n🔍 Verifying CSIEM Configuration\n")
    print("=" * 60)
    
    for source_key, source_info in bootstrap['sources'].items():
        source_id = source_info['id']
        
        # Get source details
        url = f"{config['sumologic']['base_url']}/api/v1/collectors/{collector_id}/sources/{source_id}"
        response = session.get(url)
        
        if response.status_code == 200:
            source_data = response.json()['source']
            fields = source_data.get('fields', {})
            
            print(f"\n📌 {source_info['name']} ({source_key})")
            print(f"   ID: {source_id}")
            print(f"   Category: {source_data.get('category', 'N/A')}")
            
            # Check CSIEM forwarding
            csiem_forward = fields.get('_siemForward', 'false')
            if csiem_forward == 'true':
                print(f"   ✅ CSIEM Forwarding: Enabled")
            else:
                print(f"   ❌ CSIEM Forwarding: {csiem_forward}")
            
            # Check parser
            parser = fields.get('_parser', 'None')
            if parser and parser != 'None':
                print(f"   ✅ Parser: {parser}")
            else:
                print(f"   ⚠️  Parser: Not configured")
                
            # Show all fields
            if fields:
                print(f"   📋 All Fields:")
                for key, value in fields.items():
                    print(f"      - {key}: {value}")
        else:
            print(f"\n❌ Failed to get source {source_key}: {response.status_code}")
    
    print("\n" + "=" * 60)
    print("\n✅ Verification Complete!\n")
    print("Next steps:")
    print("1. Check Sumo Logic UI to confirm sources are visible in CSIEM")
    print("2. Send test data with: python sumo/replay.py --limit 5 <dataset.yml>")
    print("3. Query in CSIEM: _sourceCategory=\"csiem/attack_data/*\"")


if __name__ == "__main__":
    verify_source_config()