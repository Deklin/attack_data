#!/usr/bin/env python3
"""
Campaign Analyzer - Automatically analyze datasets and recommend entity replacements
==================================================================================
This tool analyzes the datasets used in a campaign and extracts all entities
(computers, users, IPs, domains, etc.) to help create entity replacement mappings.

Usage:
    python campaign_analyzer.py campaigns/simple_ransomware.yaml
    python campaign_analyzer.py campaigns/simple_ransomware.yaml --output replacements.yaml
"""

import argparse
import json
import re
import yaml
import xml.etree.ElementTree as ET
from pathlib import Path
from collections import defaultdict, Counter
from typing import Dict, List, Set, Tuple, Any
import sys

# Add parent directory to path for imports
sys.path.insert(0, str(Path(__file__).parent))


class EntityExtractor:
    """Extract entities from different log formats based on sourcetype"""
    
    def __init__(self, config: Dict):
        self.config = config
        self.sourcetype_configs = config.get('sources', {})
        
    def extract_from_xml_sysmon(self, content: str) -> Dict[str, Set[str]]:
        """Extract entities from Windows Sysmon XML logs"""
        entities = defaultdict(set)
        
        # Parse XML events
        events = content.split('</Event>')
        for event_str in events[:100]:  # Sample first 100 events
            if not event_str.strip():
                continue
            try:
                root = ET.fromstring(event_str + '</Event>')
                
                # Computer name
                comp = root.find('.//{http://schemas.microsoft.com/win/2004/08/events/event}Computer')
                if comp is not None and comp.text:
                    entities['computers'].add(comp.text)
                
                # Extract from EventData fields
                for data in root.findall('.//{http://schemas.microsoft.com/win/2004/08/events/event}Data'):
                    name = data.get('Name', '')
                    value = data.text if data.text else ''
                    
                    # User accounts
                    if name in ['User', 'TargetUser', 'SubjectUserName']:
                        if value and not value.startswith('S-1-'):  # Skip SIDs
                            entities['users'].add(value)
                    
                    # IP addresses
                    elif name in ['SourceIp', 'DestinationIp', 'IpAddress']:
                        if value:
                            entities['ips'].add(value)
                    
                    # Process paths (extract user from path)
                    elif name in ['Image', 'ImagePath', 'CommandLine']:
                        if value and 'Users' in value:
                            match = re.search(r'C:\\Users\\([^\\]+)', value)
                            if match and match.group(1) not in ['Public', 'Default']:
                                entities['user_folders'].add(match.group(1))
                    
                    # Network shares
                    elif name == 'ShareName' and value:
                        entities['shares'].add(value)
                        
            except ET.ParseError:
                continue
                
        return entities
    
    def extract_from_xml_security(self, content: str) -> Dict[str, Set[str]]:
        """Extract entities from Windows Security XML logs"""
        entities = defaultdict(set)
        
        # Similar to Sysmon but with Security-specific fields
        events = content.split('</Event>')
        for event_str in events[:100]:
            if not event_str.strip():
                continue
            try:
                root = ET.fromstring(event_str + '</Event>')
                
                # Computer
                comp = root.find('.//{http://schemas.microsoft.com/win/2004/08/events/event}Computer')
                if comp is not None and comp.text:
                    entities['computers'].add(comp.text)
                
                # Security-specific fields
                for data in root.findall('.//{http://schemas.microsoft.com/win/2004/08/events/event}Data'):
                    name = data.get('Name', '')
                    value = data.text if data.text else ''
                    
                    if name in ['SubjectUserName', 'TargetUserName', 'AccountName']:
                        if value and value not in ['SYSTEM', 'LOCAL SERVICE', 'NETWORK SERVICE']:
                            if not value.endswith('$'):  # Skip computer accounts
                                entities['users'].add(value)
                    
                    elif name in ['SubjectDomainName', 'TargetDomainName']:
                        if value and value not in ['NT AUTHORITY', 'Window Manager']:
                            entities['domains'].add(value)
                    
                    elif name in ['IpAddress', 'WorkstationName']:
                        if value and value != '-':
                            if re.match(r'\d+\.\d+\.\d+\.\d+', value):
                                entities['ips'].add(value)
                            else:
                                entities['computers'].add(value)
                                
            except ET.ParseError:
                continue
                
        return entities
    
    def extract_from_json_cloudtrail(self, content: str) -> Dict[str, Set[str]]:
        """Extract entities from AWS CloudTrail JSON logs"""
        entities = defaultdict(set)
        
        # Parse JSON events
        try:
            # Handle both single JSON and JSON array
            if content.strip().startswith('['):
                events = json.loads(content)
            else:
                # NDJSON format
                events = []
                for line in content.split('\n')[:100]:
                    if line.strip():
                        try:
                            events.append(json.loads(line))
                        except:
                            continue
            
            for event in events[:100]:
                # AWS Account ID
                if 'recipientAccountId' in event:
                    entities['aws_accounts'].add(event['recipientAccountId'])
                if 'accountId' in event:
                    entities['aws_accounts'].add(event['accountId'])
                    
                # User identity
                if 'userIdentity' in event:
                    user_identity = event['userIdentity']
                    if 'userName' in user_identity:
                        entities['aws_users'].add(user_identity['userName'])
                    if 'principalId' in user_identity:
                        entities['aws_principals'].add(user_identity['principalId'])
                    if 'arn' in user_identity:
                        entities['aws_arns'].add(user_identity['arn'])
                        
                # Source IP
                if 'sourceIPAddress' in event:
                    entities['ips'].add(event['sourceIPAddress'])
                    
                # AWS Region
                if 'awsRegion' in event:
                    entities['aws_regions'].add(event['awsRegion'])
                    
        except json.JSONDecodeError:
            pass
            
        return entities
    
    def extract_from_json_crowdstrike(self, content: str) -> Dict[str, Set[str]]:
        """Extract entities from CrowdStrike Falcon JSON logs"""
        entities = defaultdict(set)
        
        # Parse JSON events
        for line in content.split('\n')[:100]:
            if not line.strip():
                continue
            try:
                event = json.loads(line)
                
                # Computer/Host information
                if 'ComputerName' in event:
                    entities['computers'].add(event['ComputerName'])
                if 'HostName' in event:
                    entities['computers'].add(event['HostName'])
                    
                # User information
                if 'UserName' in event:
                    entities['users'].add(event['UserName'])
                if 'UserPrincipal' in event:
                    entities['users'].add(event['UserPrincipal'])
                    
                # IP addresses
                for field in ['LocalAddressIP4', 'RemoteAddressIP4', 'SourceIp', 'DestinationIp']:
                    if field in event:
                        entities['ips'].add(event[field])
                        
                # Process/File paths
                if 'ImageFileName' in event and 'Users' in event['ImageFileName']:
                    match = re.search(r'\\Users\\([^\\]+)', event['ImageFileName'])
                    if match:
                        entities['user_folders'].add(match.group(1))
                        
            except json.JSONDecodeError:
                continue
                
        return entities
    
    def extract_from_json_o365(self, content: str) -> Dict[str, Set[str]]:
        """Extract entities from Office 365 JSON logs"""
        entities = defaultdict(set)
        
        for line in content.split('\n')[:100]:
            if not line.strip():
                continue
            try:
                event = json.loads(line)
                
                # User information
                if 'UserId' in event:
                    entities['o365_users'].add(event['UserId'])
                if 'UserPrincipalName' in event:
                    entities['o365_users'].add(event['UserPrincipalName'])
                    
                # Organization/Tenant
                if 'OrganizationId' in event:
                    entities['o365_tenants'].add(event['OrganizationId'])
                    
                # IP addresses
                if 'ClientIP' in event:
                    entities['ips'].add(event['ClientIP'])
                    
                # Workload (Exchange, SharePoint, etc.)
                if 'Workload' in event:
                    entities['o365_workloads'].add(event['Workload'])
                    
            except json.JSONDecodeError:
                continue
                
        return entities
    
    def extract_entities(self, content: str, sourcetype: str) -> Dict[str, Set[str]]:
        """Extract entities based on sourcetype"""
        
        # Map sourcetypes to extraction methods
        if 'sysmon' in sourcetype.lower():
            return self.extract_from_xml_sysmon(content)
        elif 'security' in sourcetype.lower() and 'xml' in sourcetype.lower():
            return self.extract_from_xml_security(content)
        elif 'cloudtrail' in sourcetype.lower():
            return self.extract_from_json_cloudtrail(content)
        elif 'crowdstrike' in sourcetype.lower() or 'falcon' in sourcetype.lower():
            return self.extract_from_json_crowdstrike(content)
        elif 'o365' in sourcetype.lower() or 'office365' in sourcetype.lower():
            return self.extract_from_json_o365(content)
        elif 'powershell' in sourcetype.lower() and 'xml' in sourcetype.lower():
            return self.extract_from_xml_sysmon(content)  # Similar structure
        else:
            # Generic extraction for unknown sourcetypes
            return self.extract_generic(content)
    
    def extract_generic(self, content: str) -> Dict[str, Set[str]]:
        """Generic entity extraction using patterns"""
        entities = defaultdict(set)
        
        # IP addresses
        ip_pattern = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
        for match in re.finditer(ip_pattern, content):
            ip = match.group()
            # Classify as internal or external
            if ip.startswith(('10.', '172.', '192.168.')):
                entities['internal_ips'].add(ip)
            else:
                entities['external_ips'].add(ip)
        
        # Domain patterns
        domain_pattern = r'\b[A-Z][A-Z0-9-]*\\\\[a-zA-Z0-9]+\b'
        for match in re.finditer(domain_pattern, content):
            parts = match.group().split('\\\\')
            entities['domains'].add(parts[0])
            entities['users'].add(match.group())
        
        # Computer names (common patterns)
        computer_patterns = [
            r'win-[a-z0-9-]+\.[\w\.]+',  # win-dc-123.domain.local
            r'[A-Z]+-[A-Z]+-\d+',         # CORP-DC-01
            r'desktop-[a-z0-9]+',         # desktop-abc123
            r'laptop-[a-z0-9]+'           # laptop-xyz789
        ]
        for pattern in computer_patterns:
            for match in re.finditer(pattern, content, re.IGNORECASE):
                entities['computers'].add(match.group())
        
        return entities


class CampaignAnalyzer:
    """Analyze campaign datasets and recommend entity replacements"""
    
    def __init__(self, config_path: str = None):
        # Load configuration
        if config_path:
            with open(config_path, 'r') as f:
                self.config = yaml.safe_load(f)
        else:
            # Default config path
            config_file = Path(__file__).parent / 'config' / 'config.yaml'
            with open(config_file, 'r') as f:
                self.config = yaml.safe_load(f)
            
        self.extractor = EntityExtractor(self.config)
        self.all_entities = defaultdict(set)
        self.entity_counts = defaultdict(Counter)
        
    def analyze_dataset(self, dataset_path: str) -> Tuple[Dict[str, Set[str]], str]:
        """Analyze a single dataset file"""
        dataset_path = Path(dataset_path)
        
        # Load dataset metadata
        with open(dataset_path, 'r') as f:
            dataset_config = yaml.safe_load(f)
        
        entities_by_source = defaultdict(lambda: defaultdict(set))
        
        # Process each log file in the dataset
        for ds in dataset_config.get('datasets', []):
            # Build path relative to dataset file
            path = ds['path']
            # If path starts with /datasets, it's absolute from repo root
            if path.startswith('/datasets/'):
                # Remove leading / to make it relative
                log_path = Path(path[1:])
            else:
                # Relative to dataset file
                log_path = dataset_path.parent / path
            sourcetype = ds.get('sourcetype', 'unknown')
            
            if not log_path.exists():
                continue
                
            # Read sample of log file
            try:
                with open(log_path, 'r', encoding='utf-8', errors='ignore') as f:
                    content = f.read(500000)  # Read first 500KB
                    
                # Extract entities
                entities = self.extractor.extract_entities(content, sourcetype)
                
                # Store by source for reporting
                for entity_type, values in entities.items():
                    entities_by_source[ds['name']][entity_type].update(values)
                    self.all_entities[entity_type].update(values)
                    for value in values:
                        self.entity_counts[entity_type][value] += 1
                        
            except Exception as e:
                print(f"  ⚠️  Error processing {log_path}: {e}")
                
        return entities_by_source, dataset_config.get('description', '')
    
    def analyze_campaign(self, campaign_path: str) -> Dict:
        """Analyze all datasets in a campaign"""
        print(f"\n📊 Analyzing campaign: {campaign_path}")
        print("=" * 60)
        
        # Load campaign
        with open(campaign_path, 'r') as f:
            campaign = yaml.safe_load(f)
        
        campaign_info = campaign.get('campaign', {})
        stages = campaign_info.get('stages', [])
        
        print(f"Campaign: {campaign_info.get('name', 'Unknown')}")
        print(f"Stages: {len(stages)}")
        print()
        
        # Analyze each stage
        stage_entities = {}
        for i, stage in enumerate(stages, 1):
            print(f"📍 Stage {i}: {stage['name']}")
            
            for technique in stage.get('techniques', []):
                dataset_path = technique['dataset']
                technique_id = technique['technique_id']
                
                print(f"  → Analyzing {technique_id}: {Path(dataset_path).name}")
                
                # Analyze dataset
                entities, description = self.analyze_dataset(dataset_path)
                stage_entities[f"{stage['name']}_{technique_id}"] = entities
                
        return {
            'campaign': campaign_info,
            'entities': self.all_entities,
            'counts': self.entity_counts,
            'stage_details': stage_entities
        }
    
    def generate_recommendations(self) -> Dict[str, Any]:
        """Generate entity replacement recommendations"""
        recommendations = {}
        
        # Computers - identify patterns
        if self.all_entities['computers']:
            computers = list(self.all_entities['computers'])
            
            # Group by patterns
            dc_computers = [c for c in computers if 'dc' in c.lower() or 'domain' in c.lower()]
            workstations = [c for c in computers if any(x in c.lower() for x in ['win-host', 'desktop', 'laptop', 'wks', 'ar-win'])]
            
            if dc_computers:
                recommendations['domain_controllers'] = {
                    'original': dc_computers[:5],  # Top 5
                    'replacement': 'CORP-DC01.contoso.local',
                    'reason': 'Domain controllers should have consistent naming'
                }
            
            if workstations:
                recommendations['workstations'] = {
                    'original': workstations[:5],
                    'replacement': 'CORP-WKS',
                    'reason': 'Workstations will be numbered sequentially (CORP-WKS01, CORP-WKS02, etc.)'
                }
        
        # Users - identify admin vs regular users
        if self.all_entities['users']:
            users = list(self.all_entities['users'])
            
            # Identify admins
            admin_users = [u for u in users if any(x in u.lower() for x in ['admin', 'root', 'sa'])]
            regular_users = [u for u in users if u not in admin_users and 
                           not u.startswith('NT AUTHORITY') and 
                           not u in ['SYSTEM', 'LOCAL SERVICE', 'NETWORK SERVICE']]
            
            if admin_users:
                recommendations['admin_users'] = {
                    'original': admin_users[:3],
                    'replacement': 'CONTOSO\\admin.jones',
                    'reason': 'Administrative accounts should be clearly identified'
                }
            
            if regular_users:
                recommendations['regular_users'] = {
                    'original': regular_users[:3],
                    'replacement': 'CONTOSO\\john.smith',
                    'reason': 'Regular user accounts'
                }
        
        # IP Addresses
        internal_ips = set()
        external_ips = set()
        
        for ip in self.all_entities.get('ips', []):
            if ip.startswith(('10.', '172.', '192.168.')):
                # Extract subnet
                parts = ip.split('.')
                subnet = '.'.join(parts[:3])
                internal_ips.add(subnet)
            else:
                external_ips.add(ip)
        
        if internal_ips:
            recommendations['internal_network'] = {
                'original': list(internal_ips)[:3],
                'replacement': '10.10.10',
                'reason': 'Internal network should be consistent (preserves last octet)'
            }
        
        if external_ips:
            recommendations['external_ips'] = {
                'original': list(external_ips)[:5],
                'replacement': '185.220.101.45',
                'reason': 'External IPs can represent C2 or attacker infrastructure'
            }
        
        # Domains
        if self.all_entities['domains']:
            domains = [d for d in self.all_entities['domains'] 
                      if d not in ['NT AUTHORITY', 'Window Manager', 'Font Driver Host']]
            if domains:
                recommendations['domains'] = {
                    'original': domains[:3],
                    'replacement': 'CONTOSO',
                    'reason': 'Consistent domain name across the enterprise'
                }
        
        # AWS Accounts
        if self.all_entities['aws_accounts']:
            recommendations['aws_accounts'] = {
                'original': list(self.all_entities['aws_accounts'])[:2],
                'replacement': '123456789012',
                'reason': 'AWS account ID should be consistent'
            }
        
        # AWS Users
        if self.all_entities['aws_users']:
            recommendations['aws_users'] = {
                'original': list(self.all_entities['aws_users'])[:3],
                'replacement': 'prod-admin',
                'reason': 'AWS IAM user naming'
            }
        
        # O365 Users
        if self.all_entities['o365_users']:
            recommendations['o365_users'] = {
                'original': list(self.all_entities['o365_users'])[:3],
                'replacement': 'john.smith@contoso.onmicrosoft.com',
                'reason': 'Office 365 user accounts'
            }
        
        return recommendations
    
    def generate_yaml_config(self, recommendations: Dict) -> str:
        """Generate YAML configuration for entity replacements"""
        yaml_config = """  entities:
    # ============================================
    # Auto-generated entity replacement mappings
    # Review and modify as needed
    # ============================================
    
"""
        
        for entity_type, config in recommendations.items():
            yaml_config += f"    {entity_type}:\n"
            yaml_config += f"      original:\n"
            for orig in config['original']:
                yaml_config += f'        - "{orig}"\n'
            yaml_config += f'      replacement: "{config["replacement"]}"\n'
            yaml_config += f"      # {config['reason']}\n"
            yaml_config += "\n"
            
        return yaml_config
    
    def print_analysis(self, analysis: Dict):
        """Print analysis results"""
        print("\n" + "=" * 60)
        print("📊 ENTITY ANALYSIS SUMMARY")
        print("=" * 60)
        
        # Summary statistics
        print("\n📈 Entity Statistics:")
        for entity_type, values in sorted(analysis['entities'].items()):
            if values:
                print(f"  {entity_type}: {len(values)} unique values")
                # Show top 3 most common
                top_values = analysis['counts'][entity_type].most_common(3)
                for value, count in top_values:
                    print(f"    • {value} ({count} occurrences)")
        
        print("\n" + "=" * 60)
        print("🎯 ENTITY REPLACEMENT RECOMMENDATIONS")
        print("=" * 60)
        
        recommendations = self.generate_recommendations()
        
        for entity_type, config in recommendations.items():
            print(f"\n{entity_type.replace('_', ' ').title()}:")
            print(f"  Original values found:")
            for orig in config['original']:
                print(f"    • {orig}")
            print(f"  → Recommended replacement: {config['replacement']}")
            print(f"  Reason: {config['reason']}")
        
        return recommendations


def main():
    parser = argparse.ArgumentParser(
        description='Analyze campaign datasets and recommend entity replacements'
    )
    parser.add_argument('campaign', help='Path to campaign YAML file')
    parser.add_argument('--output', '-o', help='Output YAML file for entity replacements')
    parser.add_argument('--config', '-c', help='Path to config.yaml')
    
    args = parser.parse_args()
    
    # Create analyzer
    analyzer = CampaignAnalyzer(args.config)
    
    # Analyze campaign
    analysis = analyzer.analyze_campaign(args.campaign)
    
    # Print analysis
    recommendations = analyzer.print_analysis(analysis)
    
    # Generate YAML config
    yaml_config = analyzer.generate_yaml_config(recommendations)
    
    print("\n" + "=" * 60)
    print("📝 GENERATED YAML CONFIGURATION")
    print("=" * 60)
    print("\nAdd this to your campaign YAML file:")
    print("-" * 40)
    print(yaml_config)
    
    # Save to file if requested
    if args.output:
        with open(args.output, 'w') as f:
            f.write(yaml_config)
        print(f"\n✅ Entity replacement configuration saved to: {args.output}")
    
    print("\n💡 Next Steps:")
    print("1. Review the recommendations above")
    print("2. Copy the YAML configuration to your campaign file")
    print("3. Adjust replacement values to match your scenario")
    print("4. Run the campaign with normalized entities")


if __name__ == '__main__':
    main()