#!/usr/bin/env python3
import os
import glob
from collections import defaultdict

def analyze_attack_techniques():
    base_path = "/Users/steven.berube/git/attack_data/datasets/attack_techniques"
    
    # Dictionary to store technique data
    technique_data = defaultdict(lambda: {'datasets': 0, 'log_files': 0, 'yml_files': 0})
    
    total_techniques = 0
    total_log_files = 0
    total_yml_files = 0
    total_datasets = 0
    
    # Get all technique directories
    technique_dirs = [d for d in os.listdir(base_path) 
                     if os.path.isdir(os.path.join(base_path, d)) and d.startswith('T')]
    
    for technique in sorted(technique_dirs):
        technique_path = os.path.join(base_path, technique)
        total_techniques += 1
        
        # Count datasets (subdirectories within each technique)
        dataset_dirs = [d for d in os.listdir(technique_path) 
                       if os.path.isdir(os.path.join(technique_path, d))]
        
        technique_datasets = len(dataset_dirs)
        technique_data[technique]['datasets'] = technique_datasets
        total_datasets += technique_datasets
        
        # Count log and yml files recursively
        log_files = glob.glob(os.path.join(technique_path, '**', '*.log'), recursive=True)
        yml_files = glob.glob(os.path.join(technique_path, '**', '*.yml'), recursive=True)
        
        technique_data[technique]['log_files'] = len(log_files)
        technique_data[technique]['yml_files'] = len(yml_files)
        
        total_log_files += len(log_files)
        total_yml_files += len(yml_files)
    
    print("=== ATTACK TECHNIQUES DATA SUMMARY ===")
    print(f"Total Attack Techniques: {total_techniques}")
    print(f"Total Datasets: {total_datasets}")
    print(f"Total Log Files: {total_log_files}")
    print(f"Total YAML Configuration Files: {total_yml_files}")
    print(f"Average Datasets per Technique: {total_datasets/total_techniques:.1f}")
    print(f"Average Log Files per Technique: {total_log_files/total_techniques:.1f}")
    
    print("\n=== TOP 10 TECHNIQUES BY LOG COUNT ===")
    sorted_by_logs = sorted(technique_data.items(), key=lambda x: x[1]['log_files'], reverse=True)
    for i, (technique, data) in enumerate(sorted_by_logs[:10]):
        print(f"{i+1:2d}. {technique}: {data['log_files']} logs, {data['datasets']} datasets")
    
    print("\n=== TOP 10 TECHNIQUES BY DATASET COUNT ===")
    sorted_by_datasets = sorted(technique_data.items(), key=lambda x: x[1]['datasets'], reverse=True)
    for i, (technique, data) in enumerate(sorted_by_datasets[:10]):
        print(f"{i+1:2d}. {technique}: {data['datasets']} datasets, {data['log_files']} logs")
    
    print("\n=== TECHNIQUES WITH NO DATA ===")
    no_data_techniques = [t for t, d in technique_data.items() if d['log_files'] == 0 and d['yml_files'] == 0]
    if no_data_techniques:
        print(f"Found {len(no_data_techniques)} techniques with no data:")
        for technique in no_data_techniques[:10]:  # Show first 10
            print(f"  - {technique}")
        if len(no_data_techniques) > 10:
            print(f"  ... and {len(no_data_techniques) - 10} more")
    else:
        print("All techniques have some form of data")
    
    return technique_data, total_techniques, total_datasets, total_log_files, total_yml_files

if __name__ == "__main__":
    analyze_attack_techniques()
