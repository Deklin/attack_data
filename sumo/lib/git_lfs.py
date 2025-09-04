#!/usr/bin/env python3
"""
Git LFS Handler - Handle Git LFS files detection and downloading
Extracted from replay.py (the working reference implementation)
"""

import subprocess
from pathlib import Path


class GitLFSHandler:
    """Handle Git LFS files - detect pointers and download on-demand"""
    
    @staticmethod
    def is_lfs_pointer(file_path: Path) -> bool:
        """Check if file is a Git LFS pointer"""
        try:
            # LFS pointers are small (< 1KB) and start with specific header
            if file_path.stat().st_size > 1024:
                return False
                
            with open(file_path, 'rb') as f:
                header = f.read(100)
                return header.startswith(b'version https://git-lfs.github.com/spec/')
        except Exception:
            return False
    
    @staticmethod
    def download_lfs_file(file_path: Path) -> bool:
        """Download LFS file if it's a pointer"""
        if not GitLFSHandler.is_lfs_pointer(file_path):
            return False
            
        print(f"  📥 Downloading LFS file: {file_path.name}")
        
        # Use git lfs pull for specific file
        result = subprocess.run(
            ['git', 'lfs', 'pull', '--include', str(file_path)],
            capture_output=True,
            text=True,
            cwd=file_path.parent.parent.parent  # Run from repo root
        )
        
        if result.returncode != 0:
            print(f"    ❌ Failed to download: {result.stderr}")
            return False
            
        # Verify file is no longer a pointer
        if GitLFSHandler.is_lfs_pointer(file_path):
            print(f"    ⚠️  File still appears to be LFS pointer after download")
            return False
            
        size_mb = file_path.stat().st_size / (1024 * 1024)
        print(f"    ✓ Downloaded {size_mb:.2f} MB")
        return True