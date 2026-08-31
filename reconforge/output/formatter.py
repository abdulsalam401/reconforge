"""
Output formatting and reporting
"""

import json
import csv
from pathlib import Path
from typing import Dict, List
from datetime import datetime

from ..config import Config

class Formatter:
    """Format and save results in multiple formats"""
    
    def __init__(self, config: Config):
        self.config = config
    
    def save_all(self, results: Dict, output_dir: Path):
        """Save results in all configured formats"""
        output_dir.mkdir(parents=True, exist_ok=True)
        
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        base_name = f"reconforge_{timestamp}"
        
        # Save TXT files
        self._save_txt(results, output_dir / f"{base_name}.txt")
        
        # Save JSON
        self._save_json(results, output_dir / f"{base_name}.json")
        
        # Save CSV
        self._save_csv(results, output_dir / f"{base_name}.csv")
    
    def _save_txt(self, results: Dict, filepath: Path):
        """Save results as TXT"""
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write("RECONFORGE RESULTS\n")
            f.write(f"{'='*50}\n\n")
            f.write(f"Target:     {results.get('target', '')}\n")
            f.write(f"Timestamp:  {results.get('timestamp', '')}\n\n")
            
            # Print Subdomains
            subdomains = results.get('subdomains', [])
            if subdomains:
                f.write("\n[SUBDOMAINS]\n")
                f.write(f"{'-'*50}\n")
                for sub in sorted(subdomains):
                    f.write(f"{sub}\n")
                f.write(f"Total: {len(subdomains)}\n\n")
            
            # Print Technologies
            technologies = results.get('technologies', {}).get('technologies', [])
            if technologies:
                f.write("\n[DETECTED TECHNOLOGIES]\n")
                f.write(f"{'-'*50}\n")
                for tech in technologies:
                    f.write(f"{tech.get('category')}: {tech.get('name')} (Confidence: {tech.get('confidence')})\n")
                f.write(f"Total: {len(technologies)}\n\n")
            
            # Print URLs, Endpoints, APIs, JS, Parameters
            for category in ['endpoints', 'api_routes', 'javascript', 'parameters', 'urls']:
                items = results.get(category, [])
                if items:
                    f.write(f"\n[{category.upper()}]\n")
                    f.write(f"{'-'*50}\n")
                    for item in sorted(items):
                        f.write(f"{item}\n")
                    f.write(f"Total: {len(items)}\n\n")
    
    def _save_json(self, results: Dict, filepath: Path):
        """Save results as JSON"""
        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(results, f, indent=2, default=str)
    
    def _save_csv(self, results: Dict, filepath: Path):
        """Save results as CSV"""
        with open(filepath, 'w', newline='', encoding='utf-8') as f:
            writer = csv.writer(f)
            writer.writerow(['Category', 'Item', 'Extra'])
            
            for sub in results.get('subdomains', []):
                writer.writerow(['subdomain', sub, ''])
            
            for tech in results.get('technologies', {}).get('technologies', []):
                writer.writerow(['technology', tech.get('name', ''), tech.get('category', '')])
            
            for category in ['endpoints', 'api_routes', 'javascript', 'parameters']:
                for item in results.get(category, []):
                    writer.writerow([category, item, ''])
