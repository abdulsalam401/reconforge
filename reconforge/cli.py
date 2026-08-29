#!/usr/bin/env python3
"""
ReconForge CLI - Main entry point
"""

import sys
import json
import argparse
from datetime import datetime
from pathlib import Path
from typing import Optional
import requests
from urllib3.exceptions import InsecureRequestWarning

# Disable SSL warnings
requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

from . import __version__
from .core.crawler import Crawler
from .core.extractor import Extractor
from .output.formatter import Formatter
from .config import Config, DEFAULT_CONFIG

class ReconForge:
    """Main ReconForge application"""
    
    def __init__(self, config: Optional[Config] = None):
        self.config = config or DEFAULT_CONFIG
        self.crawler = Crawler(self.config)
        self.extractor = Extractor(self.config)
        self.formatter = Formatter(self.config)
        self.results = {
            'target': '',
            'timestamp': datetime.now().isoformat(),
            'urls': [],
            'endpoints': [],
            'javascript': [],
            'api_routes': [],
            'parameters': [],
            'statistics': {}
        }
    
    def run(self, target: str, depth: int = 1, output_dir: Optional[str] = None):
        """Main execution flow"""
        target = self._normalize_url(target)
        self.results['target'] = target
        
        if not self.config.quiet:
            print(f"\n{'='*50}")
            print(f"  RECONFORGE v{__version__}")
            print(f"  Web Reconnaissance & Endpoint Discovery")
            print(f"{'='*50}\n")
            print(f"[+] Target: {target}")
            print(f"[+] Depth: {depth}")
            print(f"[+] Mode: Passive Discovery\n")
        
        # Phase 1: Crawling
        if not self.config.quiet:
            print("[*] Phase 1: Crawling target...")
        crawled_urls = self.crawler.crawl(target, depth)
        self.results['urls'] = crawled_urls
        if not self.config.quiet:
            print(f"    ✓ Discovered {len(crawled_urls)} URLs")
        
        # Phase 2: Extraction
        if not self.config.quiet:
            print("[*] Phase 2: Extracting endpoints and resources...")
        extracted = self.extractor.extract_all(crawled_urls)
        
        self.results['endpoints'] = extracted.get('endpoints', [])
        self.results['javascript'] = extracted.get('javascript', [])
        self.results['api_routes'] = extracted.get('api_routes', [])
        self.results['parameters'] = extracted.get('parameters', [])
        
        if not self.config.quiet:
            print(f"    ✓ Found {len(self.results['endpoints'])} endpoints")
            print(f"    ✓ Found {len(self.results['api_routes'])} API routes")
            print(f"    ✓ Found {len(self.results['javascript'])} JS files")
            print(f"    ✓ Found {len(self.results['parameters'])} parameters")
        
        # Phase 3: Analysis
        if not self.config.quiet:
            print("[*] Phase 3: Analyzing results...")
        self.results['statistics'] = self._generate_stats()
        
        # Phase 4: Output
        if output_dir:
            if not self.config.quiet:
                print("[*] Phase 4: Saving output...")
            output_path = Path(output_dir)
            self.formatter.save_all(self.results, output_path)
            if not self.config.quiet:
                print(f"    ✓ Results saved to: {output_path}")
        else:
            if not self.config.quiet:
                self._print_summary()
                self._print_results()
        
        if not self.config.quiet:
            print(f"\n[+] ReconForge completed successfully!")
        return self.results
    
    def _normalize_url(self, url: str) -> str:
        """Normalize URL with proper protocol"""
        url = url.strip()
        
        import re
        if not re.match(r'^https?://', url, re.IGNORECASE):
            # Fix typos like https:domain or http:domain
            url = re.sub(r'^https?:/*', 'https://', url, flags=re.IGNORECASE)
            if not url.startswith('https://'):
                url = 'https://' + url
        
        return url.rstrip('/')
    
    def _generate_stats(self) -> dict:
        """Generate statistics"""
        domains = set()
        for u in self.results['urls']:
            if '://' in u:
                domains.add(u.split('/')[2].split(':')[0])
        
        return {
            'total_urls': len(self.results['urls']),
            'total_endpoints': len(self.results['endpoints']),
            'total_api_routes': len(self.results['api_routes']),
            'total_js_files': len(self.results['javascript']),
            'total_parameters': len(self.results['parameters']),
            'unique_domains': len(domains)
        }
    
    def _print_summary(self):
        """Print summary with nice formatting"""
        stats = self.results['statistics']
        
        print(f"\n{'='*50}")
        print("  RECONFORGE RESULTS SUMMARY")
        print(f"{'='*50}")
        print(f"  Target:     {self.results['target']}")
        print(f"  Timestamp:  {self.results['timestamp']}")
        print(f"\n  📊 Statistics:")
        print(f"    ├── URLs ............. {stats['total_urls']}")
        print(f"    ├── Endpoints ........ {stats['total_endpoints']}")
        print(f"    ├── API Routes ....... {stats['total_api_routes']}")
        print(f"    ├── JavaScript Files . {stats['total_js_files']}")
        print(f"    ├── Parameters ....... {stats['total_parameters']}")
        print(f"    └── Unique Domains ... {stats['unique_domains']}")
        print(f"{'='*50}")
    
    def _print_results(self):
        """Print discovered results"""
        if self.results['endpoints']:
            print(f"\n[+] Endpoints Found:")
            for endpoint in sorted(self.results['endpoints'])[:10]:
                print(f"    • {endpoint}")
            if len(self.results['endpoints']) > 10:
                print(f"    ... and {len(self.results['endpoints']) - 10} more")
        
        if self.results['api_routes']:
            print(f"\n[+] API Routes Found:")
            for route in sorted(self.results['api_routes'])[:10]:
                print(f"    • {route}")
            if len(self.results['api_routes']) > 10:
                print(f"    ... and {len(self.results['api_routes']) - 10} more")

def main():
    """CLI entry point"""
    parser = argparse.ArgumentParser(
        description="ReconForge - Advanced Web Reconnaissance & Endpoint Discovery",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  reconforge -u https://example.com
  reconforge -u example.com -d 2
  reconforge -u https://api.example.com -o results/
  reconforge -u https://example.com --json
        """
    )
    
    parser.add_argument(
        '-u', '--url',
        required=True,
        help='Target URL to scan (e.g., https://example.com)'
    )
    
    parser.add_argument(
        '-d', '--depth',
        type=int,
        default=1,
        help='Crawl depth (default: 1)'
    )
    
    parser.add_argument(
        '-o', '--output',
        help='Output directory for results'
    )
    
    parser.add_argument(
        '--timeout',
        type=int,
        default=10,
        help='Request timeout in seconds (default: 10)'
    )
    
    parser.add_argument(
        '--threads',
        type=int,
        default=5,
        help='Number of concurrent threads (default: 5)'
    )
    
    parser.add_argument(
        '--json',
        action='store_true',
        help='Output results in JSON format'
    )
    
    parser.add_argument(
        '--quiet',
        action='store_true',
        help='Suppress progress output'
    )
    
    args = parser.parse_args()
    
    try:
        config = Config(
            timeout=args.timeout,
            threads=args.threads,
            quiet=args.quiet or args.json
        )
        
        forge = ReconForge(config)
        results = forge.run(args.url, args.depth, args.output)
        
        if args.json:
            print(json.dumps(results, indent=2))
            
    except KeyboardInterrupt:
        print("\n[!] Scan interrupted by user", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"[!] Error: {e}", file=sys.stderr)
        sys.exit(1)

if __name__ == "__main__":
    main()
