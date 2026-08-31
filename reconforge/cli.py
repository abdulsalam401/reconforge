#!/usr/bin/env python3
"""
ReconForge CLI - Main Application Entry Point
"""

import sys
import json
import argparse
from datetime import datetime
from pathlib import Path
from typing import Optional, List, Dict
import requests
from urllib3.exceptions import InsecureRequestWarning

# Configure UTF-8 for console output on Windows
if hasattr(sys.stdout, 'reconfigure'):
    try:
        sys.stdout.reconfigure(encoding='utf-8', errors='replace')
        sys.stderr.reconfigure(encoding='utf-8', errors='replace')
    except Exception:
        pass

# Disable SSL verification warnings
requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

from . import __version__
from .core.crawler import Crawler
from .core.extractor import Extractor
from .core.scope import ScopeManager
from .core.tech_detector import TechDetector
from .core.subdomain import SubdomainDiscoverer
from .output.formatter import Formatter
from .config import Config, DEFAULT_CONFIG

class ReconForge:
    """Main reconnaissance application orchestrator"""
    
    def __init__(self, config: Optional[Config] = None):
        self.config = config or DEFAULT_CONFIG
        self.crawler = Crawler(self.config)
        self.extractor = Extractor(self.config)
        self.tech_detector = TechDetector()
        self.subdomain_discoverer = SubdomainDiscoverer(
            timeout=self.config.timeout,
            threads=self.config.threads
        )
        self.formatter = Formatter(self.config)
        self.scope: Optional[ScopeManager] = None
        self.results: Dict = {
            'target': '',
            'timestamp': datetime.now().isoformat(),
            'urls': [],
            'endpoints': [],
            'javascript': [],
            'api_routes': [],
            'parameters': [],
            'subdomains': [],
            'technologies': {},
            'statistics': {},
            'scope_summary': {}
        }
    
    def log(self, message: str):
        """Log progress to stderr so stdout remains clean for piped output"""
        if not self.config.quiet:
            sys.stderr.write(f"{message}\n")
            sys.stderr.flush()
    
    def run(self, target: str, depth: int = 1, output_dir: Optional[str] = None,
            discover_subdomains: bool = False, detect_tech: bool = False):
        """Execute reconnaissance pipeline"""
        target = self._normalize_url(target)
        self.results['target'] = target
        
        # Initialize scope manager
        domain = ScopeManager.extract_base_domain(target)
        self.scope = ScopeManager(domain)
        
        self.log(f"\n{'='*50}")
        self.log(f"  RECONFORGE v{__version__}")
        self.log(f"  Web Reconnaissance & Endpoint Discovery")
        self.log(f"{'='*50}\n")
        self.log(f"[+] Target: {target}")
        self.log(f"[+] Domain: {domain}")
        self.log(f"[+] Depth: {depth}")
        self.log(f"[+] Subdomain Discovery: {'Enabled' if discover_subdomains else 'Disabled'}")
        self.log(f"[+] Tech Detection: {'Enabled' if detect_tech else 'Disabled'}\n")
        
        # Phase 0: Subdomain Discovery
        if discover_subdomains:
            self.log("[*] Phase 0: Discovering subdomains...")
            subdomains = self.subdomain_discoverer.discover(domain)
            self.results['subdomains'] = subdomains
            self.log(f"    ✓ Discovered {len(subdomains)} subdomains")
            
            for sub in subdomains:
                self.scope.add_allowed_subdomain(sub)
        
        # Phase 1: Web Crawling
        self.log("[*] Phase 1: Crawling target...")
        crawled_urls = self.crawler.crawl(target, depth)
        
        # Scope boundary filtering
        in_scope_urls = self.scope.filter_urls(crawled_urls) if self.scope else crawled_urls
        self.results['urls'] = in_scope_urls
        self.log(f"    ✓ Found {len(in_scope_urls)} in-scope URLs")
        
        # Phase 2: Extraction
        self.log("[*] Phase 2: Extracting endpoints and resources...")
        extracted = self.extractor.extract_all(in_scope_urls)
        
        self.results['endpoints'] = extracted.get('endpoints', [])
        self.results['javascript'] = extracted.get('javascript', [])
        self.results['api_routes'] = extracted.get('api_routes', [])
        self.results['parameters'] = extracted.get('parameters', [])
        
        self.log(f"    ✓ Found {len(self.results['endpoints'])} endpoints")
        self.log(f"    ✓ Found {len(self.results['api_routes'])} API routes")
        self.log(f"    ✓ Found {len(self.results['javascript'])} JS files")
        self.log(f"    ✓ Found {len(self.results['parameters'])} parameters")
        
        # Phase 3: Technology Detection
        if detect_tech:
            self.log("[*] Phase 3: Fingerprinting technologies...")
            self.results['technologies'] = self._detect_technologies(in_scope_urls)
            tech_count = len(self.results['technologies'].get('technologies', []))
            self.log(f"    ✓ Detected {tech_count} technologies / headers")
        
        # Phase 4: Analysis
        self.log("[*] Phase 4: Compiling summary dataset...")
        self.results['statistics'] = self._generate_stats()
        self.results['scope_summary'] = self.scope.get_summary()
        
        # Phase 5: Output Generation
        if output_dir:
            self.log("[*] Phase 5: Saving output reports...")
            output_path = Path(output_dir)
            self.formatter.save_all(self.results, output_path)
            self.log(f"    ✓ Results saved to: {output_path}")
        else:
            if not self.config.quiet:
                self._print_terminal_summary()
        
        self.log(f"\n[+] ReconForge completed successfully!")
        return self.results
    
    def _normalize_url(self, url: str) -> str:
        """Robust URL normalizer handling typos, missing protocols, and slashes"""
        clean = url.strip()
        import re
        if not re.match(r'^https?://', clean, re.IGNORECASE):
            clean = re.sub(r'^https?:/*', '', clean, flags=re.IGNORECASE)
            clean = re.sub(r'^http?:/*', '', clean, flags=re.IGNORECASE)
            clean = 'https://' + clean.lstrip('/')
        return clean.rstrip('/')
    
    def _detect_technologies(self, urls: List[str]) -> Dict:
        """Analyze HTTP headers and HTML bodies for technology signatures"""
        all_tech = {'technologies': [], 'headers': {}}
        sample_urls = urls[:10] if urls else [self.results['target']]
        
        for url in sample_urls:
            try:
                response = requests.get(
                    url,
                    timeout=self.config.timeout,
                    verify=False,
                    headers={'User-Agent': 'Mozilla/5.0 ReconForge/0.2.0'}
                )
                tech = self.tech_detector.detect(
                    url,
                    dict(response.headers),
                    response.text[:20000]
                )
                all_tech['technologies'].extend(tech.get('technologies', []))
                all_tech['headers'].update(tech.get('headers', {}))
            except Exception:
                continue
        
        # Deduplicate
        unique_tech = []
        seen = set()
        for tech in all_tech['technologies']:
            key = f"{tech['name']}_{tech['category']}"
            if key not in seen:
                seen.add(key)
                unique_tech.append(tech)
        
        all_tech['technologies'] = unique_tech
        return all_tech
    
    def _generate_stats(self) -> dict:
        """Generate numerical discovery summary"""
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
            'total_subdomains': len(self.results['subdomains']),
            'total_technologies': len(self.results['technologies'].get('technologies', [])),
            'unique_domains': len(domains)
        }
    
    def _print_terminal_summary(self):
        """Format and print summary to terminal"""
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
        print(f"    ├── Subdomains ....... {stats['total_subdomains']}")
        print(f"    ├── Technologies ..... {stats['total_technologies']}")
        print(f"    └── Unique Domains ... {stats['unique_domains']}")
        print(f"{'='*50}")
        
        if self.results['subdomains']:
            print(f"\n[+] Subdomains Found:")
            for sub in sorted(self.results['subdomains'])[:15]:
                print(f"    • {sub}")
            if len(self.results['subdomains']) > 15:
                print(f"    ... and {len(self.results['subdomains']) - 15} more")
        
        if self.results['technologies'].get('technologies'):
            print(f"\n[+] Technologies Detected:")
            tech_groups: Dict[str, List[str]] = {}
            for tech in self.results['technologies']['technologies']:
                cat = tech.get('category', 'General')
                tech_groups.setdefault(cat, []).append(tech['name'])
            for cat, items in tech_groups.items():
                print(f"    • {cat}: {', '.join(sorted(set(items)))}")
        
        if self.results['endpoints']:
            print(f"\n[+] Endpoints Discovered:")
            for ep in sorted(self.results['endpoints'])[:15]:
                print(f"    • {ep}")
            if len(self.results['endpoints']) > 15:
                print(f"    ... and {len(self.results['endpoints']) - 15} more")

def main():
    """CLI entry point"""
    parser = argparse.ArgumentParser(
        description="ReconForge - Advanced Web Reconnaissance & Endpoint Discovery Framework",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  reconforge -u https://example.com
  reconforge -u https://example.com --subdomains --tech
  reconforge -u https://example.com -d 2 -o results/
  reconforge -u https://example.com --json | jq '.endpoints'
        """
    )
    
    parser.add_argument(
        '-u', '--url',
        required=True,
        help='Target URL to scan'
    )
    
    parser.add_argument(
        '-d', '--depth',
        type=int,
        default=1,
        help='Crawl depth (default: 1)'
    )
    
    parser.add_argument(
        '-o', '--output',
        help='Directory to save output files'
    )
    
    parser.add_argument(
        '--subdomains',
        action='store_true',
        help='Discover subdomains'
    )
    
    parser.add_argument(
        '--tech',
        action='store_true',
        help='Detect web technologies'
    )
    
    parser.add_argument(
        '--timeout',
        type=int,
        default=10,
        help='HTTP timeout in seconds (default: 10)'
    )
    
    parser.add_argument(
        '--threads',
        type=int,
        default=5,
        help='Concurrent worker threads (default: 5)'
    )
    
    parser.add_argument(
        '--json',
        action='store_true',
        help='Output results in raw JSON to stdout'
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
        results = forge.run(
            target=args.url,
            depth=args.depth,
            output_dir=args.output,
            discover_subdomains=args.subdomains,
            detect_tech=args.tech
        )
        
        if args.json:
            # Output pure JSON to stdout
            sys.stdout.write(json.dumps(results, indent=2, default=str) + "\n")
            sys.stdout.flush()
            
    except KeyboardInterrupt:
        sys.stderr.write("\n[!] Scan interrupted by user.\n")
        sys.exit(1)
    except Exception as e:
        sys.stderr.write(f"[!] Error: {e}\n")
        sys.exit(1)

if __name__ == "__main__":
    main()
