"""
Web Crawling Engine
"""

import re
import time
from urllib.parse import urljoin, urlparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List, Set, Optional
import requests
from bs4 import BeautifulSoup

from ..config import Config

class Crawler:
    """Intelligent web crawler with depth and scope control"""
    
    def __init__(self, config: Config):
        self.config = config
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 ReconForge/0.2.0',
            'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
            'Accept-Language': 'en-US,en;q=0.5',
            'Accept-Encoding': 'gzip, deflate',
            'Connection': 'keep-alive',
        })
        self.visited = set()
        self.found_urls = set()
        self.base_domain = ""
        
    def crawl(self, start_url: str, depth: int = 1) -> List[str]:
        """Start crawling from target URL"""
        parsed = urlparse(start_url)
        self.base_domain = parsed.netloc.split(':')[0]
        self.visited.clear()
        self.found_urls.clear()
        
        self.found_urls.add(start_url)
        self._crawl_recursive(start_url, 0, depth)
        return sorted(self.found_urls)
    
    def _crawl_recursive(self, url: str, current_depth: int, max_depth: int):
        """Recursive crawling with depth control"""
        if current_depth > max_depth:
            return
        
        if url in self.visited:
            return
        
        self.visited.add(url)
        
        if not self.config.quiet:
            print(f"    ├── Crawling [depth={current_depth}]: {url}")
        
        html = self._fetch_url(url)
        if not html:
            return
        
        # Extract links from HTML
        links = self._extract_links(html, url)
        self.found_urls.update(links)
        
        # Crawl found links recursively (only within in-scope / same domain links)
        if current_depth < max_depth:
            in_scope_links = [l for l in links if self._is_in_scope(l)]
            with ThreadPoolExecutor(max_workers=self.config.threads) as executor:
                futures = {
                    executor.submit(self._crawl_recursive, link, current_depth + 1, max_depth): link
                    for link in in_scope_links
                }
                for future in as_completed(futures):
                    try:
                        future.result(timeout=30)
                    except Exception:
                        pass
    
    def _fetch_url(self, url: str) -> Optional[str]:
        """Fetch URL content with error handling"""
        try:
            response = self.session.get(
                url,
                timeout=self.config.timeout,
                allow_redirects=self.config.follow_redirects,
                verify=False
            )
            if response.status_code == 200:
                return response.text
        except Exception:
            pass
        return None
    
    def _is_in_scope(self, url: str) -> bool:
        """Check if URL belongs to target base domain or explicit scope"""
        try:
            parsed = urlparse(url)
            host = parsed.netloc.split(':')[0].lower()
            if not host:
                return False
            
            if self.config.scope_domains:
                return any(host == d or host.endswith('.' + d) for d in self.config.scope_domains)
            
            # Default: same domain or subdomain
            return host == self.base_domain or host.endswith('.' + self.base_domain)
        except Exception:
            return False
    
    def _extract_links(self, html: str, base_url: str) -> Set[str]:
        """Extract all links from HTML"""
        links = set()
        try:
            soup = BeautifulSoup(html, 'html.parser')
            
            # Extract from href and src attributes
            for tag in soup.find_all(['a', 'link', 'script', 'img', 'iframe', 'form']):
                if tag.name == 'form':
                    action = tag.get('action')
                    if action:
                        full_url = urljoin(base_url, action)
                        if self._is_valid_url(full_url):
                            links.add(full_url)
                    continue

                attr = 'href' if tag.name in ['a', 'link'] else 'src'
                link = tag.get(attr)
                if link:
                    full_url = urljoin(base_url, link)
                    if self._is_valid_url(full_url):
                        links.add(full_url)
            
            # Extract from onclick and data attributes
            for tag in soup.find_all(attrs={'onclick': True}):
                onclick = tag.get('onclick', '')
                urls = re.findall(r"['\"](https?://[^'\"]+|/[^'\"]+)['\"]", onclick)
                for u in urls:
                    full_url = urljoin(base_url, u)
                    if self._is_valid_url(full_url):
                        links.add(full_url)
                
        except Exception:
            pass
        
        return links
    
    def _is_valid_url(self, url: str) -> bool:
        """Check if URL is valid and should be parsed"""
        if not url:
            return False
        
        if not url.startswith(('http://', 'https://')):
            return False
        
        # Skip common non-crawlable media/archive extensions
        skip_extensions = (
            '.pdf', '.jpg', '.jpeg', '.png', '.gif', '.svg', '.ico',
            '.mp4', '.mp3', '.webm', '.avi', '.mov',
            '.zip', '.tar.gz', '.tgz', '.rar', '.7z',
            '.woff', '.woff2', '.ttf', '.eot'
        )
        clean_url = url.split('?')[0].split('#')[0].lower()
        if any(clean_url.endswith(ext) for ext in skip_extensions):
            return False
        
        return True
