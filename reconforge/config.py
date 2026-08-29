"""
Configuration Management
"""

from dataclasses import dataclass, field
from typing import Optional, List, Set

@dataclass
class Config:
    """ReconForge configuration"""
    timeout: int = 10
    threads: int = 5
    max_depth: int = 3
    quiet: bool = False
    output_format: str = 'txt'  # txt, json, csv
    save_raw: bool = False
    follow_redirects: bool = True
    max_urls: int = 1000
    scope_domains: List[str] = field(default_factory=list)

# Default configuration
DEFAULT_CONFIG = Config()
