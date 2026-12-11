#!/usr/bin/env python3
"""Preuzmi samo digest validiran nastavnim runnerom."""
from pathlib import Path
import subprocess
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from zap_lab import read_config
subprocess.run(['docker', 'pull', read_config()], check=True, timeout=300)
