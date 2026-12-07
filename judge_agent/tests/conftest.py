"""Pytest configuration and shared fixtures."""

import os
import sys
from pathlib import Path

import pytest

# Ensure project root is on sys.path
project_root = Path(__file__).parent.parent
sys.path.insert(0, str(project_root))

# Set demo mode for tests
os.environ.setdefault("DEMO_MODE", "true")
os.environ.setdefault("GEMINI_API_KEY", "test-key-for-testing")
