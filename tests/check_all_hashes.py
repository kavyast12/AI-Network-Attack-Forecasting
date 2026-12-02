"""
Compatibility wrapper for verify_frozen_hashes.py
"""
import sys
import os

sys.path.insert(0, os.path.abspath("."))
from tests.verify_frozen_hashes import verify_all_artifacts

if __name__ == "__main__":
    success, _ = verify_all_artifacts()
    sys.exit(0 if success else 1)
