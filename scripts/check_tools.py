"""Check availability of all 5 security scanning engines on this machine."""

import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
BACKEND_DIR = ROOT_DIR / "backend"
sys.path.insert(0, str(BACKEND_DIR))

from app.scanners import get_tools_availability


def main() -> int:
    tools = get_tools_availability()
    print("=== Zyron-AI Security Scanner Availability ===")
    for key, info in tools.items():
        status_label = "AVAILABLE" if info["available"] else "UNAVAILABLE"
        print(f"  [{status_label:11s}] {info['display_name']} ({info['category']}) -> {info['details']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
