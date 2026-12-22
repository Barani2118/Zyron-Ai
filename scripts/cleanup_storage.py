"""Clean up temporary scan scratch files while preserving uploaded originals and reports."""

import shutil
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
TEMP_DIR = ROOT_DIR / "storage" / "temp"


def main() -> int:
    removed = 0
    if TEMP_DIR.exists():
        for item in TEMP_DIR.iterdir():
            if item.name == ".gitkeep":
                continue
            if item.is_dir():
                shutil.rmtree(item, ignore_errors=True)
            else:
                item.unlink(missing_ok=True)
            removed += 1
    print(f"Cleaned {removed} temporary item(s) from {TEMP_DIR}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
