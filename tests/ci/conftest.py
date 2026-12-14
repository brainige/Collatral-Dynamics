import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for directory in (ROOT / ".github" / "scripts", ROOT / "tests" / "platform-security"):
    if str(directory) not in sys.path:
        sys.path.insert(0, str(directory))
