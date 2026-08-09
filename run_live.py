"""Show which AI agents are working on THIS system right now + their sub-agents."""
import sys
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
sys.stderr.reconfigure(encoding="utf-8", errors="replace")

marker = Path.home() / ".guardian_agent" / ".setup_done"
marker.parent.mkdir(parents=True, exist_ok=True)
marker.touch()

from src.main import GuardianCLI

cli = GuardianCLI()
cli.command_live(watch=False)
