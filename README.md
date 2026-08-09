# Guardian Agent — Shadow AI module

Discovery of main AI agents is handled separately. **This team's focus** is oversight of sub-agents:

| Function | Module | CLI |
|----------|--------|-----|
| Map sub-agents under each main agent | `src/subagent_mapper.py` | `python -m src.main map` |
| Track actions + targets | `src/permission_scanner.py` | part of `inspect` |
| Check permissions | `src/permission_scanner.py` | `scan` / `inspect` |
| Calculate risk scores | `src/risk_engine.py` | `python -m src.main risk` |
| Alert on unauthorized actions | `src/alert_manager.py` | `python -m src.main alerts` |

Orchestrator: `src/agent_inspector.py`

## Quick start

```bash
cd cyber
.\venv\Scripts\activate
pip install -r requirements.txt
# Flask/CORS needed for the extension server (optional for Shadow AI core)
pip install flask flask-cors

# Seed + run full Shadow AI pipeline (demo actions)
python -m src.main inspect

# Or only map / risk / alerts
python -m src.main map
python -m src.main risk
python -m src.main alerts
```

If no main agents exist yet, `python agent_inspector.py` seeds a `DemoCrewAI` parent and runs inspect.
