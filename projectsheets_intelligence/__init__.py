"""ProjectSheets Intelligence — autonomous project intelligence & coordination."""
from .core import (SCHEMA_VERSION, STAGES, Agent, IntelligenceError, Project, Store)

__all__ = ["SCHEMA_VERSION", "STAGES", "Agent", "IntelligenceError", "Project", "Store"]
__version__ = "0.2.0"
