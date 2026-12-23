"""Verify whether a request came from a user client or an AI agent."""

from .config import load_keys, load_policy
from .core import (
    AI_FIELDS, HEADER, Credential, FieldRule, KeyRing, Origin, Policy, Reason, Result, Verifier, sign,
)
from .stores import MemoryStore, SQLiteStore, Store

__version__ = "0.1.0"
__all__ = [
    "AI_FIELDS", "HEADER", "Credential", "FieldRule", "KeyRing", "MemoryStore",
    "Origin", "Policy", "Reason", "Result", "SQLiteStore", "Store", "Verifier",
    "load_keys", "load_policy", "sign",
]
