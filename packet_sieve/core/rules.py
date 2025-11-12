
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

class RuleError(Exception): pass

def _compile_pattern(v: Any):
    if isinstance(v, str) and len(v) >= 2 and v.startswith('/') and v.endswith('/'):
        return re.compile(v[1:-1])
    return v

def _match_value(actual, expected):
    if hasattr(expected, "search"):
        try:
            s = str(actual) if not isinstance(actual, (bytes, bytearray)) else actual.decode(errors="ignore")
        except Exception:
            s = str(actual)
        return bool(expected.search(s))
    if isinstance(expected, (bool, int)): return actual == expected
    if isinstance(expected, str): return str(actual) == expected
    if isinstance(expected, list): return any(_match_value(actual, item) for item in expected)
    return False

@dataclass
class Rule:
    when: Dict[str, Any]
    action: str
    note: Optional[str] = None
    _compiled: Dict[str, Any] = field(default_factory=dict, init=False, repr=False)
    hits: int = 0
    def compile(self):
        self._compiled = {k: _compile_pattern(v) for k, v in self.when.items()}
        self.action = self.action.lower().strip()
        if self.action not in ("accept", "drop"):
            raise RuleError(f"Unsupported action: {self.action}")
        return self
    def matches(self, ctx: Dict[str, Any]) -> bool:
        for key, expected in self._compiled.items():
            parts = key.split(".")
            cur = ctx
            for p in parts:
                if isinstance(cur, dict) and p in cur:
                    cur = cur[p]
                else:
                    return False
            if not _match_value(cur, expected):
                return False
        return True

@dataclass
class Policy:
    default: str = "accept"
    rules: List[Rule] = field(default_factory=list)
    def decide(self, ctx: Dict[str, Any]) -> str:
        for r in self.rules:
            if r.matches(ctx):
                r.hits += 1
                return r.action
        return self.default
    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "Policy":
        if "default" not in d: raise RuleError("Config missing 'default'")
        rules_data = d.get("rules", [])
        rules = [Rule(when=rd.get("when", {}), action=rd.get("action", "drop"), note=rd.get("note")).compile()
                 for rd in rules_data]
        default = d["default"].lower().strip()
        if default not in ("accept", "drop"):
            raise RuleError("default must be 'accept' or 'drop'")
        return cls(default=default, rules=rules)
