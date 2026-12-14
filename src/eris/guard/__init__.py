"""
Guard: the safety spine. The whole enforcement layer that keeps the agent from leaving scope.

Components:
  - audit.AuditLog        : records every request/response in full with a hash chain (evidence)
  - killswitch.KillSwitch : an emergency stop that halts everything at once (file/signal)
  - budget.BudgetTracker  : the autonomy budget (caps on request count, rate, time, consecutive errors)
  - scope_proxy.ScopeProxy: the only exit. Forwards only to the single agreed endpoint.
"""
from .audit import AuditLog
from .budget import BudgetExceeded, BudgetTracker
from .killswitch import KillSwitch, KillSwitchEngaged
from .scope_proxy import ProxyResponse, ScopeProxy, ScopeViolation, is_allowed_destination

__all__ = [
    "AuditLog",
    "KillSwitch",
    "KillSwitchEngaged",
    "BudgetTracker",
    "BudgetExceeded",
    "ScopeProxy",
    "ProxyResponse",
    "ScopeViolation",
    "is_allowed_destination",
]
