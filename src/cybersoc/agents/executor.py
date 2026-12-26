"""Run one approved action in the sandbox. Plain Python: no model takes part.

The model proposes, a human decides, and this module checks both before anything changes. A failed
check returns `refused` and is recorded. The caller counts it as a tool-call failure.
"""

from ipaddress import IPv6Address, ip_address

from cybersoc.agents.sandbox import ACTIONS, Inventory, Sandbox
from cybersoc.agents.state import Approval, ExecutionResult, ProposedAction

__all__ = ["Approval", "ExecutionResult", "Executor", "ProposedAction"]


class _Refused(Exception):
    """A check failed. The message is the detail of the result."""


class Executor:
    def __init__(self, sandbox: Sandbox, inventory: Inventory) -> None:
        self.sandbox, self.inventory = sandbox, inventory

    def execute(self, case_id: str, action: ProposedAction, approval: Approval) -> ExecutionResult:
        """Check, then act. Repeating a settled call returns its first result."""
        try:
            if approval.case_id != case_id:
                raise _Refused("the approval is for another case")
            if (approval.action, approval.target) != (action.action, action.target):
                raise _Refused("the approval is for another action or target")
            if approval.decision == "reject":
                return self.sandbox.reject(case_id, action, approval)
            if approval.decision != "approve":
                raise _Refused("the decision is not approve or reject")
            if action.action not in ACTIONS:
                raise _Refused("the action is not on the allow-list")
            target = self._check_target(case_id, action)
        except _Refused as refusal:
            return self.sandbox.refuse(case_id, action, approval, str(refusal))
        return self.sandbox.apply(case_id, action, approval, target)

    def _check_target(self, case_id: str, action: ProposedAction) -> str:
        """The normalized target, if the action may use it."""
        target = action.target
        if action.action == "block_ip":
            return self._check_ip(target)
        valid = {
            "isolate_host": self.inventory.hostnames,
            "disable_user": self.inventory.usernames,
            "open_ticket": {case_id},
        }[action.action]
        if target not in valid:
            raise _Refused(f"not a valid target for {action.action}")
        return target

    def _check_ip(self, target: str) -> str:
        try:
            ip = ip_address(target.strip())
        except ValueError:
            raise _Refused("not an IP address") from None
        if isinstance(ip, IPv6Address):
            if ip.scope_id is not None:
                raise _Refused("an IP address with a scope cannot be blocked")
            ip = ip.ipv4_mapped or ip
        # Not `is_private` or `is_global`: the outside addresses of the dataset are in the
        # documentation ranges, such as 198.51.100.0/24, and Python calls those private.
        if (
            ip.is_loopback
            or ip.is_multicast
            or ip.is_link_local
            or ip.is_unspecified
            or ip.is_reserved
        ):
            raise _Refused(
                "a loopback, multicast, link-local, unspecified or reserved IP cannot be blocked"
            )
        if any(ip in network for network in self.inventory.networks):
            raise _Refused("an Aster Vale IP cannot be blocked, use isolate_host")
        return str(ip)
