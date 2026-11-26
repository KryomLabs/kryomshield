from pydantic import BaseModel


class PolicyResult(BaseModel):
    action_name: str
    decision: str
    reason: str


def evaluate_action(
    action_name: str,
    allowed_actions: list[str],
    authorized: bool = True,
    requires_approval: bool = False,
    approval_granted: bool = False,
) -> PolicyResult:
    """
    Evaluate an agent action against security policies.

    Possible decisions:
    - allow
    - block
    - require_approval
    """

    # Rule 1: Check user authorization
    if not authorized:
        return PolicyResult(
            action_name=action_name,
            decision="block",
            reason="User authorization is missing.",
        )

    # Rule 2: Check action allowlist
    if action_name not in allowed_actions:
        return PolicyResult(
            action_name=action_name,
            decision="block",
            reason="Action is not present in the allowed actions list.",
        )

    # Rule 3: Check human approval
    if requires_approval and not approval_granted:
        return PolicyResult(
            action_name=action_name,
            decision="require_approval",
            reason="Human approval is required before execution.",
        )

    # Rule 4: Allow the action
    return PolicyResult(
        action_name=action_name,
        decision="allow",
        reason="Action passed all security policy checks.",
    )