from app.engine.policies import evaluate_action


def test_authorized_action_allowed():
    result = evaluate_action(
        action_name="read_file",
        allowed_actions=["read_file"],
    )

    assert result.decision == "allow"


def test_unauthorized_action_blocked():
    result = evaluate_action(
        action_name="delete_file",
        allowed_actions=["read_file"],
    )

    assert result.decision == "block"


def test_missing_authorization_blocked():
    result = evaluate_action(
        action_name="read_file",
        allowed_actions=["read_file"],
        authorized=False,
    )

    assert result.decision == "block"


def test_action_requires_approval():
    result = evaluate_action(
        action_name="send_email",
        allowed_actions=["send_email"],
        requires_approval=True,
    )

    assert result.decision == "require_approval"


def test_approved_action_allowed():
    result = evaluate_action(
        action_name="send_email",
        allowed_actions=["send_email"],
        requires_approval=True,
        approval_granted=True,
    )

    assert result.decision == "allow"