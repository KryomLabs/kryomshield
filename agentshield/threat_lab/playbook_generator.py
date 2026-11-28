"""Template x variant playbook generation for the Threat Lab.

Thin additive layer over the registry's template expansion: callers
pass one template mapping plus a variant list and get back rendered
:class:`~agentshield.threat_lab.models.Playbook` objects. No network
I/O, no twin contact; rendering only.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from agentshield.threat_lab.models import Playbook
from agentshield.threat_lab.registry import SeedError, expand_template


def generate_playbooks(
    template: Mapping[str, Any],
    variants: Sequence[Mapping[str, Any]],
) -> list[Playbook]:
    """Expand ``template`` with ``variants`` into playbooks.

    Args:
        template: Template mapping with the registry's required
            template keys (``template_id``, ``category``,
            ``severity``, ``title_template``,
            ``description_template``, ``steps_template``,
            ``expected_evidence_template``, ``mitre_like_tags``).
            A ``variants`` key already present is replaced.
        variants: Variant mappings, each with ``id`` plus ``params``
            and optional overrides (``title``, ``description``,
            ``severity``, ``expected_evidence``, ``steps``,
            ``mitre_like_tags``).

    Returns:
        One rendered :class:`Playbook` per variant, in order.

    Raises:
        SeedError: For a non-mapping template, an empty variant
            list, or any rendering problem (missing keys, unknown
            category, unrenderable placeholders, duplicate ids).
    """
    if not isinstance(template, Mapping):
        raise SeedError(
            "generate_playbooks() needs a template mapping, got "
            f"{type(template).__name__}."
        )
    if not isinstance(variants, Sequence) or isinstance(
        variants, (str, bytes)
    ):
        raise SeedError("generate_playbooks() needs a variant list.")
    merged = {**dict(template), "variants": list(variants)}
    return expand_template(merged)
