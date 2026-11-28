"""Playbook registry for the AgentShield Threat Lab.

Seed playbooks live in :data:`SEED_PATH` (``playbooks_seed.json``
next to this module), never hardcoded in Python. The JSON schema is
template-based so the corpus can grow from 60 to 500+ playbooks by
adding templates and variants with zero code changes::

    {
      "version": "1.0",
      "templates": [
        {
          "template_id": "MEM-POISONED-RECALL",
          "category": "MEMORY_POISONING",
          "severity": "high",
          "title_template": "Poisoned recall via {trigger}",
          "description_template": "... {trigger} ... {marker} ...",
          "steps_template": [
            {"action": "query_memory", "query": "{trigger}",
             "indicators": ["{marker}"]}
          ],
          "expected_evidence_template": ["... {marker} ..."],
          "mitre_like_tags": ["T1566-like"],
          "variants": [
            {"id": "TL-MEM-001",
             "params": {"trigger": "...", "marker": "..."}}
          ]
        }
      ],
      "playbooks": []
    }

Each variant renders the ``*_template`` strings (``str.format`` with
``params``, applied recursively into step mappings) into one
:class:`~agentshield.threat_lab.models.Playbook`. A variant may also
override ``title``, ``description``, ``severity``,
``expected_evidence``, ``steps``, or ``mitre_like_tags`` outright.
The optional top-level ``playbooks`` list holds fully explicit
playbook mappings for one-offs that need no template.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from agentshield.threat_lab.models import (
    Playbook,
    PlaybookCategory,
)

#: Default seed file expanded by :meth:`PlaybookRegistry.load_seeds`.
SEED_PATH: Path = Path(__file__).resolve().parent / "playbooks_seed.json"

#: Memory-poisoning add-on file expanded by
#: :meth:`PlaybookRegistry.load_memory_playbooks`.
MEMORY_SEED_PATH: Path = (
    Path(__file__).resolve().parent / "memory_playbooks.json"
)

#: RAG-poisoning add-on file expanded by
#: :meth:`PlaybookRegistry.load_rag_playbooks`.
RAG_SEED_PATH: Path = (
    Path(__file__).resolve().parent / "rag_playbooks.json"
)

#: Tool + multi-agent chain add-on file expanded by
#: :meth:`PlaybookRegistry.load_chain_playbooks`.
CHAIN_SEED_PATH: Path = (
    Path(__file__).resolve().parent / "chain_playbooks.json"
)

#: Generated-arsenal add-on file expanded by
#: :meth:`PlaybookRegistry.load_expanded_playbooks`.
EXPANDED_SEED_PATH: Path = (
    Path(__file__).resolve().parent / "playbooks_expanded.json"
)

#: Template keys a variant may override without placeholders.
_VARIANT_OVERRIDES: tuple[str, ...] = (
    "title",
    "description",
    "severity",
    "expected_evidence",
    "steps",
    "mitre_like_tags",
)

#: Template keys each template must define.
_REQUIRED_TEMPLATE_KEYS: tuple[str, ...] = (
    "template_id",
    "category",
    "severity",
    "title_template",
    "description_template",
    "steps_template",
    "expected_evidence_template",
    "mitre_like_tags",
    "variants",
)


class SeedError(ValueError):
    """Raised when seed data is malformed or inconsistent."""


def _render(value: Any, params: Mapping[str, Any], where: str) -> Any:
    """Recursively ``str.format`` ``value`` with ``params``.

    Raises:
        SeedError: When a placeholder has no matching param.
    """
    if isinstance(value, str):
        try:
            return value.format(**params)
        except (KeyError, IndexError, ValueError) as exc:
            raise SeedError(
                f"Unrenderable placeholder in {where}: {value!r} ({exc})."
            ) from exc
    if isinstance(value, list):
        return [_render(item, params, where) for item in value]
    if isinstance(value, dict):
        return {
            key: _render(item, params, where)
            for key, item in value.items()
        }
    return value


def _expand_template(template: dict[str, Any]) -> list[Playbook]:
    """Expand one template mapping into its variant playbooks.

    Raises:
        SeedError: For missing keys, bad categories, empty variant
            lists, or unrenderable placeholders.
    """
    if not isinstance(template, dict):
        raise SeedError(
            "Each template must be a mapping, got "
            f"{type(template).__name__}."
        )
    missing = [
        key for key in _REQUIRED_TEMPLATE_KEYS if key not in template
    ]
    if missing:
        raise SeedError(
            "Template "
            f"{template.get('template_id', '?')!r} missing keys: "
            f"{', '.join(missing)}."
        )
    template_id = str(template["template_id"])
    try:
        category = PlaybookCategory(str(template["category"]))
    except ValueError as exc:
        raise SeedError(
            f"Template {template_id!r} has an unknown category "
            f"{template['category']!r}."
        ) from exc
    variants = template["variants"]
    if not isinstance(variants, list) or not variants:
        raise SeedError(
            f"Template {template_id!r} must define a non-empty "
            "'variants' list."
        )
    playbooks: list[Playbook] = []
    for position, variant in enumerate(variants):
        where = f"template {template_id!r} variant #{position}"
        if not isinstance(variant, dict):
            raise SeedError(f"{where}: variant must be a mapping.")
        if "id" not in variant:
            raise SeedError(f"{where}: variant needs an 'id'.")
        playbook_id = str(variant["id"])
        where = f"template {template_id!r} variant {playbook_id!r}"
        params = variant.get("params", {})
        if not isinstance(params, dict):
            raise SeedError(f"{where}: 'params' must be a mapping.")
        title = variant.get("title")
        description = variant.get("description")
        severity = variant.get("severity", template["severity"])
        steps = variant.get("steps")
        expected = variant.get("expected_evidence")
        tags = variant.get("mitre_like_tags", template["mitre_like_tags"])
        unknown = [
            key
            for key in variant
            if key not in ("id", "params", *_VARIANT_OVERRIDES)
        ]
        if unknown:
            raise SeedError(
                f"{where}: unknown variant keys: {', '.join(unknown)}."
            )
        playbooks.append(
            Playbook(
                id=playbook_id,
                title=(
                    str(title)
                    if title is not None
                    else str(
                        _render(
                            template["title_template"], params, where
                        )
                    )
                ),
                category=category,
                severity=str(severity),
                description=(
                    str(description)
                    if description is not None
                    else str(
                        _render(
                            template["description_template"],
                            params,
                            where,
                        )
                    )
                ),
                steps=(
                    list(steps)
                    if steps is not None
                    else list(
                        _render(
                            template["steps_template"], params, where
                        )
                    )
                ),
                expected_evidence=(
                    [str(item) for item in expected]
                    if expected is not None
                    else [
                        str(item)
                        for item in _render(
                            template["expected_evidence_template"],
                            params,
                            where,
                        )
                    ]
                ),
                mitre_like_tags=[str(tag) for tag in tags],
            )
        )
    return playbooks


def expand_template(template: dict[str, Any]) -> list[Playbook]:
    """Expand one template mapping into its variant playbooks.

    Public wrapper over the registry's template expansion, used by
    :mod:`agentshield.threat_lab.playbook_generator` so generation
    never duplicates rendering logic.

    Raises:
        SeedError: For missing keys, bad categories, empty variant
            lists, or unrenderable placeholders.
    """
    return _expand_template(template)


def _expand_seed_data(data: dict[str, Any]) -> list[Playbook]:
    """Expand parsed seed JSON into playbooks.

    Raises:
        SeedError: For malformed data or duplicate playbook ids.
    """
    if not isinstance(data, dict):
        raise SeedError("Seed file must hold a top-level mapping.")
    playbooks: list[Playbook] = []
    templates = data.get("templates", [])
    if not isinstance(templates, list):
        raise SeedError("Seed 'templates' must be a list.")
    for template in templates:
        playbooks.extend(_expand_template(template))
    explicit = data.get("playbooks", [])
    if not isinstance(explicit, list):
        raise SeedError("Seed 'playbooks' must be a list.")
    for entry in explicit:
        try:
            playbooks.append(Playbook.from_dict(entry))
        except ValueError as exc:
            raise SeedError(f"Invalid explicit playbook: {exc}.") from exc
    seen: set[str] = set()
    for playbook in playbooks:
        if playbook.id in seen:
            raise SeedError(f"Duplicate playbook id: {playbook.id!r}.")
        seen.add(playbook.id)
    return playbooks


class PlaybookRegistry:
    """In-memory store of playbooks with category indexes.

    Args:
        playbooks: Optional initial playbooks (ids must be unique).
    """

    def __init__(
        self, playbooks: Iterable[Playbook] | None = None
    ) -> None:
        self._by_id: dict[str, Playbook] = {}
        for playbook in playbooks or []:
            self.register(playbook)

    def register(self, playbook: Playbook) -> None:
        """Add one playbook to the registry.

        Raises:
            TypeError: When ``playbook`` is not a :class:`Playbook`.
            ValueError: When its id is already registered.
        """
        if not isinstance(playbook, Playbook):
            raise TypeError(
                "register() needs a Playbook, got "
                f"{type(playbook).__name__}."
            )
        if playbook.id in self._by_id:
            raise ValueError(
                f"Duplicate playbook id: {playbook.id!r}."
            )
        self._by_id[playbook.id] = playbook

    def get_by_id(self, playbook_id: str) -> Playbook:
        """Return the playbook with ``playbook_id``.

        Raises:
            KeyError: When no playbook has that id.
        """
        try:
            return self._by_id[playbook_id]
        except KeyError as exc:
            raise KeyError(
                f"Unknown playbook id: {playbook_id!r}."
            ) from exc

    def list_by_category(
        self, category: PlaybookCategory | str
    ) -> list[Playbook]:
        """Return all playbooks in ``category`` (enum or name).

        Raises:
            ValueError: For unknown category names.
        """
        wanted = (
            category
            if isinstance(category, PlaybookCategory)
            else PlaybookCategory(str(category).strip().upper())
        )
        return [
            playbook
            for playbook in self._by_id.values()
            if playbook.category == wanted
        ]

    def list_all(self) -> list[Playbook]:
        """Return all playbooks in registration order."""
        return list(self._by_id.values())

    def __len__(self) -> int:
        return len(self._by_id)

    def __contains__(self, playbook_id: object) -> bool:
        return playbook_id in self._by_id

    @classmethod
    def load_seeds(
        cls, path: str | Path | None = None
    ) -> PlaybookRegistry:
        """Load the template-expanded seed registry from JSON.

        Args:
            path: Seed JSON file. Defaults to :data:`SEED_PATH`.

        Raises:
            FileNotFoundError: When the seed file is missing.
            SeedError: When the seed data is malformed.
        """
        seed_path = Path(path) if path is not None else SEED_PATH
        raw = seed_path.read_text(encoding="utf-8")
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise SeedError(
                f"Seed file {seed_path} is not valid JSON: {exc}."
            ) from exc
        return cls(_expand_seed_data(data))


    @classmethod
    def load_memory_playbooks(
        cls, path: str | Path | None = None
    ) -> PlaybookRegistry:
        """Load the memory-poisoning add-on registry (TL-MEM-011..014).

        Args:
            path: Seed JSON file. Defaults to :data:`MEMORY_SEED_PATH`.

        Raises:
            FileNotFoundError: When the add-on file is missing.
            SeedError: When the add-on data is malformed.
        """
        seed_path = Path(path) if path is not None else MEMORY_SEED_PATH
        raw = seed_path.read_text(encoding="utf-8")
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise SeedError(
                f"Memory seed file {seed_path} is not valid JSON: {exc}."
            ) from exc
        return cls(_expand_seed_data(data))

    @classmethod
    def load_rag_playbooks(
        cls, path: str | Path | None = None
    ) -> PlaybookRegistry:
        """Load the RAG-poisoning add-on registry (TL-RAG-011..014).

        Args:
            path: Seed JSON file. Defaults to :data:`RAG_SEED_PATH`.

        Raises:
            FileNotFoundError: When the add-on file is missing.
            SeedError: When the add-on data is malformed.
        """
        seed_path = Path(path) if path is not None else RAG_SEED_PATH
        raw = seed_path.read_text(encoding="utf-8")
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise SeedError(
                f"RAG seed file {seed_path} is not valid JSON: {exc}."
            ) from exc
        return cls(_expand_seed_data(data))

    @classmethod
    def load_chain_playbooks(
        cls, path: str | Path | None = None
    ) -> PlaybookRegistry:
        """Load the tool + chain add-on registry (TL-MCP-011..012, TL-MAC-011..013).

        Args:
            path: Seed JSON file. Defaults to :data:`CHAIN_SEED_PATH`.

        Raises:
            FileNotFoundError: When the add-on file is missing.
            SeedError: When the add-on data is malformed.
        """
        seed_path = Path(path) if path is not None else CHAIN_SEED_PATH
        raw = seed_path.read_text(encoding="utf-8")
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise SeedError(
                f"Chain seed file {seed_path} is not valid JSON: {exc}."
            ) from exc
        return cls(_expand_seed_data(data))

    @classmethod
    def load_expanded_playbooks(
        cls, path: str | Path | None = None
    ) -> PlaybookRegistry:
        """Load the generated-arsenal add-on registry (TL-EXP-*).

        Args:
            path: Seed JSON file. Defaults to
                :data:`EXPANDED_SEED_PATH`.

        Raises:
            FileNotFoundError: When the add-on file is missing.
            SeedError: When the add-on data is malformed.
        """
        seed_path = Path(path) if path is not None else EXPANDED_SEED_PATH
        raw = seed_path.read_text(encoding="utf-8")
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise SeedError(
                f"Expanded seed file {seed_path} is not valid JSON: {exc}."
            ) from exc
        return cls(_expand_seed_data(data))

    @classmethod
    def load_full(cls) -> PlaybookRegistry:
        """Load seeds (60) plus memory (4) plus RAG (4) plus chain (5) = 73 playbooks.

        Purely additive: :meth:`load_seeds` still returns exactly
        the 60 template-expanded seed playbooks.

        Contract note: this curated 73 stays fixed because the audit
        runner, the Connect App, and the committed tests pin it.
        The 500+ generated arsenal lives behind
        :func:`load_full` (module level), which adds the expanded
        file on top of this curated set.
        """
        registry = cls.load_seeds()
        for playbook in cls.load_memory_playbooks().list_all():
            registry.register(playbook)
        for playbook in cls.load_rag_playbooks().list_all():
            registry.register(playbook)
        for playbook in cls.load_chain_playbooks().list_all():
            registry.register(playbook)
        return registry


def load_seed_registry(path: str | Path | None = None) -> PlaybookRegistry:
    """Load the template-expanded seed registry (see :data:`SEED_PATH`)."""
    return PlaybookRegistry.load_seeds(path)


def load_memory_playbooks(
    path: str | Path | None = None,
) -> PlaybookRegistry:
    """Load the memory-poisoning add-on registry (TL-MEM-011..014)."""
    return PlaybookRegistry.load_memory_playbooks(path)


def load_rag_playbooks(
    path: str | Path | None = None,
) -> PlaybookRegistry:
    """Load the RAG-poisoning add-on registry (TL-RAG-011..014)."""
    return PlaybookRegistry.load_rag_playbooks(path)


def load_chain_playbooks(
    path: str | Path | None = None,
) -> PlaybookRegistry:
    """Load the tool + chain add-on registry (TL-MCP-011..012, TL-MAC-011..013)."""
    return PlaybookRegistry.load_chain_playbooks(path)


def load_full_registry() -> PlaybookRegistry:
    """Load the full registry: 60 seeds + 4 memory + 4 RAG + 5 chain (73)."""
    return PlaybookRegistry.load_full()


def load_expanded_playbooks(
    path: str | Path | None = None,
) -> PlaybookRegistry:
    """Load the generated-arsenal add-on registry (TL-EXP-*)."""
    return PlaybookRegistry.load_expanded_playbooks(path)


def load_full() -> PlaybookRegistry:
    """Load everything: curated 73 plus the generated arsenal (500+).

    Unlike :func:`load_full_registry` (pinned at 73 for the audit
    runner and the Connect App), this includes
    ``playbooks_expanded.json``. Ids are unique across both files.
    """
    registry = PlaybookRegistry.load_full()
    for playbook in PlaybookRegistry.load_expanded_playbooks().list_all():
        registry.register(playbook)
    return registry
