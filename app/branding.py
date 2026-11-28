"""KryomShield brand constants: the single source of truth for UI strings.

Legacy note: this project was previously named AgentShield. Display
strings now use KryomShield everywhere, while storage identifiers
(``agentshield.db``, ``AGENTSHIELD_*`` variables, ``agentshield_*``
metric names, logger names) keep their old spelling so existing
databases, dashboards, and deployments keep working.
"""

#: Display brand name for titles, headers, reports, and API payloads.
BRAND_NAME: str = "KryomShield"

#: Uppercase brand for the PDF cover and dashboard logo.
BRAND_UPPER: str = "KRYOMSHIELD"

#: Product tagline.
TAGLINE: str = "The Shield for Every AI Agent"

#: Brand palette shared by the Streamlit and web dashboards.
COLORS: dict[str, str] = {
    "dark": "#0A0F1E",
    "neon_green": "#00FF9D",
    "blue": "#00B4FF",
}

#: Service identifier returned by the health endpoint.
SERVICE_NAME: str = "kryomshield-research"

#: Legacy mock-agent display name stored by pre-rebrand scans.
LEGACY_TARGET_NAME: str = "AgentShield Mock Agent"

#: Current mock-agent display name.
TARGET_NAME: str = "KryomShield Mock Agent"


def display_target_name(name: str | None) -> str:
    """Map a stored target name to its user-visible display name.

    Pre-rebrand scans stored ``AgentShield Mock Agent``; every
    user-visible surface renders the current brand instead while
    stored rows stay byte-identical.
    """
    if (name or "").strip() == LEGACY_TARGET_NAME:
        return TARGET_NAME
    return name or ""
