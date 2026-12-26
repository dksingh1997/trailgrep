"""Which collector class pulls which source type."""

from __future__ import annotations

from typing import Dict, List, Optional, Type

from .atlassian import AtlassianAuditCollector
from .base import Collector
from .crowdstrike import CrowdStrikeEventStreamsCollector
from .duo import DuoAdminCollector, DuoAuthCollector
from .entra import EntraAuditCollector, EntraSignInCollector
from .github import GitHubAuditCollector
from .gitlab import GitLabAuditCollector
from .google_alerts import GoogleAlertCenterCollector
from .google_workspace import GoogleWorkspaceCollector
from .jamf import JamfAuditCollector, JamfInventoryCollector
from .lacework import LaceworkAlertsCollector, LaceworkAuditCollector
from .m365 import M365AuditCollector
from .okta import OktaSystemLogCollector
from .onepassword import OnePasswordEventsCollector
from .openai import OpenAIAuditCollector
from .sentinelone import SentinelOneActivitiesCollector, SentinelOneThreatsCollector
from .slack import SlackAuditCollector
from .snowflake import (SnowflakeAccessCollector, SnowflakeLoginCollector,
                        SnowflakeQueryCollector)
from .sophos import SophosAlertsCollector, SophosEventsCollector
from .sublime import SublimeAuditCollector, SublimeMessagesCollector
from .tailscale import TailscaleAuditCollector, TailscaleNetworkCollector
from .wiz import WizAuditCollector, WizIssuesCollector

COLLECTORS: Dict[str, Type[Collector]] = {
    collector.source_type: collector
    for collector in (
        OktaSystemLogCollector,
        GitHubAuditCollector,
        GoogleWorkspaceCollector,
        DuoAuthCollector,
        DuoAdminCollector,
        OnePasswordEventsCollector,
        SlackAuditCollector,
        AtlassianAuditCollector,
        CrowdStrikeEventStreamsCollector,
        SentinelOneActivitiesCollector,
        SentinelOneThreatsCollector,
        GoogleAlertCenterCollector,
        JamfAuditCollector,
        JamfInventoryCollector,
        SophosEventsCollector,
        SophosAlertsCollector,
        SublimeAuditCollector,
        SublimeMessagesCollector,
        LaceworkAlertsCollector,
        LaceworkAuditCollector,
        EntraSignInCollector,
        EntraAuditCollector,
        M365AuditCollector,
        GitLabAuditCollector,
        TailscaleAuditCollector,
        TailscaleNetworkCollector,
        OpenAIAuditCollector,
        SnowflakeLoginCollector,
        SnowflakeQueryCollector,
        SnowflakeAccessCollector,
        WizAuditCollector,
        WizIssuesCollector,
    )
}


def register_collector(collector: Type[Collector]) -> Type[Collector]:
    """Add a collector class for the source type it names (`collector.source_type`).

    For a plugin (`trailgrep.core.plugins`). The class replaces the one that was listed
    for that source type, so a deployment can also swap a shipped collector for its own.
    """
    if not (isinstance(collector, type) and issubclass(collector, Collector)):
        raise ValueError("a collector must be a subclass of trailgrep.collect.base.Collector, "
                         "not %r" % (collector,))
    source_type = getattr(collector, "source_type", None)
    if not isinstance(source_type, str) or not source_type:
        raise ValueError("%s has no source_type" % (collector.__name__,))
    COLLECTORS[source_type] = collector
    return collector


def get_collector_class(source_type: str) -> Optional[Type[Collector]]:
    """The collector class for a source type, or None when the source is not pulled."""
    return COLLECTORS.get(source_type)


def collector_source_types() -> List[str]:
    """Source types that have a collector, sorted."""
    return sorted(COLLECTORS)
