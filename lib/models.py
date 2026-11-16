"""Shared data models for findings and assets."""
from __future__ import annotations
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class Asset:
    id: str
    name: str
    ip_addresses: list[str]
    mac_addresses: list[str] = field(default_factory=list)
    asset_type: Optional[str] = None
    vendor: Optional[str] = None
    criticality: Optional[str] = None
    purdue_level: Optional[int] = None
    site_uuid: Optional[str] = None

    @property
    def primary_ip(self) -> Optional[str]:
        return self.ip_addresses[0] if self.ip_addresses else None

    @property
    def display_name(self) -> str:
        name = self.name or self.primary_ip or self.id
        if self.primary_ip and self.primary_ip not in name:
            return f"{name} ({self.primary_ip})"
        return name


@dataclass
class Finding:
    id: str
    finding_type: str          # "event", "vulnerability", "alert"
    severity: str              # CRITICAL, HIGH, MEDIUM, LOW, INFO
    title: str
    description: str
    first_seen: str
    last_seen: str
    source_asset: Optional[Asset] = None
    destination_asset: Optional[Asset] = None
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    protocol: Optional[str] = None
    port: Optional[int] = None
    cve_ids: list[str] = field(default_factory=list)
    policy_name: Optional[str] = None
    raw: dict = field(default_factory=dict)

    def candidate_assets(self) -> list[tuple[Asset, str]]:
        """Return (asset, role) pairs for quarantine candidate selection."""
        candidates = []
        if self.source_asset:
            candidates.append((self.source_asset, "source"))
        if self.destination_asset:
            candidates.append((self.destination_asset, "destination"))
        return candidates

    def recommended_asset(self) -> Optional[tuple[Asset, str, str]]:
        """Return (asset, role, reasoning) for the recommended quarantine target.

        Heuristic:
        - For network anomalies / unknown traffic: quarantine the source
        - For vulnerability findings: quarantine the asset
        - If source is IT (high purdue) and destination is OT (low purdue): quarantine source
        - If only one asset is known: quarantine that one
        """
        candidates = self.candidate_assets()
        if not candidates:
            return None

        if len(candidates) == 1:
            asset, role = candidates[0]
            return asset, role, "Only one asset identified in this finding."

        src, dst = candidates[0][0], candidates[1][0]

        if self.finding_type == "vulnerability":
            return src, "source", "Vulnerability is detected on this asset."

        # Prefer the asset with the lower Purdue level (closer to field devices)
        # or the source of the communication
        src_purdue = src.purdue_level or 99
        dst_purdue = dst.purdue_level or 99

        if src_purdue > dst_purdue:
            # Source is from a higher level (IT-side) talking DOWN to OT — quarantine source
            return src, "source", (
                f"Source (Purdue {src_purdue}) is communicating into a lower "
                f"Purdue level ({dst_purdue}) — likely lateral movement or IT→OT pivot."
            )

        # Default: quarantine the source of the communication
        return src, "source", (
            "Defaulting to source asset as quarantine target "
            "(originator of the suspicious communication)."
        )
