"""Tenable OT Security GraphQL API client.

Auth: X-APIKeys: key=<api_key>  (documented header for appliance + EM GraphQL)
"""
from __future__ import annotations
import logging
from typing import Any, Optional
from .models import Asset, Finding
from .http_client import post_json, HTTPError

log = logging.getLogger(__name__)

# ── GraphQL fragments ─────────────────────────────────────────────────────────

_ASSET_FRAGMENT = """
fragment AssetFields on Asset {
  id
  name
  ips { nodes }
  macs { nodes }
  type
  vendor
  criticality
  purdueLevel
}
"""

_GQL_LIST_SITES = """
query ListSites {
  systemInfo {
    site {
      machineId
      name
      host
    }
  }
}
"""

_GQL_GET_EVENT = _ASSET_FRAGMENT + """
query GetEvent($id: ID!) {
  event(id: $id) {
    id
    type
    severity
    srcIP
    dstIP
    protocol
    port
    srcAssets { nodes { ...AssetFields } }
    dstAssets { nodes { ...AssetFields } }
  }
}
"""

# values: JSON scalar doesn't accept typed variables — IDs are inlined into the query string.

def _GQL_GET_POLICY_FINDING(finding_id: str) -> str:
    safe_id = finding_id.replace('"', "")
    return f"""{{
  policyFindings(filter: {{field: id, op: Equal, values: ["{safe_id}"]}}, first: 1) {{
    nodes {{
      id
      severity
      policyTitle
      pluginName
      pluginDescription
      firstHitTime
      lastHitTime
      srcIps
      dstIps
      srcAssets {{
        nodes {{
          id
          name
          ips {{ nodes }}
          macs {{ nodes }}
          type
          vendor
          criticality
          purdueLevel
        }}
      }}
      dstAssets {{
        nodes {{
          id
          name
          ips {{ nodes }}
          macs {{ nodes }}
          type
          vendor
          criticality
          purdueLevel
        }}
      }}
    }}
  }}
}}"""


def _GQL_GET_FINDING(finding_id: str) -> str:
    safe_id = finding_id.replace('"', "")
    return f"""{{
  findings(filter: {{field: findingId, op: Equal, values: ["{safe_id}"]}}, first: 1) {{
    nodes {{
      id
      status
      firstHit
      lastHit
      protocol
      port
      asset {{
        id
        name
        ips {{ nodes }}
        macs {{ nodes }}
        type
        vendor
        criticality
        purdueLevel
      }}
      plugin {{
        id
        name
        severity
        details {{ description solution }}
      }}
    }}
  }}
}}"""

_GQL_GET_ASSET = _ASSET_FRAGMENT + """
query GetAsset($id: ID!) {
  asset(id: $id) { ...AssetFields }
}
"""


class TenableOTError(Exception):
    pass


class TenableOTClient:
    def __init__(
        self,
        url: str,
        api_key: str = "",
        username: str = "",
        password: str = "",
        verify_tls: bool = False,
        site_uuid: str = "",
    ):
        self.base_url = url.rstrip("/")
        self.graphql_url = f"{self.base_url}/graphql"
        self.verify = verify_tls
        self.site_uuid = site_uuid
        self._api_key: Optional[str] = None

        if api_key:
            self._api_key = api_key
        elif username and password:
            # Username/password not supported on direct ICP API — API key required
            raise TenableOTError(
                "Tenable OT Security requires an API key (OT_API_KEY). "
                "Username/password auth is not supported on the direct API."
            )
        else:
            raise TenableOTError(
                "OT_API_KEY must be set."
            )

    # ── Auth ──────────────────────────────────────────────────────────────────

    def _headers(self) -> dict:
        return {
            "X-APIKeys": f"key={self._api_key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }

    # ── Core request ─────────────────────────────────────────────────────────

    def _gql(self, query: str, variables: dict | None = None) -> Any:
        payload: dict = {"query": query}
        if variables:
            payload["variables"] = variables

        try:
            body = post_json(self.graphql_url, payload, headers=self._headers())
        except HTTPError as exc:
            if exc.status == 401:
                raise TenableOTError(
                    "Unauthorized — check OT_API_KEY in .env file.\n"
                    "The key must be a Tenable OT Security API key (Settings → Users → API Keys)."
                ) from exc
            raise TenableOTError(f"HTTP request failed: {exc}") from exc

        if "errors" in body and body.get("data") is None:
            msgs = [e.get("message", str(e)) for e in body["errors"]]
            raise TenableOTError("GraphQL errors:\n" + "\n".join(f"  • {m}" for m in msgs))

        return body.get("data", {})

    # ── API methods ──────────────────────────────────────────────────────────

    def list_recent_findings(self, limit: int = 20) -> list[dict]:
        """Return recent Active/Resurfaced policy findings sorted by last hit time descending."""
        query = """{
  policyFindings(
    first: %d
    sort: [
      {field: severity, direction: DescNullLast}
      {field: lastHitTime, direction: DescNullLast}
    ]
    filter: {field: status, op: In, values: ["Active", "Resurfaced"]}
  ) {
    nodes {
      id
      severity
      status
      policyTitle
      lastHitTime
      srcIps
      dstIps
      srcAssets { nodes { name } }
      dstAssets { nodes { name } }
    }
  }
}""" % limit
        try:
            data = self._gql(query)
            return data.get("policyFindings", {}).get("nodes", [])
        except TenableOTError:
            return []

    def resolve_finding(self, finding_id: str, comment: str | None = None) -> bool:
        """Resolve a policy finding in OT Security by ID. Returns True if resolved."""
        safe_id = finding_id.replace('"', "")
        safe_comment = comment.replace("\\", "\\\\").replace('"', '\\"') if comment else None
        comment_arg = f', comment: "{safe_comment}"' if safe_comment else ""
        mutation = f"""mutation {{
  resolveFindings(
    filter: {{ field: id, op: Equal, values: ["{safe_id}"] }}
    {comment_arg}
  ) {{
    totalResolved
  }}
}}"""
        data = self._gql(mutation)
        return bool(data and (data.get("resolveFindings") or {}).get("totalResolved", 0) > 0)

    def list_active_findings_for_ip(self, ip: str) -> list[dict]:
        """Return active/resurfaced policy findings where ip appears as source or destination."""
        safe_ip = ip.replace('"', "")
        query = f"""{{
  policyFindings(
    filter: {{ field: srcIps, op: Contains, values: ["{safe_ip}"] }}
    sort: [{{field: lastHitTime, direction: DescNullLast}}]
    first: 10
  ) {{
    nodes {{ id status policyTitle lastHitTime }}
  }}
}}"""
        try:
            data = self._gql(query)
            return data.get("policyFindings", {}).get("nodes", []) or []
        except TenableOTError:
            return []

    def list_sites(self) -> list[dict]:
        """Return the local ICP as a single-element list (compatible with multi-site interface)."""
        data = self._gql(_GQL_LIST_SITES)
        site = data.get("systemInfo", {}).get("site", {})
        if not site:
            return []
        return [{
            "id": site.get("machineId", ""),
            "name": site.get("name", ""),
            "host": site.get("host", ""),
            "version": "",
            "lastSeen": "",
        }]

    _PURDUE_MAP = {"Level0": 0, "Level1": 1, "Level2": 2, "Level3": 3, "Level4": 4, "Level5": 5, "DMZ": 35}

    def _build_asset(self, raw: dict | None) -> Optional[Asset]:
        if not raw:
            return None
        ips = (raw.get("ips") or {}).get("nodes") or []
        macs = (raw.get("macs") or {}).get("nodes") or []
        # Strip "Criticality" suffix from enum values like "MediumCriticality"
        criticality = raw.get("criticality") or ""
        if criticality.endswith("Criticality"):
            criticality = criticality[: -len("Criticality")]
        # Convert "LevelN" string to integer
        purdue_raw = raw.get("purdueLevel")
        purdue_level = self._PURDUE_MAP.get(purdue_raw) if isinstance(purdue_raw, str) else purdue_raw
        return Asset(
            id=raw.get("id", ""),
            name=raw.get("name", "") or "",
            ip_addresses=ips,
            mac_addresses=macs,
            asset_type=raw.get("type"),
            vendor=raw.get("vendor"),
            criticality=criticality or None,
            purdue_level=purdue_level,
            site_uuid=self.site_uuid,
        )

    def get_finding(self, finding_id: str, site_uuid: str = "") -> Finding:
        """Fetch a finding by ID, trying event → policyFinding → vuln-finding."""
        # 1. Try as a network event (UUID format IDs)
        try:
            return self._get_event(finding_id)
        except TenableOTError as err:
            log.debug("Not an event: %s", err)

        # 2. Try as a policy finding
        try:
            return self._get_policy_finding(finding_id)
        except TenableOTError as err:
            log.debug("Not a policy finding: %s", err)

        # 3. Try as a vulnerability/plugin finding
        try:
            return self._get_vuln_finding(finding_id)
        except TenableOTError as err:
            log.debug("Not a vuln finding: %s", err)

        raise TenableOTError(
            f"Finding {finding_id!r} not found as event, policy finding, or vulnerability finding."
        )

    def _get_event(self, finding_id: str) -> Finding:
        data = self._gql(_GQL_GET_EVENT, {"id": finding_id})
        raw = data.get("event")
        if not raw:
            raise TenableOTError("event not found")

        src_assets = (raw.get("srcAssets") or {}).get("nodes") or []
        dst_assets = (raw.get("dstAssets") or {}).get("nodes") or []

        return Finding(
            id=raw["id"],
            finding_type="event",
            severity=raw.get("severity", "UNKNOWN"),
            title=raw.get("type", "Network Event"),
            description="",
            first_seen="",
            last_seen="",
            source_asset=self._build_asset(src_assets[0] if src_assets else None),
            destination_asset=self._build_asset(dst_assets[0] if dst_assets else None),
            source_ip=raw.get("srcIP"),
            destination_ip=raw.get("dstIP"),
            protocol=raw.get("protocol"),
            port=raw.get("port"),
            raw=raw,
        )

    def _get_policy_finding(self, finding_id: str) -> Finding:
        data = self._gql(_GQL_GET_POLICY_FINDING(finding_id))
        nodes = (data.get("policyFindings") or {}).get("nodes") or []
        if not nodes:
            raise TenableOTError("policyFinding not found")
        raw = nodes[0]

        src_assets = (raw.get("srcAssets") or {}).get("nodes") or []
        dst_assets = (raw.get("dstAssets") or {}).get("nodes") or []

        return Finding(
            id=raw["id"],
            finding_type="policy_finding",
            severity=raw.get("severity", "UNKNOWN"),
            title=raw.get("policyTitle") or raw.get("pluginName") or "Policy Finding",
            description=raw.get("pluginDescription") or "",
            first_seen=raw.get("firstHitTime") or "",
            last_seen=raw.get("lastHitTime") or "",
            source_asset=self._build_asset(src_assets[0] if src_assets else None),
            destination_asset=self._build_asset(dst_assets[0] if dst_assets else None),
            source_ip=raw.get("srcIps"),
            destination_ip=raw.get("dstIps"),
            raw=raw,
        )

    def _get_vuln_finding(self, finding_id: str) -> Finding:
        data = self._gql(_GQL_GET_FINDING(finding_id))
        nodes = (data.get("findings") or {}).get("nodes") or []
        if not nodes:
            raise TenableOTError("finding not found")
        raw = nodes[0]

        plugin = raw.get("plugin") or {}
        details = plugin.get("details") or {}
        asset = self._build_asset(raw.get("asset"))

        return Finding(
            id=raw["id"],
            finding_type="vulnerability",
            severity=plugin.get("severity", "UNKNOWN"),
            title=plugin.get("name", "Vulnerability"),
            description=details.get("description") or "",
            first_seen=raw.get("firstHit") or "",
            last_seen=raw.get("lastHit") or "",
            source_asset=asset,
            destination_asset=None,
            protocol=raw.get("protocol"),
            port=raw.get("port"),
            raw=raw,
        )

    def get_asset(self, asset_id: str, site_uuid: str = "") -> Asset:
        data = self._gql(_GQL_GET_ASSET, {"id": asset_id})
        raw = data.get("asset")
        if not raw:
            raise TenableOTError(f"Asset {asset_id!r} not found.")
        return self._build_asset(raw)
