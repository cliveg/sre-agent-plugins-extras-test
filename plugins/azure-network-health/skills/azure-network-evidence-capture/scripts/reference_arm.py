"""Translate approved legacy read commands to the existing scoped managed-identity ARM bridge."""

from __future__ import annotations

import evidence_files as ef
import network_capture
import reference_capture
import reference_profile as profile


def _object(value: object) -> ef.Record:
    return {} if value is None else ef.obj(value)


def _count(field: str, value: object) -> ef.Record:
    return {field: 0 if value is None else len(ef.array(value)), field + "Known": value is not None}


def _service_access(name: str, props: ef.Record) -> ef.Record:
    registry = name == "registry-service-arm"
    rules = _object(props.get("networkRuleSet" if registry else "networkAcls"))
    return {
        "publicNetworkAccess": props.get("publicNetworkAccess"),
        "firewallDefaultAction": rules.get("defaultAction"),
        "trustedServiceBypass": props.get("networkRuleBypassOptions") if registry else rules.get("bypass"),
        **_count("ipRuleCount", rules.get("ipRules")),
        **_count("virtualNetworkRuleCount", rules.get("virtualNetworkRules")),
        **(_count("resourceAccessRuleCount", rules.get("resourceAccessRules")) if name == "storage-service-arm"
           else {"resourceAccessRuleCount": None, "resourceAccessRuleCountKnown": False}),
    }


def _vnet(props: ef.Record) -> ef.Record:
    return {"virtualNetworkId": _object(props.get("virtualNetwork")).get("id")}


def _ruleset(props: ef.Record) -> ef.Record:
    endpoints = props.get("dnsResolverOutboundEndpoints")
    return {"outboundEndpointIds": None if endpoints is None else [
        identifier for endpoint in ef.array(endpoints)
        if (identifier := _object(endpoint).get("id")) is not None
    ]}


def _inbound(props: ef.Record) -> ef.Record:
    raw = props.get("ipConfigurations")
    configs = [] if raw is None else [_object(item) for item in ef.array(raw)]
    return {
        "inboundSubnetIds": None if raw is None else [
            identifier for item in configs if (identifier := _object(item.get("subnet")).get("id")) is not None
        ],
        "inboundIpAddresses": None if raw is None else [
            item["privateIpAddress"] for item in configs if item.get("privateIpAddress") is not None
        ],
        "ipConfigurationCount": len(configs),
    }


def _outbound(props: ef.Record) -> ef.Record:
    return {"subnetId": _object(props.get("subnet")).get("id")}


def _forwarding_rule(props: ef.Record) -> ef.Record:
    raw = props.get("targetDnsServers")
    servers = [] if raw is None else [_object(item) for item in ef.array(raw)]
    # Unlike projected IDs, missing addresses and ports must keep their positions.
    return {
        "domainName": props.get("domainName"),
        "forwardingRuleState": props.get("forwardingRuleState"),
        "targetDnsServerIPs": [item.get("ipAddress") for item in servers],
        "targetDnsServerPorts": [item.get("port") for item in servers],
        "targetDnsServersKnown": raw is not None,
    }


def _association(props: ef.Record) -> ef.Record:
    return {
        "privateLinkResourceId": _object(props.get("privateLinkResource")).get("id"),
        "profileId": _object(props.get("profile")).get("id"),
        "accessMode": props.get("accessMode"),
        "hasProvisioningIssues": props.get("hasProvisioningIssues"),
    }


def _access_rule(props: ef.Record) -> ef.Record:
    selected = {"direction": props.get("direction")}
    for field, source in profile.nh.NSP_SELECTOR_FIELDS.items():
        selected.update(_count(field, props.get(source)))
    return selected


def _state_only(props: ef.Record) -> ef.Record:
    return {}


_LIST_FIELDS = {
    "dns-resolvers": _vnet,
    "dns-rulesets": _ruleset,
    "dns-inbound-endpoints": _inbound,
    "dns-outbound-endpoints": _outbound,
    "dns-forwarding-rules": _forwarding_rule,
    "dns-ruleset-links": _vnet,
    "nsp-perimeters": _state_only,
    "nsp-profiles": _state_only,
    "nsp-associations": _association,
    "nsp-rules": _access_rule,
}


def _resource(row: ef.Record, properties: ef.Record) -> ef.Record:
    return {"id": row.get("id"), "name": row.get("name"), "type": row.get("type"),
            "location": row.get("location"), "properties": properties}


def project_arm(name: str, body: ef.Record) -> ef.Record:
    if name in profile.nh.SERVICE_ARM_PROFILES:
        selected = _service_access(name, _object(body.get("properties")))
        return {"count": 1, "data": [_resource(body, selected)]}
    if name not in _LIST_FIELDS:
        raise ValueError("Unsupported reference ARM projection")
    values = ef.array(body["value"])
    rows = []
    for item in values[:2000]:
        if item is None:
            continue
        row = ef.obj(item)
        props = _object(row.get("properties"))
        fields = _LIST_FIELDS[name](props)
        fields["provisioningState"] = props.get("provisioningState")
        rows.append(_resource(row, fields))
    return {"count": len(values), "nextLink": body.get("nextLink"), "data": rows}


class ReferenceArmReader(network_capture.ArmBridge):
    def bootstrap_arguments(self) -> list[str]:
        return ["-ReferenceProfile"]

    def __call__(self, command: list[str]) -> profile.nh.ReadResponse:
        subscription = ef.text(self.approved["subscriptionId"])
        operation = reference_capture.operation_for(command, subscription)
        context = self.context()
        kind = operation["kind"]
        if kind == "account":
            return profile.nh.ReadResponse({"subscriptionId": context["subscriptionId"]})
        if kind == "graph":
            reply = self.exchange({
                "query": operation["query"], "first": int(command[command.index("--first") + 1]),
                "skipToken": profile.nh.request_token(command),
            })
        elif command[1] == "rest":
            reply = self.get(command[command.index("--url") + 1])
        else:
            target = profile.nh.command_target(command, subscription)
            if target is None:
                raise ValueError("Reference child request lacks an approved parent")
            if kind == "private-dns-groups":
                identifier = ("/subscriptions/" + subscription + "/resourceGroups/" + ef.text(target["resourceGroup"])
                              + "/providers/Microsoft.Network/privateEndpoints/" + ef.text(target["name"]))
                url = "https://management.azure.com" + identifier + "/privateDnsZoneGroups?api-version=2026-01-01"
            elif kind == "private-dns-record-metadata":
                identifier = ("/subscriptions/" + subscription + "/resourceGroups/" + ef.text(target["resourceGroup"])
                              + "/providers/Microsoft.Network/privateDnsZones/" + ef.text(target["name"]))
                url = "https://management.azure.com" + identifier + "/ALL?api-version=2018-09-01"
            else:
                raise ValueError("Unsupported reference command kind")
            reply = self.get(url)
        status = ef.integer(reply["statusCode"])
        if status != 200 or reply.get("body") is None:
            failure = "permissionDenied" if status in (401, 403) else "unavailable" if status in (0, 404, 429) or status >= 500 else "failed"
            code = ef.text(reply["errorCode"]) if isinstance(reply.get("errorCode"), str) else "ArmHttp" + str(status)
            raise profile.nh.ReadFailure(code, failure)
        body = ef.obj(reply["body"])
        if kind == "graph":
            payload = body
        elif kind == "private-dns-groups":
            rows = []
            for row in ef.records(body["value"]):
                properties = ef.obj(row.get("properties"))
                configs = properties.get("privateDnsZoneConfigs")
                zones = [ef.obj(value.get("properties"))["privateDnsZoneId"] for value in ef.records(configs)] if isinstance(configs, list) else None
                rows.append({
                    "id": row["id"], "name": row["name"],
                    "properties": {"privateDnsZoneIds": zones, "provisioningState": properties.get("provisioningState")},
                })
            payload = {"count": len(rows), "data": rows, "hasContinuation": bool(body.get("nextLink"))}
        elif kind == "private-dns-record-metadata":
            rows = [{"type": row.get("type"), "ttl": ef.obj(row.get("properties")).get("ttl")} for row in ef.records(body["value"])]
            payload = {"count": len(rows), "data": rows[:2000], "hasContinuation": bool(body.get("nextLink"))}
        else:
            payload = project_arm(ef.text(operation["operationId"]), body)
        execution = reply.get("requestId")
        return profile.nh.ReadResponse(payload, ef.text(execution) if isinstance(execution, str) else None)
