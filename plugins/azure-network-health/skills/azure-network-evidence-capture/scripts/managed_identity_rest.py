"""Send only requests approved by the installed PowerShell network readers."""

from __future__ import annotations

import re
from contextlib import closing
from urllib.parse import unquote

from azure import core, identity
from azure.core.exceptions import AzureError, ClientAuthenticationError
from azure.core.pipeline.policies import BearerTokenCredentialPolicy
from azure.core.rest import HttpRequest, HttpResponse

import evidence_files as ef


ARM = "https://management.azure.com"
GRAPH = "/providers/Microsoft.ResourceGraph/resources?api-version=2022-10-01"
LOGS = "https://api.loganalytics.azure.com"


def _logs_denial(response: HttpResponse) -> str:
    # A confirmed 403 stays a denial even if its optional diagnostic body is unreadable.
    content = bytearray()
    try:
        for chunk in response.iter_bytes():
            if len(content) + len(chunk) > 16 * 1024:
                return "LogsQueryForbidden"
            content.extend(chunk)
        error = ef.obj(ef.decode(bytes(content)).get("error"))
    except (AzureError, OSError, ValueError, RecursionError):
        return "LogsQueryForbidden"
    for detail in (error, error.get("innererror"), error.get("innerError")):
        if isinstance(detail, dict) and detail.get("code") == "PrivateLinkValidationFailedError":
            return "PrivateLinkValidationFailedError"
    return "LogsQueryForbidden"


class ManagedIdentityRest:
    def __init__(self, approved: ef.Record, workspaces: set[str]):
        self.approved = approved
        self.subscription = ef.text(approved["subscriptionId"])
        self.workspaces = workspaces
        self.credential = identity.ManagedIdentityCredential(
            client_id=ef.text(approved["managedIdentityClientId"]), retry_total=0,
        )
        # No redirect or retry policy: every physical read belongs to one recorded attempt.
        self.arm = core.PipelineClient(ARM, policies=[BearerTokenCredentialPolicy(self.credential, ARM + "/.default")])
        self.logs = core.PipelineClient(LOGS, policies=[
            BearerTokenCredentialPolicy(self.credential, "https://api.loganalytics.io/.default"),
        ])

    def close(self) -> None:
        self.arm.close()
        self.logs.close()
        self.credential.close()

    def context(self, powershell_version: str) -> ef.Record:
        path = "/subscriptions/" + self.subscription + "?api-version=2022-12-01"
        response = self._send(self.arm, HttpRequest("GET", ARM + path))
        if response["statusCode"] != 200 or response.get("transportOutcome"):
            raise ValueError("Managed identity subscription check failed: " +
                             str(response.get("errorCode") or response["statusCode"]))
        body = ef.obj(response["body"])
        if (ef.canonical_uuid(ef.text(body.get("subscriptionId"))) != self.subscription or
                ef.canonical_uuid(ef.text(body.get("tenantId"))) != self.approved["tenantId"]):
            raise ValueError("Managed identity scope mismatch")
        if body.get("state") != "Enabled":
            raise ValueError("Managed identity subscription is not enabled")
        return {
            **self.approved, "authentication": "managedIdentity", "transport": "azure-identity-rest",
            "powershellVersion": powershell_version, "azureIdentityVersion": identity.__version__,
            "azureCoreVersion": core.__version__,
        }

    def read(self, frame: object) -> ef.Record:
        request = ef.fields(frame, {"method", "path", "payload"})
        method, path, payload = request["method"], ef.text(request["path"]), request["payload"]
        if method == "GET" and payload is None:
            resource = unquote(path.partition("?")[0]).lower()
            if (any(part in (".", "..") for part in resource.split("/")) or "\\" in resource or
                    not (resource.startswith("/subscriptions/" + self.subscription + "/") or
                         resource.removesuffix("/tables/azureactivity") in self.workspaces)):
                raise ValueError("REST read outside approved subscription or workspace")
            return self._send(self.arm, HttpRequest("GET", ARM + path))
        if method == "POST" and path == GRAPH and ef.obj(payload).get("subscriptions") == [self.subscription]:
            return self._send(self.arm, HttpRequest("POST", ARM + path, json=payload))
        if method == "POST" and re.fullmatch(r"/v1/workspaces/[0-9a-f-]{36}/query", path):
            ef.fields(payload, {"query", "timespan"})
            return self._send(self.logs, HttpRequest("POST", LOGS + path, json=payload, headers={"Prefer": "wait=60"}))
        raise ValueError("Unreviewed REST operation")

    def _send(self, client: core.PipelineClient, request: HttpRequest) -> ef.Record:
        try:
            with closing(client.send_request(request, stream=True, connection_timeout=10, read_timeout=90)) as response:
                result: ef.Record = {"statusCode": response.status_code, "body": None,
                                     "requestId": response.headers.get("x-ms-request-id")}
                if response.status_code != 200:
                    if client is self.logs and response.status_code == 403:
                        result["errorCode"] = _logs_denial(response)
                    return result
                content = bytearray()
                for chunk in response.iter_bytes():
                    if len(content) + len(chunk) > ef.MAX_MEMBER_BYTES:
                        return {**result, "transportOutcome": "responseTooLarge", "errorCode": "RawResponseBudgetExceeded"}
                    content.extend(chunk)
                result["body"] = ef.decode(bytes(content))
                return result
        except ClientAuthenticationError:
            return {"statusCode": 401, "body": None, "requestId": None,
                    "errorCode": "LogsCredentialUnavailable" if client is self.logs else "ArmCredentialUnavailable"}
        except (AzureError, OSError, ValueError, RecursionError):
            return {"statusCode": 0, "body": None, "requestId": None, "transportOutcome": "unconfirmed",
                    "errorCode": "RestResponseUnconfirmed"}
