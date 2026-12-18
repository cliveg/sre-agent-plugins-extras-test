"""Exercise the installed reader protocol in a PowerShell session without Az.Accounts."""

from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from azure.core.credentials import AccessToken
from azure.core.exceptions import ServiceResponseError
from azure.core.pipeline.transport import RequestsTransport

from test_hostless_capture import CLIENT, RUN, SUB, TENANT
from test_workspace_activity import END, GUID, RESOURCE, START, WorkspaceService
import network_capture as capture
import network_history as history
import reference_arm
import reference_profile
import workspace_activity as workspace


class Identity:
    def __init__(self):
        self.scopes = []

    def get_token(self, scope, **kwargs):
        self.scopes.append(scope)
        return AccessToken("synthetic-test-value", 4102444800)

    def close(self):
        pass


@unittest.skipUnless(shutil.which("pwsh"), "PowerShell required to exercise the installed scope policies")
class ColdWorkspaceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.approved = capture.scope(TENANT, SUB, CLIENT)
        self.identity = Identity()
        self.subscription = {"tenantId": TENANT, "subscriptionId": SUB, "state": "Enabled"}
        self.requests = []
        self.replies = [(200, self.subscription)]

        def cold_shell(args, **kwargs):
            # A child pwsh normally restores the user's module paths at startup.
            self.assertEqual(args[:3], ["pwsh", "-NoProfile", "-File"])
            command = " ".join(part if part.startswith("-") else "'" + part.replace("'", "''") + "'"
                               for part in args[3:])
            return subprocess.Popen(["pwsh", "-NoProfile", "-NonInteractive", "-Command",
                                     "$env:PSModulePath = Join-Path $PSHOME 'Modules'; & " + command],
                                    env={**os.environ, "WARA_CACHE": str(self.root / "empty")}, **kwargs)

        # Only intercept the reader. Azure Identity can call uname during import.
        shell = SimpleNamespace(Popen=cold_shell, PIPE=subprocess.PIPE, DEVNULL=subprocess.DEVNULL,
                                TimeoutExpired=subprocess.TimeoutExpired)
        for mock in (patch.object(capture, "subprocess", shell),
                     patch.object(RequestsTransport, "send", side_effect=self.send)):
            mock.start()
            self.addCleanup(mock.stop)
        credential = patch("azure.identity.ManagedIdentityCredential", return_value=self.identity)
        self.credential = credential.start()
        self.addCleanup(credential.stop)

    def send(self, request, **kwargs):
        self.assertTrue(kwargs["stream"])
        self.requests.append((request.method, request.url, json.loads(request.content) if request.content else None))
        status, body = self.replies.pop(0)
        if isinstance(body, Exception):
            raise body
        response = MagicMock(status_code=status, headers={"x-ms-request-id": "test-request"})
        response.iter_bytes.return_value = [body if isinstance(body, bytes) else json.dumps(body).encode()]
        return response

    def reader(self, kind=capture.ArmBridge, *args):
        reader = kind(self.approved, *args)
        self.addCleanup(reader.close)
        return reader

    def test_fresh_capture_uses_only_the_requested_identity_and_preserves_denials(self):
        reader = self.reader()
        self.replies.extend([(403, {"private": "omitted"})] + [(200, {"value": []})] * (len(capture.profile.ROOTS) - 1))
        folder = capture.capture(reader, TENANT, SUB, CLIENT, RUN, self.root)
        self.assertEqual(self.requests[0], ("GET", f"https://management.azure.com/subscriptions/{SUB}?api-version=2022-12-01", None))
        self.assertEqual(self.credential.call_args.kwargs["client_id"], CLIENT)
        self.assertEqual(self.identity.scopes, ["https://management.azure.com/.default"])
        manifest, documents, _ = capture.verified(folder)
        self.assertEqual(documents[capture.CONTEXT]["transport"], "azure-identity-rest")
        self.assertNotIn("azAccountsVersion", documents[capture.CONTEXT])
        self.assertNotIn("synthetic-test-value", json.dumps(documents))
        self.assertEqual(sum(c["status"] == "permissionDenied" for c in manifest["coverage"]["collections"]), 1)
        before = len(self.requests)
        self.assertEqual(reader.get(capture.profile.initial_url("storage-list", TENANT, None))["errorCode"],
                         "ArmScopePolicyRejected")
        capture.replay(folder)
        self.assertEqual(len(self.requests), before)
        self.assertFalse((self.root / "empty").exists())

    def test_wrong_tenant_stops_before_inventory(self):
        self.subscription["tenantId"] = RUN
        with self.assertRaisesRegex(ValueError, "scope mismatch"):
            self.reader().context()
        self.assertEqual(len(self.requests), 1)

    def test_readiness_reports_provider_without_collecting_or_printing_identifiers(self):
        output = io.StringIO()
        args = ["network_capture.py", "check-runtime", "--subscription-id", SUB,
                "--tenant-id", TENANT, "--managed-identity-client-id", CLIENT]
        with patch.object(sys, "argv", args), redirect_stdout(output):
            self.assertEqual(capture.main(), 0)
        self.assertEqual(json.loads(output.getvalue())["transport"], "azure-identity-rest")
        self.assertTrue(all(identifier not in output.getvalue() for identifier in (SUB, TENANT, CLIENT)))
        self.assertEqual(len(self.requests), 1)

    def test_missing_sdk_stops_before_authentication_and_never_populates_cache(self):
        with patch.dict(sys.modules, {"managed_identity_rest": None}):
            with self.assertRaisesRegex(ValueError, "Az.Accounts.*azure-identity"):
                self.reader().context()
        self.credential.assert_not_called()
        self.assertFalse((self.root / "empty").exists())

    def test_broken_cached_module_does_not_trigger_a_second_provider(self):
        module = self.root / "empty" / "modules" / "Az.Accounts"
        module.mkdir(parents=True)
        (module / "Az.Accounts.psm1").write_text("throw 'failed module load'", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "ManagedIdentityRuntimeUnavailable"):
            self.reader().context()
        self.credential.assert_not_called()

    def test_oversize_and_redirect_are_not_returned_as_usable_pages(self):
        reader = self.reader()
        self.replies.extend([(200, b"x" * (capture.ef.MAX_MEMBER_BYTES + 1)), (302, {"value": []})])
        url = capture.profile.initial_url("storage-list", SUB, None)
        self.assertEqual(capture.outcome(reader.get(url))[:2], ("unavailable", "RawResponseBudgetExceeded"))
        self.assertIsNone(reader.get(url)["body"])
        self.assertEqual(len(self.requests), 3)

    def test_reference_and_history_keep_scoped_graph_requests_and_paging(self):
        reader = self.reader(reference_arm.ReferenceArmReader)
        op = next(op for op in reference_profile.catalog()["operations"] if op["kind"] == "graph")
        self.replies.append((200, {"count": 0, "data": [], "totalRecords": 0}))
        reader(reference_profile.nh.command_for(op, SUB, 10, None))
        method, url, payload = self.requests[-1]
        self.assertEqual((method, url), ("POST", "https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=2022-10-01"))
        self.assertEqual((payload["subscriptions"], payload["query"], payload["options"]["$top"]), ([SUB], op["query"], 10))
        events = self.reader(history.HistoryBridge)
        window = {"start": START, "end": END}
        cursor = {"skipToken": "next"}
        self.replies.extend([(200, self.subscription), (200, {"data": []}), (200, {"value": []})])
        events.events("resource-changes", window, cursor)
        self.assertEqual(self.requests[-1], ("POST", url, history.policy.graph_body(SUB, window, cursor)))
        events.events("activity-log", window, None)
        self.assertIn(f"/subscriptions/{SUB}/providers/Microsoft.Insights/eventtypes/management/values?", self.requests[-1][1])

    def test_logs_use_verified_workspace_and_separate_audience(self):
        reader = self.reader(workspace.WorkspaceBridge, [])
        service = WorkspaceService()
        for op in ("describe", "table", "summary"):
            self.replies.append((200, service.workspace(op, RESOURCE)["body"]))
        result = workspace.preflight(reader, TENANT, SUB, CLIENT, RESOURCE, START, END, planning_time=END)
        self.assertEqual(result["readiness"], "AVAILABLE")
        self.assertEqual(self.requests[-1], ("POST", f"https://api.loganalytics.azure.com/v1/workspaces/{GUID}/query",
                         {"query": workspace.kql("summary", SUB, result["queryWindow"]), "timespan": START + "/" + END}))
        self.assertEqual(self.identity.scopes, ["https://management.azure.com/.default", "https://api.loganalytics.io/.default"])
        with self.assertRaisesRegex(ValueError, "authoritative metadata"):
            reader.workspace("page", RESOURCE, RUN, result["queryWindow"])
        self.assertEqual(len(self.requests), 4)

    def test_logs_denial_preserves_only_explicit_private_link_evidence(self):
        reader = self.reader(workspace.WorkspaceBridge, [])
        service = WorkspaceService()
        for inner, reason in (("PrivateLinkValidationFailedError", "LogsQueryPrivateLinkValidationFailed"),
                              ("OtherDenied", "LogsQueryAuthorizationUnavailable")):
            with self.subTest(inner=inner):
                self.replies.extend((200, service.workspace(op, RESOURCE)["body"]) for op in ("describe", "table"))
                self.replies.append((403, {"error": {"code": "InsufficientAccessError",
                                                    "message": "sensitive text PrivateLinkValidationFailedError",
                                                    "innererror": {"code": inner, "message": "private"}}}))
                result = workspace.preflight(reader, TENANT, SUB, CLIENT, RESOURCE, START, END, planning_time=END)
                self.assertEqual((result["readiness"], result["reason"]), ("UNKNOWN", reason))
                self.assertEqual(result["outcomes"][-1]["httpStatus"], 403)
                self.assertNotIn("sensitive text", json.dumps(result))
                self.assertNotIn("OtherDenied", json.dumps(result))
        self.assertEqual(len(self.requests), 7)

    def test_missing_workspace_access_does_not_trigger_a_different_history_source(self):
        reader = self.reader(workspace.WorkspaceBridge, [])
        self.replies.append((403, {"error": "sensitive detail"}))
        result = workspace.preflight(reader, TENANT, SUB, CLIENT, RESOURCE, START, END, planning_time=END)
        self.assertEqual((result["readiness"], result["reason"]), ("UNKNOWN", "WorkspaceMetadataAuthorizationUnavailable"))
        self.assertNotIn("sensitive detail", json.dumps(result))
        self.assertEqual(len(self.requests), 2)

    def test_uncertain_http_outcome_is_not_retried_or_recorded_as_empty(self):
        reader = self.reader()
        self.replies.append((0, ServiceResponseError("private detail")))
        with self.assertRaises(capture.UnconfirmedRead) as failure:
            reader.get(capture.profile.initial_url("storage-list", SUB, None))
        self.assertNotIn("private detail", str(failure.exception))
        self.assertEqual(len(self.requests), 2)
