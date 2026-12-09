#!/usr/bin/env python3
"""Self-tests for the Graph change watch. Offline: a small schema stands in for Graph's.

    python3 scripts/graph-watch/test_graph_watch.py
"""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import check_changelog  # noqa: E402
import check_schema  # noqa: E402
import bootstrap_token  # noqa: E402
import report  # noqa: E402
import smoke  # noqa: E402

MINI = b"""<?xml version="1.0" encoding="utf-8"?>
<edmx:Edmx Version="4.0" xmlns:edmx="http://docs.oasis-open.org/odata/ns/edmx"><edmx:DataServices>
<Schema Namespace="microsoft.graph" Alias="graph" xmlns="http://docs.oasis-open.org/odata/ns/edm">
  <EntityType Name="entity"><Key><PropertyRef Name="id"/></Key><Property Name="id" Type="Edm.String"/></EntityType>
  <EntityType Name="managedDevice" BaseType="graph.entity">
    <Property Name="deviceName" Type="Edm.String"/>
  </EntityType>
  <EntityType Name="deviceManagement" BaseType="graph.entity">
    <NavigationProperty Name="managedDevices" Type="Collection(graph.managedDevice)"/>
  </EntityType>
  <Action Name="wipe" IsBound="true"><Parameter Name="bindingParameter" Type="graph.managedDevice"/><Parameter Name="keepUserData" Type="Edm.Boolean"/></Action>
  <Function Name="report" IsBound="true"><Parameter Name="bindingParameter" Type="graph.managedDevice"/><ReturnType Type="Edm.String"/></Function>
  <EntityContainer Name="GraphService"><Singleton Name="deviceManagement" Type="graph.deviceManagement"/></EntityContainer>
</Schema></edmx:DataServices></edmx:Edmx>"""


class SchemaTests(unittest.TestCase):
    def setUp(self):
        self.schema = check_schema.Schema(MINI)

    def problems(self, **call):
        return check_schema.check_call(self.schema, call)

    def test_a_good_call_resolves(self):
        self.assertEqual(self.problems(path="/deviceManagement/managedDevices/{id}", method="GET", select=["id", "deviceName"]), [])
        self.assertEqual(self.problems(path="/deviceManagement/managedDevices/{id}/wipe", method="POST", parameters=["keepUserData"]), [])

    def test_a_missing_field_action_or_parameter_is_caught(self):
        self.assertTrue(self.problems(path="/deviceManagement/managedDevices/{id}", method="GET", select=["serialNumber"]))
        self.assertTrue(self.problems(path="/deviceManagement/managedDevices/{id}/retire", method="POST"))
        self.assertTrue(self.problems(path="/deviceManagement/managedDevices/{id}/wipe", method="POST", parameters=["keepEnrollmentData"]))
        self.assertTrue(self.problems(path="/nothing", method="GET"))

    def test_an_action_turned_function_is_caught(self):
        self.assertTrue(self.problems(path="/deviceManagement/managedDevices/{id}/report", method="POST"))
        self.assertTrue(self.problems(path="/deviceManagement/managedDevices/{id}/wipe", method="GET"))


class ChangelogTests(unittest.TestCase):
    T = {"managedDevice"}
    M = {"wipe", "keepUserData", "deviceName"}

    def test_flags_only_what_the_app_uses(self):
        flag = lambda s: check_changelog.sentence_breaks(s, self.T, self.M)
        self.assertTrue(flag("Removed the wipe method from the managedDevice resource."))
        self.assertTrue(flag("Deprecated the deviceName property on the managedDevice resource."))
        self.assertTrue(flag("Removed the managedDevice resource."))
        self.assertFalse(flag("Removed the bulkResize method from the managedDevice resource."))
        self.assertFalse(flag("Added the deviceName property to the managedDevice resource."))
        self.assertFalse(flag("Removed the wipe method from the cloudPC resource."))


class SmokeGuardTests(unittest.TestCase):
    def test_never_reads_a_secret_and_never_writes(self):
        for path in ["/directory/deviceLocalCredentials/x?$select=credentials",
                     "/informationProtection/bitlocker/recoveryKeys/x?$select=key",
                     "/informationProtection/bitlocker/recoveryKeys/x",
                     "/deviceManagement/managedDevices/x/retrieveDeviceLocalAdminAccountDetail",
                     "/deviceManagement/managedDevices/x/retrieveMacOSManagedDeviceLocalAdminAccountDetail",
                     "/deviceManagement/managedDevices/x/getFileVaultKey",
                     "/me/authentication/temporaryAccessPassMethods"]:
            self.assertIsNotNone(smoke.refuse({"method": "GET", "path": "", "smoke": path}), path)
        self.assertIsNotNone(smoke.refuse({"method": "POST", "path": "", "smoke": "/me"}))
        self.assertIsNone(smoke.refuse({"method": "GET", "path": "", "smoke": "/directory/deviceLocalCredentials?$top=1"}))

    def test_a_vpp_token_is_read_only_without_its_token(self):
        refused = lambda path: smoke.refuse({"method": "GET", "path": "", "smoke": path})
        self.assertIsNotNone(refused("/deviceAppManagement/vppTokens"))
        self.assertIsNotNone(refused("/deviceAppManagement/vppTokens?$top=1"))
        self.assertIsNotNone(refused("/deviceAppManagement/vppTokens?$select=id,token"))
        self.assertIsNotNone(refused("/deviceAppManagement/vppTokens/x"))
        self.assertIsNotNone(refused("/deviceAppManagement/vppTokens?$select=*"))
        self.assertIsNotNone(refused("/deviceAppManagement/vppTokens?$select=id,*"))
        self.assertIsNotNone(refused("/deviceAppManagement/vppTokens?$select=id,Token"))
        self.assertIsNotNone(refused("/deviceAppManagement/vpptokens"))
        self.assertIsNotNone(refused("/deviceAppManagement/VPPTOKENS?$select=id,token"))
        self.assertIsNotNone(refused("/deviceAppManagement/vpp%54okens?$select=*"))
        self.assertIsNotNone(refused("/deviceAppManagement/vppTokens?$select=id&$expand=apps"))
        self.assertIsNotNone(refused("/deviceAppManagement/vppTokens?$EXPAND=apps&$select=id"))
        self.assertIsNotNone(refused("/deviceAppManagement/vppTokens?select=id,token"))
        self.assertIsNotNone(refused("/deviceAppManagement/vppTokens?$select=id&$select=token"))
        self.assertIsNotNone(refused("/deviceAppManagement/vppTokens?$select="))
        self.assertIsNone(refused("/deviceAppManagement/vppTokens?$select=id,organizationName,appleId,state,expirationDateTime"))
        self.assertIsNone(refused("/deviceAppManagement/vppTokens?$SELECT=id,organizationName,appleId,state,expirationDateTime"))

    def test_the_manifest_smoke_reads_pass_the_guard(self):
        manifest = json.loads((Path(__file__).parent / "manifest.json").read_text())
        refused = [c["id"] for c in manifest["calls"] if c.get("smoke") and smoke.refuse(c)]
        self.assertEqual(refused, [])


class SmokeLicensingTests(unittest.TestCase):
    def test_reads_needing_a_missing_plan_are_skipped_not_sent(self):
        import os
        from unittest import mock
        sent = []
        manifest = {"calls": [
            {"id": "a", "kit": "K", "method": "GET", "version": "v1.0", "path": "/x", "smoke": "/x"},
            {"id": "b", "kit": "K", "method": "GET", "version": "v1.0", "path": "/y", "smoke": "/y", "requires": ["P1"]},
            {"id": "c", "kit": "K", "method": "GET", "version": "v1.0", "path": "/z", "smoke": "/z", "requires": ["Intune"]},
        ]}
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "m.json"
            path.write_text(json.dumps(manifest))
            env = {"GW_TENANT_ID": "t", "GW_CLIENT_ID": "c", "GW_REFRESH_TOKEN": "r", "GW_TENANT_FEATURES": "p1"}
            with mock.patch.dict(os.environ, env), \
                 mock.patch.object(smoke, "token", return_value=("access", None)), \
                 mock.patch.object(smoke, "check", side_effect=lambda a, call, ctx=None: sent.append(call["id"]) or []), \
                 mock.patch.object(smoke, "message_center", return_value=[]):
                self.assertEqual(smoke.main(["smoke.py", str(path)]), 0)
        self.assertEqual(sent, ["a", "b"])

    def test_a_call_marked_not_live_is_skipped_not_sent(self):
        import io
        import os
        from contextlib import redirect_stdout
        from unittest import mock
        sent = []
        manifest = {"calls": [
            {"id": "a", "kit": "K", "method": "GET", "version": "v1.0", "path": "/x", "smoke": "/x"},
            {"id": "n", "kit": "K", "method": "GET", "version": "v1.0", "path": "/y", "smoke": "/y", "notLive": "needs a write scope"},
        ]}
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "m.json"
            path.write_text(json.dumps(manifest))
            env = {"GW_TENANT_ID": "t", "GW_CLIENT_ID": "c", "GW_REFRESH_TOKEN": "r"}
            printed = io.StringIO()
            with mock.patch.dict(os.environ, env), redirect_stdout(printed), \
                 mock.patch.object(smoke, "token", return_value=("access", None)), \
                 mock.patch.object(smoke, "check", side_effect=lambda a, call, ctx=None: sent.append(call["id"]) or []), \
                 mock.patch.object(smoke, "message_center", return_value=[]):
                self.assertEqual(smoke.main(["smoke.py", str(path)]), 0)
        self.assertEqual(sent, ["a"])
        self.assertIn("Not read live: n (", printed.getvalue())

    def test_the_approvals_reads_are_not_live_but_still_watched(self):
        """LAPSlock-internal issue #3: these reads need the write registration's ReadWrite
        scopes, which the watch account never holds. They leave the live check with a reason,
        not through smokeAllow, and stay in the manifest for the schema and changelog checks."""
        manifest = json.loads((Path(__file__).parent / "manifest.json").read_text())
        calls = {c["id"]: c for c in manifest["calls"]}
        for cid in ("approvals.rolesPending", "approvals.groupsPending"):
            self.assertTrue(calls[cid].get("notLive"), cid)
            self.assertNotIn(403, calls[cid].get("smokeAllow", []), cid)
            self.assertTrue(calls[cid]["path"] and calls[cid]["select"], cid)
        self.assertEqual([c["id"] for c in manifest["calls"] if 403 in c.get("smokeAllow", [])], [])

    def test_the_watchers_reads_are_named_and_read_live(self):
        manifest = json.loads((Path(__file__).parent / "manifest.json").read_text())
        watcher = [c for c in manifest["calls"] if c["kit"] == "Watcher"]
        self.assertEqual({c["path"] for c in watcher}, {
            "/organization", "/users/{id}", "/users/{id}/transitiveMemberOf/microsoft.graph.directoryRole",
            "/auditLogs/signIns", "/auditLogs/directoryAudits", "/security/incidents"})
        self.assertEqual([c["id"] for c in watcher if not c.get("smoke") or c.get("notLive") or smoke.refuse(c)], [])

    def test_a_placeholder_nobody_can_fill_is_skipped(self):
        import os
        from unittest import mock
        sent = []
        manifest = {"calls": [{"id": "d", "kit": "K", "method": "GET", "version": "v1.0", "path": "/users/{id}/managedDevices", "smoke": "/users/{deviceUserId}/managedDevices"}]}
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "m.json"
            path.write_text(json.dumps(manifest))
            env = {"GW_TENANT_ID": "t", "GW_CLIENT_ID": "c", "GW_REFRESH_TOKEN": "r"}
            with mock.patch.dict(os.environ, env), \
                 mock.patch.object(smoke, "token", return_value=("access", None)), \
                 mock.patch.object(smoke, "device_user", return_value=None), \
                 mock.patch.object(smoke, "check", side_effect=lambda a, call, ctx=None: sent.append(call["id"]) or []), \
                 mock.patch.object(smoke, "message_center", return_value=[]):
                self.assertEqual(smoke.main(["smoke.py", str(path)]), 0)
        self.assertEqual(sent, [])

    def test_the_owner_read_is_made_as_the_checks_make_it(self):
        """A5 R1-5: the registration checks read one service principal by its appId. The smoke
        read addresses one the same way, with a real appId found at run time, and selects the
        field the checks read."""
        from unittest import mock
        manifest = json.loads((Path(__file__).parent / "manifest.json").read_text())
        call = {c["id"]: c for c in manifest["calls"]}["auth.registrationOwner"]
        self.assertEqual(call["smoke"], "/servicePrincipals(appId='{anyAppId}')?$select=appOwnerOrganizationId")
        self.assertEqual(call["select"], ["appOwnerOrganizationId"])
        asked = []

        def answer(access, version, path):
            asked.append(path)
            if path.startswith("/servicePrincipals?"):
                return 200, {"value": [{"appId": "aaaaaaaa-1111-4222-8333-444444444444"}]}
            return 200, {"appOwnerOrganizationId": "bbbbbbbb-1111-4222-8333-444444444444"}
        with mock.patch.object(smoke, "get", side_effect=answer):
            context = {"anyAppId": smoke.any_app_id("x")}
            self.assertEqual(smoke.check("x", call, context), [])
        self.assertEqual(asked[-1], "/servicePrincipals(appId='aaaaaaaa-1111-4222-8333-444444444444')?$select=appOwnerOrganizationId")
        with mock.patch.object(smoke, "get", return_value=(200, {"id": "x"})):
            self.assertEqual(smoke.check("x", call, context), ["response no longer carries appOwnerOrganizationId"])


class BootstrapCallbackTests(unittest.TestCase):
    def test_the_local_callback_takes_the_code_only_with_the_right_state(self):
        import urllib.error
        import urllib.request
        port, result, thread = bootstrap_token.wait_for_code("good")
        with self.assertRaises(urllib.error.HTTPError):
            urllib.request.urlopen("http://127.0.0.1:" + str(port) + "/?code=evil&state=bad", timeout=5)
        self.assertNotIn("code", result)
        port, result, thread = bootstrap_token.wait_for_code("good")
        urllib.request.urlopen("http://127.0.0.1:" + str(port) + "/?code=abc&state=good", timeout=5).read()
        thread.join(5)
        self.assertEqual(result.get("code"), "abc")


class HuntingTests(unittest.TestCase):
    def test_tables_compile_with_no_rows_and_names_must_be_plain(self):
        from unittest import mock
        sent = []
        manifest = {"hunting": [
            {"id": "ok", "kit": "K", "table": "EmailEvents", "columns": ["Timestamp", "Subject"]},
            {"id": "bad", "kit": "K", "table": "EmailEvents | union x", "columns": ["Subject"]},
        ]}
        with mock.patch.object(smoke, "post_hunting", side_effect=lambda a, kql: sent.append(kql) or (200, {})):
            found = smoke.hunting("x", manifest)
        self.assertEqual(sent, ["EmailEvents | project Timestamp, Subject | take 0"])
        self.assertEqual([f["id"] for f in found], ["bad"])


class MessageCenterTests(unittest.TestCase):
    def test_only_graph_posts_naming_a_specific_api_count(self):
        from unittest import mock
        manifest = {"calls": [{"path": "/deviceManagement/managedDevices/{id}"}, {"path": "/security/incidents"}]}
        posts = {"value": [
            {"id": "1", "title": "Retirement notice: Advanced Hunting APIs retiring; migrate to Microsoft Graph Security API", "body": {"content": ""}},
            {"id": "2", "title": "Microsoft Graph: deprecating a property on managedDevices", "body": {"content": ""}},
            {"id": "3", "title": "Removing a setting from policies in security", "body": {"content": ""}},
        ]}
        with mock.patch.object(smoke, "get", return_value=(200, posts)):
            found = smoke.message_center("x", manifest)
        self.assertEqual([f["id"] for f in found], ["messageCenter.2"])


class ReportTests(unittest.TestCase):
    def test_each_finding_is_reported_once(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            (d / "s.json").write_text(json.dumps([{"id": "a", "kit": "K", "problem": "gone"}]))
            (d / "k.json").write_text("[]")
            args = ["report.py", "--schema", str(d / "s.json"), "--known", str(d / "k.json"), "--out", str(d / "b.md")]
            report.main(args)
            body = (d / "b.md").read_text()
            self.assertIn("gone", body)
            (d / "k.json").write_text(json.dumps([{"body": body}]))
            (d / "b.md").unlink()
            report.main(args)
            self.assertFalse((d / "b.md").exists())


if __name__ == "__main__":
    unittest.main()
