"""Transient bearer credentials and retired saved-administration boundaries."""
import copy
import json
from unittest.mock import patch
from backend.providers.errors import ProviderError
from backend.providers.service import ProviderService
from test_server import RelayTestCase
from test_providers import FakeManagement, PAYLOAD, ENVS

class TrustCredentialTests(RelayTestCase):
    def test_retired_saved_admin_endpoints_are_unavailable(self):
        _,body=self.call("/api/providers")
        headers={"Origin":self.base,"X-Playground-Admin":body["csrfToken"]}
        with patch("backend.shared.transport.urlopen") as upstream:
            self.assertEqual(self.call("/api/providers/admin-connections")[0],404)
            for action in ("save","connect","delete"):
                self.assertEqual(self.call("/api/providers/admin-connections/"+action,{},headers=headers)[0],404)
            upstream.assert_not_called()
        self.assertEqual(self.call("/api/profiles")[1],[])

    def test_saved_references_are_rejected_without_acquiring_credentials(self):
        service=ProviderService()
        payload=copy.deepcopy(PAYLOAD)
        payload["environments"]["source"]={"adminConnectionId":"retired-id"}
        with patch("backend.shared.transport.urlopen") as upstream:
            with self.assertRaises(ProviderError): service.prepare(payload)
            upstream.assert_not_called()

    def test_bearer_plans_retain_no_credentials_and_never_acquire_tokens(self):
        service,management=ProviderService(),FakeManagement()
        with patch("backend.shared.transport.urlopen",side_effect=management.open):
            plan=service.prepare(copy.deepcopy(PAYLOAD))
            for env in ENVS.values():
                self.assertNotIn(env["accessToken"],json.dumps(plan)+repr(service.plans))
            result=service.apply({"providerId":PAYLOAD["providerId"],
                "operationId":PAYLOAD["operationId"],"environments":copy.deepcopy(ENVS),
                "planId":plan["id"]})
        self.assertEqual(result["state"],"complete")
        self.assertTrue(all("/admin/v1/" in req.full_url for req in management.requests))

    def test_removed_modules_are_not_public(self):
        for path in ("/js/providers/admin-connections.js","/backend/providers/admin_connections.py"):
            self.assertEqual(self.call(path)[0],404)
