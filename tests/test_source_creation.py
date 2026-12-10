"""New outbound Source trust creation, with no live identity-domain requests."""
import copy
import base64
import ssl
from pathlib import Path
import json
import unittest
from unittest.mock import patch
from backend.providers.errors import ProviderError
from backend.providers.service import ProviderService
from test_providers import FakeManagement, ENVS, PAYLOAD

POLICIES=[
    {"idJagOauthClientIds":["source-a","source-b"],"outboundIdJagPermittedScopes":["api.read","api.write"],"outboundIdJagPermittedResources":["https://api.example/"]},
    {"idJagOauthClientIds":["source-c"],"outboundIdJagPermittedScopes":["other.read"],"outboundIdJagPermittedResources":["https://other.example/"]},
]
class SourceCreationTests(unittest.TestCase):
    def setUp(self):
        self.api,self.service=FakeManagement(),ProviderService()
        self.patch=patch("backend.shared.transport.urlopen",side_effect=self.api.open)
        self.patch.start();self.addCleanup(self.patch.stop)
        self.payload={"providerId":PAYLOAD["providerId"],"operationId":PAYLOAD["operationId"],
            "mode":"source","environments":{"source":ENVS["source"]},"fields":{
                "sourceIssuer":"https://source.example/","sourceTrustName":"Complete outbound trust","sourceActive":True,
                "sourceDescription":"New Source policy","sourcePolicies":copy.deepcopy(POLICIES)}}
    def prepare(self):return self.service.prepare(self.payload)
    def apply(self,plan):return self.service.apply({key:self.payload[key] for key in ("providerId","operationId","mode","environments")} | {"planId":plan["id"]})
    def test_minimal_source_creation_preserves_multiple_rows_and_full_review_matches_actual_write(self):
        plan=self.prepare()
        proposed=plan["operations"][0]["body"]
        self.assertEqual(proposed["idJagClients"],POLICIES)
        self.assertEqual(proposed["description"],"New Source policy")
        self.assertEqual(proposed["oauthClients"],["source-a","source-b","source-c"])
        self.assertEqual(proposed["type"],"JWT");self.assertTrue(proposed["idJagEnabled"])
        self.assertNotIn("allowImpersonation",proposed)
        for key in ("subjectClaimName","subjectMappingAttribute","publicKeyEndpoint","publicCertificate"):
            self.assertNotIn(key,proposed)
        self.assertTrue(all(req.get_method()=="GET" for req in self.api.requests))
        self.assertTrue(all("source.example" in req.full_url for req in self.api.requests))
        result=self.apply(plan)
        self.assertEqual(result["state"],"complete")
        write=next(req for req in self.api.requests if req.get_method()=="POST")
        self.assertEqual(json.loads(write.data),proposed)
        for env in ENVS.values():self.assertNotIn(env["accessToken"],json.dumps(plan)+repr(self.service.plans))
    def test_source_advanced_values_and_target_verification_are_independent(self):
        self.payload.update(mode="both",environments=copy.deepcopy(ENVS))
        self.payload["fields"].update(sourceClientId="source-a",targetClientId="target-client",
            publicKeyEndpoint="https://target-verify.example/keys",sourceKeyMethod="endpoint",
            sourcePublicKeyEndpoint="https://source-config.example/keys",sourceSubjectClaimName="custom-sub",
            sourceSubjectMappingAttribute="externalId",sourceSubjectType="User",sourceOauthClientMode="custom",
            sourceOauthClients=["custom-client"])
        plan=self.prepare()
        source,target=[item["body"] for item in plan["operations"]]
        self.assertEqual(source["publicKeyEndpoint"],"https://source-config.example/keys")
        self.assertEqual(target["publicKeyEndpoint"],"https://target-verify.example/keys")
        self.assertEqual(source["subjectClaimName"],"custom-sub")
        self.assertEqual(target["subjectClaimName"],"sub")
        self.assertEqual(source["subjectMappingAttribute"],"externalId")
        self.assertEqual(source["oauthClients"],["custom-client"])
        self.assertEqual(target["idJagClients"][0]["inboundIdJagCrossDomainClientId"],["source-a"])
        self.assertFalse(any("/Apps" in req.full_url for req in self.api.requests))
    def test_optional_oauth_list_can_be_omitted_and_identifiers_preserve_case(self):
        self.payload["fields"].update(sourceOauthClientMode="omit")
        self.payload["fields"]["sourcePolicies"][0]["idJagOauthClientIds"]=["Source-A","source-a","source-b"]
        body=self.prepare()["operations"][0]["body"]
        self.assertNotIn("oauthClients",body)
        self.assertEqual(body["idJagClients"][0]["idJagOauthClientIds"],["Source-A","source-b"])
        self.assertEqual(body["idJagClients"][0]["outboundIdJagPermittedScopes"],["api.read","api.write"])
    def test_invalid_or_ambiguous_policies_are_rejected_before_management_requests(self):
        variants=[None,[],[{}],POLICIES*11,
            [{**POLICIES[0],"idJagOauthClientIds":["bad client"]}],
            [{**POLICIES[0],"outboundIdJagPermittedScopes":[]}],
            [{**POLICIES[0],"outboundIdJagPermittedResources":["bad\nresource"]}],
            [{**POLICIES[0],"inboundIdJagCrossDomainClientId":["not-outbound"]}],
            [POLICIES[0],{**POLICIES[1],"idJagOauthClientIds":["SOURCE-A"]}]]
        for rows in variants:
            self.payload["fields"]["sourcePolicies"]=copy.deepcopy(rows)
            with self.subTest(rows=rows),self.assertRaises(ProviderError):self.prepare()
        self.assertFalse(self.api.requests)
    def test_bad_advanced_values_and_private_keys_are_rejected_before_requests(self):
        variants=[{"sourceKeyMethod":"endpoint","sourcePublicKeyEndpoint":"http://insecure.example/keys"},
            {"sourceKeyMethod":"certificate","sourcePublicCertificate":"not-a-certificate"},
            {"sourceKeyMethod":"none","sourcePublicCertificate":"-----BEGIN PRIVATE KEY-----"},
            {"sourceOauthClientMode":"custom","sourceOauthClients":"invalid"},
            {"sourceSubjectType":"Anything"},{"sourceKeyMethod":"unknown"},{"sourceDescription":42}]
        baseline=copy.deepcopy(self.payload["fields"])
        for values in variants:
            self.payload["fields"]={**baseline,**values}
            with self.subTest(values=values),self.assertRaises(ProviderError):self.prepare()
        self.assertFalse(self.api.requests)
    def test_public_certificate_accepts_pem_or_base64_der_and_matches_review(self):
        pem=(Path(__file__).parent/"fixtures"/"source-public.pem").read_text()
        encoded=base64.b64encode(ssl.PEM_cert_to_DER_cert(pem)).decode("ascii")
        for certificate in (pem,encoded):
            self.payload["fields"].update(sourceKeyMethod="certificate",sourcePublicCertificate=certificate)
            plan=self.prepare()
            body=plan["operations"][0]["body"]
            self.assertEqual(body["publicCertificate"],encoded)
            self.assertEqual(plan["operations"][0]["after"]["publicCertificate"],encoded)
            self.assertNotIn("publicKeyEndpoint",body)

    def test_unbound_source_rows_cannot_overwrite_an_existing_trust(self):
        first=self.prepare();self.apply(first)
        self.payload["trustIds"]={"source":"source-new"}
        before=copy.deepcopy(self.api.trusts)
        with self.assertRaisesRegex(ProviderError,"changed since loading"):self.prepare()
        self.assertEqual(self.api.trusts,before)
    def existing_source(self):
        self.apply(self.prepare())
        saved=self.api.trusts["source"]["source-new"]
        saved["unmanagedSetting"]={"keep":True}
        next(row for row in saved["idJagClients"] if "source-a" in row["idJagOauthClientIds"])["unmanagedPolicy"]="keep"
        saved["idJagClients"].append({"idJagOauthClientIds":["inbound-only"],
            "inboundIdJagCrossDomainClientId":["external-client"]})
        self.payload["trustIds"]={"source":"source-new"}
        self.payload["fields"]["sourcePolicyBaseline"]=copy.deepcopy(saved["idJagClients"])
        self.payload["fields"]["sourcePolicyIndices"]=[0,1]
        return saved

    def test_unified_edit_preserves_unmanaged_fields_and_unrepresented_policies(self):
        self.existing_source()
        self.payload["fields"]["sourceDescription"]="Edited description"
        self.payload["fields"]["sourcePolicies"][0]["outboundIdJagPermittedScopes"]=["new.read"]
        self.payload["fields"]["sourceSubjectClaimName"]="custom-sub"
        plan=self.prepare()
        self.assertEqual(plan["operations"][0]["method"],"PATCH")
        self.apply(plan)
        saved=self.api.trusts["source"]["source-new"]
        self.assertEqual(saved["description"],"Edited description")
        self.assertEqual(saved["subjectClaimName"],"custom-sub")
        self.assertEqual(saved["unmanagedSetting"],{"keep":True})
        self.assertEqual(next(row for row in saved["idJagClients"] if "source-a" in row["idJagOauthClientIds"])["unmanagedPolicy"],"keep")
        self.assertEqual(next(row for row in saved["idJagClients"] if "source-a" in row["idJagOauthClientIds"])["outboundIdJagPermittedScopes"],["new.read"])
        self.assertEqual(next(row for row in saved["idJagClients"] if "inbound-only" in row.get("idJagOauthClientIds",[]))["inboundIdJagCrossDomainClientId"],["external-client"])

    def test_explicit_row_removal_and_optional_clear_produce_narrow_patch(self):
        saved=self.existing_source()
        saved.update(publicKeyEndpoint="https://old.example/keys",subjectClaimName="old-sub")
        self.payload["fields"]["sourcePolicies"]=self.payload["fields"]["sourcePolicies"][:1]
        self.payload["fields"]["sourcePolicyIndices"]=[0]
        self.payload["fields"].update(sourceDescription="",sourceKeyMethod="none",sourceOauthClientMode="omit")
        plan=self.prepare()
        paths={item["path"] for item in plan["operations"][0]["body"]["Operations"] if item["op"]=="REMOVE"}
        self.assertTrue({"description","publicKeyEndpoint","subjectClaimName","oauthClients"}<=paths)
        self.apply(plan)
        saved=self.api.trusts["source"]["source-new"]
        self.assertEqual(len(saved["idJagClients"]),2)
        self.assertEqual(saved["idJagClients"][-1]["inboundIdJagCrossDomainClientId"],["external-client"])
        self.assertNotIn("publicKeyEndpoint",saved)
        self.assertEqual(saved["unmanagedSetting"],{"keep":True})

    def test_existing_explicit_empty_optional_client_list_round_trips(self):
        self.existing_source()
        self.api.trusts["source"]["source-new"]["oauthClients"]=[]
        self.payload["fields"].update(sourceOauthClientMode="custom",sourceOauthClients=[])
        plan=self.prepare()
        self.assertEqual(plan["operations"][0]["method"],"NONE")

    def test_stale_or_invalid_policy_bindings_cannot_update_existing_rows(self):
        saved=self.existing_source()
        initial_writes=len([req for req in self.api.requests if req.get_method()!="GET"])
        for indices in ([0,0],[0,2],[True,1],[],None):
            self.payload["fields"]["sourcePolicyIndices"]=indices
            with self.subTest(indices=indices),self.assertRaises(ProviderError):self.prepare()
        self.payload["fields"]["sourcePolicyIndices"]=[0,1]
        saved["idJagClients"][0]["outboundIdJagPermittedScopes"].append("external-change")
        with self.assertRaisesRegex(ProviderError,"changed since loading"):self.prepare()
        self.assertEqual(len([req for req in self.api.requests if req.get_method()!="GET"]),initial_writes)

    def test_unified_duplicate_preserves_rows_and_template_without_changing_original(self):
        saved=copy.deepcopy(self.existing_source())
        self.payload["trustIds"]={}
        self.payload["templateIds"]={"source":"source-new"}
        self.payload["fields"].update(sourceTrustName="Unified copy",sourceActive=False)
        plan=self.prepare()
        self.assertEqual(plan["operations"][0]["body"]["idJagClients"],saved["idJagClients"])
        self.apply(plan)
        self.assertEqual(self.api.trusts["source"]["source-new"],saved)

    def test_inactive_creation_is_retained_and_stale_preflight_stops_all_writes(self):
        self.payload["fields"]["sourceActive"]=False
        plan=self.prepare()
        self.assertFalse(plan["operations"][0]["body"]["active"])
        self.assertEqual(self.apply(plan)["state"],"complete")
        self.payload["fields"].update(sourceActive=True,sourceTrustName="Second")
        active=self.prepare()
        self.api.trusts["source"]["external"]={"id":"external","name":"Concurrent","issuer":"https://source.example/","type":"JWT","active":True}
        before=len([req for req in self.api.requests if req.get_method()=="POST"])
        with self.assertRaises(ProviderError):self.apply(active)
        self.assertEqual(len([req for req in self.api.requests if req.get_method()=="POST"]),before)
