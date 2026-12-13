"""Direction-specific ID-JAG trust changes preserve all inactive configuration."""
import copy
import unittest
from unittest.mock import patch
from backend.providers.service import ProviderService
from backend.providers.errors import ProviderError
from test_providers import FakeManagement, ENVS, PAYLOAD

C="idJagOauthClientIds"
S="outboundIdJagPermittedScopes"
R="outboundIdJagPermittedResources"
I="inboundIdJagCrossDomainClientId"
def edit(direction="outbound"):
    return {"direction":direction,"baseline":None,"indices":[None],
        "common":{"name":"Directional trust","description":"Shared description","issuer":"https://source.example/",
                  "active":True,"oauthMode":"custom","oauthClients":["existing-oauth"]},
        "inbound":{"keyMethod":"endpoint","publicKeyEndpoint":"https://source.example/keys","publicCertificate":"",
                   "subjectClaimName":"sub","subjectMappingAttribute":"userName","subjectType":"User"},
        "rows":[{C:["client-a"],S:["api.read","api.write"],R:["https://api.example/"],I:["source-a"]}]}

class DirectionalTrustTests(unittest.TestCase):
    def setUp(self):
        self.api,self.service=FakeManagement(),ProviderService()
        patcher=patch("backend.shared.transport.urlopen",side_effect=self.api.open)
        patcher.start();self.addCleanup(patcher.stop)
        self.payload={"providerId":PAYLOAD["providerId"],"operationId":PAYLOAD["operationId"],"mode":"source",
                      "environments":{"source":ENVS["source"]},"fields":{"trustEdits":{"source":edit()}}}
    def prepare(self):return self.service.prepare(self.payload)
    def apply(self,plan):
        return self.service.apply({key:self.payload[key] for key in ("providerId","operationId","mode","environments")} | {"planId":plan["id"]})
    def existing(self):
        self.apply(self.prepare())
        trust=self.api.trusts["source"]["source-new"]
        trust.update(publicKeyEndpoint="https://original.example/keys",subjectClaimName="uid",
                     subjectMappingAttribute="externalId",subjectType="User",unmanaged="keep")
        trust["idJagClients"][0].update({I:["original-source"],"unmanagedRow":"keep"})
        trust["idJagClients"].append({C:["inbound-only"],I:["another-source"]})
        self.payload["trustIds"]={"source":"source-new"}
        e=self.payload["fields"]["trustEdits"]["source"]
        e["baseline"]={key:copy.deepcopy(value) for key,value in trust.items() if key!="unmanaged"}
        # The real list/read API returns the adapter projection.
        from backend.providers.adapters.oci_iam import trust_view
        e["baseline"]=trust_view(trust)
        e["inbound"].update(publicKeyEndpoint=trust["publicKeyEndpoint"],subjectClaimName=trust["subjectClaimName"],
                            subjectMappingAttribute=trust["subjectMappingAttribute"],subjectType=trust["subjectType"])
        e["indices"]=[0,1]
        e["rows"]=[{key:copy.deepcopy(row.get(key,[])) for key in (C,S,R,I)} for row in trust["idJagClients"]]
        return trust,e
    def test_outbound_create_includes_schema_key_omits_mapping_and_writes_reviewed_body(self):
        plan=self.prepare();body=plan["operations"][0]["body"]
        self.assertNotIn(I,body["idJagClients"][0])
        self.assertEqual(body["publicKeyEndpoint"],"https://source.example/keys")
        for key in ("subjectClaimName","subjectMappingAttribute"):self.assertNotIn(key,body)
        self.assertTrue(all(req.get_method()=="GET" for req in self.api.requests))
        self.assertEqual(plan["operations"][0]["direction"],"outbound")
        self.assertEqual(self.apply(plan)["state"],"complete")
        self.assertEqual(self.api.trusts["source"]["source-new"]["idJagClients"],body["idJagClients"])
    def test_inbound_create_ignores_disabled_outbound_draft(self):
        self.payload["fields"]["trustEdits"]["source"]["direction"]="inbound"
        body=self.prepare()["operations"][0]["body"]
        self.assertEqual(body["idJagClients"],[{C:["client-a"],I:["source-a"]}])
        self.assertEqual(body["publicKeyEndpoint"],"https://source.example/keys")
        self.assertNotIn(S,body["idJagClients"][0]);self.assertNotIn(R,body["idJagClients"][0])
    def test_outbound_update_preserves_inbound_fields_and_unknown_settings(self):
        _,e=self.existing()
        e["rows"][0][S]=["changed.read"]
        e["rows"][0][I]=["must-not-change-inbound"]
        e["inbound"].update(subjectClaimName="must-not-change")
        self.apply(self.prepare())
        saved=self.api.trusts["source"]["source-new"]
        self.assertEqual(saved["publicKeyEndpoint"],"https://original.example/keys")
        self.assertEqual(saved["subjectClaimName"],"uid")
        self.assertEqual(next(row for row in saved["idJagClients"] if "client-a" in row[C])[I],["original-source"])
        self.assertEqual(next(row for row in saved["idJagClients"] if "client-a" in row[C])[S],["changed.read"])
        self.assertEqual(next(row for row in saved["idJagClients"] if "client-a" in row[C])["unmanagedRow"],"keep")
        self.assertEqual(next(row for row in saved["idJagClients"] if "inbound-only" in row[C])[I],["another-source"])
        self.assertEqual(saved["unmanaged"],"keep")
    def test_inbound_update_preserves_outbound_fields_and_common_edits_are_explicit(self):
        _,e=self.existing();e["direction"]="inbound"
        e["rows"][0][I]=["new-source"]
        e["rows"][0][S]=["must-not-change"]
        e["common"]["description"]="Intentional shared edit"
        self.apply(self.prepare());saved=self.api.trusts["source"]["source-new"]
        self.assertEqual(next(row for row in saved["idJagClients"] if "client-a" in row[C])[S],["api.read","api.write"])
        self.assertEqual(next(row for row in saved["idJagClients"] if "client-a" in row[C])[I],["new-source"])
        self.assertEqual(saved["description"],"Intentional shared edit")
    def test_removing_direction_from_shared_row_retains_other_direction(self):
        _,e=self.existing()
        # Add another outbound row, then remove only the original outbound policy.
        e["rows"]=e["rows"][1:]+[{C:["new-client"],S:["new.scope"],R:["https://new.example/"],I:[]}]
        e["indices"]=[1,None]
        self.apply(self.prepare())
        rows=self.api.trusts["source"]["source-new"]["idJagClients"]
        shared=next(row for row in rows if "client-a" in row[C])
        self.assertEqual(shared[I],["original-source"]);self.assertNotIn(S,shared)
        self.assertEqual(shared["unmanagedRow"],"keep")
        self.assertEqual(rows[-1][C],["new-client"])
    def test_shared_snapshot_changes_or_invalid_bindings_cannot_dispatch_writes(self):
        trust,e=self.existing();writes=len([r for r in self.api.requests if r.get_method()!="GET"])
        e["indices"]=[0,0]
        with self.assertRaises(ProviderError):self.prepare()
        e["inbound"].update(publicKeyEndpoint=trust["publicKeyEndpoint"],subjectClaimName=trust["subjectClaimName"],
                            subjectMappingAttribute=trust["subjectMappingAttribute"],subjectType=trust["subjectType"])
        e["indices"]=[0,1];trust["description"]="External change"
        with self.assertRaisesRegex(ProviderError,"changed since loading"):self.prepare()
        self.assertEqual(len([r for r in self.api.requests if r.get_method()!="GET"]),writes)
    def test_review_preflight_and_idempotency_remain_enforced(self):
        plan=self.prepare()
        self.api.trusts["source"]["external"]={"id":"external","issuer":"https://source.example/","active":True,"type":"JWT"}
        with self.assertRaises(ProviderError):self.apply(plan)
        self.assertTrue(all(r.get_method()=="GET" for r in self.api.requests))
    def test_shared_issuer_change_is_reviewed_against_original_snapshot(self):
        _,e=self.existing();e["common"]["issuer"]="https://changed.example/"
        result=self.apply(self.prepare());self.assertEqual(result["state"],"complete")
        self.assertEqual(self.api.trusts["source"]["source-new"]["issuer"],"https://changed.example/")
    def test_duplicate_and_template_snapshot_preserve_original(self):
        trust,e=self.existing();original=copy.deepcopy(trust)
        self.payload.update(trustIds={},templateIds={"source":"source-new"})
        e["common"].update(name="Copy",active=False,issuer="https://copy.example/")
        result=self.apply(self.prepare())
        self.assertEqual(result["state"],"complete")
        self.assertEqual(self.api.trusts["source"]["source-new"],original)
    def test_selected_domain_only_and_malformed_active_policies_are_validated(self):
        e=self.payload["fields"]["trustEdits"]["source"]
        for changes in ({"direction":"unknown"},{"rows":[]},{"indices":[True]}):
            baseline=copy.deepcopy(e);e.update(changes)
            with self.subTest(changes=changes),self.assertRaises(ProviderError):self.prepare()
            e.clear();e.update(baseline)
        self.assertFalse(any("target.example" in r.full_url for r in self.api.requests))

    def test_inbound_requires_nested_rows_target_clients_and_source_clients(self):
        e=self.payload["fields"]["trustEdits"]["source"]
        e["direction"]="inbound"
        for key in (C,I):
            original=copy.deepcopy(e["rows"][0][key])
            e["rows"][0][key]=[]
            with self.subTest(key=key), self.assertRaisesRegex(ProviderError,key):
                self.prepare()
            e["rows"][0][key]=original
        e["rows"]=[]
        e["indices"]=[]
        with self.assertRaisesRegex(ProviderError,"policy rows"):
            self.prepare()
        self.assertTrue(all(r.get_method()=="GET" for r in self.api.requests))

    def test_inbound_binding_can_be_added_to_existing_outbound_row(self):
        trust,e=self.existing()
        trust["idJagClients"][0].pop(I)
        from backend.providers.adapters.oci_iam import trust_view
        e["baseline"]=trust_view(trust)
        e["direction"]="inbound"
        e["rows"][0][C]=["target-client"]
        e["rows"][0][I]=[]
        with self.assertRaisesRegex(ProviderError,I):
            self.prepare()
        e["rows"][0][I]=["source-client"]
        plan=self.prepare()
        policy=plan["operations"][0]["after"]["idJagClients"][0]
        self.assertEqual(policy[C],["target-client"])
        self.assertEqual(policy[I],["source-client"])
        self.assertEqual(policy[S],["api.read","api.write"])
        self.assertEqual(policy["unmanagedRow"],"keep")

    def deletion(self):
        trust,_=self.existing()
        from backend.providers.adapters.oci_iam import trust_view
        self.payload["fields"]={"deleteTrust":{"id":trust["id"],"baseline":trust_view(trust)}}
        self.payload.pop("trustIds",None)
        return trust

    def test_delete_preparation_is_read_only_and_apply_uses_empty_204_once(self):
        trust=self.deletion()
        writes=len([r for r in self.api.requests if r.get_method()!="GET"])
        plan=self.prepare()
        self.assertEqual(len([r for r in self.api.requests if r.get_method()!="GET"]),writes)
        op=plan["operations"][0]
        self.assertEqual(op["method"],"DELETE")
        self.assertEqual(op["before"]["idJagClients"],trust["idJagClients"])
        self.assertIsNone(op["after"]);self.assertIsNone(op["body"])
        self.assertIn("entire selected trust",plan["validationNotice"])
        result=self.apply(plan)
        self.assertEqual(result["state"],"complete")
        self.assertNotIn("source-new",self.api.trusts["source"])
        delete=[r for r in self.api.requests if r.get_method()=="DELETE"]
        self.assertEqual(len(delete),1)
        self.assertIsNone(delete[0].data)
        self.assertEqual(delete[0].get_header("If-match"),'W/"1"')
        self.assertNotIn("forceDelete",delete[0].full_url)
        self.assertEqual(self.apply(plan),result)
        self.assertEqual(len([r for r in self.api.requests if r.get_method()=="DELETE"]),1)

    def test_delete_rejects_stale_loaded_and_reviewed_snapshots(self):
        trust=self.deletion();trust["description"]="changed externally"
        with self.assertRaisesRegex(ProviderError,"changed since loading"):
            self.prepare()
        trust["description"]=self.payload["fields"]["deleteTrust"]["baseline"]["description"]
        plan=self.prepare();trust["description"]="changed after review"
        with self.assertRaisesRegex(ProviderError,"changed after review"):
            self.apply(plan)
        self.assertFalse(any(r.get_method()=="DELETE" for r in self.api.requests))

    def test_delete_cannot_retarget_domain_or_use_browser_operations(self):
        self.deletion();plan=self.prepare()
        payload={key:self.payload[key] for key in ("providerId","operationId","mode","environments")}
        payload["planId"]=plan["id"]
        payload["environments"]={"source":ENVS["target"]}
        with self.assertRaisesRegex(ProviderError,"domains"):
            self.service.apply(payload)
        payload["environments"]=self.payload["environments"];payload["operations"]=[]
        with self.assertRaisesRegex(ProviderError,"only the reviewed"):
            self.service.apply(payload)
        self.assertFalse(any(r.get_method()=="DELETE" for r in self.api.requests))

    def test_delete_uncertain_write_is_not_automatically_retried(self):
        self.deletion();plan=self.prepare();self.api.unknown_role="source"
        result=self.apply(plan)
        self.assertEqual(result["operations"][0]["result"]["state"],"unknown")
        self.assertEqual(self.apply(plan),result)
        self.assertEqual(len([r for r in self.api.requests if r.get_method()=="DELETE"]),1)

    def test_delete_requires_exact_loaded_selection_and_no_other_operation(self):
        self.deletion()
        original=copy.deepcopy(self.payload)
        for changes in ({"baseline":None},{"id":""},{"id":"different"}):
            self.payload=copy.deepcopy(original)
            self.payload["fields"]["deleteTrust"].update(changes)
            with self.subTest(changes=changes), self.assertRaises(ProviderError):
                self.prepare()
        self.payload=copy.deepcopy(original);self.payload["fields"]["unexpected"]={}
        with self.assertRaises(ProviderError):self.prepare()
        self.assertFalse(any(r.get_method()=="DELETE" for r in self.api.requests))

    def test_new_inbound_and_outbound_requests_and_previews_omit_impersonation(self):
        import json
        for direction in ("inbound","outbound"):
            self.api.trusts["source"].clear()
            self.payload["fields"]["trustEdits"]["source"]=edit(direction)
            plan=self.prepare();op=plan["operations"][0]
            with self.subTest(direction=direction):
                self.assertNotIn("allowImpersonation",op["body"])
                self.assertNotIn("allowImpersonation",op["after"])
                self.apply(plan)
                write=[r for r in self.api.requests if r.get_method()=="POST"][-1]
                self.assertEqual(json.loads(write.data),op["body"])
                self.assertNotIn("allowImpersonation",self.api.trusts["source"]["source-new"])

    def test_directional_edits_preserve_existing_impersonation_presence_and_value(self):
        from backend.providers.adapters.oci_iam import trust_view
        trust,e=self.existing()
        for direction in ("inbound","outbound"):
            for present in (False,True):
                if present:trust["allowImpersonation"]=False
                else:trust.pop("allowImpersonation",None)
                e["baseline"]=trust_view(trust);e["direction"]=direction
                e["indices"]=list(range(len(trust["idJagClients"])))
                e["rows"]=[{key:copy.deepcopy(row.get(key,[])) for key in (C,S,R,I)} for row in trust["idJagClients"]]
                e["common"]["description"]=direction+str(present)
                plan=self.prepare();op=plan["operations"][0]
                with self.subTest(direction=direction,present=present):
                    self.assertEqual("allowImpersonation" in op["after"],present)
                    self.assertEqual("allowImpersonation" in op["body"],present)
                    self.apply(plan)
                    self.assertEqual("allowImpersonation" in trust,present)
                    if present:self.assertIs(trust["allowImpersonation"],False)

    def test_duplicates_omit_impersonation_without_changing_template(self):
        from backend.providers.adapters.oci_iam import trust_view
        trust,e=self.existing();trust["allowImpersonation"]=False
        e["baseline"]=trust_view(trust)
        original=copy.deepcopy(trust)
        self.payload.pop("trustIds")
        self.payload["templateIds"]={"source":trust["id"]}
        for direction in ("inbound","outbound"):
            e["direction"]=direction;e["common"].update(name="Copy "+direction,active=False)
            plan=self.prepare()
            with self.subTest(direction=direction):
                self.assertNotIn("allowImpersonation",plan["operations"][0]["body"])
                self.assertNotIn("allowImpersonation",plan["operations"][0]["after"])
                self.apply(plan)
                self.assertEqual(trust,original)

    def test_legacy_paired_idjag_creation_omits_impersonation(self):
        plan=self.service.prepare(copy.deepcopy(PAYLOAD))
        for op in plan["operations"]:
            self.assertNotIn("allowImpersonation",op["body"])
            self.assertNotIn("allowImpersonation",op["after"])

    def test_new_outbound_requires_valid_schema_key_before_any_write(self):
        e=self.payload["fields"]["trustEdits"]["source"]
        for method,endpoint,certificate in (("none","",""),("endpoint","http://insecure.example/keys",""),
                                             ("certificate","","not-a-certificate"),("certificate","","-----BEGIN PRIVATE KEY-----")):
            e["inbound"].update(keyMethod=method,publicKeyEndpoint=endpoint,publicCertificate=certificate)
            with self.subTest(method=method,endpoint=endpoint),self.assertRaises(ProviderError):
                self.prepare()
        self.assertTrue(all(r.get_method()=="GET" for r in self.api.requests))

    def test_new_outbound_supports_public_certificate_instead_of_endpoint(self):
        from pathlib import Path
        certificate=Path("tests/fixtures/source-public.pem").read_text()
        e=self.payload["fields"]["trustEdits"]["source"]
        e["inbound"].update(keyMethod="certificate",publicKeyEndpoint="",publicCertificate=certificate)
        body=self.prepare()["operations"][0]["body"]
        self.assertIn("publicCertificate",body);self.assertNotIn("publicKeyEndpoint",body)
        self.assertNotIn("subjectMappingAttribute",body);self.assertNotIn("allowImpersonation",body)

    def test_outbound_key_changes_are_reviewed_and_mapping_is_preserved(self):
        trust,e=self.existing()
        e["inbound"].update(publicKeyEndpoint="https://replacement.example/keys",subjectClaimName="ignored-subject")
        plan=self.prepare();op=plan["operations"][0]
        self.assertEqual(op["after"]["publicKeyEndpoint"],"https://replacement.example/keys")
        self.assertEqual(op["body"]["publicKeyEndpoint"],"https://replacement.example/keys")
        self.apply(plan)
        self.assertEqual(trust["publicKeyEndpoint"],"https://replacement.example/keys")
        self.assertEqual(trust["subjectClaimName"],"uid")

    def test_outbound_policy_edit_preserves_both_unchanged_key_sources(self):
        from pathlib import Path
        from backend.providers.adapters.oci_iam import trust_view
        trust,e=self.existing()
        trust["publicCertificate"]=Path("tests/fixtures/source-public.pem").read_text()
        e["baseline"]=trust_view(trust);e["inbound"]["publicCertificate"]=trust["publicCertificate"]
        e["rows"][0][S]=["updated.scope"]
        plan=self.prepare();op=plan["operations"][0]
        self.assertEqual(op["after"]["publicCertificate"],trust["publicCertificate"])
        self.assertEqual(op["after"]["publicKeyEndpoint"],trust["publicKeyEndpoint"])
        self.assertEqual(op["body"]["publicCertificate"],trust["publicCertificate"])
        self.assertEqual(op["body"]["publicKeyEndpoint"],trust["publicKeyEndpoint"])

    def test_policy_removal_puts_reviewed_set_preserving_shared_rows(self):
        import json
        trust,e=self.existing()
        e['rows']=e['rows'][1:]+[{C:['remaining'],S:['read'],R:['https://api.example/'],I:[]}]
        e['indices']=[1,None]
        plan=self.prepare();op=plan['operations'][0]
        self.assertEqual(op['method'],'PUT')
        self.assertEqual(op['body']['idJagClients'],op['after']['idJagClients'])
        shared=op['body']['idJagClients'][0]
        self.assertNotIn(S,shared);self.assertNotIn(R,shared)
        self.assertEqual(shared[I],['original-source']);self.assertEqual(shared['unmanagedRow'],'keep')
        self.assertEqual(self.apply(plan)['state'],'complete')
        requests=[req for req in self.api.requests if req.get_method()=='PUT']
        self.assertEqual(len(requests),1);self.assertEqual(json.loads(requests[0].data),op['body'])
        self.assertCountEqual(trust['idJagClients'],op['after']['idJagClients'])

    def test_policy_replacement_merge_is_unknown_and_never_retried(self):
        trust,e=self.existing();self.api.merge_policy_values=True
        e['rows']=e['rows'][1:]+[{C:['new'],S:['scope'],R:['https://api.example/'],I:[]}]
        e['indices']=[1,None]
        plan=self.prepare();result=self.apply(plan)
        self.assertEqual(result['operations'][0]['result']['state'],'unknown')
        shared=next(row for row in trust['idJagClients'] if 'client-a' in row[C])
        self.assertIn(S,shared);self.assertEqual(shared[I],['original-source'])
        writes=len([req for req in self.api.requests if req.get_method()=='PUT'])
        self.assertEqual(self.apply(plan),result)
        self.assertEqual(len([req for req in self.api.requests if req.get_method()=='PUT']),writes)

    def test_unchanged_policy_collection_is_not_rebuilt_for_description_edit(self):
        trust,e=self.existing();e["common"]["description"]="Only description"
        plan=self.prepare()
        self.assertEqual(plan["operations"][0]["body"]["idJagClients"],trust["idJagClients"])

    def test_replacing_outbound_policy_set_preserves_other_policies(self):
        from backend.providers.adapters.oci_iam import trust_view
        trust,e=self.existing()
        trust["idJagClients"][0].pop(I)
        trust["idJagClients"].append({C:["keep-client"],S:["keep.scope"],R:["https://keep.example/"]})
        e["baseline"]=trust_view(trust)
        e["indices"]=[1,2]
        e["rows"]=[{key:copy.deepcopy(row.get(key,[])) for key in (C,S,R,I)} for row in trust["idJagClients"][1:]]
        plan=self.prepare()
        self.apply(plan)
        self.assertFalse(any("client-a" in row[C] for row in trust["idJagClients"]))
        self.assertEqual(trust["idJagClients"][0][I],["another-source"])
        self.assertEqual(trust["idJagClients"][1][C],["keep-client"])
        self.assertCountEqual(trust["idJagClients"],plan["operations"][0]["after"]["idJagClients"])

    def test_accepted_but_ignored_policy_put_is_not_reported_as_applied_or_retried(self):
        from test_providers import Response
        trust,e=self.existing()
        e["rows"][0][S]=["new.scope"]
        original=copy.deepcopy(trust)
        base_open=self.api.open
        def ignoring_provider(req,timeout):
            if req.get_method()=="PUT":
                self.api.requests.append(req)
                return Response(copy.deepcopy(trust),headers={"opc-request-id":"accepted-but-ignored"})
            return base_open(req,timeout)
        plan=self.prepare()
        with patch("backend.shared.transport.urlopen",side_effect=ignoring_provider):
            result=self.apply(plan)
            self.assertEqual(result["state"],"failed")
            outcome=result["operations"][0]["result"]
            self.assertEqual(outcome["state"],"unknown")
            self.assertIn("saved idJagClients policies do not match",outcome["error"])
            self.assertEqual(outcome["requestId"],"accepted-but-ignored")
            self.assertEqual(self.apply(plan),result)
        self.assertEqual(trust,original)
        self.assertEqual(len([req for req in self.api.requests if req.get_method()=="PUT"]),1)

    def test_policy_readback_failure_is_unknown_and_never_retries_write(self):
        from backend.providers.errors import ProviderError
        _,e=self.existing();e["rows"][0][S]=["updated.scope"]
        base_open=self.api.open
        written=False
        def failed_readback(req,timeout):
            nonlocal written
            if written and req.get_method()=="GET":
                raise ProviderError("Synthetic read failure")
            response=base_open(req,timeout)
            if req.get_method()=="PUT":written=True
            return response
        plan=self.prepare()
        with patch("backend.shared.transport.urlopen",side_effect=failed_readback):
            result=self.apply(plan)
        self.assertEqual(result["operations"][0]["result"]["state"],"unknown")
        self.assertIn("verification failed",result["operations"][0]["result"]["error"])
        self.assertEqual(self.apply(plan),result)

    def test_policy_verification_ignores_order_but_detects_retained_outbound_fields(self):
        from backend.providers.adapters._oci_source import policies_match
        expected=[{C:["CLIENT-A"],I:["SOURCE-A"],"custom":"keep"},{C:["b"],S:["read","Write"],R:["https://api.example/"]}]
        observed=[{C:["B"],S:["Write","read"],R:["https://api.example/"],"providerDefault":True},
                  {C:["client-a"],I:["source-a"],"custom":"keep",S:[]}]
        self.assertTrue(policies_match(expected,observed))
        observed[1][S]=["retained-scope"]
        self.assertFalse(policies_match(expected,observed))
        observed[1][S]=[]
        observed[0][S]=["write","read"]
        self.assertFalse(policies_match(expected,observed))
        observed[0][S]=["Write","read"];observed[1]["custom"]="lost"
        self.assertFalse(policies_match(expected,observed))

    def test_policy_replacement_does_not_depend_on_remove_support(self):
        from backend.providers.adapters.oci_iam import trust_view
        trust,e=self.existing()
        trust["idJagClients"][0].pop(I)
        trust["idJagClients"].append({C:["keep"],S:["scope"],R:["https://keep.example/"]})
        e["baseline"]=trust_view(trust);e["indices"]=[1,2]
        e["rows"]=[{key:copy.deepcopy(row.get(key,[])) for key in (C,S,R,I)} for row in trust["idJagClients"][1:]]
        self.api.ignore_unfiltered_policy_remove=True
        result=self.apply(self.prepare())
        self.assertEqual(result["state"],"complete")
        self.assertEqual(result["operations"][0]["result"]["policyVerification"],"matched")
        self.assertFalse(any("client-a" in row[C] for row in trust["idJagClients"]))

    def test_same_client_rows_are_replaced_by_the_exact_reviewed_retained_row(self):
        from backend.providers.adapters._oci_source import patch_changes
        before={'idJagClients':[{C:['a'],S:['read'],'unknown':'one'},{C:['a'],S:['read'],'unknown':'two'}]}
        retained=[before['idJagClients'][1]]
        self.assertEqual(patch_changes(before,{'idJagClients':retained}),[{'op':'REPLACE','path':'idJagClients','value':retained}])
        self.assertEqual(len(before['idJagClients']),2)

    def test_policy_replacement_retains_escaped_identifiers_as_json_values(self):
        from backend.providers.adapters._oci_source import patch_changes
        import json
        client='client'+chr(34)+'and'+chr(92)+'backslash'
        rows=[{C:[client],S:['read']},{C:['remove'],S:['write']}]
        changes=patch_changes({'idJagClients':rows},{'idJagClients':rows[:1]})
        self.assertEqual(json.loads(json.dumps(changes)),[{'op':'REPLACE','path':'idJagClients','value':rows[:1]}])
        changes[0]['value'][0][C].append('changed-copy')
        self.assertEqual(rows[0][C],[client])

    def test_two_outbound_clients_removal_uses_put_and_verifies_saved_result(self):
        from backend.providers.adapters.oci_iam import trust_view
        import json
        trust,e=self.existing()
        trust["idJagClients"]=[
            {C:["removed-client"],S:["https://api.example/read"],R:["https://api.example/"]},
            {C:["retained-client"],S:["https://api.example/read"],R:["https://api.example/"]}]
        e["baseline"]=trust_view(trust)
        e["indices"]=[1]
        e["rows"]=[{key:copy.deepcopy(trust["idJagClients"][1].get(key,[])) for key in (C,S,R,I)}]
        self.api.ignore_unfiltered_policy_remove=True
        plan=self.prepare()
        self.assertEqual(plan["operations"][0]["method"],"PUT")
        self.assertEqual(plan["operations"][0]["body"]["idJagClients"],plan["operations"][0]["after"]["idJagClients"])
        result=self.apply(plan)
        self.assertEqual(result["state"],"complete")
        self.assertEqual(result["operations"][0]["result"]["policyVerification"],"matched")
        self.assertEqual([row[C] for row in trust["idJagClients"]],[["retained-client"]])
        dispatched=[req for req in self.api.requests if req.get_method()=="PUT"][-1]
        self.assertEqual(json.loads(dispatched.data),plan["operations"][0]["body"])

    def test_patch_operation_enum_matches_oracle_contract(self):
        from backend.providers.adapters._oci_source import patch_changes
        cases=[({"name":"old"},{"name":"new"}),({},{"description":"new"}),
               ({"oauthClients":["old"]},{"oauthClients":["new"]}),
               ({"idJagClients":[{C:["a"],S:["old"]}]},{"idJagClients":[{C:["a"],S:["new"]}]})]
        seen=set()
        for before,desired in cases:
            operations=patch_changes(before,desired)
            seen.update(change["op"] for change in operations)
            self.assertTrue(all(change["op"] in ("ADD","REMOVE","REPLACE") for change in operations))
        self.assertEqual(seen,{"ADD","REMOVE","REPLACE"})

    def test_inbound_creation_omits_subject_type_and_ignores_legacy_input(self):
        e=self.payload['fields']['trustEdits']['source'];e['direction']='inbound'
        for value in (None,'','User','App','Resource'):
            with self.subTest(value=value):
                if value is None:e['inbound'].pop('subjectType',None)
                else:e['inbound']['subjectType']=value
                plan=self.prepare();op=plan['operations'][0]
                self.assertNotIn('subjectType',op['body']);self.assertNotIn('subjectType',op['after'])
                self.assertEqual(op['body']['subjectMappingAttribute'],'userName')
        result=self.apply(plan)
        self.assertEqual(result['state'],'complete')
        self.assertNotIn('subjectType',self.api.trusts['source']['source-new'])

    def test_inbound_edits_preserve_saved_subject_type_and_ignore_legacy_input(self):
        trust,e=self.existing();e['direction']='inbound'
        from backend.providers.adapters.oci_iam import trust_view
        for index,value in enumerate((None,'User','App','Resource')):
            with self.subTest(value=value):
                if value is None:trust.pop('subjectType',None)
                else:trust['subjectType']=value
                e['baseline']=trust_view(trust)
                e['inbound']['subjectType']='must-not-be-used'
                e['inbound']['subjectMappingAttribute']='mapping'+str(index)
                policies=copy.deepcopy(trust['idJagClients'])
                plan=self.prepare();op=plan['operations'][0]
                expected=value
                self.assertEqual(op['body'].get('subjectType'),op['after'].get('subjectType'))
                if expected is None:self.assertNotIn('subjectType',op['after'])
                else:self.assertEqual(op['after']['subjectType'],expected)
                self.assertEqual(self.apply(plan)['state'],'complete')
                self.assertEqual(trust.get('subjectType'),expected)
                if expected is None:self.assertNotIn('subjectType',trust)
                self.assertEqual(trust['idJagClients'],policies)

    def test_unchanged_inbound_shared_user_trust_does_not_prepare_cleanup_write(self):
        trust,e=self.existing();e['direction']='inbound'
        original=copy.deepcopy(trust)
        plan=self.prepare();operation=plan['operations'][0]
        self.assertEqual(operation['method'],'NONE')
        self.assertEqual(operation['body']['Operations'],[])
        self.assertEqual(operation['after']['subjectType'],'User')
        writes=sum(request.get_method()!='GET' for request in self.api.requests)
        result=self.apply(plan)
        self.assertEqual(result['operations'][0]['result']['state'],'unchanged')
        self.assertEqual(sum(request.get_method()!='GET' for request in self.api.requests),writes)
        self.assertEqual(trust,original)

    def test_inbound_duplicate_omits_subject_type_without_modifying_template(self):
        trust,e=self.existing();original=copy.deepcopy(trust)
        e['direction']='inbound';e['inbound'].pop('subjectType')
        e['common'].update(name='New inbound copy',active=False)
        self.payload.update(trustIds={},templateIds={'source':'source-new'})
        plan=self.prepare();self.assertNotIn('subjectType',plan['operations'][0]['body'])
        self.assertEqual(self.apply(plan)['state'],'complete')
        self.assertEqual(self.api.trusts['source']['source-new'],original)

    def test_inbound_mapping_remains_required_without_subject_type(self):
        e=self.payload['fields']['trustEdits']['source'];e['direction']='inbound'
        e['inbound'].pop('subjectType');e['inbound']['subjectMappingAttribute']=''
        with self.assertRaisesRegex(ProviderError,'target user mapping'):self.prepare()
        self.assertTrue(all(req.get_method()=='GET' for req in self.api.requests))

    def test_legacy_target_create_and_edit_do_not_manage_subject_type(self):
        for mode in ('target','both'):
            payload=copy.deepcopy(PAYLOAD);payload['mode']=mode
            if mode=='target':payload['environments']={'target':ENVS['target']}
            plan=self.service.prepare(payload)
            target=next(op for op in plan['operations'] if op['role']=='target')
            self.assertNotIn('subjectType',target['body'])
            self.assertEqual(target['body']['subjectMappingAttribute'],'userName')
        saved={'id':'target-existing','type':'JWT','issuer':PAYLOAD['fields']['sourceIssuer'],
            'name':'Existing target','active':True,'subjectType':'Resource',
            'subjectMappingAttribute':'userName','publicKeyEndpoint':'https://source.example/keys',
            'idJagClients':[],'oauthClients':[]}
        self.api.trusts['target'][saved['id']]=saved
        payload=copy.deepcopy(PAYLOAD);payload.update(mode='target',environments={'target':ENVS['target']},trustIds={'target':saved['id']})
        plan=self.service.prepare(payload);op=plan['operations'][0]
        self.assertEqual(op['after']['subjectType'],'Resource')
        self.assertEqual(op['body'].get('subjectType'),op['after'].get('subjectType'))
        applied=self.service.apply({key:payload[key] for key in ('providerId','operationId','mode','environments')}|{'planId':plan['id']})
        self.assertEqual(applied['state'],'complete');self.assertEqual(saved['subjectType'],'Resource')

    def test_legacy_target_update_preserves_shared_user_subject_type(self):
        saved={'id':'old-inbound','type':'JWT','issuer':PAYLOAD['fields']['sourceIssuer'],
            'name':'Existing target','active':True,'subjectType':'User','subjectMappingAttribute':'userName',
            'publicKeyEndpoint':'https://source.example/keys','idJagClients':[],'oauthClients':[]}
        self.api.trusts['target'][saved['id']]=saved
        payload=copy.deepcopy(PAYLOAD);payload.update(mode='target',environments={'target':ENVS['target']},trustIds={'target':saved['id']})
        plan=self.service.prepare(payload);op=plan['operations'][0]
        self.assertEqual(op['body'].get('subjectType'),op['after'].get('subjectType'))
        self.assertEqual(op['after']['subjectType'],'User')
        result=self.service.apply({key:payload[key] for key in ('providerId','operationId','mode','environments')}|{'planId':plan['id']})
        self.assertEqual(result['state'],'complete');self.assertEqual(saved['subjectType'],'User')

    def test_provider_dropping_preserved_user_type_is_uncertain_and_not_retried(self):
        trust,e=self.existing();e['direction']='inbound'
        e['inbound'].pop('subjectType');e['common']['description']='Reviewed inbound change'
        plan=self.prepare();original=self.api.open
        def drop_saved_type(request,timeout):
            response=original(request,timeout)
            if request.get_method()=='PUT':trust.pop('subjectType',None)
            return response
        with patch('backend.shared.transport.urlopen',side_effect=drop_saved_type):
            result=self.apply(plan)
            self.assertEqual(result['operations'][0]['result']['state'],'unknown')
            count=len(self.api.requests);self.apply(plan);self.assertEqual(len(self.api.requests),count)

    def test_outbound_deactivate_add_reload_activate_remove_uses_fresh_baseline(self):
        trust,e=self.existing()
        e['common']['active']=False
        e['rows'].append({C:['temporary-client'],S:['temporary.read'],R:['https://temporary.example/'],I:[]})
        e['indices'].append(None)
        self.assertEqual(self.apply(self.prepare())['state'],'complete')
        loaded=self.service.read({'providerId':self.payload['providerId'],
            'operationId':self.payload['operationId'],'environment':ENVS['source'],'kind':'trusts'})['trusts'][0]
        self.assertFalse(loaded['active'])
        e['baseline']=copy.deepcopy(loaded)
        e['rows']=[{key:copy.deepcopy(row.get(key,[])) for key in (C,S,R,I)}
                   for row in loaded['idJagClients'] if 'temporary-client' not in row[C]]
        e['indices']=[index for index,row in enumerate(loaded['idJagClients']) if 'temporary-client' not in row[C]]
        e['common']['active']=True
        self.assertEqual(self.apply(self.prepare())['state'],'complete')
        self.assertTrue(trust['active'])
        self.assertFalse(any('temporary-client' in row[C] for row in trust['idJagClients']))

    def test_reordered_provider_policies_do_not_break_loaded_row_bindings(self):
        trust,e=self.existing()
        # Collection and individual GETs may serialize set-valued attributes differently.
        trust['idJagClients'].reverse()
        trust['idJagClients'][1][S].reverse()
        e['rows'][0][S]=['reviewed.read']
        plan=self.prepare()
        # A later individual read may restore the old order without a resource edit.
        trust['idJagClients'].reverse()
        result=self.apply(plan)
        self.assertEqual(result['state'],'complete')
        retained=next(row for row in trust['idJagClients'] if row[C]==['client-a'])
        self.assertEqual(retained[S],['reviewed.read'])
        self.assertEqual(retained[I],['original-source'])
        self.assertEqual(retained['unmanagedRow'],'keep')
        self.assertTrue(any(row[C]==['inbound-only'] for row in trust['idJagClients']))

    def test_snapshot_still_detects_real_policy_and_ordered_rule_changes(self):
        from backend.providers.adapters._directional_trust import snapshot
        base={C:['a'],S:['Read','write'],R:['https://api.example/']}
        saved={'idJagClients':[base], 'impersonationServiceUsers':[{'rule':'first'},{'rule':'second'}]}
        changed=copy.deepcopy(saved);changed['idJagClients'][0][S]=['read','write']
        self.assertNotEqual(snapshot(saved),snapshot(changed))
        changed=copy.deepcopy(saved);changed['idJagClients'][0]['unknown']='new'
        self.assertNotEqual(snapshot(saved),snapshot(changed))
        changed=copy.deepcopy(saved);changed['impersonationServiceUsers'].reverse()
        self.assertNotEqual(snapshot(saved),snapshot(changed))

    def test_snapshot_order_normalization_preserves_versions_duplicates_and_input(self):
        from backend.providers.adapters._directional_trust import snapshot,fingerprint
        original={'oauthClients':['b','a'],'idJagClients':[
            {C:['b','a'],S:['write','read'],R:['two','one'],I:['y','x'],
             'outboundIdJagAud':['second','first'],'unknown':['keep','order']}],
            'meta':{'version':'v1'}}
        saved=copy.deepcopy(original)
        reordered=copy.deepcopy(original)
        reordered['oauthClients'].reverse()
        for key in (C,S,R,I,'outboundIdJagAud'):reordered['idJagClients'][0][key].reverse()
        self.assertEqual(snapshot(original),snapshot(reordered))
        self.assertEqual(fingerprint(original),fingerprint(reordered))
        self.assertEqual(original,saved)
        changed=copy.deepcopy(original);changed['meta']['version']='v2'
        self.assertNotEqual(fingerprint(original),fingerprint(changed))
        changed=copy.deepcopy(original);changed['idJagClients'][0][C].append('a')
        self.assertNotEqual(snapshot(original),snapshot(changed))
        changed=copy.deepcopy(original);changed['idJagClients'][0]['unknown'].reverse()
        self.assertNotEqual(snapshot(original),snapshot(changed))

    def test_real_conflict_names_fields_without_disclosing_values(self):
        trust,e=self.existing();trust['description']='external-private-description'
        with self.assertRaises(ProviderError) as failure:self.prepare()
        self.assertIn('Changed fields: description.',str(failure.exception))
        self.assertNotIn('external-private-description',str(failure.exception))

    def duplicate_client_policies(self):
        from backend.providers.adapters.oci_iam import trust_view
        trust,e=self.existing()
        trust['idJagClients']=[
            {C:['shared-client'],S:['read'],R:['api'], 'unknown':'empty-audience'},
            {C:['shared-client'],S:['read'],R:['api'],'outboundIdJagAud':['target-audience'],'unknown':'with-audience'},
            {C:['shared-client-longer'],S:['other.read'],R:['other-api'],'unknown':'other-client'}]
        e['baseline']=trust_view(trust)
        e['indices']=[0,1,2]
        e['rows']=[{key:copy.deepcopy(row.get(key,[])) for key in (C,S,R,I,'outboundIdJagAud')} for row in trust['idJagClients']]
        return trust,e

    def test_remove_empty_audience_policy_preserves_same_client_other_policy(self):
        import json
        trust,e=self.duplicate_client_policies();retained=copy.deepcopy(trust['idJagClients'][1:])
        e['rows']=e['rows'][1:];e['indices']=[1,2]
        plan=self.prepare();self.assertEqual(plan['operations'][0]['method'],'PUT')
        self.assertEqual(plan['operations'][0]['body']['idJagClients'],retained)
        self.assertEqual(self.apply(plan)['state'],'complete')
        self.assertEqual(trust['idJagClients'],retained)
        dispatched=[r for r in self.api.requests if r.get_method()=='PUT'][-1]
        self.assertEqual(json.loads(dispatched.data),plan['operations'][0]['body'])

    def test_remove_populated_audience_policy_preserves_empty_audience_policy(self):
        trust,e=self.duplicate_client_policies();retained=copy.deepcopy([trust['idJagClients'][0],trust['idJagClients'][2]])
        e['rows']=[e['rows'][0],e['rows'][2]];e['indices']=[0,2]
        plan=self.prepare();self.assertEqual(plan['operations'][0]['method'],'PUT')
        self.assertEqual(plan['operations'][0]['body']['idJagClients'],retained)
        self.assertEqual(self.apply(plan)['state'],'complete')
        self.assertEqual(trust['idJagClients'],retained)

    def test_edit_loaded_duplicate_client_policy_replaces_only_original_and_does_not_append(self):
        trust,e=self.duplicate_client_policies();retained=copy.deepcopy(trust['idJagClients'][1:])
        e['rows'][0]['outboundIdJagAud']=['new-audience']
        plan=self.prepare();self.assertEqual(plan['operations'][0]['method'],'PUT')
        self.assertEqual(plan['operations'][0]['body']['idJagClients'],plan['operations'][0]['after']['idJagClients'])
        self.assertEqual(self.apply(plan)['state'],'complete')
        self.assertEqual(len(trust['idJagClients']),3)
        self.assertEqual(trust['idJagClients'][1:],retained)
        updated=trust['idJagClients'][0]
        self.assertEqual(updated['outboundIdJagAud'],['new-audience'])
        self.assertEqual(updated['unknown'],'empty-audience')

    def test_replacement_preserves_exact_retained_sets_and_literals(self):
        from backend.providers.adapters._oci_source import patch_changes
        import json
        tricky='target'+chr(34)+'and'+chr(92)+'bracket]'
        for key in (C,S,R,I,'outboundIdJagAud'):
            with self.subTest(key=key):
                first={C:['a'],S:['read'],R:['api'],I:['source'],'outboundIdJagAud':['audience']}
                first[key]=['a' if key==C else tricky]
                second=copy.deepcopy(first);second[key].append('extra')
                changes=patch_changes({'idJagClients':[first,second]},{'idJagClients':[second]})
                self.assertEqual(json.loads(json.dumps(changes)),[{'op':'REPLACE','path':'idJagClients','value':[second]}])

    def test_replacement_can_remove_one_duplicate_without_provider_filter_ambiguity(self):
        from backend.providers.adapters._oci_source import patch_changes
        first={C:['a'],S:['Read']}
        for other in (copy.deepcopy(first),{C:['a'],S:['read']}):
            with self.subTest(other=other):
                changes=patch_changes({'idJagClients':[first,other]},{'idJagClients':[other]})
                self.assertEqual(changes,[{'op':'REPLACE','path':'idJagClients','value':[other]}])

    def test_appended_instead_of_replaced_policy_set_is_unknown_and_not_retried(self):
        from test_providers import Response
        import json
        trust,e=self.duplicate_client_policies();e['rows'][0]['outboundIdJagAud']=['new-audience']
        original=self.api.open
        def append_only(request,timeout):
            if request.get_method()=='PUT':
                self.api.requests.append(request)
                trust['idJagClients'].extend(copy.deepcopy(json.loads(request.data)['idJagClients']))
                return Response(copy.deepcopy(trust))
            return original(request,timeout)
        with patch('backend.shared.transport.urlopen',side_effect=append_only):
            plan=self.prepare();result=self.apply(plan)
            self.assertEqual(result['operations'][0]['result']['state'],'unknown')
            self.assertEqual(result['operations'][0]['result']['writeResult']['verification']['state'],'mismatch')
            writes=len([r for r in self.api.requests if r.get_method()=='PUT'])
            self.apply(plan)
            self.assertEqual(len([r for r in self.api.requests if r.get_method()=='PUT']),writes)

    def test_repeated_edits_of_same_client_policy_keep_row_count_and_other_values(self):
        trust,e=self.duplicate_client_policies()
        for audience in ('first-edit','second-edit'):
            loaded=self.service.read({'providerId':self.payload['providerId'],'operationId':self.payload['operationId'],
                'environment':ENVS['source'],'kind':'trusts'})['trusts'][0]
            e['baseline']=copy.deepcopy(loaded);e['indices']=list(range(len(loaded['idJagClients'])))
            e['rows']=[{key:copy.deepcopy(row.get(key,[])) for key in (C,S,R,I,'outboundIdJagAud')} for row in loaded['idJagClients']]
            index=next(i for i,row in enumerate(loaded['idJagClients']) if row.get('unknown')=='empty-audience')
            retained=[copy.deepcopy(row) for i,row in enumerate(loaded['idJagClients']) if i!=index]
            e['rows'][index]['outboundIdJagAud']=[audience]
            self.assertEqual(self.apply(self.prepare())['state'],'complete')
            self.assertEqual(len(trust['idJagClients']),3)
            self.assertEqual([row for row in trust['idJagClients'] if row.get('unknown')!='empty-audience'],retained)
            updated=next(row for row in trust['idJagClients'] if row.get('unknown')=='empty-audience')
            self.assertEqual(updated['outboundIdJagAud'],[audience])

    def test_three_policies_can_be_replaced_by_only_the_reviewed_remaining_policy(self):
        trust,e=self.duplicate_client_policies();retained=copy.deepcopy(trust['idJagClients'][2:])
        e['rows']=e['rows'][2:];e['indices']=[2]
        plan=self.prepare();self.assertEqual(plan['operations'][0]['method'],'PUT')
        self.assertEqual(plan['operations'][0]['body']['idJagClients'],retained)
        self.assertEqual(self.apply(plan)['state'],'complete')
        self.assertEqual(trust['idJagClients'],retained)

    def test_new_overlapping_binding_is_still_rejected_without_writes(self):
        trust,e=self.duplicate_client_policies()
        e['rows'].append({C:['shared-client'],S:['new.read'],R:['new-api'],I:[],'outboundIdJagAud':['new-audience']})
        e['indices'].append(None)
        writes=len([r for r in self.api.requests if r.get_method()!='GET'])
        with self.assertRaisesRegex(ProviderError,'new or reassigned'):self.prepare()
        self.assertEqual(len([r for r in self.api.requests if r.get_method()!='GET']),writes)

    def test_replacement_preserves_shared_bindings_with_empty_or_null_audiences(self):
        trust,e=self.duplicate_client_policies();original=copy.deepcopy(trust['idJagClients'])
        for empty in (None,[]):
            with self.subTest(audience=empty):
                trust['idJagClients']=copy.deepcopy(original)
                trust['idJagClients'][0]['outboundIdJagAud']=empty
                trust['idJagClients'][0][I]=['preserved-source']
                from backend.providers.adapters.oci_iam import trust_view
                e['baseline']=trust_view(trust)
                # Remove only the outbound direction from the shared first row.
                e['rows']=[{key:copy.deepcopy(row.get(key,[])) for key in (C,S,R,I,'outboundIdJagAud')} for row in trust['idJagClients'][1:]];e['indices']=[1,2]
                plan=self.prepare()
                self.assertEqual(self.apply(plan)['state'],'complete')
                saved=next(row for row in trust['idJagClients'] if row.get('unknown')=='empty-audience')
                self.assertEqual(saved[I],['preserved-source'])
                self.assertNotIn(S,saved);self.assertNotIn(R,saved)
                self.assertEqual(len(trust['idJagClients']),3)

    def test_adding_policy_to_existing_trust_replaces_complete_array_preserving_saved_rows(self):
        trust,e=self.duplicate_client_policies();original=copy.deepcopy(trust['idJagClients'])
        e['rows'].append({C:['new-client'],S:['new.read'],R:['new-api'],I:[],'outboundIdJagAud':['new-audience']})
        e['indices'].append(None)
        plan=self.prepare();operation=plan['operations'][0]
        policies=operation['body']['idJagClients']
        self.assertEqual(operation['method'],'PUT')
        self.assertEqual(policies,operation['after']['idJagClients'])
        self.assertEqual(policies[:3],original)
        self.assertEqual(len(policies),4)
        self.assertEqual(self.apply(plan)['state'],'complete')
        self.assertEqual(trust['idJagClients'][:3],original)
        self.assertEqual(trust['idJagClients'][-1][C],['new-client'])

    def test_idjag_duplicates_never_copy_original_ocid(self):
        from backend.providers.adapters.oci_iam import trust_view
        trust,e=self.existing();trust['ocid']='ocid1.identitypropagationtrust.original'
        e['baseline']=trust_view(trust)
        self.payload.update(trustIds={},templateIds={'source':trust['id']})
        e['common'].update(name='Separate duplicate',active=False)
        for direction in ('inbound','outbound'):
            e['direction']=direction
            with self.subTest(direction=direction):
                op=self.prepare()['operations'][0]
                self.assertEqual(op['method'],'POST')
                self.assertTrue({'id','ocid','meta'}.isdisjoint(op['body']))
                self.assertNotIn('ocid',op['after'])
        self.assertEqual(trust['ocid'],'ocid1.identitypropagationtrust.original')
