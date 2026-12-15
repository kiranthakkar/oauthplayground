"""Provider administration regressions: synthetic management API, no OCI access."""
import copy
import io
import json
import unittest
from unittest.mock import patch
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit, parse_qs, unquote
from backend.providers import client
from backend.providers.errors import ProviderError
from backend.providers.registry import discover, get_adapter
from types import SimpleNamespace
from backend.providers.service import ProviderService
from backend.providers.adapters.oci_iam import ADAPTER, SCHEMA
from backend.http import provider_routes
from test_server import RelayTestCase

FIELDS = {
    "sourceIssuer":"https://source.example/","sourceClientId":"source-client","targetClientId":"target-client",
    "sourceTrustName":"Source outbound","targetTrustName":"Target inbound",
    "resources":["https://api.example/"],"scopes":["https://api.example/read"],
    "keyMethod":"endpoint","publicKeyEndpoint":"https://source.example/keys",
    "subjectClaimName":"sub","subjectMappingAttribute":"userName",
}
ENVS = {role:{"domainUrl":"https://"+role+".example","accessToken":"synthetic-"+role+"-admin-credential"} for role in ("source","target")}
PAYLOAD = {"providerId":"oci-iam","operationId":"idjag-trust-pair","environments":ENVS,"fields":FIELDS,"trustIds":{}}

class Response:
    def __init__(self,body,status=200,headers=None):
        self.body = json.dumps(body).encode() if not isinstance(body,bytes) else body
        self.status, self.headers = status, headers or {}
    def read(self,limit=-1):
        return self.body if limit < 0 else self.body[:limit]
    def __enter__(self): return self
    def __exit__(self,*args): pass

class FakeManagement:
    def __init__(self):
        self.trusts = {"source":{},"target":{}}
        self.apps = [{"id":"api","displayName":"Existing API","isOAuthResource":True,"active":True,
                      "resource":"https://api.example/","audience":"https://api.example/",
                      "scopes":[{"value":"read","fqs":"https://api.example/read"}]}]
        self.requests, self.fail_role, self.unknown_role = [], None, None
        self.schemas = {}
        self.merge_policy_values = False
        self.ignore_unfiltered_policy_remove = False

    def open(self,request,timeout):
        self.requests.append(request)
        url = urlsplit(request.full_url)
        role = url.hostname.split(".")[0]
        method = request.get_method()
        if request.get_header("Authorization") != "Bearer "+ENVS[role]["accessToken"]:
            raise AssertionError("Wrong administrative credential")
        if method not in ("GET","HEAD"):
            if method != "DELETE" and request.get_header("Content-type") != "application/json":
                raise AssertionError("OCI management writes require JSON content type")
            if role == self.fail_role:
                return Response({"detail":"reject "+ENVS[role]["accessToken"]},403)
            if role == self.unknown_role:
                raise URLError("timeout "+ENVS[role]["accessToken"])
        if url.path.startswith("/admin/v1/Schemas/"):
            uri=unquote(url.path.rsplit("/",1)[-1])
            if uri in self.schemas:return Response(copy.deepcopy(self.schemas[uri]))
            if uri!=SCHEMA:return Response({},404)
            from backend.providers.adapters.oci_iam import TRUST_FIELDS
            readonly={"id","meta","ocid","idcsCreatedBy","idcsLastModifiedBy","deleteInProgress","$ref"}
            def fields(records,names=()):
                keys=list(dict.fromkeys([*names,*[key for row in records for key in row]]))
                result=[]
                for key in keys:
                    values=[row[key] for row in records if key in row and row[key] is not None]
                    objects=[entry for value in values for entry in (value if isinstance(value,list) else [value]) if isinstance(entry,dict)]
                    complex_value=bool(objects) or key=="idJagClients"
                    attribute={"name":key,"type":"complex" if complex_value else "string",
                               "mutability":"readOnly" if key in readonly else "readWrite"}
                    if complex_value:
                        children=("idJagOauthClientIds","outboundIdJagPermittedScopes","outboundIdJagPermittedResources","inboundIdJagCrossDomainClientId","outboundIdJagAud") if key=="idJagClients" else ()
                        attribute["subAttributes"]=fields(objects,children)
                    result.append(attribute)
                return result
            return Response({"id":uri,"attributes":fields([*self.trusts['source'].values(),*self.trusts['target'].values()],TRUST_FIELDS)})
        if url.path == "/admin/v1/Apps":
            return Response({"Resources":copy.deepcopy(self.apps),"totalResults":len(self.apps)})
        if url.path == "/admin/v1/IdentityPropagationTrusts":
            if method == "GET":
                records = list(self.trusts[role].values())
                return Response({"Resources":copy.deepcopy(records),"totalResults":len(records)})
            body = json.loads(request.data)
            key = role+"-new" if role+"-new" not in self.trusts[role] else role+"-copy-"+str(len(self.trusts[role])+1)
            body.update(id=key,meta={"version":'W/"1"'})
            self.trusts[role][key] = copy.deepcopy(body)
            return Response(body,201,{"opc-request-id":role+"-create"})
        key = url.path.rsplit("/",1)[-1]
        if key not in self.trusts[role]:
            return Response({"detail":"not found"},404)
        current = self.trusts[role][key]
        if method == "GET":
            return Response(copy.deepcopy(current),headers={"ETag":current.get("meta",{}).get("version",'W/"1"')})
        if method == "DELETE":
            expected=current.get("meta",{}).get("version",'W/"1"')
            if request.get_header("If-match") and request.get_header("If-match") != expected:
                return Response({},412)
            if request.data is not None:
                raise AssertionError("DELETE must not send a body")
            del self.trusts[role][key]
            return Response(b"",204,{"opc-request-id":role+"-delete"})
        if method == "PUT":
            expected=current.get("meta",{}).get("version",'W/"1"')
            if request.get_header("If-match") and request.get_header("If-match") != expected:return Response({},412)
            body=json.loads(request.data)
            if any(key in body for key in ("id","meta","Operations")):raise AssertionError("PUT requires writable trust JSON, not identity/meta or PatchOp")
            policies=copy.deepcopy(current.get("idJagClients",[]))
            retained={key:copy.deepcopy(value) for key,value in current.items() if key in ("id","ocid","idcsCreatedBy","idcsLastModifiedBy")}
            current.clear();current.update(retained);current.update(copy.deepcopy(body))
            if self.merge_policy_values:
                for proposed in body.get("idJagClients",[]):
                    matches=[row for row in policies if row.get("idJagOauthClientIds")==proposed.get("idJagOauthClientIds")]
                    if matches:matches[0].update(copy.deepcopy(proposed))
                    else:policies.append(copy.deepcopy(proposed))
                current["idJagClients"]=policies
            current.update(id=key,meta={"version":'W/"2"'})
            return Response(copy.deepcopy(current),headers={"opc-request-id":role+"-put"})
        if method != "PATCH":
            raise AssertionError("Unexpected write method")
        expected = current.get("meta",{}).get("version",'W/"1"')
        if request.get_header("If-match") and request.get_header("If-match") != expected:
            return Response({},412)
        for operation in json.loads(request.data)["Operations"]:
            if operation.get("op") not in ("ADD","REMOVE","REPLACE"):
                raise AssertionError("Oracle Operations.op requires ADD, REMOVE or REPLACE")
            if operation["op"]=="REMOVE" and operation["path"].startswith("idJagClients["):
                expression=operation["path"][len("idJagClients["):-1]
                import re
                predicates=[]
                # Interpret the emitted SCIM subset independently of the planner.
                while expression:
                    negate=expression.startswith("not (")
                    if negate:expression=expression[5:]
                    match=re.match(r"(\w+) (eq|pr)(?: |(?=\)|$))",expression)
                    if not match:raise AssertionError("Invalid generated policy filter")
                    field,operator=match.groups();expression=expression[match.end():]
                    value=None
                    if operator=="eq":
                        value,end=json.JSONDecoder().raw_decode(expression)
                        expression=expression[end:]
                    if negate:
                        if not expression.startswith(")"):raise AssertionError("Unclosed filter negation")
                        expression=expression[1:]
                    predicates.append((field,operator,value,negate));expression=expression.strip()
                    if expression:
                        if not expression.startswith("and "):raise AssertionError("Invalid generated conjunction")
                        expression=expression[4:]
                def matches_policy(row):
                    for field,operator,value,negate in predicates:
                        values=row.get(field) or []
                        result=bool(values) if operator=="pr" else any(item.casefold()==value.casefold() for item in values)
                        if result==negate:return False
                    return True
                current["idJagClients"]=[row for row in current.get("idJagClients",[]) if not matches_policy(row)]
            elif operation["op"]=="REMOVE" and "[" in operation["path"]:
                import re
                name,expression=operation["path"].split("[",1)
                expression=expression[:-1];predicates=[]
                while expression:
                    match=re.match(r"(\w+) eq ",expression)
                    if not match:raise AssertionError("Invalid SCIM value filter")
                    value,end=json.JSONDecoder().raw_decode(expression[match.end():])
                    predicates.append((match[1],value));expression=expression[match.end()+end:].strip()
                    if expression:
                        if not expression.startswith("and "):raise AssertionError("Invalid SCIM conjunction")
                        expression=expression[4:]
                def matches(item):
                    return all((item.get(key) if isinstance(item,dict) else item if key=="value" else None)==value for key,value in predicates)
                current[name]=[item for item in current.get(name,[]) if not matches(item)]
            elif operation["op"] == "REMOVE":
                if operation["path"]!="idJagClients" or not self.ignore_unfiltered_policy_remove:
                    current.pop(operation["path"],None)
            elif operation["path"]=="idJagClients" and (self.merge_policy_values or operation["op"]=="ADD"):
                # Model complex-value merging: omitted entries/subattributes survive replacement.
                existing=current.setdefault("idJagClients",[])
                for proposed in operation["value"]:
                    if self.merge_policy_values:
                        matches=[row for row in existing if row.get("idJagOauthClientIds")==proposed.get("idJagOauthClientIds")]
                        if matches:matches[0].update(copy.deepcopy(proposed))
                        else:existing.append(copy.deepcopy(proposed))
                    elif proposed not in existing:existing.append(copy.deepcopy(proposed))
            elif operation["op"]=="ADD" and isinstance(operation["value"],list):
                existing=current.setdefault(operation["path"],[])
                existing.extend(copy.deepcopy(value) for value in operation["value"] if value not in existing)
            else: current[operation["path"]] = operation["value"]
        current["meta"] = {"version":'W/"2"'}
        return Response(copy.deepcopy(current),headers={"opc-request-id":role+"-update"})

class ProviderTests(unittest.TestCase):
    def setUp(self):
        self.api, self.service = FakeManagement(), ProviderService()
        self.patcher = patch("backend.shared.transport.urlopen",side_effect=self.api.open)
        self.patcher.start()
        self.addCleanup(self.patcher.stop)
        self.payload = copy.deepcopy(PAYLOAD)
    def prepare(self):
        return self.service.prepare(self.payload)
    def apply(self,plan,**changes):
        return self.service.apply({"providerId":"oci-iam","operationId":"idjag-trust-pair",
                                   "environments":copy.deepcopy(ENVS),"planId":plan["id"],**changes})
    def existing(self):
        plan = self.prepare()
        self.apply(plan)
        self.payload["trustIds"] = {"source":"source-new","target":"target-new"}
        self.api.requests.clear()

    def test_registry_descriptor_and_unknown_provider_contract(self):
        self.assertEqual(discover()["oci-iam"].descriptor["contractVersion"],1)
        with self.assertRaises(ProviderError): get_adapter("uninstalled")
        self.assertTrue(any(f["key"]=="resources" for f in ADAPTER.descriptor["operations"][0]["fields"]))

    def test_registry_rejects_incompatible_and_duplicate_installed_adapter_ids(self):
        module = SimpleNamespace(name="synthetic")
        incompatible = SimpleNamespace(ADAPTER=SimpleNamespace(descriptor={"id":"fake","contractVersion":99}))
        with patch("backend.providers.registry.iter_modules",return_value=[module]),patch("backend.providers.registry.import_module",return_value=incompatible):
            with self.assertRaises(ProviderError): discover()
        with patch("backend.providers.registry.iter_modules",return_value=[module,module]),patch("backend.providers.registry.import_module",return_value=SimpleNamespace(ADAPTER=ADAPTER)):
            with self.assertRaises(ProviderError): discover()

    def test_unchanged_pair_has_no_write_operations(self):
        self.existing()
        plan = self.prepare()
        self.assertTrue(all(op["method"]=="NONE" for op in plan["operations"]))
        result = self.apply(plan)
        self.assertEqual(result["state"],"complete")
        self.assertEqual([op["result"]["state"] for op in result["operations"]],["unchanged","unchanged"])
        self.assertTrue(all(req.get_method()=="GET" for req in self.api.requests))

    def test_source_only_needs_no_target_connection_or_catalog(self):
        self.payload.update(mode="source",environments={"source":ENVS["source"]})
        self.payload["fields"].pop("targetClientId")
        self.payload["fields"].pop("publicKeyEndpoint")
        plan=self.prepare()
        self.assertEqual([op["role"] for op in plan["operations"]],["source"])
        self.assertIn("not checked",plan["validationNotice"])
        self.assertTrue(all("source.example" in req.full_url for req in self.api.requests))
        result=self.apply(plan,mode="source",environments={"source":ENVS["source"]})
        self.assertEqual(result["state"],"complete")

    def test_target_only_needs_no_source_connection_or_outbound_scope_fields(self):
        self.payload.update(mode="target",environments={"target":ENVS["target"]})
        for key in ("sourceTrustName","resources","scopes"):self.payload["fields"].pop(key,None)
        plan=self.prepare()
        self.assertEqual([op["role"] for op in plan["operations"]],["target"])
        self.assertTrue(all("target.example" in req.full_url for req in self.api.requests))
        result=self.apply(plan,mode="target",environments={"target":ENVS["target"]})
        self.assertEqual(result["state"],"complete")

    def test_inactive_duplicate_copies_policies_without_modifying_original(self):
        self.existing()
        original=copy.deepcopy(self.api.trusts["source"]["source-new"])
        self.payload.update(mode="source",environments={"source":ENVS["source"]},trustIds={},templateIds={"source":"source-new"})
        self.payload["fields"].update(sourceActive=False,sourceTrustName="Copied outbound")
        plan=self.prepare()
        self.assertEqual(plan["operations"][0]["method"],"POST")
        self.assertEqual(plan["operations"][0]["templateId"],"source-new")
        result=self.apply(plan,mode="source",environments={"source":ENVS["source"]})
        self.assertEqual(result["state"],"complete")
        self.assertEqual(self.api.trusts["source"]["source-new"],original)
        copy_id=result["operations"][0]["result"]["trustId"]
        self.assertNotEqual(copy_id,"source-new")
        self.assertFalse(self.api.trusts["source"][copy_id]["active"])

    def test_active_duplicate_and_stale_duplicate_template_are_rejected(self):
        self.existing()
        self.payload.update(mode="source",environments={"source":ENVS["source"]},trustIds={},templateIds={"source":"source-new"})
        self.payload["fields"].update(sourceTrustName="Copied outbound",sourceActive=True)
        with self.assertRaises(ProviderError):self.prepare()
        self.payload["fields"]["sourceActive"]=False
        plan=self.prepare()
        self.api.trusts["source"]["source-new"]["name"]="External change"
        with self.assertRaises(ProviderError):
            self.apply(plan,mode="source",environments={"source":ENVS["source"]})

    def test_prepare_is_read_only_and_never_retains_admin_credentials(self):
        plan = self.prepare()
        self.assertEqual([op["method"] for op in plan["operations"]],["POST","POST"])
        self.assertTrue(all(req.get_method()=="GET" for req in self.api.requests))
        serialized = json.dumps(plan)+repr(self.service.plans[plan["id"]])
        for env in ENVS.values(): self.assertNotIn(env["accessToken"],serialized)
        source,target = [op["after"] for op in plan["operations"]]
        self.assertEqual(source["idJagClients"][0]["idJagOauthClientIds"],["source-client"])
        self.assertEqual(target["idJagClients"][0]["idJagOauthClientIds"],["target-client"])
        self.assertEqual(target["idJagClients"][0]["inboundIdJagCrossDomainClientId"],["source-client"])
        self.assertEqual(target["publicKeyEndpoint"],FIELDS["publicKeyEndpoint"])

    def test_apply_creates_pair_and_duplicate_submission_returns_cached_outcome(self):
        plan = self.prepare()
        result = self.apply(plan)
        self.assertEqual(result["state"],"complete")
        writes = [r for r in self.api.requests if r.get_method()!="GET"]
        self.assertEqual(len(writes),2)
        self.assertEqual(writes[0].get_header("Opc-retry-token"),writes[0].get_header("Opc-retry-token"))
        again = self.apply(plan)
        self.assertEqual(again["state"],"complete")
        self.assertEqual(len([r for r in self.api.requests if r.get_method()!="GET"]),2)

    def test_updates_use_complete_put_etag_and_preserve_unrelated_settings_and_clients(self):
        self.existing()
        self.api.trusts["source"]["source-new"]["description"] = "Keep unrelated description"
        other = {"idJagOauthClientIds":["other-client"],"outboundIdJagPermittedScopes":["other.scope"],"outboundIdJagPermittedResources":["https://other.example/"]}
        self.api.trusts["source"]["source-new"]["idJagClients"].append(copy.deepcopy(other))
        self.payload["fields"]["sourceTrustName"] = "Renamed outbound"
        plan = self.prepare()
        self.assertEqual(plan["operations"][0]["method"],"PUT")
        self.assertEqual(plan["operations"][1]["method"],"NONE")
        self.apply(plan)
        source = self.api.trusts["source"]["source-new"]
        self.assertEqual(source["description"],"Keep unrelated description")
        self.assertEqual(source["idJagClients"][1],other)
        request = next(req for req in self.api.requests if req.get_method()=="PUT")
        self.assertEqual(request.get_header("If-match"),'W/"1"')
        body = json.loads(request.data)
        self.assertEqual(body,plan["operations"][0]["body"])
        self.assertEqual(body["name"],"Renamed outbound")
        self.assertEqual(body["description"],"Keep unrelated description")
        self.assertNotIn("Operations",body)

    def test_changed_trust_before_apply_prevents_all_writes(self):
        self.existing()
        self.payload["fields"]["sourceTrustName"] = "Rename"
        plan = self.prepare()
        self.api.trusts["target"]["target-new"]["name"] = "External change"
        before = len(self.api.requests)
        with self.assertRaises(ProviderError) as raised: self.apply(plan)
        self.assertEqual(raised.exception.status,409)
        self.assertTrue(all(req.get_method()=="GET" for req in self.api.requests[before:]))

    def test_target_catalog_changes_do_not_block_independent_source_policy(self):
        plan = self.prepare()
        self.api.apps[0]["scopes"] = []
        result = self.apply(plan)
        self.assertEqual(result["state"],"complete")
        self.assertFalse(any("/admin/v1/Apps" in req.full_url for req in self.api.requests))

    def test_source_allow_lists_need_not_exist_in_target_catalog(self):
        self.payload["fields"]["resources"]=["https://another-resource.example/"]
        self.payload["fields"]["scopes"]=["scope.read","scope.write"]
        plan=self.prepare()
        source=plan["operations"][0]["after"]
        self.assertEqual(source["idJagClients"][0]["outboundIdJagPermittedScopes"],["scope.read","scope.write"])
        self.assertFalse(any("/admin/v1/Apps" in req.full_url for req in self.api.requests))

    def test_duplicate_issuer_requires_selecting_existing_trust(self):
        self.existing()
        self.payload["trustIds"] = {}
        with self.assertRaisesRegex(ProviderError,"active trust"): self.prepare()

    def test_unrelated_or_impersonating_trust_cannot_be_repurposed(self):
        self.existing()
        for key,value in (("issuer","https://other.example/"),("type","SAML"),("allowImpersonation",True)):
            current = self.api.trusts["source"]["source-new"]
            original = copy.deepcopy(current)
            current[key] = value
            with self.subTest(key=key),self.assertRaises(ProviderError): self.prepare()
            self.api.trusts["source"]["source-new"] = original

    def test_shared_or_ambiguous_client_entries_are_not_silently_rewritten(self):
        self.existing()
        current = self.api.trusts["source"]["source-new"]
        current["idJagClients"][0]["idJagOauthClientIds"].append("shared-client")
        with self.assertRaisesRegex(ProviderError,"shared"): self.prepare()
        current["idJagClients"][0]["idJagOauthClientIds"].pop()
        current["idJagClients"].append(copy.deepcopy(current["idJagClients"][0]))
        with self.assertRaisesRegex(ProviderError,"Multiple"): self.prepare()

    def test_partial_failure_keeps_source_success_and_never_retries_automatically(self):
        plan = self.prepare()
        self.api.fail_role = "target"
        result = self.apply(plan)
        self.assertEqual(result["state"],"partial")
        self.assertEqual([op["result"]["state"] for op in result["operations"]],["applied","failed"])
        self.assertEqual(result["operations"][1]["result"]["providerStatus"],403)
        self.assertNotIn(ENVS["target"]["accessToken"],json.dumps(result))
        self.apply(plan)
        self.assertEqual(len([req for req in self.api.requests if req.get_method()!="GET"]),2)

    def test_unknown_source_write_outcome_stops_target_and_duplicate_apply_is_cached(self):
        plan = self.prepare()
        self.api.unknown_role = "source"
        result = self.apply(plan)
        self.assertEqual(result["state"],"failed")
        self.assertEqual(result["operations"][0]["result"]["state"],"unknown")
        self.assertNotIn("result",result["operations"][1])
        self.apply(plan)
        self.assertEqual(len([req for req in self.api.requests if req.get_method()!="GET"]),1)

    def test_plan_expiry_wrong_domain_and_browser_supplied_body_are_rejected(self):
        plan = self.prepare()
        swapped = copy.deepcopy(ENVS); swapped["source"]["domainUrl"]="https://different.example"
        for changes in ({"environments":swapped},{"operations":[{"method":"DELETE"}]}):
            with self.subTest(changes=changes),self.assertRaises(ProviderError): self.apply(plan,**changes)
        self.service.plans[plan["id"]]["expiresAt"]=0
        with self.assertRaises(ProviderError): self.apply(plan)
        self.assertFalse(any(req.get_method()!="GET" for req in self.api.requests))

    def test_concurrent_apply_is_blocked(self):
        plan = self.prepare()
        lock = self.service.plans[plan["id"]]["lock"]
        lock.acquire()
        try:
            with self.assertRaises(ProviderError) as raised: self.apply(plan)
            self.assertEqual(raised.exception.status,409)
        finally: lock.release()

    def test_domains_credentials_ids_and_private_keys_are_validated(self):
        for domain in ("http://source.example","https://user:pass@source.example","https://source.example/admin/v1","https://source.example/?a=b"):
            with self.subTest(domain=domain),self.assertRaises(ProviderError): client.environment({"domainUrl":domain,"accessToken":"synthetic-token"})
        for token in ("Bearer token","a\nb","",None):
            with self.subTest(token=token),self.assertRaises(ProviderError): client.environment({"domainUrl":"https://source.example","accessToken":token})
        self.payload["environments"]["target"]["domainUrl"]="https://SOURCE.example/"
        with self.assertRaises(ProviderError): self.prepare()
        self.payload=copy.deepcopy(PAYLOAD)
        self.payload["fields"].update(keyMethod="certificate",publicCertificate="-----BEGIN PRIVATE KEY-----")
        with self.assertRaises(ProviderError): self.prepare()
        self.payload=copy.deepcopy(PAYLOAD); self.payload["trustIds"]["source"]="../../secrets"
        with self.assertRaises(ProviderError): self.prepare()

    def test_catalog_uses_explicit_resource_and_fully_qualified_scope_fallback(self):
        self.api.apps[0]["scopes"]=[{"value":"read"}]
        resource = ADAPTER.resources(ENVS["target"])[0]
        self.assertEqual(resource["scopes"],["https://api.example/read"])
        self.assertEqual(resource["resource"],"https://api.example/")

    def test_transport_reports_redirects_limits_invalid_json_and_scrubs_reflections(self):
        for response in (Response({},302),Response(b"{invalid"),Response(b"x"*(client.MAX_RESPONSE+1))):
            with self.subTest(status=response.status),patch("backend.shared.transport.urlopen",return_value=response):
                with self.assertRaises(ProviderError): client.request(ENVS["source"],"GET","/admin/v1/IdentityPropagationTrusts")
        with patch("backend.shared.transport.urlopen",return_value=Response({"name":ENVS["source"]["accessToken"],"nested":{"detail":"Bearer "+ENVS["source"]["accessToken"]}})):
            body,_,_=client.request(ENVS["source"],"GET","/admin/v1/IdentityPropagationTrusts")
        self.assertNotIn(ENVS["source"]["accessToken"],json.dumps(body))
        self.assertEqual(body["name"],"[redacted]")

    def test_unknown_write_status_and_invalid_plan_ids_are_safe(self):
        plan = self.prepare()
        with self.assertRaises(ProviderError): self.apply(plan,planId=[])
        with patch("backend.shared.transport.urlopen",return_value=Response({},503)):
            with self.assertRaises(ProviderError) as raised:
                client.request(ENVS["source"],"POST","/admin/v1/IdentityPropagationTrusts",{})
            self.assertTrue(raised.exception.uncertain)

    def test_private_keys_are_rejected_even_in_an_inactive_form_field(self):
        self.payload["fields"]["publicCertificate"]="-----BEGIN PRIVATE KEY-----"
        with self.assertRaises(ProviderError): self.prepare()

    def test_transport_follows_scim_pagination_and_bounds_it(self):
        calls=[]
        def pages(request,timeout):
            start=int(parse_qs(urlsplit(request.full_url).query)["startIndex"][0]);calls.append(start)
            return Response({"Resources":[{"id":str(start)}],"totalResults":2})
        with patch("backend.shared.transport.urlopen",side_effect=pages):
            result=client.collection(ENVS["source"],"IdentityPropagationTrusts",attributes="id")
        self.assertEqual(calls,[1,2]);self.assertEqual(len(result),2)

class ProviderBoundaryTests(RelayTestCase):
    def setUp(self):
        super().setUp()
        self.service = ProviderService()
        self.patcher=patch.object(provider_routes,"SERVICE",self.service);self.patcher.start();self.addCleanup(self.patcher.stop)
        self.api=FakeManagement()
        self.transport=patch("backend.shared.transport.urlopen",side_effect=self.api.open);self.transport.start();self.addCleanup(self.transport.stop)
    def admin_headers(self,**changes):
        _,session=self.call("/api/providers")
        return {"Origin":self.base,"X-Playground-Admin":session["csrfToken"],**changes}
    def test_descriptor_is_available_without_agent_safe(self):
        status,body=self.call("/api/providers")
        self.assertEqual(status,200);self.assertEqual(body["providers"][0]["id"],"oci-iam")
    def test_admin_routes_require_exact_origin_csrf_json_and_loopback_host(self):
        for headers in ({},{"Origin":self.base},{"Origin":"https://evil.example","X-Playground-Admin":provider_routes.CSRF},
                        {"Host":"attacker.example","Origin":self.base,"X-Playground-Admin":provider_routes.CSRF},
                        {"Origin":self.base,"X-Playground-Admin":provider_routes.CSRF,"Sec-Fetch-Site":"cross-site"}):
            with self.subTest(headers=headers):
                self.assertEqual(self.call("/api/providers/prepare",PAYLOAD,headers=headers)[0],403)
        headers=self.admin_headers(**{"Content-Type":"text/plain"})
        self.assertEqual(self.call("/api/providers/prepare",PAYLOAD,headers=headers)[0],415)
        self.assertFalse(self.api.requests)
    def test_read_prepare_and_apply_are_separate_and_payloads_never_return_credentials(self):
        headers=self.admin_headers()
        status,plan=self.call("/api/providers/prepare",PAYLOAD,headers=headers)
        self.assertEqual(status,200)
        self.assertTrue(all(req.get_method()=="GET" for req in self.api.requests))
        status,result=self.call("/api/providers/apply",{"providerId":"oci-iam","operationId":"idjag-trust-pair","environments":ENVS,"planId":plan["id"]},headers=headers)
        self.assertEqual(status,200);self.assertEqual(result["state"],"complete")
        for env in ENVS.values():self.assertNotIn(env["accessToken"],json.dumps(result))
    def test_unknown_routes_and_oversized_or_invalid_admin_payloads_are_rejected(self):
        headers=self.admin_headers()
        self.assertEqual(self.call("/api/providers/unknown",{},headers=headers)[0],404)
        self.assertEqual(self.call("/api/providers/prepare",{"huge":"x"*66000},headers=headers)[0],413)
        self.assertEqual(self.call("/api/providers/prepare",[],headers=headers)[0],400)
