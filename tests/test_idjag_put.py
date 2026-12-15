"""Full-resource ID-JAG PUT preserves reviewed writable settings and verifies storage."""
import copy
import json
import unittest
from unittest.mock import patch
from urllib.request import Request
from backend.providers.errors import ProviderError
import test_directional_trust as fixture
from test_directional_trust import C, S, R
from test_providers import Response, ENVS, SCHEMA

class IdJagPutTests(unittest.TestCase):
    def setUp(self):
        self.case = fixture.DirectionalTrustTests()
        self.case.setUp()
        self.addCleanup(self.case.doCleanups)

    def schema(self):
        request = Request('https://source.example/admin/v1/Schemas/'+SCHEMA,
                          headers={'Authorization':'Bearer '+ENVS['source']['accessToken']})
        return json.loads(self.case.api.open(request,30).read())

    def existing(self):
        trust,edit = self.case.existing()
        edit['common']['description']='Reviewed full replacement'
        return trust,edit

    def test_add_client_to_existing_shared_policy_preserves_other_rows(self):
        trust,edit=self.case.duplicate_client_policies()
        retained=copy.deepcopy(trust['idJagClients'][1:])
        edit['rows'][0][C].append('additional-client')
        plan=self.case.prepare();operation=plan['operations'][0]
        self.assertEqual(operation['method'],'PUT')
        self.assertEqual(operation['body']['idJagClients'][0][C],['shared-client','additional-client'])
        self.assertEqual(operation['body']['idJagClients'][1:],retained)
        self.assertEqual(self.case.apply(plan)['state'],'complete')
        self.assertEqual(trust['idJagClients'],operation['body']['idJagClients'])

    def test_full_reviewed_body_retains_unknown_settings_and_excludes_readonly(self):
        trust,edit=self.existing()
        trust.update(externalId='external',futureSettings={'ordered':['second','first'],'enabled':False},ocid='readonly-ocid')
        trust['idJagClients'][0]['$ref']='readonly-row-reference'
        from backend.providers.adapters.oci_iam import trust_view
        edit['baseline']=trust_view(trust)
        plan=self.case.prepare();operation=plan['operations'][0];body=operation['body']
        self.assertEqual(operation['method'],'PUT')
        self.assertEqual(body['futureSettings'],trust['futureSettings'])
        self.assertEqual(body['externalId'],'external')
        self.assertEqual(body['unmanaged'],'keep')
        self.assertEqual(body['subjectType'],'User')
        self.assertTrue({'id','meta','ocid','Operations'}.isdisjoint(body))
        self.assertNotIn('$ref',body['idJagClients'][0])
        self.assertNotIn('_put',operation)
        outcome=self.case.apply(plan);self.assertEqual(outcome['state'],'complete')
        request=[r for r in self.case.api.requests if r.get_method()=='PUT'][-1]
        self.assertEqual(json.loads(request.data),body)
        self.assertEqual(request.get_header('If-match'),'W/"1"')
        result=outcome['operations'][0]['result']['writeResult']
        self.assertEqual(result['savedTrust']['futureSettings'],body['futureSettings'])
        self.assertNotIn(ENVS['source']['accessToken'],json.dumps(outcome))

    def test_unknown_schema_field_stops_preparation_without_write(self):
        trust,_=self.existing();schema=self.schema()
        self.case.api.schemas[SCHEMA]=schema
        trust['unrepresentedAfterSchemaRead']={'preserve':True}
        before=len(self.case.api.requests)
        with self.assertRaisesRegex(ProviderError,'schema definition is unavailable'):self.case.prepare()
        self.assertTrue(all(r.get_method()=='GET' for r in self.case.api.requests[before:]))

    def test_immutable_setting_change_is_rejected(self):
        _,edit=self.existing();schema=self.schema()
        next(item for item in schema['attributes'] if item['name']=='name')['mutability']='immutable'
        self.case.api.schemas[SCHEMA]=schema;edit['common']['name']='Changed immutable name'
        with self.assertRaisesRegex(ProviderError,'does not permit changing name'):self.case.prepare()
        self.assertFalse(any(r.get_method()=='PUT' for r in self.case.api.requests))

    def test_changed_retained_setting_blocks_put_even_with_same_etag(self):
        trust,_=self.existing();plan=self.case.prepare()
        trust['unmanaged']='externally changed'
        with self.assertRaisesRegex(ProviderError,'retained settings'):self.case.apply(plan)
        self.assertFalse(any(r.get_method()=='PUT' for r in self.case.api.requests))

    def test_changed_schema_blocks_put(self):
        _,_=self.existing();schema=self.schema();self.case.api.schemas[SCHEMA]=schema
        plan=self.case.prepare();next(item for item in schema['attributes'] if item['name']=='description')['mutability']='immutable'
        with self.assertRaisesRegex(ProviderError,'schema changed'):self.case.apply(plan)
        self.assertFalse(any(r.get_method()=='PUT' for r in self.case.api.requests))

    def test_missing_schema_does_not_send_put(self):
        self.existing();original=self.case.api.open
        def missing(request,timeout):
            if '/Schemas/' in request.full_url:return Response({},404)
            return original(request,timeout)
        with patch('backend.shared.transport.urlopen',side_effect=missing):
            with self.assertRaises(ProviderError):self.case.prepare()
        self.assertFalse(any(r.get_method()=='PUT' for r in self.case.api.requests))

    def test_dropped_retained_setting_is_unknown_and_never_retried(self):
        trust,_=self.existing();plan=self.case.prepare();original=self.case.api.open
        def dropping(request,timeout):
            response=original(request,timeout)
            if request.get_method()=='PUT':trust.pop('unmanaged')
            return response
        with patch('backend.shared.transport.urlopen',side_effect=dropping):
            result=self.case.apply(plan)
            self.assertEqual(result['operations'][0]['result']['state'],'unknown')
            count=len(self.case.api.requests)
            self.assertEqual(self.case.apply(plan),result)
            self.assertEqual(len(self.case.api.requests),count)

    def test_empty_success_response_is_verified_by_retained_id(self):
        self.existing();plan=self.case.prepare();original=self.case.api.open
        def empty(request,timeout):
            response=original(request,timeout)
            return Response(b'',204) if request.get_method()=='PUT' else response
        with patch('backend.shared.transport.urlopen',side_effect=empty):result=self.case.apply(plan)
        self.assertEqual(result['state'],'complete')
        self.assertEqual(result['operations'][0]['result']['trustId'],'source-new')

    def test_wrong_put_response_identity_is_unknown(self):
        self.existing();plan=self.case.prepare();original=self.case.api.open
        def wrong(request,timeout):
            response=original(request,timeout)
            return Response({'id':'different-trust'}) if request.get_method()=='PUT' else response
        with patch('backend.shared.transport.urlopen',side_effect=wrong):result=self.case.apply(plan)
        self.assertEqual(result['operations'][0]['result']['state'],'unknown')
