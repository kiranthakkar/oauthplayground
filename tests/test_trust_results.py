"""Reviewed payloads and actual saved trust JSON remain distinct and credential-free."""
import copy
import json
import unittest
from unittest.mock import patch
import test_trust_capabilities as fixtures
from test_providers import Response,ENVS


class TrustResultTests(unittest.TestCase):
    def setUp(self):
        self.case=fixtures.CapabilityTests();self.case.setUp();self.addCleanup(self.case.doCleanups)

    def test_create_keeps_reviewed_body_and_reports_response_and_saved_fields(self):
        plan=self.case.prepare();reviewed=copy.deepcopy(plan['operations'][0]['body'])
        outcome=self.case.apply(plan);operation=outcome['operations'][0]
        self.assertEqual(operation['body'],reviewed)
        writes=[request for request in self.case.api.requests if request.get_method()=='POST']
        self.assertEqual(json.loads(writes[-1].data),reviewed)
        observed=operation['result']['writeResult']
        self.assertEqual(observed['verification']['state'],'matched')
        self.assertEqual(observed['providerResponse']['id'],operation['result']['trustId'])
        self.assertEqual(observed['savedTrust']['name'],reviewed['name'])
        self.assertNotIn('id',reviewed)
        self.assertNotIn(ENVS['source']['accessToken'],json.dumps(outcome))

    def test_patch_readback_keeps_unedited_fields_and_does_not_rewrite_preview(self):
        saved=self.case.existing();self.case.edit['common']['description']='Reviewed description'
        plan=self.case.prepare();reviewed=copy.deepcopy(plan['operations'][0]['body'])
        outcome=self.case.apply(plan);operation=outcome['operations'][0]
        self.assertEqual(operation['body'],reviewed)
        actual=json.loads([request for request in self.case.api.requests if request.get_method()=='PATCH'][-1].data)
        self.assertEqual(actual,reviewed)
        observed=operation['result']['writeResult']
        self.assertEqual(observed['verification']['state'],'matched')
        self.assertEqual(observed['savedTrust']['subjectType'],'User')
        self.assertEqual(observed['savedTrust']['idJagClients'],saved['idJagClients'])

    def test_mismatch_retains_actual_saved_json_and_never_retries(self):
        saved=self.case.existing();self.case.edit['common']['description']='Must be saved'
        plan=self.case.prepare();original=self.case.api.open
        def ignored_description(request,timeout):
            response=original(request,timeout)
            if request.get_method()=='PATCH':saved['description']='Provider retained old value'
            return response
        with patch('backend.shared.transport.urlopen',side_effect=ignored_description):
            outcome=self.case.apply(plan)
            result=outcome['operations'][0]['result']
            self.assertEqual(result['state'],'unknown')
            self.assertEqual(result['writeResult']['verification']['state'],'mismatch')
            self.assertEqual(result['writeResult']['savedTrust']['description'],'Provider retained old value')
            count=len(self.case.api.requests);self.case.apply(plan)
            self.assertEqual(len(self.case.api.requests),count)

    def test_failed_readback_retains_provider_response_without_claiming_saved_state(self):
        saved=self.case.existing();self.case.edit['common']['description']='Reviewed change'
        plan=self.case.prepare();original=self.case.api.open;written=False
        def missing_readback(request,timeout):
            nonlocal written
            if request.get_method()=='PATCH':written=True;return original(request,timeout)
            if written and request.get_method()=='GET':return Response({'detail':'unavailable'},503)
            return original(request,timeout)
        with patch('backend.shared.transport.urlopen',side_effect=missing_readback):outcome=self.case.apply(plan)
        result=outcome['operations'][0]['result']
        self.assertEqual(result['state'],'unknown')
        self.assertEqual(result['writeResult']['verification']['state'],'unavailable')
        self.assertEqual(result['writeResult']['providerResponse']['id'],saved['id'])
        self.assertNotIn('savedTrust',result['writeResult'])
