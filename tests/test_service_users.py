"""Isolated service-user administration; never calls OCI."""
import copy
import json
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit, parse_qs
from backend.providers.adapters import _service_users as users
from backend.providers.errors import ProviderError
from backend.providers.service import ProviderService
from test_providers import ENVS, Response

class ServiceUserTests(unittest.TestCase):
    def setUp(self):
        self.users=[];self.requests=[];self.fail=False;self.malformed=False
        self.service=ProviderService()
        self.payload={'providerId':'oci-iam','operationId':'service-user-create','mode':'source','environments':{'source':ENVS['source']},'fields':{'serviceUserCreate':{'userName':'automation-user'}}}
        mock=patch('backend.shared.transport.urlopen',side_effect=self.open);mock.start();self.addCleanup(mock.stop)
    def open(self,req,timeout):
        self.requests.append(req);url=urlsplit(req.full_url)
        self.assertEqual(url.hostname,'source.example');self.assertEqual(url.path,'/admin/v1/Users')
        if req.get_method()=='GET':
            query=parse_qs(url.query);f=query.get('filter',[''])[0]
            if f.startswith('userName eq '):
                name=json.loads(f[len('userName eq '):]);found=[u for u in self.users if u['userName'].lower()==name.lower()]
            else:
                self.assertEqual(f,users.EXTENSION+':serviceUser eq true');found=self.users
            return Response({'Resources':found,'totalResults':len(found)})
        self.assertEqual(req.get_method(),'POST')
        if self.fail:raise OSError('synthetic connection loss')
        user=json.loads(req.data)|{'id':'service-id','active':True};self.users.append(user)
        return Response({'id':'service-id'} if self.malformed else user,201)
    def apply(self,plan,**changes):
        payload={k:self.payload[k] for k in ('providerId','operationId','mode','environments')};payload.update(planId=plan['id']);payload.update(changes)
        return self.service.apply(payload)
    def test_prepare_reads_only_and_minimal_reviewed_creation_is_cached(self):
        plan=self.service.prepare(self.payload)
        self.assertTrue(all(req.get_method()=='GET' for req in self.requests))
        self.assertEqual(plan['operations'][0]['body'],{'schemas':[users.CORE],users.EXTENSION:{'serviceUser':True},'userName':'automation-user'})
        self.assertNotIn(ENVS['source']['accessToken'],json.dumps(plan))
        self.assertEqual(self.apply(plan)['state'],'complete');self.apply(plan)
        self.assertEqual(len([req for req in self.requests if req.get_method()=='POST']),1)
    def test_list_excludes_ordinary_users_and_private_fields(self):
        self.users=[{'id':'s','userName':'service',users.EXTENSION:{'serviceUser':True},'active':True,'emails':[{'value':'private'}]}, {'id':'u','userName':'ordinary'}]
        result=self.service.read({'providerId':'oci-iam','operationId':'service-user-create','kind':'service-users','environment':ENVS['source']})
        self.assertEqual(result,{'serviceUsers':[{'id':'s','userName':'service','active':True}]})
    def test_existing_ordinary_username_is_not_converted(self):
        self.users=[{'id':'ordinary','userName':'automation-user'}]
        with self.assertRaises(ProviderError):self.service.prepare(self.payload)
        self.assertTrue(all(req.get_method()=='GET' for req in self.requests))
    def test_duplicate_created_after_review_blocks_write(self):
        plan=self.service.prepare(self.payload);self.users=[{'id':'ordinary','userName':'automation-user'}]
        with self.assertRaises(ProviderError):self.apply(plan)
        self.assertTrue(all(req.get_method()=='GET' for req in self.requests))
    def test_fields_and_operation_are_narrowly_bound(self):
        for fields in ({'userName':'x','password':'secret'},{'userName':''},{'userName':'a\nb'}):
            p=copy.deepcopy(self.payload);p['fields']['serviceUserCreate']=fields
            with self.assertRaises(ProviderError):self.service.prepare(p)
        p=copy.deepcopy(self.payload);p['operationId']='idjag-trust-pair'
        with self.assertRaises(ProviderError):self.service.prepare(p)
        p=copy.deepcopy(self.payload);p['trustIds']={'source':'some-trust'}
        with self.assertRaises(ProviderError):self.service.prepare(p)
    def test_apply_cannot_change_domain_or_supply_request(self):
        plan=self.service.prepare(self.payload)
        with self.assertRaises(ProviderError):self.apply(plan,fields={'userName':'different'})
        with self.assertRaises(ProviderError):self.apply(plan,environments={'source':ENVS['target']})
    def test_unknown_write_and_invalid_response_are_not_retried(self):
        for malformed in (False,True):
            with self.subTest(malformed=malformed):
                self.users=[];self.requests=[];self.fail=not malformed;self.malformed=malformed
                plan=self.service.prepare(self.payload);outcome=self.apply(plan)
                self.assertEqual(outcome['operations'][0]['result']['state'],'unknown');self.apply(plan)
                self.assertEqual(len([req for req in self.requests if req.get_method()=='POST']),1)
    def test_expired_plan_cannot_create(self):
        plan=self.service.prepare(self.payload);self.service.plans[plan['id']]['expiresAt']=0
        with self.assertRaises(ProviderError):self.apply(plan)
        self.assertTrue(all(req.get_method()=='GET' for req in self.requests))
