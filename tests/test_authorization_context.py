"""Pending OAuth credentials stay in expiring relay memory, never browser storage."""
import json
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs
from backend.oauth.authorization_context import AuthorizationContexts
from backend.shared import transport
from test_server import CONNECTION, ProviderResponse, RelayTestCase

STATE = 'synthetic-state-1234567890'


class ContextTests(unittest.TestCase):
    def setUp(self):
        self.now = 1000
        self.store = AuthorizationContexts(clock=lambda:self.now)
        self.reference = self.store.create(CONNECTION, STATE)
        self.payload = {**CONNECTION, 'clientSecret':'', **self.reference, 'authorizationState':STATE,
                        'params':{'grant_type':'authorization_code', 'code':'synthetic-code'}}

    def test_creation_returns_only_opaque_reference_and_expiry(self):
        self.assertEqual(set(self.reference), {'authorizationContextId','expiresIn'})
        self.assertNotIn(CONNECTION['clientSecret'],json.dumps(self.reference))
        self.assertEqual(self.store.resolve(self.payload)['clientSecret'],CONNECTION['clientSecret'])

    def test_state_destination_client_and_grant_are_bound(self):
        for changes in ({'authorizationState':'wrong'}, {'tokenEndpoint':'https://other.example/token'},
                        {'clientId':'other'}, {'clientAuth':'none'}, {'redirectUri':'http://other.example/'},
                        {'params':{'grant_type':'client_credentials'}}, {'params':[]},
                        {'params':{'grant_type':'refresh_token','refresh_token':'r'}}):
            with self.subTest(changes=changes),self.assertRaises(ValueError):
                self.store.resolve({**self.payload,**changes})

    def test_expired_or_unknown_context_cannot_resolve(self):
        self.now += 901
        with self.assertRaisesRegex(ValueError,'expired'): self.store.resolve(self.payload)
        self.assertEqual(self.store.entries,{})

    def test_success_activates_refresh_without_returning_or_retargeting_secret(self):
        self.store.activate(self.reference['authorizationContextId']);self.now += 901
        config=self.store.resolve({**self.payload,'params':{'grant_type':'refresh_token','refresh_token':'synthetic-refresh'}})
        self.assertEqual(config['clientSecret'],CONNECTION['clientSecret'])
        self.now += 12*60*60
        with self.assertRaisesRegex(ValueError,'expired'):self.store.resolve(self.payload)

    def test_capacity_is_bounded_and_expired_entries_are_evicted(self):
        for _ in range(49):self.store.create(CONNECTION,STATE)
        with self.assertRaisesRegex(ValueError,'Too many'):self.store.create(CONNECTION,STATE)
        self.now += 901
        self.store.create(CONNECTION,STATE)
        self.assertEqual(len(self.store.entries),1)


class ContextRouteTests(RelayTestCase):
    def create_context(self):
        status,reference=self.call('/api/authorization-context',{**CONNECTION,'state':STATE},headers={'Origin':self.base})
        self.assertEqual(status,200)
        return reference

    def test_context_requires_exact_local_origin_and_json(self):
        for headers in ({'Origin':None}, {'Origin':'https://other.example'}, {'Origin':self.base,'Content-Type':'text/plain'},
                        {'Origin':self.base,'Host':'rebound.example'}, {'Origin':self.base,'Sec-Fetch-Site':'cross-site'}):
            with self.subTest(headers=headers):
                self.assertEqual(self.call('/api/authorization-context',{**CONNECTION,'state':STATE},headers=headers)[0],415 if headers.get('Content-Type')=='text/plain' else 403)

    def test_code_exchange_and_refresh_use_retained_secret_and_actual_trace(self):
        reference=self.create_context()
        payload={**CONNECTION,'clientSecret':'',**reference,'authorizationState':STATE,
                 'params':{'grant_type':'authorization_code','code':'synthetic-code'}}
        for grant in ('authorization_code','refresh_token'):
            payload['params']={'grant_type':grant,**({'code':'synthetic-code'} if grant=='authorization_code' else {'refresh_token':'synthetic-refresh'})}
            with patch.object(transport,'urlopen',return_value=ProviderResponse(b'{"access_token":"issued"}')) as outgoing:
                status,envelope=self.call('/api/token',payload,headers={'Origin':self.base,'X-Playground-Trace':'1'})
            self.assertEqual(status,200)
            request=outgoing.call_args.args[0]
            self.assertEqual(parse_qs(request.data.decode())['client_secret'],[CONNECTION['clientSecret']])
            self.assertEqual(request.full_url,CONNECTION['tokenEndpoint'])
            self.assertNotIn(CONNECTION['clientSecret'],json.dumps(envelope['playgroundTrace']))

    def test_activated_context_supports_explicit_same_connection_exchange_handoff(self):
        reference=self.create_context()
        payload={**CONNECTION,'clientSecret':'',**reference,'authorizationState':STATE,
                 'params':{'grant_type':'authorization_code','code':'synthetic-code'}}
        with patch.object(transport,'urlopen',return_value=ProviderResponse(b'{"access_token":"issued"}')):
            self.assertEqual(self.call('/api/token',payload,headers={'Origin':self.base})[0],200)
        jwt='eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.c2ln'
        with patch.object(transport,'urlopen',return_value=ProviderResponse(b'{"access_token":"synthetic-jag"}')) as outgoing:
            status,_=self.call('/api/id-token-to-id-jag',{**payload,'params':{},'idToken':jwt},headers={'Origin':self.base})
        self.assertEqual(status,200)
        sent=parse_qs(outgoing.call_args.args[0].data.decode())
        self.assertEqual(sent['client_secret'],[CONNECTION['clientSecret']])
        self.assertEqual(sent['requested_token_type'],['urn:ietf:params:oauth:token-type:id-jag'])

    def test_wrong_origin_or_retargeted_context_never_dispatches(self):
        reference=self.create_context()
        payload={**CONNECTION,**reference,'authorizationState':STATE,'params':{'grant_type':'authorization_code','code':'code'}}
        for changes,headers in (({}, {'Origin':None}), ({'tokenEndpoint':'https://other.example/token'},{'Origin':self.base}),
                                ({'authorizationState':'wrong'},{'Origin':self.base})):
            with self.subTest(changes=changes),patch.object(transport,'urlopen') as outgoing:
                status,_=self.call('/api/token',{**payload,**changes},headers=headers)
                self.assertIn(status,(400,403));outgoing.assert_not_called()

    def test_context_store_is_private(self):
        self.assertEqual(self.call('/backend/oauth/authorization_context.py')[0],404)
