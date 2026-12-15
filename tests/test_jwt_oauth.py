"""Synthetic JWT-to-OAuth exchanges; never calls a live provider."""
import json
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs
from backend.shared import transport
from test_server import CONNECTION, ProviderResponse, RelayTestCase

JWT = 'eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.c2ln'
PATH = '/api/jwt-to-oauth'
TYPE = 'urn:ietf:params:oauth:token-type:access_token'


class JwtOauthTests(RelayTestCase):
    def payload(self, **values):
        return {**CONNECTION, 'subjectToken': JWT, 'scope': 'read write', **values}

    def test_fixed_exchange_parameters_and_target_client_authentication(self):
        for auth in ('basic', 'body', 'none'):
            with self.subTest(auth=auth), patch.object(transport, 'urlopen', return_value=ProviderResponse(b'{"access_token":"issued"}')) as outgoing:
                status, body = self.call(PATH, self.payload(clientAuth=auth, params={'grant_type':'wrong'}, publicKey='ignored', resType='ignored', rpstExp=60))
            self.assertEqual((status, body), (200, {'access_token':'issued'}))
            request = outgoing.call_args.args[0]
            params = parse_qs(request.data.decode())
            self.assertEqual(request.full_url, CONNECTION['tokenEndpoint'])
            expected = {'grant_type':['urn:ietf:params:oauth:grant-type:token-exchange'], 'requested_token_type':[TYPE], 'subject_token_type':['jwt'], 'subject_token':[JWT], 'scope':['read write']}
            if auth in ('body', 'none'): expected['client_id'] = [CONNECTION['clientId']]
            if auth == 'body': expected['client_secret'] = [CONNECTION['clientSecret']]
            self.assertEqual(params, expected)
            self.assertEqual(bool(request.get_header('Authorization')), auth == 'basic')

    def test_standard_jwt_type_and_scope_omission(self):
        for scope in ('', '   '):
            with patch.object(transport, 'urlopen', return_value=ProviderResponse(b'{"access_token":"issued"}')) as outgoing:
                status, _ = self.call(PATH, self.payload(scope=scope, subjectTokenType='urn:ietf:params:oauth:token-type:jwt'))
            self.assertEqual(status, 200)
            params = parse_qs(outgoing.call_args.args[0].data.decode())
            self.assertNotIn('scope', params)
            self.assertEqual(params['subject_token_type'], ['urn:ietf:params:oauth:token-type:jwt'])

    def test_invalid_experiments_fail_without_dispatch(self):
        changes = [{'subjectToken':v} for v in ('', 'opaque', 'a.b.c.d', None, {}, 'a'*100001+'.b.c')]
        changes += [{'subjectTokenType':v} for v in ('access_token', None, [], {})]
        changes += [{'scope':v} for v in (None, [], {}, 'bad\nvalue', 'bad"value', 'x'*16001)]
        for change in changes:
            with self.subTest(change=str(change)[:80]), patch.object(transport, 'urlopen') as outgoing:
                status, _ = self.call(PATH, self.payload(**change))
            self.assertEqual(status, 400)
            outgoing.assert_not_called()

    def test_actual_trace_exposes_types_and_scope_but_masks_credentials(self):
        with patch.object(transport, 'urlopen', return_value=ProviderResponse(b'{"access_token":"private-result","issued_token_type":"urn:ietf:params:oauth:token-type:access_token"}')):
            status, envelope = self.call(PATH, self.payload(), headers={'X-Playground-Trace':'1','X-Playground-Execution':'jwt-oauth-test'})
        self.assertEqual(status, 200)
        self.assertEqual(envelope['result']['body']['access_token'], 'private-result')
        trace = envelope['playgroundTrace']
        params = trace['provider']['request']['parameters']
        self.assertEqual(params['requested_token_type'], TYPE)
        self.assertEqual(params['subject_token_type'], 'jwt')
        self.assertEqual(params['scope'], 'read write')
        self.assertNotIn('public_key', params)
        for secret in (JWT, 'private-result', CONNECTION['clientSecret']): self.assertNotIn(secret, json.dumps(trace))

    def test_provider_rejection_is_returned_and_not_retried(self):
        from urllib.error import HTTPError
        import io
        response = b'{"error":"invalid_scope","error_description":"Rejected scope"}'
        with patch.object(transport, 'urlopen', side_effect=HTTPError(CONNECTION['tokenEndpoint'],400,'Bad request',{},io.BytesIO(response))) as outgoing:
            status, body = self.call(PATH, self.payload())
        self.assertEqual(status, 400)
        self.assertEqual(body['error'], 'invalid_scope')
        self.assertEqual(outgoing.call_count, 1)

    def test_public_module_and_private_file_boundary(self):
        self.assertEqual(self.call('/js/jwt-oauth.js')[0], 200)
        for name in ('backend/oauth/jwt_oauth.py','server.py','profiles.json','appconfig','.agentsafe/config','requirements.txt'):
            with self.subTest(name=name): self.assertEqual(self.call('/'+name)[0], 404)
        html = Path('frontend/index.html').read_text()
        self.assertIn('data-flow="jwtoauth"', html)
        self.assertIn('id="jwtOauthScope"', html)
