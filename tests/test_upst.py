"""JWT-to-UPST relay validation and redacted actual-hop observations, no OCI calls."""
import base64
import json
from pathlib import Path
from html.parser import HTMLParser
from unittest.mock import patch
from urllib.parse import parse_qs
from backend.oauth.upst import public_key
from backend.shared import transport
from test_server import CONNECTION, ProviderResponse, RelayTestCase

PUBLIC = Path(__file__).with_name('fixtures').joinpath('upst-public.pem').read_text().strip()
SPKI = ''.join(PUBLIC.splitlines()[1:-1])
JWT = 'eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.c2ln'

class UpstTests(RelayTestCase):
    def payload(self, **values):return {**CONNECTION,'subjectToken':JWT,'publicKey':PUBLIC,**values}
    def test_final_request_is_upst_exchange_using_target_authentication(self):
        for auth in ('basic','body','none'):
            with self.subTest(auth=auth),patch.object(transport,'urlopen',return_value=ProviderResponse(b'{"token":"synthetic-upst"}')) as call:
                status,body=self.call('/api/jwt-to-upst',self.payload(clientAuth=auth,params={'grant_type':'ignored'},scope='ignored'))
                self.assertEqual(status,200);self.assertEqual(body,{'token':'synthetic-upst'})
                req=call.call_args.args[0];params=parse_qs(req.data.decode())
                self.assertEqual(req.full_url,CONNECTION['tokenEndpoint'])
                self.assertEqual(params['grant_type'],['urn:ietf:params:oauth:grant-type:token-exchange'])
                self.assertEqual(params['requested_token_type'],['urn:oci:token-type:oci-upst'])
                self.assertEqual(params['subject_token_type'],['jwt']);self.assertEqual(params['subject_token'],[JWT])
                self.assertEqual(params['public_key'],[SPKI]);self.assertNotIn('scope',params)
                self.assertNotIn('-----',params['public_key'][0]);self.assertFalse(any(char.isspace() for char in params['public_key'][0]))
                self.assertEqual('client_secret' in params,auth=='body')
    def test_public_key_accepts_pem_or_base64_and_emits_identical_unwrapped_spki(self):
        for value in (PUBLIC, SPKI, " "+PUBLIC+"\n", "\n".join(SPKI[i:i+48] for i in range(0,len(SPKI),48))):
            self.assertEqual(public_key(value),SPKI)
            self.assertEqual(base64.b64decode(public_key(value),validate=True),base64.b64decode(SPKI))
        for value in ('not-a-key','-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----',base64.b64encode(b'junk').decode(),None,123):
            with self.subTest(value=value),self.assertRaises(ValueError):public_key(value)
    def test_base64_input_dispatches_without_double_encoding(self):
        with patch.object(transport,'urlopen',return_value=ProviderResponse(b'{"token":"synthetic-upst"}')) as call:
            status,_=self.call('/api/jwt-to-upst',self.payload(publicKey=SPKI))
        self.assertEqual(status,200)
        self.assertEqual(parse_qs(call.call_args.args[0].data.decode())['public_key'],[SPKI])

    def test_invalid_subject_or_key_stops_before_dispatch(self):
        for changes in ({'subjectToken':'opaque'},{'subjectToken':{}},{'subjectToken':'a.b.c.d'},{'publicKey':'private-key-material'},{'privateKey':'never-send'}):
            with self.subTest(changes=changes),patch.object(transport,'urlopen') as outgoing:
                status,body=self.call('/api/jwt-to-upst',self.payload(**changes));self.assertEqual(status,400);outgoing.assert_not_called()
                self.assertNotIn('never-send',json.dumps(body))
    def test_trace_contains_actual_public_request_and_masks_jwt_and_upst(self):
        with patch.object(transport,'urlopen',return_value=ProviderResponse(b'{"token":"private-upst"}')):
            status,envelope=self.call('/api/jwt-to-upst',self.payload(),headers={'X-Playground-Trace':'1','X-Playground-Execution':'upst-test'})
        self.assertEqual(status,200);self.assertEqual(envelope['result']['body']['token'],'private-upst')
        trace=envelope['playgroundTrace'];parameters=trace['provider']['request']['parameters']
        self.assertEqual(parameters['public_key'],SPKI);self.assertEqual(parameters['subject_token'],'[redacted]')
        self.assertEqual(trace['provider']['response']['body']['token'],'[redacted]')
        for value in (JWT,'private-upst',CONNECTION['clientSecret']):self.assertNotIn(value,json.dumps(trace))
    def test_invalid_public_input_is_not_reflected_in_local_error_trace(self):
        with patch.object(transport,'urlopen') as outgoing:
            status,result=self.call('/api/jwt-to-upst',self.payload(publicKey='-----BEGIN PRIVATE KEY-----secret'),headers={'X-Playground-Trace':'1'})
        self.assertEqual(status,400);outgoing.assert_not_called();self.assertNotIn('PRIVATE KEY',json.dumps(result))
    def test_upst_screen_is_in_protocol_workspace_and_public_asset_is_allowlisted(self):
        class Layout(HTMLParser):
            def __init__(self):super().__init__();self.stack=[];self.ancestors=None
            def handle_starttag(self,tag,attrs):
                attrs=dict(attrs)
                if attrs.get('id')=='upst':self.ancestors=[item[1] for item in self.stack]
                if tag not in ('input','br','hr','meta','link','img'):self.stack.append((tag,attrs.get('id')))
            def handle_endtag(self,tag):
                for index in range(len(self.stack)-1,-1,-1):
                    if self.stack[index][0]==tag:del self.stack[index:];break
        parser=Layout();parser.feed(Path('frontend/index.html').read_text())
        self.assertIn('protocolWorkspace',parser.ancestors);self.assertIn('flowForms',parser.ancestors);self.assertNotIn('providerWorkspace',parser.ancestors)
        self.assertEqual(self.call('/js/upst.js')[0],200);self.assertEqual(self.call('/backend/oauth/upst.py')[0],404)
