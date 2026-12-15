"""Signed OCI GET forwarding with bounded, sanitized observations; no live OCI calls."""
import base64
import io
import json
from datetime import datetime,timezone,timedelta
from email.utils import format_datetime
from unittest.mock import patch
from urllib.error import HTTPError,URLError
from backend.shared import transport
from backend.resources.service import MAX_RESPONSE_BYTES
from test_server import ProviderResponse,RelayTestCase,TestProfileStore

TOKEN='synthetic-upst.token.value'
SIGNATURE=base64.b64encode(b's'*256).decode()
AUTH='Signature version="1",keyId="ST$'+TOKEN+'",algorithm="rsa-sha256",headers="date (request-target) host",signature="'+SIGNATURE+'"'
class OciApiTests(RelayTestCase):
    def payload(self,**changes):return {'url':'https://iaas.example/a%2Fb?z=1&z=2+3&a=%2F','date':format_datetime(datetime.now(timezone.utc),usegmt=True),'authorization':AUTH,**changes}
    def call_api(self,payload=None):return self.call('/api/test-oci-api',payload or self.payload(),headers={'X-Playground-Trace':'1','X-Playground-Execution':'oci-api-test'})
    def response(self,body=b'{"items":[]}',status=200):
        response=ProviderResponse(body);response.status=status;response.headers={'Content-Type':'application/json','opc-request-id':'synthetic-request','Set-Cookie':'private'};return response
    def test_get_preserves_signed_url_date_host_and_header_without_loading_profiles(self):
        payload=self.payload()
        with patch.object(transport,'urlopen',return_value=self.response()) as api,patch.object(TestProfileStore,'safe',side_effect=AssertionError('OCI GET accessed KMS')):
            status,envelope=self.call_api(payload)
        self.assertEqual(status,200);req=api.call_args.args[0]
        self.assertEqual(req.get_method(),'GET');self.assertIsNone(req.data);self.assertEqual(req.full_url,payload['url'])
        self.assertEqual(req.selector,'/a%2Fb?z=1&z=2+3&a=%2F')
        self.assertEqual(req.get_header('Host'),'iaas.example');self.assertEqual(req.get_header('Date'),payload['date']);self.assertEqual(req.get_header('Authorization'),AUTH)
        self.assertEqual(set(dict(req.header_items())),{'Host','Date','Authorization','Accept'})
        observed=envelope['playgroundTrace']['provider'];self.assertEqual(observed['authentication'],'oci-signature');self.assertEqual(observed['request']['headers']['Authorization'],'[redacted]')
        self.assertEqual(envelope['result']['body']['status'],200)
    def test_echoed_token_and_signature_and_private_headers_are_redacted(self):
        body=json.dumps({'echo':TOKEN+' '+SIGNATURE+' '+AUTH}).encode()
        with patch.object(transport,'urlopen',return_value=self.response(body)):
            _,envelope=self.call_api()
        serialized=json.dumps(envelope)
        for secret in (TOKEN,SIGNATURE,AUTH,'Set-Cookie'):self.assertNotIn(secret,serialized)
    def test_rejects_mutations_headers_keys_and_invalid_signatures_before_dispatch(self):
        for change in ({'method':'POST'},{'privateKey':'never'},{'headers':{'Host':'other'}},{'url':'http://api.example/'},{'url':'https://user:pass@api.example/'},{'url':'https://api.example/#fragment'},{'url':'https://api.example/a b'},{'authorization':'Bearer token'},{'authorization':AUTH.replace('rsa-sha256','rsa-sha512')},{'date':'invalid'},{'date':format_datetime(datetime.now(timezone.utc)-timedelta(minutes=6),usegmt=True)}):
            with self.subTest(change=change),patch.object(transport,'urlopen') as api:
                status,result=self.call_api(self.payload(**change));self.assertEqual(status,400);api.assert_not_called()
                self.assertNotIn(AUTH,json.dumps(result))
    def test_redirect_is_a_single_response_and_is_not_followed(self):
        redirect=HTTPError(self.payload()['url'],302,'Redirect',{'Location':'https://elsewhere.example/','Content-Type':'text/plain'},io.BytesIO(b'moved'))
        with patch.object(transport,'urlopen',side_effect=redirect) as api:
            status,envelope=self.call_api()
        self.assertEqual(status,200);self.assertEqual(envelope['result']['body']['status'],302);self.assertEqual(api.call_count,1)
    def test_network_failure_and_large_body_are_bounded(self):
        with patch.object(transport,'urlopen',side_effect=URLError('no connection')):
            status,envelope=self.call_api()
        self.assertEqual(status,502);self.assertEqual(envelope['playgroundTrace']['provider']['outcome'],'network_error')
        with patch.object(transport,'urlopen',return_value=self.response(b'x'*(MAX_RESPONSE_BYTES+1))):
            status,envelope=self.call_api()
        self.assertEqual(status,200);self.assertTrue(envelope['result']['body']['truncated']);self.assertLessEqual(len(envelope['result']['body']['body']),12020)
