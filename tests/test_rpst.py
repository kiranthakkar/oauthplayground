"""RPST request shape and validation; synthetic IdP responses only."""
import base64
import json
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs
from html.parser import HTMLParser
from backend.shared import transport
from test_server import CONNECTION, ProviderResponse, RelayTestCase
from test_upst import PUBLIC,SPKI,JWT

def jwt(claims):
    encoded=base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip('=')
    return 'eyJhbGciOiJSUzI1NiJ9.'+encoded+'.c2ln'

class RpstTests(RelayTestCase):
    def payload(self,**changes):return {**CONNECTION,'subjectToken':JWT,'publicKey':PUBLIC,'resType':'githubactions',**changes}
    def test_oauth_client_request_has_only_reviewed_rpst_parameters(self):
        for auth in ('basic','body'):
            with self.subTest(auth=auth),patch.object(transport,'urlopen',return_value=ProviderResponse(b'{"token":"synthetic-rpst"}')) as outgoing:
                status,body=self.call('/api/jwt-to-rpst',self.payload(clientAuth=auth,rpstExp=60,params={'requested_token_type':'wrong'},scope='ignored',audience='ignored'))
            self.assertEqual(status,200);self.assertEqual(body,{'token':'synthetic-rpst'})
            request=outgoing.call_args.args[0];params=parse_qs(request.data.decode())
            self.assertEqual(request.full_url,CONNECTION['tokenEndpoint'])
            self.assertEqual(params['grant_type'],['urn:ietf:params:oauth:grant-type:token-exchange'])
            self.assertEqual(params['requested_token_type'],['urn:oci:token-type:oci-rpst'])
            self.assertEqual(params['subject_token_type'],['jwt']);self.assertEqual(params['subject_token'],[JWT])
            self.assertEqual(params['public_key'],[SPKI]);self.assertEqual(params['res_type'],['githubactions']);self.assertEqual(params['rpst_exp'],['60'])
            self.assertNotIn('scope',params);self.assertNotIn('audience',params)
            self.assertEqual('client_secret' in params,auth=='body')
    def test_claim_supplied_resource_type_and_blank_lifetime_are_omitted_from_request(self):
        token=jwt({'sub':'test','res_type':'k8sworkload'})
        with patch.object(transport,'urlopen',return_value=ProviderResponse(b'{"token":"rpst"}')) as outgoing:
            status,_=self.call('/api/jwt-to-rpst',self.payload(subjectToken=token,resType='',rpstExp=''))
        self.assertEqual(status,200);params=parse_qs(outgoing.call_args.args[0].data.decode())
        self.assertNotIn('res_type',params);self.assertNotIn('rpst_exp',params);self.assertEqual(params['subject_token'],[token])
    def test_invalid_resource_or_expiry_stops_before_dispatch(self):
        values=[{'resType':''},{'resType':None},{'resType':[]},{'resType':'one two'},{'resType':'x'*256}]
        values += [{'rpstExp':value} for value in (None,True,False,19,721,-1,20.5,'2e2','+20','20.0',{},[])]
        values += [{'resType':'','subjectToken':jwt({'res_type':value})} for value in (None,False,1,{},[],'' ,'one two')]
        for changes in values:
            with self.subTest(changes=changes),patch.object(transport,'urlopen') as outgoing:
                status,_=self.call('/api/jwt-to-rpst',self.payload(**changes));self.assertEqual(status,400);outgoing.assert_not_called()
    def test_expiry_boundaries_and_resource_case_are_preserved(self):
        for expiry in (20,'20',720,'720'):
            with self.subTest(expiry=expiry),patch.object(transport,'urlopen',return_value=ProviderResponse(b'{"token":"rpst"}')) as outgoing:
                status,_=self.call('/api/jwt-to-rpst',self.payload(resType='CustomWorkload',rpstExp=expiry))
            self.assertEqual(status,200);params=parse_qs(outgoing.call_args.args[0].data.decode())
            self.assertEqual(params['rpst_exp'],[str(expiry)]);self.assertEqual(params['res_type'],['CustomWorkload'])
    def test_rpst_trace_reports_actual_fields_without_token_or_secret(self):
        with patch.object(transport,'urlopen',return_value=ProviderResponse(b'{"token":"private-rpst"}')):
            status,envelope=self.call('/api/jwt-to-rpst',self.payload(rpstExp=60),headers={'X-Playground-Trace':'1','X-Playground-Execution':'rpst-test'})
        self.assertEqual(status,200);trace=envelope['playgroundTrace'];params=trace['provider']['request']['parameters']
        self.assertEqual(params['requested_token_type'],'urn:oci:token-type:oci-rpst');self.assertEqual(params['subject_token_type'],'jwt')
        self.assertEqual(params['res_type'],'githubactions');self.assertEqual(params['rpst_exp'],'60');self.assertEqual(params['public_key'],SPKI)
        self.assertEqual(params['subject_token'],'[redacted]');self.assertEqual(trace['provider']['response']['body']['token'],'[redacted]')
        for secret in (JWT,'private-rpst',CONNECTION['clientSecret']):self.assertNotIn(secret,json.dumps(trace))
    def test_upst_does_not_acquire_rpst_parameters(self):
        with patch.object(transport,'urlopen',return_value=ProviderResponse(b'{"token":"upst"}')) as outgoing:
            status,_=self.call('/api/jwt-to-upst',self.payload(rpstExp=60))
        self.assertEqual(status,200);params=parse_qs(outgoing.call_args.args[0].data.decode())
        self.assertEqual(params['requested_token_type'],['urn:oci:token-type:oci-upst']);self.assertNotIn('res_type',params);self.assertNotIn('rpst_exp',params)
    def test_rpst_flow_is_a_sibling_of_upst_in_protocol_workspace(self):
        class Layout(HTMLParser):
            def __init__(self):super().__init__();self.stack=[];self.flows={}
            def handle_starttag(self,tag,attrs):
                attrs=dict(attrs)
                if attrs.get('id') in ('upst','rpst'):self.flows[attrs['id']]=[item[1] for item in self.stack]
                if tag not in ('input','br','hr','meta','link','img'):self.stack.append((tag,attrs.get('id')))
            def handle_endtag(self,tag):
                for index in range(len(self.stack)-1,-1,-1):
                    if self.stack[index][0]==tag:del self.stack[index:];break
        parser=Layout();parser.feed(Path('frontend/index.html').read_text());self.assertEqual(parser.flows['rpst'],parser.flows['upst']);self.assertIn('flowForms',parser.flows['rpst'])
        self.assertEqual(self.call('/js/rpst.js')[0],200);self.assertEqual(self.call('/js/oci-exchange.js')[0],200)
        self.assertEqual(self.call('/backend/oauth/rpst.py')[0],404)
