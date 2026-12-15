"""Local browser boundary and credential-free request logging regressions."""
import http.client
import io
import unittest
from unittest.mock import patch
from backend.http.handler import PlaygroundHandler
from test_server import RelayTestCase, TestProfileStore

POST_ROUTES = ('/api/profiles','/api/token','/api/device-authorization',
    '/api/id-token-to-id-jag','/api/id-jag-to-access-token','/api/jwt-to-oauth',
    '/api/jwt-to-upst','/api/jwt-to-rpst','/api/test-api','/api/test-oci-api',
    '/api/discovery','/api/authorization-context','/api/providers/read',
    '/api/providers/prepare','/api/providers/apply')

class HttpSecurityTests(RelayTestCase):
    def test_foreign_or_malformed_host_is_rejected_for_assets_and_apis(self):
        hosts=('foreign.example:'+str(self.http.server_port),'localhost:1',
               'user@localhost:'+str(self.http.server_port),
               'localhost:'+str(self.http.server_port)+'/path')
        with patch.object(TestProfileStore,'safe',side_effect=AssertionError('Boundary accessed storage')):
            for path in ('/','/styles/app.css','/api/profiles','/api/secrets-status','/api/providers'):
                for host in hosts:
                    with self.subTest(path=path,host=host):
                        self.assertEqual(self.call(path,headers={'Host':host})[0],403)

    def test_api_reads_reject_foreign_origin_and_cross_site_fetch(self):
        with patch.object(TestProfileStore,'safe',side_effect=AssertionError('Boundary accessed storage')):
            for path in ('/api/profiles','/api/secrets-status','/api/providers'):
                for headers in ({'Origin':'https://foreign.example'}, {'Origin':'null'},
                                {'Origin':None,'Sec-Fetch-Site':'cross-site'},
                                {'Origin':None,'Sec-Fetch-Site':'same-site'}):
                    with self.subTest(path=path,headers=headers):
                        self.assertEqual(self.call(path,headers=headers)[0],403)

    def test_all_posts_reject_missing_or_foreign_origin_before_dispatch(self):
        with patch('backend.http.handler.send_token_request') as token, patch('backend.shared.transport.urlopen') as outgoing:
            for route in POST_ROUTES:
                for headers in ({'Origin':None},{'Origin':'https://foreign.example'},
                                {'Sec-Fetch-Site':'cross-site'},{'Origin':'null'}):
                    with self.subTest(route=route,headers=headers):
                        self.assertEqual(self.call(route,{},headers=headers)[0],403)
            token.assert_not_called();outgoing.assert_not_called()

    def test_all_posts_require_json_before_dispatch(self):
        with patch('backend.http.handler.send_token_request') as token, patch('backend.shared.transport.urlopen') as outgoing:
            for route in POST_ROUTES:
                for content_type in ('text/plain','application/x-www-form-urlencoded','multipart/form-data'):
                    with self.subTest(route=route,content_type=content_type):
                        self.assertEqual(self.call(route,{},headers={'Content-Type':content_type})[0],415)
            token.assert_not_called();outgoing.assert_not_called()

    def test_profile_delete_requires_origin_and_preserves_saved_profile_on_rejection(self):
        self.assertEqual(self.save()[0],200)
        for headers in ({'Origin':None},{'Origin':'https://foreign.example'},{'Sec-Fetch-Site':'cross-site'}):
            with self.subTest(headers=headers):
                self.assertEqual(self.call('/api/profiles/test-profile',method='DELETE',headers=headers)[0],403)
                self.assertEqual(len(TestProfileStore.records),1)
        self.assertEqual(self.call('/api/profiles/test-profile',method='DELETE')[0],200)

    def test_callback_navigation_from_idp_remains_available(self):
        status,body=self.call('/?code=synthetic&state=synthetic',headers={'Origin':None,'Sec-Fetch-Site':'cross-site'})
        self.assertEqual(status,200);self.assertTrue(body.lower().startswith(b'<!doctype html>'))

    def test_localhost_reads_and_posts_accept_their_exact_origin(self):
        host='localhost:'+str(self.http.server_port)
        headers={'Host':host,'Origin':'http://'+host,'Sec-Fetch-Site':'same-origin'}
        self.assertEqual(self.call('/api/profiles',headers=headers)[0],200)
        self.assertEqual(self.call('/api/profiles',{'id':'local','name':'Local','tokenEndpoint':'https://issuer.example/token'},headers=headers)[0],200)
        self.assertEqual(self.call('/api/profiles',headers={'Origin':None})[0],200)

    def test_duplicate_host_and_origin_headers_are_rejected(self):
        host='127.0.0.1:'+str(self.http.server_port)
        for duplicate in ('Host','Origin'):
            connection=http.client.HTTPConnection('127.0.0.1',self.http.server_port,timeout=3)
            try:
                connection.putrequest('POST','/api/token',skip_host=True)
                connection.putheader('Host',host)
                connection.putheader('Origin',self.base)
                connection.putheader(duplicate,host if duplicate=='Host' else self.base)
                connection.putheader('Content-Type','application/json')
                connection.putheader('Content-Length','2');connection.endheaders(b'{}')
                response=connection.getresponse();self.assertEqual(response.status,403);response.read()
            finally:connection.close()

    def test_denied_token_request_keeps_trace_as_not_dispatched(self):
        status,body=self.call('/api/token',{},headers={'Origin':'https://foreign.example','X-Playground-Trace':'1'})
        self.assertEqual(status,403)
        self.assertEqual(body['playgroundTrace']['provider']['outcome'],'not_sent')

class RequestLoggingTests(unittest.TestCase):
    def test_request_logs_omit_query_credentials_and_profile_ids(self):
        handler=PlaygroundHandler.__new__(PlaygroundHandler)
        handler.client_address=('127.0.0.1',12345);handler.command='GET'
        handler.requestline='GET /?code=private-code&state=private-state HTTP/1.1'
        for path in ('/?code=private-code&state=private-state&error_description=private-description',
                     '/index.html?access_token=private-token', '/api/profiles/private-profile-id?token=private-token'):
            handler.path=path;captured=io.StringIO()
            with patch('sys.stderr',captured):handler.log_request(200,123)
            output=captured.getvalue()
            for private in ('private-code','private-state','private-token','private-description','private-profile-id'):
                self.assertNotIn(private,output)
            self.assertIn('200',output)

    def test_request_errors_do_not_echo_unparsed_request_lines(self):
        handler=PlaygroundHandler.__new__(PlaygroundHandler);handler.client_address=('127.0.0.1',12345)
        captured=io.StringIO()
        with patch('sys.stderr',captured):handler.log_error('Bad request %s','/?code=private-code&state=private-state')
        self.assertNotIn('private-code',captured.getvalue());self.assertNotIn('private-state',captured.getvalue())

    def test_logging_rejected_request_without_parsed_path_is_safe(self):
        handler=PlaygroundHandler.__new__(PlaygroundHandler);handler.client_address=('127.0.0.1',12345)
        captured=io.StringIO()
        with patch('sys.stderr',captured):handler.log_request(414)
        self.assertIn('414',captured.getvalue())
