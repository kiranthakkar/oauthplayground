"""Bounded relay request/response handling, no live endpoints."""
import http.client
import io
from urllib.error import HTTPError
from unittest.mock import patch
from backend.http.handler import MAX_BODY_BYTES
from backend.shared import transport
from test_server import CONNECTION,ProviderResponse,RelayTestCase


class RelayLimitTests(RelayTestCase):
    def test_invalid_or_oversized_lengths_are_rejected_before_body_read(self):
        for length,status in (('not-a-number',400),('-1',400),('0',400),(str(MAX_BODY_BYTES+1),413)):
            with self.subTest(length=length),patch.object(transport,'urlopen') as outgoing:
                connection=http.client.HTTPConnection('127.0.0.1',self.http.server_port,timeout=3)
                try:
                    connection.putrequest('POST','/api/token');connection.putheader('Content-Length',length)
                    connection.putheader('Content-Type','application/json');connection.putheader('Origin',self.base);connection.endheaders()
                    response=connection.getresponse();self.assertEqual(response.status,status);response.read()
                finally:connection.close()
                outgoing.assert_not_called()

    def test_non_object_and_invalid_json_return_clear_local_errors(self):
        for payload in ([], 'text', None):
            with self.subTest(payload=payload),patch.object(transport,'urlopen') as outgoing:
                status,body=self.call('/api/token',payload,method='POST')
                self.assertEqual(status,400);self.assertIn('error',body);outgoing.assert_not_called()

    def test_invalid_utf8_json_and_incomplete_body_fail_locally(self):
        import socket
        for raw,incomplete in ((b'{',False),(b'\xff',False),(b'{',True)):
            with self.subTest(raw=raw,incomplete=incomplete),patch.object(transport,'urlopen') as outgoing:
                connection=http.client.HTTPConnection('127.0.0.1',self.http.server_port,timeout=3)
                try:
                    connection.putrequest('POST','/api/token')
                    connection.putheader('Content-Length',str(len(raw)+(10 if incomplete else 0)))
                    connection.putheader('Content-Type','application/json');connection.putheader('Origin',self.base);connection.endheaders();connection.send(raw)
                    if incomplete:connection.sock.shutdown(socket.SHUT_WR)
                    response=connection.getresponse();self.assertEqual(response.status,400);response.read()
                finally:connection.close()
                outgoing.assert_not_called()

    def test_large_success_and_error_token_responses_are_bounded(self):
        for error in (False,True):
            raw=b'x'*(transport.MAX_TOKEN_RESPONSE_BYTES+100)
            response=HTTPError(CONNECTION['tokenEndpoint'],400,'Bad request',{},io.BytesIO(raw)) if error else ProviderResponse(raw)
            with self.subTest(error=error),patch.object(transport,'urlopen',side_effect=response if error else None,return_value=response) as outgoing:
                status,envelope=self.call('/api/token',{**CONNECTION,'params':{'grant_type':'client_credentials'}},headers={'X-Playground-Trace':'1'})
            self.assertEqual(status,400);self.assertIn('1 MiB',envelope['result']['body']['error'])
            self.assertEqual(envelope['playgroundTrace']['provider']['outcome'],'invalid_response')
            self.assertEqual(outgoing.call_count,1)
