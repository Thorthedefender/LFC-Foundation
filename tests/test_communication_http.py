from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
import unittest

from lfc_foundation.communication import ApiClient, HttpTransport, RetryPolicy, CommunicationError


class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args):pass
    def do_GET(self):
        if self.path=='/truncated':
            self.send_response(200);self.send_header('Content-Type','application/json');self.send_header('Content-Length','60');self.end_headers();self.wfile.write(b'{}');return
        self.server.calls+=1
        if self.server.calls==1:
            self.send_response(503);self.send_header("Retry-After","0");self.end_headers();return
        self.send_response(200)
        self.send_header("Content-Type","application/json")
        self.send_header("X-Correlation-ID",self.headers["X-Correlation-ID"])
        self.end_headers()
        self.wfile.write(b'{"through":"loopback"}')


class LoopbackTests(unittest.TestCase):
    def test_real_loopback_http_retry(self):
        with ThreadingHTTPServer(("127.0.0.1",0),Handler) as server:
            server.calls=0
            thread=Thread(target=server.serve_forever,daemon=True);thread.start()
            try:
                transport=HttpTransport(f"http://127.0.0.1:{server.server_port}",local_test=True)
                client=ApiClient(transport,retry=RetryPolicy(base_delay=0,max_delay=0),random_value=lambda:0)
                result=client.request("GET","/synthetic",timeout=3)
                self.assertEqual(result.value,{"through":"loopback"})
                self.assertEqual(result.attempts,2)
                self.assertEqual(server.calls,2)
                single=ApiClient(transport,retry=RetryPolicy(attempts=1))
                with self.assertRaises(CommunicationError) as e:single.request('GET','/truncated',timeout=3)
                self.assertEqual(e.exception.code,'TRANSPORT_FAILED')
            finally:
                server.shutdown();thread.join(3)
