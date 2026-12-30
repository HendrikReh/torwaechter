"""Local-only integration tests. No system proxy, trust or Keychain changes."""
import http.server, json, os, pathlib, signal, ssl, subprocess, sys, tempfile, threading, unittest
import http.client

BIN = os.path.abspath(sys.argv.pop(1) if len(sys.argv)>1 else 'target/debug/torwaechter')
class Origin(http.server.BaseHTTPRequestHandler):
    def log_message(self,*args): pass
    def do_GET(self):
        self.send_response(200)
        self.send_header('Set-Cookie','session=secret_marker')
        if self.path.startswith('/http2'):
            self.send_header('Content-Length',str(len(self.path.encode()) + (5 if 'short' in self.path else 0)))
        self.end_headers()
        self.wfile.write(self.path.encode())
    def do_POST(self):
        body = self.rfile.read(int(self.headers['Content-Length']))
        self.send_response(200)
        self.send_header('Content-Type','application/json')
        self.end_headers()
        self.wfile.write(body)

class Record(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.dir = pathlib.Path(d.name)
        self.db = self.dir/'test.db'
        self.env = dict(os.environ, TORWAECHTER_PASSPHRASE='synthetic local test passphrase')
        self.cli = [BIN, '--db', str(self.db)]
        self.server = http.server.ThreadingHTTPServer(('127.0.0.1',0), Origin)
        self.addCleanup(self.server.server_close)
        self.port = self.server.server_port
        threading.Thread(target=self.server.serve_forever,daemon=True).start()
        self.addCleanup(self.server.shutdown)

    def start(self,*args):
        p = subprocess.Popen(self.cli+['record','--port','0',*args], env=self.env,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.addCleanup(self.stop,p)
        line = p.stdout.readline()
        if not line: self.fail(p.stderr.read())
        self.proxy = json.loads(line)['port']
        return p

    def stop(self,p):
        if p.poll() is None:
            p.send_signal(signal.SIGINT)
            out,err = p.communicate(timeout=10)
            self.assertEqual(p.returncode,0,err)
            self.assertNotIn('secret_marker',out+err)

    def read(self,p):
        self.stop(p)
        out = subprocess.check_output(self.cli+['list'],env=self.env,text=True)
        self.assertNotIn('secret_marker',out)
        self.assertNotIn(b'612820.gif',self.db.read_bytes())
        return [json.loads(x) for x in out.splitlines()]

    def test_http(self):
        p=self.start('--profile','developer','--redact','mine')
        conn=http.client.HTTPConnection('127.0.0.1',self.proxy,timeout=5)
        path='/images/612820.gif?cf=first&cf=second&access%5ftoken=secret_marker&mine=secret_marker'
        url=f'http://127.0.0.1:{self.port}'
        conn.request('GET',url+path,headers={'Authorization':'Bearer secret_marker'})
        self.assertEqual(conn.getresponse().read(),path.encode())
        body=b'{"event":"ok","nested":{"password":"secret_marker"}}'
        conn.request('POST',url+'/json',body,{'Content-Type':'application/json'})
        self.assertEqual(conn.getresponse().read(),body)
        conn.close()
        rows=self.read(p)
        self.assertEqual(len(rows),2)
        self.assertIn([['cf','first'],['cf','second']],[r['query'][:2] for r in rows])
        self.assertIn('event',str(rows))
        wrong = subprocess.run(self.cli+['list'],env=dict(self.env,TORWAECHTER_PASSPHRASE='another unrelated passphrase'),capture_output=True)
        self.assertNotEqual(wrong.returncode,0)

    def local_tls(self):
        cert = self.dir/'origin.pem'
        key = self.dir/'origin.key'
        config = self.dir/'tls.conf'
        config.write_text('[req]\ndistinguished_name=dn\nx509_extensions=ext\n[dn]\n[ext]\nsubjectAltName=IP:127.0.0.1\nbasicConstraints=CA:false\n')
        subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout',key,'-out',cert,'-days','1','-subj','/CN=localhost','-config',config],check=True,capture_output=True)
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert,key)
        self.server.socket=ctx.wrap_socket(self.server.socket,server_side=True)
        return cert

    def https(self,ca):
        c=http.client.HTTPSConnection('127.0.0.1',self.proxy,context=ssl.create_default_context(cafile=str(ca)),timeout=6)
        c.set_tunnel('127.0.0.1',self.port)
        c.request('GET','/beacon?a=first')
        result=c.getresponse()
        data=result.read()
        c.close()
        return result.status,data

    def test_trust(self):
        origin=self.local_tls()
        ca=self.dir/'session.pem'
        p=self.start('--inspect','127.0.0.1','--ca-out',str(ca),'--upstream-ca',str(origin))
        self.assertEqual(self.https(ca),(200,b'/beacon?a=first'))
        self.assertTrue(any(r['path']=='/beacon' for r in self.read(p)))
        self.assertNotIn('PRIVATE',ca.read_text())

    def test_untrusted_upstream(self):
        self.local_tls()
        ca=self.dir/'session.pem'
        p=self.start('--inspect','127.0.0.1','--ca-out',str(ca))
        self.assertEqual(self.https(ca)[0],502)
        self.assertIn('upstream-error',str(self.read(p)))

    def test_passthrough(self):
        origin=self.local_tls()
        p=self.start()
        self.assertEqual(self.https(origin)[0],200)
        rows=self.read(p)
        self.assertNotIn('beacon',str(rows))
        self.assertEqual(rows[0]['coverage'],'tunnel')

    def test_http2(self):
        origin=self.local_tls()
        ca=self.dir/'local.pem'
        p=self.start('--inspect','127.0.0.1','--ca-out',str(ca),'--upstream-ca',str(origin))
        data=subprocess.check_output(['curl','-q','--silent','--show-error','--fail','--http2',
            '--max-time','12','--proxy',f'http://127.0.0.1:{self.proxy}','--noproxy','',
            '--cacert',ca,'--write-out',' %{http_version}',f'https://127.0.0.1:{self.port}/http2'])
        self.assertEqual(data,b'/http2 2')
        self.assertTrue(any(r['protocol'].startswith('HTTP/2') for r in self.read(p)))

    def test_http2_truncated(self):
        origin=self.local_tls()
        ca=self.dir/'local.pem'
        p=self.start('--inspect','127.0.0.1','--ca-out',str(ca),'--upstream-ca',str(origin))
        failure=subprocess.run(['curl','-q','--silent','--show-error','--fail','--http2',
            '--max-time','12','--proxy',f'http://127.0.0.1:{self.proxy}','--noproxy','',
            '--cacert',ca,f'https://127.0.0.1:{self.port}/http2-short'],capture_output=True)
        self.assertNotEqual(failure.returncode,0)
        rows=self.read(p)
        self.assertTrue(any(r['response']['state']=='interrupted' for r in rows),rows)

    def test_large_and_compressed(self):
        import gzip
        p=self.start('--profile','developer')
        c=http.client.HTTPConnection('127.0.0.1',self.proxy,timeout=10)
        body=json.dumps({'note':'x'*20000,'token':'secret_marker'}).encode()
        url=f'http://127.0.0.1:{self.port}/large'
        raw=gzip.compress(body)
        c.request('POST',url,raw,{'Content-Type':'application/json','Content-Encoding':'gzip'})
        self.assertEqual(c.getresponse().read(),raw)
        big=bytes(300000)
        c.request('POST',url,big,{'Content-Type':'application/octet-stream'})
        self.assertEqual(c.getresponse().read(),big)
        c.close()
        rows=self.read(p)
        self.assertEqual(len(rows),2)
        self.assertTrue(any(r['request']['state']=='over-limit' for r in rows))
        self.assertTrue(any((r['request']['body'] or {}).get('note')=='x'*20000 for r in rows))

    def test_recover_committed_rows(self):
        import time
        p=self.start()
        c=http.client.HTTPConnection('127.0.0.1',self.proxy,timeout=8)
        c.request('GET',f'http://127.0.0.1:{self.port}/committed')
        self.assertEqual(c.getresponse().read(),b'/committed')
        c.close()
        for _ in range(10):
            data=subprocess.check_output(self.cli+['list'],env=self.env,text=True)
            if 'committed' in data:
                break
            time.sleep(0.1)
        self.assertIn('committed',data)
        # Terminate only this test's proxy process to exercise unclean shutdown.
        p.kill()
        p.communicate(timeout=10)
        again=self.start()
        self.assertIn('committed',str(self.read(again)))

    def test_metadata(self):
        p=self.start('--profile','metadata')
        c=http.client.HTTPConnection('127.0.0.1',self.proxy,timeout=5)
        c.request('GET',f'http://127.0.0.1:{self.port}/secret_marker?a=secret_marker')
        self.assertEqual(c.getresponse().status,200)
        c.close()
        self.assertEqual(len(self.read(p)),1)

if __name__ == '__main__': unittest.main()
