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
        if self.path == '/v1/messages':
            sse = (
                'event: message_start\n'
                'data: {"type":"message_start","message":{"id":"msg_01","model":"claude-sonnet-4-20250514","usage":{"input_tokens":500,"cache_read_input_tokens":200}}}\n\n'
                'event: content_block_start\n'
                'data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}\n\n'
                'event: content_block_delta\n'
                'data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Hi there"}}\n\n'
                'event: content_block_start\n'
                'data: {"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"toolu_01","name":"Bash"}}\n\n'
                'event: content_block_delta\n'
                'data: {"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\\"cmd\\":\\"pwd\\"}"}}\n\n'
                'event: message_delta\n'
                'data: {"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":33}}\n\n'
                'event: message_stop\n'
                'data: {"type":"message_stop"}\n\n'
            ).encode()
            self.send_response(200)
            self.send_header('Content-Type','text/event-stream')
            self.send_header('Content-Length',str(len(sse)))
            self.end_headers()
            self.wfile.write(sse)
            return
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

    def read(self,p,expect_redacted=False):
        self.stop(p)
        out = subprocess.check_output(self.cli+['list'],env=self.env,text=True)
        if expect_redacted:
            self.assertNotIn('secret_marker',out)
        self.assertNotIn(b'612820.gif',self.db.read_bytes())
        self.assertNotIn(b'secret_marker',self.db.read_bytes())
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
        rows=self.read(p,expect_redacted=True)
        self.assertEqual(len(rows),2)
        self.assertIn([['cf','first'],['cf','second']],[r['query'][:2] for r in rows])
        self.assertIn('event',str(rows))
        wrong = subprocess.run(self.cli+['list'],env=dict(self.env,TORWAECHTER_PASSPHRASE='another unrelated passphrase'),capture_output=True)
        self.assertNotEqual(wrong.returncode,0)

    def test_default_unredacted_and_redaction_toggle(self):
        # Default recording has redaction disabled: headers, query params, and JSON/form values are kept in SQLCipher.
        p=self.start()
        conn=http.client.HTTPConnection('127.0.0.1',self.proxy,timeout=5)
        url=f'http://127.0.0.1:{self.port}'
        conn.request('GET',url+'/raw?access_token=secret_marker&url=https://example.test/x',
                     headers={'Authorization':'Bearer secret_marker','X-Api-Key':'sk-raw-123'})
        self.assertEqual(conn.getresponse().status,200)
        body=b'{"max_tokens":4096,"nested":{"password":"secret_marker"}}'
        conn.request('POST',url+'/raw-json',body,{'Content-Type':'application/json'})
        self.assertEqual(conn.getresponse().read(),body)
        conn.close()
        rows=self.read(p,expect_redacted=False)
        get_row=next(r for r in rows if r['path']=='/raw')
        post_row=next(r for r in rows if r['path']=='/raw-json')
        self.assertIn(['authorization','Bearer secret_marker'],get_row['request']['headers'])
        self.assertIn(['x-api-key','sk-raw-123'],get_row['request']['headers'])
        self.assertIn(['set-cookie','session=secret_marker'],get_row['response']['headers'])
        self.assertIn(['access_token','secret_marker'],get_row['query'])
        self.assertIn(['url','https://example.test/x'],get_row['query'])
        self.assertEqual(post_row['request']['body']['max_tokens'],4096)
        self.assertEqual(post_row['request']['body']['nested']['password'],'secret_marker')

        # Explicitly enabling --redaction masks sensitive headers/query params and withholds Audit JSON values.
        p2=self.start('--redaction')
        conn=http.client.HTTPConnection('127.0.0.1',self.proxy,timeout=5)
        conn.request('GET',url+'/masked?access_token=secret_marker',
                     headers={'Authorization':'Bearer secret_marker'})
        self.assertEqual(conn.getresponse().status,200)
        conn.request('POST',url+'/masked-json',body,{'Content-Type':'application/json'})
        self.assertEqual(conn.getresponse().read(),body)
        conn.close()
        self.stop(p2)
        out=subprocess.check_output(self.cli+['list','--filter','path contains "masked"'],env=self.env,text=True)
        self.assertNotIn('secret_marker',out)
        masked_rows=[json.loads(x) for x in out.splitlines()]
        masked_get=next(r for r in masked_rows if r['path']=='/masked')
        masked_post=next(r for r in masked_rows if r['path']=='/masked-json')
        self.assertIn(['authorization','[redacted]'],masked_get['request']['headers'])
        self.assertIn(['access_token','[redacted]'],masked_get['query'])
        self.assertEqual(masked_post['request']['body']['max_tokens'],'[withheld]')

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

    def test_scoped_leaf(self):
        origin=self.local_tls()
        leaf=self.dir/'server.pem'
        p=self.start('--inspect','127.0.0.1,example.test','--leaf-out',str(leaf),
                     '--upstream-ca',str(origin))
        self.assertNotIn('PRIVATE',leaf.read_text())
        info=subprocess.check_output(['openssl','x509','-in',leaf,'-noout','-text'],text=True)
        self.assertIn('CA:FALSE',info)
        self.assertIn('Digital Signature',info)
        self.assertNotIn('Certificate Sign',info)
        self.assertIn('DNS:example.test',info)
        self.assertIn('IP Address:127.0.0.1',info)
        self.assertEqual(self.https(leaf),(200,b'/beacon?a=first'))
        # A normal client must reject the same certificate without explicit trust.
        with self.assertRaises(ssl.SSLCertVerificationError):
            self.https(origin)
        import socket
        with socket.create_connection(('127.0.0.1',self.proxy),timeout=6) as sock:
            addr=f'127.0.0.1:{self.port}'
            sock.sendall(f'CONNECT {addr} HTTP/1.1\r\nHost: {addr}\r\n\r\n'.encode())
            reply=b''
            while b'\r\n\r\n' not in reply:
                packet=sock.recv(1024)
                self.assertTrue(packet)
                reply+=packet
            self.assertIn(b' 200 ',reply)
            context=ssl.create_default_context(cafile=str(leaf))
            with self.assertRaises(ssl.SSLCertVerificationError) as err:
                context.wrap_socket(sock,server_hostname='outside.test')
            self.assertIn('hostname',str(err.exception).lower())
        rows=self.read(p)
        failed=[r for r in rows if r['coverage']=='tls-handshake-failed']
        self.assertEqual(len(failed),2)
        self.assertTrue(all(r['tls_failure'] in ('unknown-ca','bad-certificate','certificate-unknown') for r in failed))
        self.assertTrue(any(r['coverage']=='tls-established' and 'tls_failure' not in r for r in rows))
        self.assertNotIn('outside.test',str(rows))
        report=json.loads(subprocess.check_output(self.cli+['audit'],env=self.env))
        self.assertEqual(sum(report['tls_failures'].values()),2)
        self.assertEqual(report['coverage']['tls-handshake-failed'],2)

    def test_leaf_output_boundaries(self):
        existing=self.dir/'existing.pem'
        existing.write_text('leave intact')
        fresh=self.dir/'fresh.pem'
        root=self.dir/'ca.pem'
        for leaf,args in [(fresh,[]),(fresh,['--inspect','*.test']),
                          (fresh,['--inspect','example.test','--ca-out',str(root)]),
                          (existing,['--inspect','example.test'])]:
            with self.subTest(args=args):
                attempt=subprocess.run(self.cli+['record','--port','0','--leaf-out',str(leaf),*args],
                                       env=self.env,capture_output=True,timeout=8)
                self.assertNotEqual(attempt.returncode,0)
                self.assertEqual(existing.read_text(),'leave intact')
                self.assertFalse(root.exists())
                self.assertFalse(fresh.exists())

    def test_peer_close_progress(self):
        import socket
        import time
        origin=self.local_tls()
        leaf=self.dir/'server.pem'
        p=self.start('--inspect','127.0.0.1','--leaf-out',str(leaf),
                     '--upstream-ca',str(origin))
        addr=f'127.0.0.1:{self.port}'
        def tunnel():
            sock=socket.create_connection(('127.0.0.1',self.proxy),timeout=6)
            sock.sendall(f'CONNECT {addr} HTTP/1.1\r\nHost: {addr}\r\n\r\n'.encode())
            reply=b''
            while b'\r\n\r\n' not in reply:
                packet=sock.recv(1024)
                self.assertTrue(packet)
                reply+=packet
            self.assertIn(b' 200 ',reply)
            return sock
        # A client can discard a speculative CONNECT without starting TLS.
        for _ in range(3):
            with tunnel():
                pass
        context=ssl.create_default_context(cafile=str(leaf))
        outgoing=ssl.MemoryBIO()
        client=context.wrap_bio(ssl.MemoryBIO(),outgoing,server_hostname='127.0.0.1')
        with self.assertRaises(ssl.SSLWantReadError):
            client.do_handshake()
        hello=outgoing.read()
        with tunnel() as sock:
            sock.sendall(hello[:3])
        with tunnel() as sock:
            sock.sendall(hello)
            self.assertTrue(sock.recv(4096))
        self.assertEqual(self.https(leaf),(200,b'/beacon?a=first'))
        time.sleep(0.1)
        rows=self.read(p)
        connects=[r for r in rows if r['method']=='CONNECT']
        self.assertEqual(len(connects),6)
        closed=[r for r in connects if r['coverage']=='connect-closed-before-tls']
        self.assertEqual(len(closed),3)
        self.assertTrue(all('tls_failure' not in r for r in closed))
        failed=[r for r in connects if r['coverage']=='tls-handshake-failed']
        self.assertEqual(len(failed),2)
        self.assertEqual({r['tls_progress'] for r in failed},{'client-data','server-data'})
        report=json.loads(subprocess.check_output(self.cli+['audit'],env=self.env))
        self.assertEqual(report['tls_failures'],{'peer-closed':2})
        self.assertEqual(report['peer_closures'],{'before-tls':3,'client-data':1,'server-data':1})
        self.assertEqual(report['coverage']['tls-established'],1)

    def test_selective_tunnel(self):
        origin=self.local_tls()
        leaf=self.dir/'server.pem'
        p=self.start('--inspect','127.0.0.1','--leaf-out',str(leaf),
                     '--upstream-ca',str(origin),'--tunnel-without-user-agent','127.0.0.1')
        # The direct connection trusts only the origin. The inspected one
        # trusts only the session leaf. Both use the same host and port.
        self.assertEqual(self.https(origin),(200,b'/beacon?a=first'))
        c=http.client.HTTPSConnection('127.0.0.1',self.proxy,context=ssl.create_default_context(cafile=str(leaf)),timeout=6)
        c.set_tunnel('127.0.0.1',self.port,headers={'User-Agent':'secret_marker'})
        c.request('GET','/inspected')
        response=c.getresponse()
        self.assertEqual((response.status,response.read()),(200,b'/inspected'))
        c.close()
        rows=self.read(p)
        self.assertNotIn('beacon',str(rows))
        connect_row=next(r for r in rows if r['coverage']=='tls-established')
        self.assertNotIn('secret_marker',str(connect_row))
        self.assertEqual(sorted(r['coverage'] for r in rows),['inspected','tls-established','tunnel'])
        tunnel=next(r for r in rows if r['coverage']=='tunnel')
        self.assertGreater(tunnel['request']['bytes'],0)
        self.assertGreater(tunnel['response']['bytes'],0)

    def test_tunnel_rule_requires_inspection_target(self):
        leaf=self.dir/'server.pem'
        attempt=subprocess.run(self.cli+['record','--port','0','--inspect','127.0.0.1','--leaf-out',str(leaf),
                                         '--tunnel-without-user-agent','other.test'],
                               env=self.env,capture_output=True,timeout=8)
        self.assertNotEqual(attempt.returncode,0)
        self.assertFalse(leaf.exists())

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

    def tunnel_pair(self):
        import socket
        with socket.socket() as listener:
            listener.bind(('127.0.0.1',0))
            listener.listen(1)
            listener.settimeout(4)
            conn=http.client.HTTPConnection('127.0.0.1',self.proxy,timeout=4)
            self.addCleanup(conn.close)
            conn.set_tunnel('127.0.0.1',listener.getsockname()[1])
            conn.connect()
            server,_=listener.accept()
            self.addCleanup(server.close)
            server.settimeout(4)
            return conn.sock,server

    def test_tunnel_drain(self):
        import socket,time
        p=self.start()
        client,origin=self.tunnel_pair()
        client.sendall(b'secret_marker')
        client.shutdown(socket.SHUT_WR)
        self.assertEqual(origin.recv(32),b'secret_marker')
        self.assertEqual(origin.recv(1),b'')
        p.send_signal(signal.SIGINT)
        # Wait until the listener shuts down before the origin finishes.
        limit=time.monotonic()+2
        while time.monotonic()<limit:
            try:
                with socket.create_connection(('127.0.0.1',self.proxy),timeout=.2): pass
            except ConnectionRefusedError:
                break
            time.sleep(.02)
        else:
            self.fail('accepted connections while draining')
        time.sleep(.1)
        origin.sendall(b'delayed')
        origin.shutdown(socket.SHUT_WR)
        self.assertEqual(client.recv(32),b'delayed')
        self.assertEqual(client.recv(1),b'')
        p.communicate(timeout=5)
        self.assertEqual(p.returncode,0)
        rows=self.read(p)
        self.assertEqual(len(rows),1)
        self.assertEqual(rows[0]['coverage'],'tunnel')
        self.assertEqual((rows[0]['request']['bytes'],rows[0]['response']['bytes']),(13,7))

    def test_tunnel_deadline(self):
        import time
        p=self.start('--drain-ms','250')
        for _ in range(37):
            client,origin=self.tunnel_pair()
            client.sendall(b'hello')
            self.assertEqual(origin.recv(5),b'hello')
            origin.sendall(b'goodbye')
            self.assertEqual(client.recv(7),b'goodbye')
        start=time.monotonic()
        rows=self.read(p)
        self.assertLess(time.monotonic()-start,5)
        self.assertEqual(len(rows),37)
        for row in rows:
            self.assertEqual(row['coverage'],'tunnel-drain-timeout')
            self.assertEqual((row['request']['bytes'],row['response']['bytes']),(5,7))
            self.assertNotIn('tunnel_failure',row)

    def test_interrupted_handshake_stage(self):
        leaf=self.dir/'server.pem'
        p=self.start('--inspect','127.0.0.1','--leaf-out',str(leaf),'--drain-ms','150')
        c=http.client.HTTPConnection('127.0.0.1',self.proxy,timeout=4)
        self.addCleanup(c.close)
        c.set_tunnel('127.0.0.1',self.port)
        c.connect()
        rows=self.read(p)
        self.assertEqual(len(rows),1)
        self.assertEqual(rows[0]['coverage'],'interrupted')
        self.assertEqual(rows[0]['interrupted_at'],'client-handshake')
        self.assertNotIn('tunnel_failure',rows[0])

    def test_wait_for_tunnels(self):
        import signal,socket,select
        p=self.start('--inspect','127.0.0.1','--leaf-out',str(self.dir/'server.pem'),
                     '--tunnel-without-user-agent','127.0.0.1','--settle-ms','4000')
        c,s=self.tunnel_pair()
        c.sendall(b'q')
        self.assertEqual(s.recv(1),b'q')
        p.send_signal(signal.SIGUSR1)
        self.assertFalse(select.select([s,p.stdout],[],[],.2)[0])
        s.sendall(b'late')
        self.assertEqual(c.recv(4),b'late')
        c.shutdown(socket.SHUT_WR)
        self.assertEqual(s.recv(1),b'')
        s.shutdown(socket.SHUT_WR)
        self.assertEqual(c.recv(1),b'')
        self.assertTrue(select.select([p.stdout],[],[],4)[0])
        event=json.loads(p.stdout.readline())['settle']
        self.assertEqual((event['initial'],event['remaining'],event['quiet']),(1,0,True))
        self.assertEqual(self.read(p)[0]['coverage'],'tunnel')

    def test_settle_deadline_never_closes_sockets(self):
        import signal,socket,select
        p=self.start('--inspect','127.0.0.1','--leaf-out',str(self.dir/'server.pem'),
                     '--tunnel-without-user-agent','127.0.0.1','--settle-ms','1200')
        c,s=self.tunnel_pair()
        p.send_signal(signal.SIGUSR1)
        self.assertTrue(select.select([p.stdout],[],[],4)[0])
        event=json.loads(p.stdout.readline())['settle']
        self.assertEqual((event['initial'],event['remaining'],event['quiet']),(1,1,False))
        c.sendall(b'q')
        self.assertEqual(s.recv(1),b'q')
        s.sendall(b'a')
        self.assertEqual(c.recv(1),b'a')
        c.shutdown(socket.SHUT_WR)
        self.assertEqual(s.recv(1),b'')
        s.shutdown(socket.SHUT_WR)
        self.assertEqual(c.recv(1),b'')
        self.assertEqual(self.read(p)[0]['coverage'],'tunnel')

    def test_client_reset_with_late_origin_response(self):
        import socket,struct
        p=self.start()
        client,origin=self.tunnel_pair()
        client.sendall(b'hello')
        self.assertEqual(origin.recv(5),b'hello')
        client.setsockopt(socket.SOL_SOCKET,socket.SO_LINGER,struct.pack('ii',1,0))
        client.close()
        self.assertEqual(origin.recv(1),b'')
        origin.sendall(b'late bytes')
        origin.shutdown(socket.SHUT_WR)
        rows=self.read(p)
        self.assertEqual(len(rows),1)
        self.assertEqual(rows[0]['coverage'],'tunnel-error')
        self.assertEqual(rows[0]['tunnel_failure']['side'],'client')
        self.assertEqual(rows[0]['tunnel_failure']['kind'],'reset')
        self.assertEqual(rows[0]['response']['bytes'],0)
        self.assertEqual(rows[0]['request']['bytes'],5)

    def test_client_reset(self):
        import socket,struct
        p=self.start()
        client,origin=self.tunnel_pair()
        client.sendall(b'hello')
        self.assertEqual(origin.recv(5),b'hello')
        origin.sendall(b'ok')
        self.assertEqual(client.recv(2),b'ok')
        client.setsockopt(socket.SOL_SOCKET,socket.SO_LINGER,struct.pack('ii',1,0))
        client.close()
        try:
            self.assertEqual(origin.recv(1),b'')
        except ConnectionResetError:
            pass
        rows=self.read(p)
        self.assertEqual(len(rows),1)
        self.assertEqual(rows[0]['coverage'],'tunnel-error')
        self.assertEqual(rows[0]['tunnel_failure']['side'],'client')
        self.assertEqual(rows[0]['tunnel_failure']['kind'],'reset')
        report=json.loads(subprocess.check_output(self.cli+['audit'],env=self.env))
        self.assertEqual(report['tunnel_resets'],{'client':1})

    def test_tunnel_reset(self):
        import socket,struct
        p=self.start()
        client,origin=self.tunnel_pair()
        client.sendall(b'hello')
        self.assertEqual(origin.recv(5),b'hello')
        origin.sendall(b'ack')
        self.assertEqual(client.recv(3),b'ack')
        origin.setsockopt(socket.SOL_SOCKET,socket.SO_LINGER,struct.pack('ii',1,0))
        origin.close()
        try:
            self.assertEqual(client.recv(1),b'')
        except ConnectionResetError:
            pass
        rows=self.read(p)
        self.assertEqual(len(rows),1)
        self.assertEqual(rows[0]['coverage'],'tunnel-error')
        self.assertNotIn('interrupted_at',rows[0])
        self.assertEqual(rows[0]['tunnel_failure'],{'side':'origin','operation':'read','kind':'reset',
                                              'client_eof':False,'origin_eof':False})
        self.assertEqual((rows[0]['request']['bytes'],rows[0]['response']['bytes']),(5,3))
        report=json.loads(subprocess.check_output(self.cli+['audit'],env=self.env))
        self.assertEqual(report['tunnel_resets'],{'origin':1})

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
        p=self.start('--profile','developer','--max-body-kb','256')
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

    def test_reverse_proxy_and_anthropic_sse(self):
        origin_url=f'http://127.0.0.1:{self.port}'
        p=self.start('--reverse-upstream',origin_url)
        c=http.client.HTTPConnection('127.0.0.1',self.proxy,timeout=10)
        req_body=json.dumps({
            'model':'claude-sonnet-4-20250514',
            'max_tokens':1024,
            'messages':[{'role':'user','content':'hi'}],
            'tools':[{'name':'Bash'}],
        }).encode()
        # Origin-form URI (no scheme/authority), matching ANTHROPIC_BASE_URL=http://127.0.0.1:<port>
        c.request('POST','/v1/messages',req_body,{'Content-Type':'application/json','x-api-key':'sk-test'})
        resp=c.getresponse()
        self.assertEqual(resp.status,200)
        self.assertIn(b'message_start',resp.read())
        c.close()
        rows=self.read(p)
        self.assertEqual(len(rows),1)
        row=rows[0]
        self.assertEqual(row['path'],'/v1/messages')
        self.assertEqual(row['request']['body']['max_tokens'],1024)
        self.assertEqual(row['response']['state'],'sse-events')
        sse_body=row['response']['body']
        self.assertEqual(sse_body['format'],'anthropic-sse')
        self.assertEqual(sse_body['model'],'claude-sonnet-4-20250514')
        self.assertEqual(sse_body['stop_reason'],'tool_use')
        self.assertEqual(sse_body['usage']['input_tokens'],500)
        self.assertEqual(sse_body['usage']['output_tokens'],33)
        self.assertEqual(sse_body['tools_used'],['Bash'])
        self.assertEqual(sse_body['content_blocks'][0]['text'],'Hi there')
        self.assertEqual(sse_body['content_blocks'][1]['input']['cmd'],'pwd')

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
        self.assertEqual(len(self.read(p,expect_redacted=True)),1)

    def test_client_attribution(self):
        import socket
        p=self.start()
        c=http.client.HTTPConnection('127.0.0.1',self.proxy,timeout=5)
        c.request('GET',f'http://127.0.0.1:{self.port}/whoami')
        self.assertEqual(c.getresponse().read(),b'/whoami')
        c.close()
        client,origin=self.tunnel_pair()
        client.sendall(b'ping')
        self.assertEqual(origin.recv(4),b'ping')
        client.shutdown(socket.SHUT_WR)
        self.assertEqual(origin.recv(1),b'')
        origin.shutdown(socket.SHUT_WR)
        self.assertEqual(client.recv(1),b'')
        rows=self.read(p)
        self.assertEqual(len(rows),2)
        for row in rows:
            self.assertIn('client',row,row)
            self.assertEqual(row['client']['pid'],os.getpid())
            self.assertTrue(row['client']['process'])
            self.assertTrue(row['client']['app'])
        app=rows[0]['client']['app']
        proc=rows[0]['client']['process']
        matched=subprocess.check_output(self.cli+['list','--filter',f'app == "{app}" and process == "{proc}"'],env=self.env,text=True)
        self.assertEqual(len(matched.splitlines()),2)
        unmatched=subprocess.check_output(self.cli+['list','--filter','app == "nonexistent-app"'],env=self.env,text=True)
        self.assertEqual(unmatched.strip(),'')

    def test_stats(self):
        import socket
        p=self.start()
        c=http.client.HTTPConnection('127.0.0.1',self.proxy,timeout=5)
        payload=json.dumps({'ok':True,'pad':'x'*40}).encode()
        c.request('POST',f'http://127.0.0.1:{self.port}/stats-post',payload,{'Content-Type':'application/json'})
        self.assertEqual(c.getresponse().read(),payload)
        c.request('GET',f'http://127.0.0.1:{self.port}/stats-get')
        self.assertEqual(c.getresponse().read(),b'/stats-get')
        c.close()
        client,origin=self.tunnel_pair()
        client.sendall(b'hello-world')
        self.assertEqual(origin.recv(11),b'hello-world')
        origin.sendall(b'replies')
        self.assertEqual(client.recv(7),b'replies')
        client.shutdown(socket.SHUT_WR)
        self.assertEqual(origin.recv(1),b'')
        origin.shutdown(socket.SHUT_WR)
        self.assertEqual(client.recv(1),b'')
        rows=self.read(p)
        self.assertEqual(len(rows),3)
        app=rows[0]['client']['app']
        proc=rows[0]['client']['process']
        stats=json.loads(subprocess.check_output(self.cli+['stats','--bucket-ms','5000'],env=self.env,text=True))
        expected_out=len(payload)+11
        expected_in=len(payload)+len(b'/stats-get')+7
        self.assertEqual(stats['records'],3)
        self.assertEqual(stats['outbound_bytes'],expected_out)
        self.assertEqual(stats['inbound_bytes'],expected_in)
        self.assertEqual(stats['inspected_outbound_bytes'],len(payload))
        self.assertEqual(stats['inspected_inbound_bytes'],len(payload)+len(b'/stats-get'))
        self.assertEqual(stats['tunnel_outbound_bytes'],11)
        self.assertEqual(stats['tunnel_inbound_bytes'],7)
        self.assertEqual(len(stats['hosts']),1)
        host=stats['hosts'][0]
        self.assertEqual(host['host'],'127.0.0.1')
        self.assertEqual(host['category'],'other')
        self.assertEqual(host['requests'],3)
        self.assertEqual(host['inspected_requests'],2)
        self.assertEqual(host['tunnel_requests'],1)
        self.assertEqual(host['outbound_bytes'],expected_out)
        self.assertEqual(host['inbound_bytes'],expected_in)
        self.assertEqual(len(stats['apps']),1)
        self.assertEqual(stats['apps'][0]['app'],app)
        self.assertIn(proc,stats['apps'][0]['processes'])
        self.assertGreaterEqual(len(stats['timeline']),1)
        self.assertEqual(sum(b['requests'] for b in stats['timeline']),3)
        self.assertEqual(sum(b['outbound_bytes'] for b in stats['timeline']),expected_out)
        self.assertEqual(sum(b['inbound_bytes'] for b in stats['timeline']),expected_in)
        filtered=json.loads(subprocess.check_output(self.cli+['stats','--app',app],env=self.env,text=True))
        self.assertEqual(filtered['records'],3)
        empty=json.loads(subprocess.check_output(self.cli+['stats','--app','no-such-app'],env=self.env,text=True))
        self.assertEqual(empty['records'],0)

    def test_live_progress(self):
        import select,socket
        p=self.start('--live-progress')
        client,origin=self.tunnel_pair()
        client.sendall(b'a'*256)
        got=b''
        while len(got)<256:
            chunk=origin.recv(256-len(got))
            self.assertTrue(chunk)
            got+=chunk
        origin.sendall(b'b'*512)
        got=b''
        while len(got)<512:
            chunk=client.recv(512-len(got))
            self.assertTrue(chunk)
            got+=chunk
        active_event=None
        for _ in range(4):
            ready,_,_=select.select([p.stdout],[],[],3)
            self.assertTrue(ready,'expected inflight JSON line on stdout')
            event=json.loads(p.stdout.readline())
            if 'inflight' in event and event['inflight']['active']>=1:
                active_event=event['inflight']
                if active_event['outbound_bytes']>=256 and active_event['inbound_bytes']>=512:
                    break
        self.assertIsNotNone(active_event)
        self.assertEqual(active_event['active'],1)
        self.assertEqual(active_event['outbound_bytes'],256)
        self.assertEqual(active_event['inbound_bytes'],512)
        self.assertEqual(len(active_event['hosts']),1)
        self.assertEqual(active_event['hosts'][0]['host'],'127.0.0.1')
        self.assertTrue(active_event['hosts'][0]['tunnel'])
        client.shutdown(socket.SHUT_WR)
        self.assertEqual(origin.recv(1),b'')
        origin.shutdown(socket.SHUT_WR)
        self.assertEqual(client.recv(1),b'')
        idle_event=None
        for _ in range(4):
            ready,_,_=select.select([p.stdout],[],[],3)
            self.assertTrue(ready,'expected idle inflight JSON line after tunnel close')
            event=json.loads(p.stdout.readline())
            if 'inflight' in event and event['inflight']['active']==0:
                idle_event=event['inflight']
                break
        self.assertIsNotNone(idle_event)
        self.assertEqual(idle_event['hosts'],[])
        self.stop(p)

if __name__ == '__main__': unittest.main()
