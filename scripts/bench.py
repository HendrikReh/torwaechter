"""Local-only release benchmark. Temporary encrypted data, no trust changes."""
import http.client
import http.server
import json
import os
import pathlib
import signal
import statistics
import subprocess
import sys
import tempfile
import threading
import time

binary = pathlib.Path(sys.argv[1]).absolute()
large = bytes(4 * 1024 * 1024)
class Origin(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    def log_message(self, *args): pass
    def do_GET(self):
        data = large if self.path == '/large' else b'ok'
        self.send_response(200)
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

def trial(port, via_proxy, path, count):
    addr = f'http://127.0.0.1:{server.server_port}' if via_proxy else ''
    times = []
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=15)
    for i in range(count+3):
        start = time.perf_counter()
        conn.request('GET', addr + path)
        response = conn.getresponse()
        assert response.status == 200 and response.read() == (large if path == '/large' else b'ok')
        if i >= 3: times.append(time.perf_counter()-start)
    conn.close()
    return times

with tempfile.TemporaryDirectory() as tmp, http.server.ThreadingHTTPServer(('127.0.0.1', 0), Origin) as server:
    threading.Thread(target=server.serve_forever,daemon=True).start()
    env = dict(os.environ, TORWAECHTER_PASSPHRASE='temporary synthetic benchmark')
    args = [binary,'--db',pathlib.Path(tmp)/'bench.db']
    proxy = subprocess.Popen(args+['record','--port','0'],env=env,stdout=subprocess.PIPE,text=True)
    sockets = []
    try:
        port = json.loads(proxy.stdout.readline())['port']
        result = {}
        time.sleep(2)
        result['idle_cpu_ps_pct'] = float(subprocess.check_output(['ps','-p',str(proxy.pid),'-o','%cpu=']).strip())
        samples = 100
        direct = statistics.median(trial(server.server_port,False,'/',samples))
        proxied = statistics.median(trial(port,True,'/',samples))
        result.update(direct_median_ms=direct*1000,proxied_median_ms=proxied*1000,added_median_ms=(proxied-direct)*1000)
        times = trial(port,True,'/large',16)
        result['large_gbit_s'] = len(large)*8*len(times)/sum(times)/1e9
        for _ in range(1000):
            conn=http.client.HTTPConnection('127.0.0.1',port,timeout=10)
            conn.request('GET',f'http://127.0.0.1:{server.server_port}/')
            assert conn.getresponse().read()==b'ok'
            sockets.append(conn)
        result['open_keepalive_connections'] = sum(c.sock is not None for c in sockets)
        assert result['open_keepalive_connections']==1000
    finally:
        for s in sockets: s.close()
        proxy.send_signal(signal.SIGINT)
        status=proxy.wait(timeout=30)
        server.shutdown()
    assert status==0,status
    result['recorded'] = len(subprocess.check_output(args+['list','--limit','2000'],env=env).splitlines())
    assert result['recorded']==samples+3+16+3+1000, result
    print(json.dumps(result,indent=2))
