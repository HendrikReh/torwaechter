"""Round-trip synthetic recordings without using the login keychain."""
import http.client, http.server, json, os, pathlib, signal, subprocess, tempfile, threading
from record import BIN, Origin

with tempfile.TemporaryDirectory() as tmp:
    root = pathlib.Path(tmp)
    env = dict(os.environ, TORWAECHTER_PASSPHRASE="local fixture passphrase", TORWAECHTER_ARCHIVE_KEY="distinct archive passphrase")
    def cli(*args):
        return subprocess.check_output([BIN,'--db',root/'data.db',*args],env=env,text=True)
    source = root/'lab.har'
    for i in [1,2]:
        source.write_text(json.dumps({'log':{'entries':[{'request':{'url':f'https://s-cdn.anthropic.com/images/612820.gif?uu=synthetic-private&cf=stable&sh={i}', 'method':'GET'},'response':{'status':200}}]}}))
        session=cli('import',source,'--format','har').strip()
        if i==1: first=session
    diff=json.loads(cli('compare',first,session))
    assert 'sh' in diff[0]['changed'] and 'cf' in diff[0]['stable']
    for fmt in ['json','jsonl','csv','har','html','archive']:
        out=root/('output.'+fmt)
        cli('export','--session',first,'--format',fmt,'--out',out)
        assert b'synthetic-private' not in out.read_bytes()
        if fmt != 'html':
            copy=cli('import',out,'--format',fmt).strip()
            assert len(cli('list','--session',copy).splitlines())==1
    assert 'fingerprinting' in cli('audit','--session',first)
    assert 'synthetic-private' not in cli('audit','--session',first)

    # Record a live loopback exchange so client attribution is populated, then
    # verify public exports strip client metadata while encrypted archives retain it.
    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Origin)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        rec = subprocess.Popen([BIN,'--db',root/'data.db','record','--port','0'], env=env,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        startup = json.loads(rec.stdout.readline())
        rec_session = startup['session']
        conn = http.client.HTTPConnection('127.0.0.1', startup['port'], timeout=5)
        conn.request('GET', f'http://127.0.0.1:{server.server_port}/client-export-check?token=raw-export-tok',
                     headers={'Authorization': 'Bearer raw-export-secret'})
        assert conn.getresponse().read() == b'/client-export-check?token=raw-export-tok'
        conn.close()
        rec.send_signal(signal.SIGINT)
        _, err = rec.communicate(timeout=10)
        assert rec.returncode == 0, err
    finally:
        server.shutdown()
        server.server_close()
    recorded = [json.loads(x) for x in cli('list','--session',rec_session).splitlines()]
    assert len(recorded) == 1 and recorded[0]['client']['pid'] == os.getpid()
    assert ['authorization', 'Bearer raw-export-secret'] in recorded[0]['request']['headers']
    assert ['token', 'raw-export-tok'] in recorded[0]['query']
    for fmt in ['json','jsonl','csv','har','html']:
        out = root/('client-stripped.'+fmt)
        cli('export','--session',rec_session,'--format',fmt,'--keep-routes','--out',out)
        raw = out.read_text()
        assert '"client"' not in raw, f'client leaked in {fmt}: {raw}'
        assert str(os.getpid()) not in raw, f'pid leaked in {fmt}: {raw}'
        assert 'raw-export-secret' not in raw, f'header secret leaked in {fmt}: {raw}'
        assert 'raw-export-tok' not in raw, f'query secret leaked in {fmt}: {raw}'
    preview_raw = json.loads(cli('export','--session',rec_session,'--format','json','--unredacted'))
    assert preview_raw['unredacted'] is True and preview_raw['retains_local_record'] is True
    for fmt in ['json', 'har']:
        out = root/('unredacted.'+fmt)
        cli('export','--session',rec_session,'--format',fmt,'--unredacted','--out',out)
        raw = out.read_text()
        assert 'raw-export-secret' in raw and 'raw-export-tok' in raw, f'missing unredacted fields in {fmt}'
    arch = root/'client-preserved.archive'
    cli('export','--session',rec_session,'--format','archive','--out',arch)
    restored_session = cli('import',arch,'--format','archive').strip()
    restored = [json.loads(x) for x in cli('list','--session',restored_session).splitlines()]
    assert len(restored) == 1 and restored[0]['client']['pid'] == os.getpid()
    print('Local comparisons, sanitized exports and round trips passed.')
    # Standalone Wasm module exporting analyze(i32,i64,i64,i32) -> i32.
    module=root/'sample.wasm'
    header='0061736d01000000 01090160047f7e7e7f017f 03020100 070b0107616e616c797a650000'
    module.write_bytes(bytes.fromhex(header+' 0a0601040020030b'))
    assert json.loads(cli('plugin',module,'--session',first))['score']==3
    module.write_bytes(bytes.fromhex(header+' 0a0b01090003400c000b41000b'))
    bad=subprocess.run([BIN,'--db',root/'data.db','plugin',module,'--session',first],env=env,capture_output=True,timeout=10)
    assert bad.returncode!=0 and b'fuel' in bad.stderr.lower(),bad.stderr
    print('Numeric Wasm API and fuel limit passed.')
