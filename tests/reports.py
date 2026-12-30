"""Round-trip synthetic recordings without using the login keychain."""
import json, os, pathlib, subprocess, tempfile
from record import BIN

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
