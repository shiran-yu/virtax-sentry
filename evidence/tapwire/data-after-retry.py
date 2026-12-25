# After a HelloRetryRequest OpenSSL's server gets the second hello, alone or with an application data record in
# front of it that the client never offered. data-after-retry.py HELLOS_DIR WORK_DIR
import json,socket,subprocess,sys,time,os
D=sys.argv[1]; W=sys.argv[2]; H=json.load(open(D+'/hellos.json'))
subprocess.run(['openssl','req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1','-nodes','-days','3','-subj','/CN=x','-keyout',W+'/k','-out',W+'/c'],stderr=subprocess.DEVNULL,check=True)
def read(s):
    s.settimeout(1.0); b=b''
    try:
        while len(b)<20000:
            x=s.recv(8192)
            if not x: b+=b'<EOF>'; break
            b+=x
            s.settimeout(.3)
    except socket.timeout: pass
    except ConnectionError: b+=b'<RST>'
    return b
def kinds(b):
    out=[]
    while len(b)>=5 and b[0] in range(0x14,0x18):
        n=int.from_bytes(b[3:5],'big'); r=b[5:5+n]
        out.append({0x14:'CCS',0x15:'ALERT'+str(list(r[:2])),0x16:'HS'+str(r[0] if r else ''),0x17:'DATA'}[b[0]]); b=b[5+n:]
    return ' '.join(out)+(' '+b.decode('latin1') if b else '')
b=lambda x: bytes.fromhex(x) if isinstance(x,str) else bytes(x)
print(subprocess.run(['openssl','version'],capture_output=True,text=True).stdout.strip())
for name,extra in [('no early data',[]),('server takes early data',['-early_data'])]:
    port=24433+len(extra); p=subprocess.Popen(['openssl','s_server','-accept',f'127.0.0.1:{port}','-key',W+'/k','-cert',W+'/c','-groups','P-384','-www',*extra],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL); time.sleep(.5)
    for h in (H if isinstance(H,list) else H.values()):
        if not h.get('second'): continue
        one,two=b(h['hello']),b(h['second'])
        for label,flight in [('plain',two),('data record in front',two[:6]+b'\x17\x03\x03\x00\x28'+b'\x07'*40+two[6:])]:
            s=socket.create_connection(('127.0.0.1',port)); s.sendall(one); a=read(s); s.sendall(flight); print(name,'|',h.get('client'),h.get('name',''),'|',label,'|',kinds(a),'->',kinds(read(s))[:150]); s.close()
    p.kill()
