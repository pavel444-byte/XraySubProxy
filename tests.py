import http.client,json,subprocess,sys
from pathlib import Path
p=subprocess.Popen([sys.executable,str(Path(__file__).with_name("lab_app.py")),"--seconds","15"],stdout=subprocess.PIPE,text=True)
try:
    info=json.loads(p.stdout.readline())
    port=int(info["url"].split(":")[-1].rstrip("/"))
    def get(path,method="GET",headers=None):
        c=http.client.HTTPConnection("127.0.0.1",port,timeout=2)
        try:
            c.request(method,path,headers=headers or {})
            r=c.getresponse();return r.status,r.read(),r.getheader("Content-Security-Policy")
        finally:c.close()
    status,body,csp=get("/")
    assert status==200 and b"XraySubProxy" in body and "frame-ancestors 'none'" in csp
    assert json.loads(get("/api/status")[1])["requests"]==0
    status,body,_=get("/api/probe")
    assert status==200 and json.loads(body)["source"]=="fixture-backend"
    assert json.loads(body)["via"]=="loopback-proxy"
    metric=json.loads(get("/api/status")[1])
    assert metric["requests"]==metric["success"]==1
    assert get("/api/probe?url=https://example.invalid")[0]==403
    assert get("http://example.invalid/")[0]==403
    assert get("/api/probe",method="CONNECT")[0]==403
    assert get("/api/probe",method="POST")[0]==405
    assert get("/api/probe",headers={"Host":"example.invalid"})[0]==403
    assert get("/api/probe",headers={"Origin":"https://example.invalid"})[0]==403
    assert json.loads(get("/api/status")[1])["requests"]==1
    print("12 checks passed: HTTP forwarding, counters, fixed destination, method/host/origin checks, CSP.")
finally:
    p.terminate()
    p.wait(5)
