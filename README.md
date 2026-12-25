# XraySubProxy local laboratory
Experimental fixed-destination HTTP forwarding. Not Xray, a VPN client, or a
general-purpose forward proxy. It binds both listeners exclusively to 127.0.0.1;
the target is a synthetic fixture. It accepts no subscription, external URL,
arbitrary destination, CONNECT method, or device traffic. No credentials, DNS,
routes, firewall, startup items, or third-party packages are configured.

Run Python 3: python3 app.py --seconds 1800. The console prints the local URL.
Open the URL on the Mac and click the test button. The process stops automatically,
or press Ctrl-C. To test: python3 tests.py. The public Vercel demo is separate and
does not control this lab.
