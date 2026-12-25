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

## Temporary LAN viewer

The tested HTTP fixture can also be viewed from another computer on the same trusted home LAN. No real VPN, external relay, subscription import, account credentials, or forwarding to caller-controlled destinations is implemented.

Run `python3 lan_preview.py --bind <server-private-ip> --subnet <your-lan-subnet> --seconds 1800` on the host, substituting its actual local IP and matching /24 or narrower subnet. Open the printed local URL from a second computer. The fixture remains on loopback; a maximum of 16 active HTTP requests are accepted at once. The viewer always stops after the configured duration. Do not use port forwarding or expose this laboratory to the Internet.

`python3 tests.py` checks the original proxy. `python3 test_lan.py` checks the LAN viewer, including 128 concurrent-fixture requests and rejection of arbitrary destinations.

## Happ

Happ is a separate official VPN client. Only import configuration provided and permitted by your VPN provider **directly in the official app**; the lab does not ingest, replicate, decrypt, log or republish subscriptions. See [Happ's official configuration instructions](https://www.happ.su/main/faq/adding-configuration-subscription). Ask the provider about its supported household gateway options.
