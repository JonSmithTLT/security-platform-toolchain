"""The server of the invented company: names for its machines, and its packages over HTTPS with its own certificate."""

import functools
import http.server
import socket
import ssl
import subprocess

address = socket.gethostbyname(socket.gethostname())
subprocess.Popen(["dnsmasq", "--keep-in-foreground", "--conf-file=/dev/null", "--user=root", "--no-resolv", "--no-hosts", f"--address=/harbour.example/{address}"])
server = http.server.ThreadingHTTPServer(("", 443), functools.partial(http.server.SimpleHTTPRequestHandler, directory="/srv"))
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.minimum_version = ssl.TLSVersion.TLSv1_2
context.load_cert_chain("/ca/server.crt", "/ca/server.key")
server.socket = context.wrap_socket(server.socket, server_side=True)
server.serve_forever()
