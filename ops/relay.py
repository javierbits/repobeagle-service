import ipaddress
import os
import select
import socket
import socketserver
import threading

left = 180 * 1024 * 1024
lock = threading.Lock()


class Relay(socketserver.StreamRequestHandler):
    def handle(self):
        global left
        self.request.settimeout(30)
        line = self.rfile.readline(512).split()
        if (
            len(line) != 3
            or line[0] != b"CONNECT"
            or line[1]
            not in {
                b"github.com:443",
                b"huggingface.co:443",
                b"www.modelscope.ai:443",
                b"modelscope.ai:443",
            }
        ):
            self.wfile.write(b"HTTP/1.1 403 Forbidden\r\n\r\n")
            return
        for _ in range(50):
            if self.rfile.readline(2048) == b"\r\n":
                break
        else:
            return
        ip = socket.gethostbyname(line[1].decode().split(":")[0])
        if (
            not ipaddress.ip_address(ip).is_global
            or ipaddress.ip_address(ip).is_multicast
        ):
            return
        with socket.create_connection((ip, 443), 10) as upstream:
            self.wfile.write(b"HTTP/1.1 200 OK\r\n\r\n")
            while True:
                ready, _, _ = select.select([upstream, self.request], [], [], 25)
                if not ready:
                    return
                for peer in ready:
                    data = peer.recv(65536)
                    with lock:
                        left -= len(data)
                        if left < 0 or not data:
                            return
                    (upstream if peer is self.request else self.request).sendall(data)


if __name__ == "__main__":
    socketserver.ThreadingTCPServer((os.environ["BIND"], 3128), Relay).serve_forever()
