import socket
import threading

LISTEN = ("0.0.0.0", 19002)
PROXY = ("127.0.0.1", 18080)
TARGET = "icanhazip.com:443"


def pump(src, dst):
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except Exception:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except Exception:
            pass


def handle(conn):
    up = socket.create_connection(PROXY, timeout=30)
    req = ("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n" % (TARGET, TARGET)).encode()
    up.sendall(req)
    head = b""
    while b"\r\n\r\n" not in head:
        chunk = up.recv(1024)
        if not chunk:
            conn.close()
            up.close()
            return
        head += chunk
    if b" 200 " not in head.split(b"\r\n")[0]:
        conn.sendall(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
        conn.close()
        up.close()
        return
    threading.Thread(target=pump, args=(conn, up), daemon=True).start()
    threading.Thread(target=pump, args=(up, conn), daemon=True).start()


srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(LISTEN)
srv.listen(64)
print("ipify relay on %s:%d -> %s via proxy" % (LISTEN + (TARGET,)), flush=True)
while True:
    c, _ = srv.accept()
    try:
        handle(c)
    except Exception:
        c.close()
