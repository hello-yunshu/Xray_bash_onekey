import asyncio, ssl, sys
from aioquic.asyncio.client import connect
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import HeadersReceived
from aioquic.quic.configuration import QuicConfiguration

class H3Client(QuicConnectionProtocol):
    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self._h3 = H3Connection(self._quic)
        self._done = asyncio.get_event_loop().create_future()
    def quic_event_received(self, event):
        for he in self._h3.handle_event(event):
            if isinstance(he, HeadersReceived):
                hdrs = dict(he.headers)
                if b":status" in hdrs and not self._done.done():
                    self._done.set_result((int(hdrs[b":status"]), hdrs))
    async def get(self, authority):
        sid = self._quic.get_next_available_stream_id()
        self._h3.send_headers(stream_id=sid, headers=[
            (b":method", b"GET"), (b":scheme", b"https"), (b":authority", authority.encode()), (b":path", b"/")])
        self.transmit()
        return await asyncio.wait_for(self._done, 8)

async def main():
    cfg = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN)
    cfg.verify_mode = ssl.CERT_NONE
    async with connect("127.0.0.1", 8443, configuration=cfg, create_protocol=H3Client, wait_connected=True) as c:
        status, hdrs = await c.get("example.com")
        print("HTTP/3 status:", status)

asyncio.run(main())
