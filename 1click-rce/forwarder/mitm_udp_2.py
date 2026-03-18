#!/usr/bin/env python3
"""
UDP listener on port 8400:
- For each datagram, calls `func(src_ip, data)` -> data_new
- If src_ip == IP1: forwards data_new to DESTIP1 over UDP/8400
- If src_ip == IP2: forwards data_new to DESTIP2 over TCP/8401

Usage example:
  python router_server.py \
    --ip1 192.0.2.10 --destip1 198.51.100.20 \
    --ip2 192.0.2.11 --destip2 203.0.113.30 \
    --bind 0.0.0.0 --log-level INFO
"""

import argparse
import asyncio
import logging
from typing import Tuple, Optional

import json
import hashcode
import decrypt_pkts
from pwn import *

import time

# ======== FIXED PORTS (per your requirement) =========
UDP_LISTEN_PORT = 8400
UDP_FORWARD_PORT = 8400
UDP_FORWARD_PORT_2 = 8401
# =====================================================

start_key = None
ip_map = {}

get_command = lambda x: u32(x[:4], endian = 'big')

def hexdump(data: bytes, width: int = 16):
    for i in range(0, len(data), width):
        chunk = data[i:i+width]
        hex_bytes = " ".join(f"{b:02x}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        yield f"{i:08x}  {hex_bytes:<{width*3}}  |{ascii_part}|"

def inspect(label: str, data: bytes):
    # Placeholder hook: hex-print each chunk
    print(f"[{label}] {len(data)} bytes")
    for line in hexdump(data):
        print(line)

def func(src_ip: str, data: bytes) -> bytes:
    """
    Transform/process the UDP payload before forwarding.

    Args:
        data: raw datagram bytes received
        src: (ip, port) of the sender we received from
        dst: (ip, port) we are about to forward to

    Returns:
        bytes to send onward. Return the bytes unchanged to pass through.
        You can also raise to drop/log, or return b"" to send an empty datagram.
    """
    # Example no-op: pass-through unchanged
    global ip_map
    global start_key

    inspect("", data)

    hdr = data[:32]
    enc = data[32:]
    if hdr[24] == 1:
        # Unencrypted
        return data
    # print("enc len", len(enc))
    decrypted = decrypt_pkts.decrypt_java_aes_cbc(enc, start_key)
    decrypted_s = decrypted.decode()
    # print("dec len", len(decrypted_s))
    new_ip, new_ip_int = ip_map[src_ip]
    
    def rep(x):
        print("before", x)
        j = json.loads(x)
        j['ip'] = new_ip_int
        y = json.dumps(j)
        print("after", y)
        return y

    data = decrypt_pkts.repack_pkt(data, start_key, new_ip, rep)
    return data
'''
async def send_tcp(host: str, port: int, payload: bytes) -> None:
    try:
        reader, writer = await asyncio.open_connection(host, port)
        time.sleep(0.25)
        writer.write(payload)
        await writer.drain()
        writer.close()
        await writer.wait_closed()
        logging.info("Forwarded %d bytes over TCP to %s:%d", len(payload), host, port)
    except Exception as e:
        logging.error("TCP forward error to %s:%d: %s", host, port, e)
'''

class UdpServerProtocol(asyncio.DatagramProtocol):
    def __init__(self, ip1: str, destip1: str, ip2: str, destip2: str) -> None:
        self.transport: Optional[asyncio.DatagramTransport] = None
        self.ip1 = ip1
        self.destip1 = destip1
        self.ip2 = ip2
        self.destip2 = destip2

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]
        addr = transport.get_extra_info("sockname")
        logging.info("Listening UDP on %s", addr)

    def datagram_received(self, data: bytes, addr: Tuple[str, int]) -> None:
        src_ip, src_port = addr
        logging.info("Received %d bytes from %s:%d", len(data), src_ip, src_port)
        try:
            data_new = func(src_ip, data)
            if not isinstance(data_new, (bytes, bytearray)):
                if isinstance(data_new, str):
                    data_new = data_new.encode("utf-8")
                else:
                    raise TypeError("func must return bytes or str")

            if src_ip == '127.0.0.1':
                # Send over UDP to DESTIP1:8400
                if self.transport is not None:
                    self.transport.sendto(data_new, (self.destip1, UDP_FORWARD_PORT))
                    logging.info(
                        "Forwarded %d bytes over UDP to %s:%d",
                        len(data_new), self.destip1, UDP_FORWARD_PORT
                    )
            elif src_ip == self.destip1:
                if self.transport is not None:
                    self.transport.sendto(data_new, ('127.0.0.1', UDP_FORWARD_PORT_2))
                    logging.info(
                        "Forwarded %d bytes over UDP to %s:%d",
                        len(data_new), '127.0.0.1', UDP_FORWARD_PORT_2
                    )
            else:
                logging.info("Source IP %s not matched (ignored).", src_ip)
        except Exception as e:
            logging.exception("Error handling datagram from %s: %s", src_ip, e)

    def error_received(self, exc: Exception) -> None:
        logging.error("UDP error received: %s", exc)

    def connection_lost(self, exc: Optional[Exception]) -> None:
        logging.info("UDP server closed%s", f": {exc}" if exc else "")

async def main() -> None:
    parser = argparse.ArgumentParser(description="UDP/TCP router with transform hook.")
    parser.add_argument("--ip1", required=True, help="Source IP #1 to match (UDP->UDP).")
    parser.add_argument("--ip1int", required=True, help="Internal source IP #1 to match (UDP->UDP).")
    parser.add_argument("--destip1", required=True, help="Destination IP for ip1 (UDP:8400).")
    parser.add_argument("--ip2", required=True, help="Source IP #2 to match (UDP->TCP).")
    parser.add_argument("--ip2int", required=True, help="Internal source IP #2 to match (UDP->UDP).")
    parser.add_argument("--bind", default="0.0.0.0", help="UDP bind address (default: 0.0.0.0).")
    parser.add_argument("--log-level", default="INFO", choices=["CRITICAL","ERROR","WARNING","INFO","DEBUG"],
                        help="Logging verbosity (default: INFO).")
    parser.add_argument("-c", "--code", required=True, help="10 character code / base64")
    args = parser.parse_args()



    global ip_map
    global start_key

    # src: 127.0.0.1, sub in ip2, 192.168.0.217, send to destip1 192.168.0.145
    # src: 192.168.0.145, sub in ip1, 10.0.2.2, send to 127.0.0.1
    ip_map['127.0.0.1'] = (args.ip2, args.ip2int)
    ip_map[args.destip1] = (args.ip1, args.ip1int)

    if len(args.code) != 10:
        print('Length not 10, is this a deep link?')
        try:
            start_key = base64.urlsafe_b64decode(args.code)[6:38][-3:]
        except:
            print('Parsing b64 failed')
            exit()
    else:
        if not hashcode.verify_hash(args.code):
            print('Code checksum failure')
            exit()

        start_key = hashcode.get_key(args.code)

    logging.basicConfig(
        level=getattr(logging, args.log_level),
        format="%(asctime)s %(levelname)s %(message)s"
    )

    loop = asyncio.get_running_loop()
    # Try reuse_port; if unsupported, fall back gracefully.
    try:
        transport, _ = await loop.create_datagram_endpoint(
            lambda: UdpServerProtocol(args.ip1, args.destip1, args.ip2, ''),
            local_addr=(args.bind, UDP_LISTEN_PORT),
            allow_broadcast=False,
            reuse_port=True,
        )
    except (NotImplementedError, OSError):
        transport, _ = await loop.create_datagram_endpoint(
            lambda: UdpServerProtocol(args.ip1, args.destip1, args.ip2, ''),
            local_addr=(args.bind, UDP_LISTEN_PORT),
            allow_broadcast=False,
            reuse_port=False,
        )

    try:
        await asyncio.Event().wait()  # run forever
    finally:
        transport.close()

if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
