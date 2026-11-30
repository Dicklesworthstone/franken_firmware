"""Independent UDP peers for room-specific authenticated PCM delivery."""
import hashlib
import hmac
import os
from pathlib import Path
import select
import socket
import struct
import sys
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
sys.path.insert(0, str(ROOT / "tests/n01"))
import mix
import reference_frames as reference
import wave_source as source

KEYS = {1: bytes(range(32)), 2: bytes(reversed(range(32)))}
STREAM, EPOCH = 0xA11CE00000000001, 7


def program(frames):
    return b"".join(struct.pack("<hh", 4 * (i % 4096 - 2048),
                                4 * (4095 - i % 4096)) for i in range(frames))


def expected(pcm, member):
    # The fixture's samples are divisible by four, so these are exact integer
    # outcomes independent of the mixer's fixed-point/interpolation code.
    selected = (left // 2 if member == 1 else right // 4
                for left, right in struct.iter_unpack("<hh", pcm))
    return b"".join(struct.pack("<hh", value, value) for value in selected)


def credit(member, consumed, key):
    body = b"FFWR\1" + member.to_bytes(3, "big") + struct.pack(">QQQ", STREAM, EPOCH, consumed)
    return body + hmac.new(key, b"FFWR-v1-auth" + body, hashlib.sha256).digest()[:16]


class Peer:
    def __init__(self, test, member, sender, frames, anchor, *, drop=False, stalled=False):
        self.test, self.member, self.sender = test, member, sender
        self.frames, self.anchor = frames, anchor
        self.media, self.control = test.udp(), test.udp()
        self.drop, self.stalled = drop, stalled
        self.wires, self.samples, self.attempts = {}, {}, {}
        self.stop = threading.Event()
        self.observed = threading.Condition()

    @property
    def addresses(self):
        return self.media.getsockname(), self.control.getsockname()

    def run(self):
        high = 0
        while not self.stop.is_set():
            if not select.select([self.media], [], [], 0.005)[0]:
                continue
            wire, address = self.media.recvfrom(2048)
            self.test.assertEqual(address, self.sender)
            status, row = reference.decode(wire, KEYS[self.member])
            self.test.assertEqual(status, "ACCEPT")
            # A valid packet for another room must fail before audio admission.
            self.test.assertNotEqual(reference.decode(wire, KEYS[3 - self.member])[0], "ACCEPT")
            seq, start = row["seq"], row["start_frame"]
            self.test.assertEqual((row["stream_id"], row["epoch"], start),
                                  (STREAM, EPOCH, seq * 256))
            stamp = self.anchor + start * 10**9 // 48000
            self.test.assertEqual((row["presentation_time_ns"], row["consume_by_ns"]),
                                  (stamp, stamp - 50_000_000))
            self.test.assertEqual(len(row["payload"]), min(256, self.frames - start) * 4)
            with self.observed:
                attempt = self.attempts.get(seq, 0) + 1
                self.attempts[seq] = attempt
                if seq in self.wires:
                    self.test.assertEqual(wire, self.wires[seq], "retry must reuse sealed member bytes")
                self.wires[seq] = wire
                if not (self.drop and seq in (0, 17, 64) and attempt == 1):
                    self.samples[seq] = b"".join(struct.pack("<h", value)
                        for value, in struct.iter_unpack(">h", row["payload"]))
                    high = max(high, seq + 1)
                    if not self.stalled:
                        if seq == 0 and attempt == 1:
                            # Correct sender address and claimed ID are insufficient
                            # without this room's key; a wrong ID also fails.
                            self.control.sendto(credit(self.member, 1, KEYS[3 - self.member]), self.sender)
                            self.control.sendto(credit(3 - self.member, 1, KEYS[self.member]), self.sender)
                        self.control.sendto(credit(self.member, high, KEYS[self.member]), self.sender)
                self.observed.notify_all()

    def await_packets(self, count):
        deadline = time.monotonic() + 2
        with self.observed:
            while sum(self.attempts.values()) < count and time.monotonic() < deadline:
                self.observed.wait(max(0, deadline - time.monotonic()))
            self.test.assertEqual(sum(self.attempts.values()), count)

    def pcm(self):
        self.test.assertEqual(set(self.samples), set(range((self.frames + 255) // 256)))
        return b"".join(self.samples[seq] for seq in sorted(self.samples))


class MixTransportTests(unittest.TestCase):
    def udp(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        sock.settimeout(3)
        self.addCleanup(sock.close)
        return sock

    def setup_group(self, frames, *, drop=False, stalled=False):
        self.frames, self.sender = frames, self.udp()
        self.anchor = time.time_ns() + 600_000_000
        self.plan = mix.parse_plan({"schema": "ffw.playback-mix.v1", "members": {
            "1": {"gain_percent": 50, "role": "left"},
            "2": {"gain_percent": 25, "role": "right"}}}, members=KEYS, frames=frames)
        self.peers = [Peer(self, member, self.sender.getsockname(), frames, self.anchor,
                           drop=drop and member == 2, stalled=stalled and member == 1)
                      for member in KEYS]

    def transfer(self, data, *, pipe=None, copies=1, service=None, keys=None):
        with ThreadPoolExecutor(2) as pool:
            futures = [pool.submit(peer.run) for peer in self.peers]
            try:
                addresses = {peer.member: peer.addresses for peer in self.peers}
                options = dict(key=KEYS.copy() if keys is None else keys,
                               stream=STREAM, epoch=EPOCH, anchor_ns=self.anchor,
                               timeout=3, copies=copies, service=service, mix=self.plan)
                if pipe is not None:
                    result = source.publish_stream(self.sender, pipe, self.frames, addresses, **options)
                else:
                    result = source.publish(self.sender, source.WaveClip(data, 0, self.frames), addresses, **options)
                for peer in self.peers:
                    peer.await_packets(copies * ((self.frames + 255) // 256))
                return result
            finally:
                for peer in self.peers:
                    peer.stop.set()
                for future in futures:
                    future.result(timeout=3)

    def test_member_keys_and_sample_hashes_survive_cache_wrap_and_lost_first_copies(self):
        self.setup_group(70 * 256 + 13, drop=True)
        data = program(self.frames)
        counts = self.transfer(data, copies=2)
        for peer in self.peers:
            wanted = expected(data, peer.member)
            self.assertEqual(peer.pcm(), wanted)
            row = counts[peer.member]
            self.assertEqual(row["expected_pcm_sha256"], hashlib.sha256(wanted).hexdigest())
            self.assertEqual((row["mixed_frames"], row["sent_frames"]), (self.frames, self.frames))
            self.assertEqual((row["sent_packets"], row["consumed_next"], row["sent_copies"]), (71, 71, 142))
            self.assertEqual(row["expired_duplicates"], 0)
        self.assertEqual(counts[1]["rejected_reports"], 2)
        self.assertNotEqual(counts[1]["expected_pcm_sha256"], counts[2]["expected_pcm_sha256"])

    def test_raw_pipe_is_read_once_hashes_original_and_leaves_trailing_bytes(self):
        self.setup_group(257)
        data = program(self.frames)
        read_fd, write_fd = os.pipe()
        with os.fdopen(read_fd, "rb", buffering=0) as pipe, os.fdopen(write_fd, "wb", buffering=0) as writer:
            writer.write(data + b"caller-owned-tail")
            digest, counts = self.transfer(data, pipe=pipe)
            self.assertTrue(os.get_blocking(pipe.fileno()))
            self.assertEqual(pipe.read(len(b"caller-owned-tail")), b"caller-owned-tail")
        self.assertEqual(digest, hashlib.sha256(data).hexdigest())
        for peer in self.peers:
            self.assertEqual(peer.pcm(), expected(data, peer.member))
            self.assertEqual(counts[peer.member]["expected_pcm_sha256"],
                             hashlib.sha256(expected(data, peer.member)).hexdigest())

    def test_stalled_first_room_cannot_block_source_or_other_room_attestation(self):
        self.setup_group(70 * 256 + 13, stalled=True)
        data = program(self.frames)
        with self.assertRaises(source.WaveTransferError) as caught:
            self.transfer(data)
        counts = caught.exception.peers
        self.assertEqual((counts[1]["sent_packets"], counts[1]["consumed_next"]), (16, 0))
        self.assertEqual(counts[1]["failure"], "send_deadline")
        self.assertEqual((counts[2]["sent_frames"], counts[2]["consumed_next"]), (self.frames, 71))
        self.assertIsNone(counts[2]["failure"])
        self.assertEqual(self.peers[1].pcm(), expected(data, 2))
        self.assertEqual(counts[2]["expected_pcm_sha256"], hashlib.sha256(expected(data, 2)).hexdigest())

    def test_partial_source_cannot_attest_any_complete_mixed_program(self):
        self.setup_group(513)
        data = program(257)
        read_fd, write_fd = os.pipe()
        with os.fdopen(write_fd, "wb") as writer:
            writer.write(data)
        with os.fdopen(read_fd, "rb", buffering=0) as pipe:
            with self.assertRaises(source.WaveTransferError) as caught:
                self.transfer(data, pipe=pipe)
            self.assertTrue(os.get_blocking(pipe.fileno()))
        self.assertFalse(hasattr(caught.exception, "source_pcm_sha256"))
        for row in caught.exception.peers.values():
            self.assertEqual(row["failure"], "source_eof")
            self.assertEqual(row["mixed_frames"], 256)
            self.assertIsNone(row["expected_pcm_sha256"])

    def test_key_validation_happens_before_source_read_or_any_packet(self):
        self.setup_group(1)
        addresses = {peer.member: peer.addresses for peer in self.peers}
        invalid = [KEYS[1], {1: KEYS[1]}, {1: KEYS[1], 2: KEYS[1]},
                   {1: KEYS[1], 2: b"short"}, {1: KEYS[1], 2: KEYS[2], 3: bytes(32)},
                   {True: KEYS[1], 2: KEYS[2]}]
        read_fd, write_fd = os.pipe()
        with os.fdopen(read_fd, "rb", buffering=0) as pipe, os.fdopen(write_fd, "wb", buffering=0) as writer:
            writer.write(b"\x01\x02\x03\x04")
            for key in invalid:
                with self.subTest(key=repr(key)), self.assertRaises(ValueError):
                    source.publish_stream(self.sender, pipe, 1, addresses, key=key, stream=STREAM,
                                          epoch=EPOCH, anchor_ns=self.anchor, mix=self.plan)
            self.assertEqual(pipe.read(4), b"\x01\x02\x03\x04")
        self.assertFalse(select.select([peer.media for peer in self.peers], [], [], 0)[0])

    def test_caller_mutation_cannot_replace_an_admitted_room_key(self):
        self.setup_group(257)
        data = program(self.frames)
        keys = KEYS.copy()

        def service():
            keys[1] = keys[2] = bytes(32)

        counts = self.transfer(data, keys=keys, service=service)
        for peer in self.peers:
            self.assertEqual(peer.pcm(), expected(data, peer.member))
            self.assertIsNone(counts[peer.member]["failure"])


if __name__ == "__main__":
    unittest.main()
