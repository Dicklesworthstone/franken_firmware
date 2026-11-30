"""Independent localhost fault probes for paced PCM redundancy and supervision.

These peers implement the existing high-water FFWR feedback and an independent
sample oracle. They are not speaker executables or hardware qualification.
"""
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
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
sys.path.insert(0, str(ROOT / "tests/n01"))
import reference_frames as reference
import wave_source as source

KEY = bytes(range(32))
STREAM = 0x0a11ce0000000001
EPOCH = 19


def signal(frames):
    return b"".join(struct.pack("<hh", n * 7237 % 65536 - 32768,
                                32767 - n * 5743 % 65536) for n in range(frames))


def report(peer, consumed, *, epoch=EPOCH):
    body = b"FFWR\x01" + peer.to_bytes(3, "big") + struct.pack(">QQQ", STREAM, epoch, consumed)
    return body + hmac.new(KEY, b"FFWR-v1-auth" + body, hashlib.sha256).digest()[:16]


class PacketPeer:
    """Drop selected physical sends; acknowledge highest seen, never fill holes."""
    def __init__(self, test, number, sender, frames, anchor, *, drop=None, credit=True):
        self.test, self.number, self.sender = test, number, sender
        self.frames, self.anchor = frames, anchor
        self.media, self.control = test.udp(), test.udp()
        self.media.setblocking(False)
        self.drop = drop or (lambda seq, attempt: False)
        self.credit = credit
        self.wires, self.attempts, self.samples = {}, {}, {}
        self.high = 0
        self.replays = 0
        self.arrivals = []
        self.stop = threading.Event()
        self.observed = threading.Condition()

    @property
    def endpoints(self):
        return self.media.getsockname(), self.control.getsockname()

    def run(self):
        refresh = time.monotonic()
        while not self.stop.is_set():
            if select.select([self.media], [], [], 0.005)[0]:
                wire, sender = self.media.recvfrom(2048)
                self.test.assertEqual(sender, self.sender)
                status, fields = reference.decode(wire, KEY)
                self.test.assertEqual(status, "ACCEPT")
                seq, start = fields["seq"], fields["start_frame"]
                self.test.assertEqual((fields["stream_id"], fields["epoch"], start),
                                      (STREAM, EPOCH, seq * 256))
                count = min(256, self.frames - start)
                self.test.assertGreater(count, 0)
                stamp = self.anchor + start * 10**9 // 48000
                self.test.assertEqual(fields["presentation_time_ns"], stamp)
                self.test.assertEqual(fields["consume_by_ns"], stamp - 50_000_000)
                self.test.assertEqual(len(fields["payload"]), count * 4)
                with self.observed:
                    attempt = self.attempts.get(seq, 0) + 1
                    self.attempts[seq] = attempt
                    self.arrivals.append((seq, attempt, time.monotonic_ns()))
                    if seq in self.wires:
                        self.test.assertEqual(self.wires[seq], wire, "a second copy changed sealed bytes")
                    else:
                        self.wires[seq] = wire
                    if not self.drop(seq, attempt):
                        if seq in self.samples:
                            self.replays += 1
                        else:
                            self.samples[seq] = b"".join(struct.pack("<h", sample)
                                for sample, in struct.iter_unpack(">h", fields["payload"]))
                            self.high = max(self.high, seq + 1)
                            if self.credit:
                                self.control.sendto(report(self.number, self.high), self.sender)
                    self.observed.notify_all()
            # Production receivers refresh existing high-water credit as well.
            if self.credit and self.high and time.monotonic() >= refresh:
                self.control.sendto(report(self.number, self.high), self.sender)
                refresh = time.monotonic() + 0.02

    def await_packets(self, packets):
        deadline = time.monotonic() + 2
        with self.observed:
            while sum(self.attempts.values()) < packets and time.monotonic() < deadline:
                self.observed.wait(max(0, deadline - time.monotonic()))
            self.test.assertEqual(sum(self.attempts.values()), packets)

    def pcm(self):
        expected = set(range((self.frames + 255) // 256))
        if set(self.samples) != expected:
            raise ValueError("missing source samples despite high-water credit")
        return b"".join(self.samples[seq] for seq in sorted(expected))


class WaveRecoveryTests(unittest.TestCase):
    def udp(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        sock.settimeout(3)
        self.addCleanup(sock.close)
        return sock

    def run_peers(self, frames, peers, *, copies=2, timeout=3, stream_input=None, **options):
        sender, anchor = self.sender, self.anchor
        data = signal(frames)
        with ThreadPoolExecutor(len(peers)) as pool:
            futures = [pool.submit(peer.run) for peer in peers]
            try:
                addresses = {peer.number: peer.endpoints for peer in peers}
                args = dict(key=KEY, stream=STREAM, epoch=EPOCH, anchor_ns=anchor,
                            timeout=timeout, copies=copies, **options)
                if stream_input is None:
                    result = source.publish(sender, source.WaveClip(data, 0, frames), addresses, **args)
                else:
                    result = source.publish_stream(sender, stream_input, frames, addresses, **args)
                for peer in peers:
                    peer.await_packets(copies * ((frames + 255) // 256))
                return result
            finally:
                for peer in peers:
                    peer.stop.set()
                for future in futures:
                    future.result(timeout=3)

    def setUp(self):
        self.sender = self.udp()
        self.anchor = time.time_ns() + 400_000_000

    def test_second_copies_recover_first_and_middle_holes_even_after_higher_credit(self):
        frames = 256 * 22 + 3
        peers = [PacketPeer(self, 1, self.sender.getsockname(), frames, self.anchor,
                            drop=lambda seq, attempt: seq in (0, 10) and attempt == 1),
                 PacketPeer(self, 2, self.sender.getsockname(), frames, self.anchor)]
        result = self.run_peers(frames, peers)
        for peer in peers:
            self.assertEqual(peer.pcm(), signal(frames))
            self.assertTrue(all(attempts == 2 for attempts in peer.attempts.values()))
            self.assertEqual(result[peer.number]["sent_packets"], 23)
            self.assertEqual(result[peer.number]["sent_copies"], 46)
            self.assertEqual(result[peer.number]["duplicate_packets"], 23)
            self.assertEqual(result[peer.number]["expired_duplicates"], 0)
        self.assertEqual(peers[0].replays, 21)
        # seq1 is sent at +5.33ms and credits beyond missing seq0; the latter
        # still needs its independently scheduled copy at +10ms.
        arrivals = [(seq, attempt) for seq, attempt, _ in peers[0].arrivals]
        self.assertLess(arrivals.index((1, 1)), arrivals.index((0, 2)))

    def test_two_lost_copies_fail_sample_oracle_despite_complete_transport_credit(self):
        frames = 256 * 4 + 7
        peer = PacketPeer(self, 3, self.sender.getsockname(), frames, self.anchor,
                          drop=lambda seq, attempt: seq == 1)
        result = self.run_peers(frames, [peer])
        self.assertEqual(result[3]["consumed_next"], 5)
        self.assertIsNone(result[3]["failure"])
        with self.assertRaisesRegex(ValueError, "missing source samples"):
            peer.pcm()
        self.assertEqual(peer.attempts[1], 2)

    def test_lost_final_copies_exhaust_fixed_budget_and_cannot_manufacture_completion(self):
        frames = 257
        peer = PacketPeer(self, 4, self.sender.getsockname(), frames, self.anchor,
                          drop=lambda seq, attempt: seq == 1)
        with self.assertRaises(source.WaveTransferError) as raised:
            self.run_peers(frames, [peer], timeout=0.7)
        counts = raised.exception.peers[4]
        self.assertEqual((counts["sent_packets"], counts["sent_copies"],
                          counts["duplicate_packets"], counts["consumed_next"]), (2, 4, 2, 1))
        self.assertEqual(counts["failure"], "transfer_timeout")
        self.assertEqual(peer.attempts, {0: 2, 1: 2})
        with self.assertRaises(ValueError):
            peer.pcm()

    def test_stalled_peer_has_bounded_copies_while_healthy_peer_finishes(self):
        frames = 256 * 70 + 3
        good = PacketPeer(self, 1, self.sender.getsockname(), frames, self.anchor)
        stalled = PacketPeer(self, 2, self.sender.getsockname(), frames, self.anchor, credit=False)
        with self.assertRaises(source.WaveTransferError) as raised:
            self.run_peers(frames, [good, stalled])
        self.assertEqual(good.pcm(), signal(frames))
        self.assertEqual(raised.exception.peers[1]["consumed_next"], 71)
        self.assertIsNone(raised.exception.peers[1]["failure"])
        dead = raised.exception.peers[2]
        self.assertEqual((dead["sent_packets"], dead["sent_copies"], dead["duplicate_packets"]), (16, 32, 16))
        self.assertEqual(dead["failure"], "send_deadline")
        self.assertLessEqual(len(stalled.attempts), 16)

    def test_optional_copy_past_cutoff_is_counted_and_never_sent(self):
        peer = PacketPeer(self, 1, self.sender.getsockname(), 1, self.anchor)
        with ThreadPoolExecutor(1) as pool:
            future = pool.submit(peer.run)
            try:
                with patch.object(source, "DUPLICATE_DELAY_NS", 500_000_000):
                    result = source.publish(self.sender, source.WaveClip(signal(1), 0, 1),
                        {1: peer.endpoints}, key=KEY, stream=STREAM, epoch=EPOCH,
                        anchor_ns=self.anchor, timeout=3, copies=2)
                peer.await_packets(1)
            finally:
                peer.stop.set()
                future.result(timeout=3)
        self.assertEqual(peer.pcm(), signal(1))
        self.assertEqual((result[1]["sent_copies"], result[1]["duplicate_packets"],
                          result[1]["expired_duplicates"]), (1, 0, 1))
        self.assertEqual(peer.attempts, {0: 1})

    def test_live_pipe_is_read_once_while_missing_originals_are_recovered(self):
        read_fd, write_fd = os.pipe()
        reader = os.fdopen(read_fd, "rb", buffering=0)
        self.addCleanup(reader.close)
        data = signal(257)
        os.write(write_fd, data + b"next")
        os.close(write_fd)
        peer = PacketPeer(self, 5, self.sender.getsockname(), 257, self.anchor,
                          drop=lambda seq, attempt: attempt == 1)
        digest, result = self.run_peers(257, [peer], stream_input=reader)
        self.assertEqual(peer.pcm(), data)
        self.assertEqual(digest, hashlib.sha256(data).hexdigest())
        self.assertEqual(result[5]["sent_copies"], 4)
        self.assertEqual(reader.read(), b"next")
        self.assertTrue(os.get_blocking(reader.fileno()))

    def test_service_callback_makes_progress_while_waiting_for_final_credit(self):
        media, control = self.udp(), self.udp()
        media.setblocking(False)
        after_media = []
        observed = False
        calls = 0

        def service():
            nonlocal observed, calls
            calls += 1
            if not observed:
                try:
                    wire, _ = media.recvfrom(2048)
                except BlockingIOError:
                    return
                self.assertEqual(reference.decode(wire, KEY)[0], "ACCEPT")
                observed = True
            after_media.append(time.monotonic_ns())
            if len(after_media) == 5:
                control.sendto(report(1, 1), self.sender.getsockname())

        result = source.publish(self.sender, source.WaveClip(signal(1), 0, 1),
            {1: (media.getsockname(), control.getsockname())}, key=KEY, stream=STREAM, epoch=EPOCH,
            anchor_ns=self.anchor, timeout=1, service=service)
        self.assertGreaterEqual(len(after_media), 5)
        self.assertGreater(calls, len(after_media))
        self.assertEqual(result[1]["consumed_next"], 1)
        self.assertEqual(self.sender.gettimeout(), 3)

    def test_service_exception_preserves_socket_and_pipe_ownership(self):
        media, control = self.udp(), self.udp()
        media.setblocking(False)
        read_fd, write_fd = os.pipe()
        reader = os.fdopen(read_fd, "rb", buffering=0)
        self.addCleanup(reader.close)
        os.write(write_fd, signal(257))
        os.close(write_fd)
        self.sender.settimeout(1.25)
        os.set_blocking(reader.fileno(), False)

        def service():
            try:
                media.recvfrom(2048)
            except BlockingIOError:
                return
            raise RuntimeError("source supervisor stopped playback")

        with self.assertRaisesRegex(RuntimeError, "supervisor stopped"):
            source.publish_stream(self.sender, reader, 257,
                {1: (media.getsockname(), control.getsockname())}, key=KEY, stream=STREAM,
                epoch=EPOCH, anchor_ns=self.anchor, timeout=1, copies=2, service=service)
        self.assertEqual(self.sender.gettimeout(), 1.25)
        self.assertFalse(os.get_blocking(reader.fileno()))
        self.assertEqual(reader.read(), signal(257)[1024:])

    def test_wrong_epoch_credit_cannot_disable_duplicate_or_complete_stream(self):
        media, control = self.udp(), self.udp()
        media.setblocking(False)
        attempts = []

        def service():
            while select.select([media], [], [], 0)[0]:
                wire, _ = media.recvfrom(2048)
                attempts.append(wire)
                control.sendto(report(1, 1, epoch=EPOCH-1), self.sender.getsockname())

        with self.assertRaises(source.WaveTransferError) as raised:
            source.publish(self.sender, source.WaveClip(signal(1), 0, 1),
                {1: (media.getsockname(), control.getsockname())}, key=KEY, stream=STREAM,
                epoch=EPOCH, anchor_ns=self.anchor, timeout=0.7, copies=2, service=service)
        self.assertEqual(len(attempts), 2)
        self.assertEqual(attempts[0], attempts[1])
        self.assertEqual(raised.exception.peers[1]["consumed_next"], 0)
        self.assertEqual(raised.exception.peers[1]["rejected_reports"], 2)

    def test_invalid_copy_budget_and_service_are_rejected_before_delivery(self):
        media, control = self.udp(), self.udp()
        media.setblocking(False)
        options = [dict(copies=copies) for copies in (0, 3, -1, True, 1.0, "2")]
        options += [dict(service=1), dict(service=False)]
        for extra in options:
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                source.publish(self.sender, source.WaveClip(signal(1), 0, 1),
                    {1: (media.getsockname(), control.getsockname())}, key=KEY, stream=STREAM,
                    epoch=EPOCH, anchor_ns=self.anchor, **extra)
        with self.assertRaises(BlockingIOError):
            media.recvfrom(2048)
        self.assertEqual(self.sender.gettimeout(), 3)


if __name__ == "__main__":
    unittest.main()
