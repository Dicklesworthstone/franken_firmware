import hashlib
import hmac
import json
import os
from pathlib import Path
import socket
import struct
import sys
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
sys.path.insert(0, str(ROOT / "tests/n01"))
import reference_frames as reference
import wave_source as source


KEY = bytes(range(32))
STREAM = 0xa11ce00000000001
EPOCH = 7
FORMAT = struct.pack("<HHIIHH", 1, 2, 48000, 192000, 4, 16)


def riff(chunks):
    body = b"WAVE" + b"".join(tag + struct.pack("<I", len(value)) + value
                              + bytes(len(value) % 2) for tag, value in chunks)
    return b"RIFF" + struct.pack("<I", len(body)) + body


def signal(frames):
    return b"".join(struct.pack("<hh", n % 65536 - 32768, 32767 - n % 65536) for n in range(frames))


def feedback(number, next_seq, key=KEY, stream=STREAM, epoch=EPOCH):
    # Independent FFWR builder: the peer's identity is exactly three network-order bytes.
    body = b"FFWR\1" + number.to_bytes(3, "big") + struct.pack(">QQQ", stream, epoch, next_seq)
    return body + hmac.new(key, b"FFWR-v1-auth" + body, hashlib.sha256).digest()[:16]


class WaveSourceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "source.wav"

    def udp(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        sock.settimeout(3)
        self.addCleanup(sock.close)
        return sock

    def test_bounded_exact_range_from_long_pcm_source(self):
        data = signal(100_000)
        self.path.write_bytes(riff([(b"JUNK", b"odd"), (b"fmt ", FORMAT),
                                    (b"data", data), (b"LIST", b"tags")]))
        clip = source.read_wave(self.path, start_frame=72_001, frame_count=257)
        expected = data[72_001 * 4:(72_001 + 257) * 4]
        self.assertEqual(clip.pcm, expected)
        self.assertEqual(clip.sha256, hashlib.sha256(expected).hexdigest())
        self.assertEqual((clip.start_frame, clip.frames, clip.source_frames), (72_001, 257, 100_000))
        self.assertEqual(source.read_wave(self.path, start_frame=99_999).pcm, data[-4:])
        for start, count in ((0, 100_001), (100_000, 1), (-1, 2), (4, 0), (True, 1), (0, False)):
            with self.assertRaises(ValueError):
                source.read_wave(self.path, start_frame=start, frame_count=count)

    def test_extensible_pcm_and_rejection_of_incompatible_sources(self):
        pcm_format = struct.pack("<HHIIHHHHI", 0xfffe, 2, 48000, 192000, 4, 16, 22, 16, 3)
        self.path.write_bytes(riff([(b"fmt ", pcm_format + source.PCM_GUID), (b"data", signal(4))]))
        self.assertEqual(source.read_wave(self.path).pcm, signal(4))
        for chunks in ([(b"data", signal(3))], [(b"fmt ", FORMAT), (b"data", b"123")],
                       [(b"fmt ", FORMAT[:-1]), (b"data", signal(3))],
                       [(b"fmt ", FORMAT[:14] + b"\x0f\0"), (b"data", signal(3))],
                       [(b"fmt ", pcm_format + bytes(16)), (b"data", signal(3))],
                       [(b"fmt ", FORMAT), (b"data", signal(3)), (b"data", signal(2))]):
            self.path.write_bytes(riff(chunks))
            with self.assertRaises(ValueError):
                source.read_wave(self.path)
        self.path.write_bytes(riff([(b"fmt ", FORMAT), (b"data", signal(6))])[:-1])
        with self.assertRaises(ValueError):
            source.read_wave(self.path, frame_count=1)

    def test_matches_existing_wire_reference_and_partial_payload_vector(self):
        path = ROOT / "crates/franken-stream/tests/vectors/n01_wire_vectors.json"
        doc = json.loads(path.read_text())
        vector = next(v for v in doc["vectors"] if v["name"] == "media_partial_final_block")
        status, fields = reference.decode(bytes.fromhex(vector["wire_hex"]), KEY)
        self.assertEqual(status, "ACCEPT")
        big = fields["payload"]
        samples = struct.unpack(f">{len(big)//2}h", big)
        little = struct.pack(f"<{len(samples)}h", *samples)
        anchor = 2_000_000_000
        actual = source._packet(little, 0, STREAM, EPOCH, anchor, KEY)
        expected = reference.encode(reference.default_fields(stream_id=STREAM, epoch=EPOCH,
                                    seq=0, start_frame=0, presentation_time_ns=anchor,
                                    consume_by_ns=anchor-50_000_000, fec_group_id=0, payload=big))
        self.assertEqual(actual, expected)

    def receiver(self, media, control, sender, number, clip, anchor, *, plant=False):
        received = bytearray()
        blocks = (clip.frames + 255) // 256
        for seq in range(blocks):
            wire, remote = media.recvfrom(2048)
            self.assertEqual(remote, sender)
            status, fields = reference.decode(wire)
            self.assertEqual(status, "ACCEPT")
            self.assertEqual((fields["stream_id"], fields["epoch"], fields["seq"], fields["start_frame"]),
                             (STREAM, EPOCH, seq, seq * 256))
            stamp = anchor + seq * 256 * 10**9 // 48000
            self.assertEqual((fields["presentation_time_ns"], fields["consume_by_ns"]), (stamp, stamp-50_000_000))
            samples = struct.iter_unpack(">h", fields["payload"])
            received.extend(b"".join(struct.pack("<h", x) for (x,) in samples))
            if plant and seq == 0:
                for invalid in (feedback(number, 1, key=bytes(32)), feedback(number + 1, 1),
                                feedback(number, 1000), feedback(number, 1, epoch=0),
                                feedback(number, 1, stream=123), feedback(number, 1)+b"x"):
                    control.sendto(invalid, sender)
            control.sendto(feedback(number, seq + 1), sender)
        self.assertEqual(bytes(received), clip.pcm)

    def test_two_real_udp_receivers_verify_every_frame_and_per_peer_credit(self):
        sender = self.udp()
        sockets = [(self.udp(), self.udp()) for _ in range(2)]
        clip = source.WaveClip(signal(4097), 17, 9999)
        peers = {i: (m.getsockname(), c.getsockname()) for i, (m, c) in enumerate(sockets, 1)}
        anchor = time.time_ns() + 400_000_000
        with ThreadPoolExecutor(2) as pool:
            futures = [pool.submit(self.receiver, m, c, sender.getsockname(), i, clip, anchor, plant=(i == 1))
                       for i, (m, c) in enumerate(sockets, 1)]
            report = source.publish(sender, clip, peers, key=KEY, stream=STREAM, epoch=EPOCH,
                                    anchor_ns=anchor, timeout=3)
            for future in futures:
                future.result()
        for member, state in report.items():
            self.assertEqual((state["sent_packets"], state["sent_frames"], state["consumed_next"]), (17,4097,17))
            self.assertEqual(state["accepted_reports"], 17)
            self.assertEqual(state["rejected_reports"], 6 if member == 1 else 0)
            self.assertIsNone(state["failure"])
        self.assertEqual(sender.gettimeout(), 3)

    def test_peer_without_credit_stalls_at_window_while_healthy_peer_drains(self):
        sender, a, ac, b, bc = [self.udp() for _ in range(5)]
        clip = source.WaveClip(signal(8705), 0, 8705)
        peers = {1: (a.getsockname(), ac.getsockname()), 2: (b.getsockname(), bc.getsockname())}
        anchor = time.time_ns() + 400_000_000
        # Wrong address: claiming peer 2 from peer 1's control socket cannot unblock peer 2.
        ac.sendto(feedback(2, 1), sender.getsockname())
        with ThreadPoolExecutor(1) as pool:
            healthy = pool.submit(self.receiver, a, ac, sender.getsockname(), 1, clip, anchor)
            with self.assertRaises(source.WaveTransferError) as caught:
                source.publish(sender, clip, peers, key=KEY, stream=STREAM, epoch=EPOCH,
                               anchor_ns=anchor, timeout=3)
            healthy.result()
        results = caught.exception.peers
        self.assertEqual((results[1]["sent_frames"], results[1]["consumed_next"], results[1]["failure"]),
                         (8705, 35, None))
        self.assertEqual((results[2]["sent_packets"], results[2]["consumed_next"], results[2]["failure"]),
                         (16, 0, "send_deadline"))

    def test_final_report_must_arrive_from_its_own_control_socket(self):
        sender, media, control, unrelated = [self.udp() for _ in range(4)]
        clip = source.WaveClip(signal(1), 0, 1)
        def send_bad_credits():
            media.recvfrom(2048)
            unrelated.sendto(feedback(9, 1), sender.getsockname())
            control.sendto(feedback(9, 1, key=bytes(32)), sender.getsockname())
            control.sendto(feedback(8, 1), sender.getsockname())
        with ThreadPoolExecutor(1) as pool:
            worker = pool.submit(send_bad_credits)
            with self.assertRaises(source.WaveTransferError) as caught:
                source.publish(sender, clip, {9: (media.getsockname(), control.getsockname())}, key=KEY,
                               stream=STREAM, epoch=EPOCH, anchor_ns=time.time_ns()+300_000_000, timeout=0.5)
            worker.result()
        peer = caught.exception.peers[9]
        self.assertEqual((peer["sent_frames"], peer["consumed_next"], peer["accepted_reports"],
                          peer["rejected_reports"], peer["failure"]), (1, 0, 0, 2, "transfer_timeout"))

    def pipe(self, buffering=0):
        r, w = os.pipe()
        reader = os.fdopen(r, "rb", buffering=buffering)
        writer = os.fdopen(w, "wb", buffering=0)
        self.addCleanup(reader.close)
        self.addCleanup(writer.close)
        return reader, writer

    def test_live_pipe_sends_first_block_before_producer_releases_tail(self):
        sender, media, control = [self.udp() for _ in range(3)]
        reader, writer = self.pipe(buffering=4096)
        frames = 518
        data = signal(frames)
        anchor = time.time_ns() + 450_000_000
        # The producer intentionally cannot finish until an actual receiver gets
        # the first datagram. Leave the writer open even after the declared tail.
        writer.write(data[:1024])
        def receiver_producer():
            received = bytearray()
            for seq in range(3):
                wire, remote = media.recvfrom(2048)
                status, fields = reference.decode(wire)
                self.assertEqual((status, fields["seq"], remote), ("ACCEPT", seq, sender.getsockname()))
                received.extend(b"".join(struct.pack("<h", x) for x, in struct.iter_unpack(">h", fields["payload"])))
                control.sendto(feedback(3, seq + 1), remote)
                if seq == 0:
                    writer.write(data[1024:1027])
                    time.sleep(0.005)
                    writer.write(data[1027:] + b"next-segment")
            self.assertEqual(bytes(received), data)
        with ThreadPoolExecutor(1) as pool:
            worker = pool.submit(receiver_producer)
            digest, counts = source.publish_stream(sender, reader, frames, {3:(media.getsockname(), control.getsockname())},
                                                    key=KEY, stream=STREAM, epoch=EPOCH, anchor_ns=anchor, timeout=3)
            worker.result()
        self.assertEqual(digest, hashlib.sha256(data).hexdigest())
        self.assertEqual((counts[3]["sent_frames"], counts[3]["consumed_next"]), (frames, 3))
        self.assertTrue(os.get_blocking(reader.fileno()))
        # Reading from the raw descriptor proves that the buffered input did
        # not prefetch even one byte of the next logical source.
        os.set_blocking(reader.fileno(), False)
        self.assertEqual(os.read(reader.fileno(), 12), b"next-segment")

    def test_stream_beyond_packet_cache_preserves_healthy_member_and_order(self):
        sender, media, control, stalled, stalled_control = [self.udp() for _ in range(5)]
        reader, writer = self.pipe()
        clip = source.WaveClip(signal(256 * 70 + 3), 0, 256 * 70 + 3)
        peers = {1: (media.getsockname(), control.getsockname()),
                 2: (stalled.getsockname(), stalled_control.getsockname())}
        anchor = time.time_ns() + 450_000_000

        def feed():
            os.set_blocking(writer.fileno(), False)
            offset = 0
            end = time.monotonic() + 4
            while offset < len(clip.pcm) and time.monotonic() < end:
                written = writer.write(clip.pcm[offset:offset+1024])
                if written:
                    offset += written
                else:
                    time.sleep(0.001)
            self.assertEqual(offset, len(clip.pcm))

        with ThreadPoolExecutor(2) as pool:
            producer = pool.submit(feed)
            healthy = pool.submit(self.receiver, media, control, sender.getsockname(), 1, clip, anchor)
            with self.assertRaises(source.WaveTransferError) as caught:
                source.publish_stream(sender, reader, clip.frames, peers, key=KEY, stream=STREAM,
                                      epoch=EPOCH, anchor_ns=anchor, timeout=3)
            healthy.result()
            producer.result()
        self.assertEqual(caught.exception.peers[1]["consumed_next"], 71)
        self.assertEqual(caught.exception.peers[2]["sent_packets"], 16)

    def test_short_pipe_fails_with_partial_frame_and_no_false_block(self):
        sender, media, control = [self.udp() for _ in range(3)]
        reader, writer = self.pipe()
        writer.write(signal(256) + b"odd")
        writer.close()
        with self.assertRaises(source.WaveTransferError) as raised:
            source.publish_stream(sender, reader, 257, {1:(media.getsockname(), control.getsockname())},
                                  key=KEY, stream=STREAM, epoch=EPOCH, anchor_ns=time.time_ns()+350_000_000)
        state = raised.exception.peers[1]
        self.assertEqual((state["sent_frames"], state["sent_packets"], state["failure"]), (256, 1, "source_eof"))
        self.assertTrue(os.get_blocking(reader.fileno()))

    def test_live_stalled_producer_expires_at_send_deadline(self):
        sender, media, control = [self.udp() for _ in range(3)]
        reader, writer = self.pipe(buffering=4096)
        writer.write(b"partial")
        with self.assertRaises(source.WaveTransferError) as raised:
            source.publish_stream(sender, reader, 256, {1:(media.getsockname(), control.getsockname())},
                                  key=KEY, stream=STREAM, epoch=EPOCH, anchor_ns=time.time_ns()+300_000_000,
                                  timeout=3)
        state = raised.exception.peers[1]
        self.assertEqual((state["sent_frames"], state["failure"]), (0, "source_starved"))
        self.assertTrue(os.get_blocking(reader.fileno()))

    def test_prebuffered_pipe_restores_nonblocking_mode_and_handles_interrupt(self):
        sender, media, control = [self.udp() for _ in range(3)]
        reader, writer = self.pipe(buffering=4096)
        data = signal(2)
        writer.write(data + b"tail")
        self.assertTrue(reader.peek(1).startswith(data))
        os.set_blocking(reader.fileno(), False)
        class InterruptOnce:
            def __init__(self):
                self.interrupted = False

            def fileno(self):
                return reader.fileno()

            def read(self, n):
                if not self.interrupted:
                    self.interrupted = True
                    raise InterruptedError()
                return reader.read1(n)

        source_input = InterruptOnce()
        anchor = time.time_ns() + 350_000_000
        with ThreadPoolExecutor(1) as pool:
            worker = pool.submit(self.receiver, media, control, sender.getsockname(), 1, source.WaveClip(data, 0, 2), anchor)
            digest, _ = source.publish_stream(sender, source_input, 2, {1:(media.getsockname(), control.getsockname())},
                                              key=KEY, stream=STREAM, epoch=EPOCH, anchor_ns=anchor)
            worker.result()
        self.assertEqual(digest, hashlib.sha256(data).hexdigest())
        self.assertFalse(os.get_blocking(reader.fileno()))
        self.assertEqual(reader.read1(4), b"tail")

    def test_refuses_external_aliased_or_unbound_endpoints(self):
        sender, member = self.udp(), self.udp()
        clip = source.WaveClip(signal(1), 0, 1)
        for media, control in ((("192.0.2.1", 12345), member.getsockname()),
                               (member.getsockname(), member.getsockname()),
                               (sender.getsockname(), member.getsockname())):
            with self.assertRaises(ValueError):
                source.publish(sender, clip, {1: (media, control)}, key=KEY, stream=STREAM, epoch=EPOCH,
                               anchor_ns=time.time_ns()+200_000_000)


if __name__ == "__main__":
    unittest.main()
