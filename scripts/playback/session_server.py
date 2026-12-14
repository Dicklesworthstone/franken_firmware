#!/usr/bin/env python3
"""Run an attachable local playback owner behind a private Unix socket.

Clients can disconnect without ending playback. The existing Session remains
the sole owner of source admission, queue/group transitions, mixing, receiver
stops and recoverable failures. This is a finite host playback service.
"""
from __future__ import annotations

import json
import math
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import session
from cancellation import Cancellation, PlaybackCancelled
from session_socket import SCHEMA, SocketControl, SocketControlError
from session_import_worker import SourceImportWorker
from session_imports import SourceImportError


def main(argv=None):
    parser = session.argument_parser(description=__doc__)
    parser.add_argument("--socket", type=Path,
                        help="new socket in a private directory (default: OUTPUT_DIR/control.sock)")
    parser.add_argument("--lease-seconds", type=float, default=10.0,
                        help="writer lease between heartbeats, from 1 to 60 seconds (default: 10)")
    args = parser.parse_args(argv)
    if not math.isfinite(args.lease_seconds) or not 1 <= args.lease_seconds <= 60:
        parser.error("--lease-seconds must be between 1 and 60")
    if args.album is not None or args.restore_album is not None:
        import album_session
        return album_session.main(args, service=True)

    control = owner = importer = None
    result = 1
    cleanup_succeeded = False
    try:
        with Cancellation() as signals:
            try:
                try:
                    tracks, options = session.prepare_arguments(args, checkpoint=signals.check)
                    importer = SourceImportWorker(args.output_dir.absolute(), checkpoint=signals.check,
                                                  **options.pop("_import_options"))
                    socket_path = (args.socket or args.output_dir / "control.sock").absolute()
                    # Constructor callbacks are inert until service() runs. Bind exactly
                    # one owner before exposing its first state or taking any command.
                    groups = options.get("_groups")
                    control = SocketControl(socket_path, snapshot=lambda: owner.snapshot(),
                                            result=lambda sequence: owner._result(sequence),
                                            catalog=groups.catalog_page if groups is not None else None,
                                            programs=lambda offset, revision: owner.program_page(offset, revision),
                                            sources=lambda offset, revision: owner.source_page(offset, revision),
                                            lease_seconds=args.lease_seconds)
                    owner = session.Session(args.binary.resolve(), args.output_dir.absolute(),
                                            tracks, options, control, control, signals, source_importer=importer)
                    print(json.dumps({"schema": SCHEMA, "event": "service_ready",
                                      "session": control.incarnation, "socket": str(socket_path)},
                                     sort_keys=True, separators=(",", ":")), flush=True)
                    result = owner.run()
                finally:
                    signals.suspend()
                    try:
                        # Flush observed STOP and pending-import rejections even
                        # if the following producer cleanup cannot be confirmed.
                        # Delivery itself does not establish receiver STOP proof.
                        if control is not None and owner is not None:
                            control.drain(timeout=1.0)
                    finally:
                        if importer is not None:
                            importer.close()
                cleanup_succeeded = True
            finally:
                if control is not None:
                    try:
                        control.close()
                    except (OSError, ValueError):
                        print("session service failed: control_cleanup_failed", file=sys.stderr)
                        cleanup_succeeded, result = False, 1
            # The retired control endpoint cannot accept work after the saved
            # outcome. Suspended signal handling covers this final publication.
            if args.checkpoint_on_stop and cleanup_succeeded and owner.state == "stopped":
                owner.save_stopped(importer)
    except PlaybackCancelled as error:
        result = 128 + error.signum
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        result = 1
        code = (error.code if isinstance(error, (session.SessionError, SocketControlError, SourceImportError))
                else "input_or_control_failed")
        print(f"session service failed: {code}", file=sys.stderr)
    return result


if __name__ == "__main__":
    sys.exit(main())
