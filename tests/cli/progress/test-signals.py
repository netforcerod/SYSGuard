import errno
import os
import pty
import select
import signal
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent


class SignalTests(unittest.TestCase):

    def run_case(self, mode, sig=None, expected=17):
        with tempfile.TemporaryDirectory(dir=ROOT) as temp:
            case = Path(temp)

            env = os.environ.copy()
            env.pop("NO_COLOR", None)
            env.update({
                "TERM": "xterm-256color",
                "LC_ALL": "C.UTF-8",
                "CASE_DIR": str(case),
                "BACKEND_MODE": mode,
                "SIGNAL_TEST": "normal" if sig is None else "signal",
            })

            master, slave = pty.openpty()
            process = None
            completed = False

            try:
                process = subprocess.Popen(
                    [
                        "/bin/bash",
                        str(ROOT / "harness-signals.sh"),
                        str(ROOT / "signal-functions.sh"),
                    ],
                    stdin=subprocess.DEVNULL,
                    stdout=slave,
                    stderr=slave,
                    env=env,
                    start_new_session=True,
                )

                os.close(slave)
                slave = None

                deadline = time.monotonic() + 5

                while not (case / "ready").exists():
                    self.assertIsNone(process.poll())
                    self.assertLess(time.monotonic(), deadline)
                    time.sleep(0.02)

                worker = int((case / "worker.pid").read_text())

                if sig is not None:
                    time.sleep(0.15)
                    os.killpg(process.pid, sig)

                rc = process.wait(timeout=6)
                normalized = 128 - rc if rc < 0 else rc

                data = bytearray()

                while True:
                    ready, _, _ = select.select([master], [], [], 2)
                    self.assertTrue(ready, "PTY ancora aperto")

                    try:
                        chunk = os.read(master, 65536)
                    except OSError as exc:
                        if exc.errno == errno.EIO:
                            break
                        raise

                    if not chunk:
                        break

                    data.extend(chunk)

                self.assertEqual(normalized, expected, bytes(data))
                self.assertIn(b"\x1b[1;96m", data)

                self.assertFalse((case / "temporary-output").exists())

                with self.assertRaises(ProcessLookupError):
                    os.kill(worker, 0)

                lock = subprocess.run(
                    [
                        "/usr/bin/flock", "-n",
                        str(case / "sysguard.lock"), "true",
                    ],
                    timeout=3,
                )

                self.assertEqual(lock.returncode, 0)
                self.assertNotIn(b"\x1b", (case / "main.log").read_bytes())

                completed = True

            finally:
                if (process is not None and not completed
                        and process.returncode is None):
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass

                    process.wait(timeout=5)

                os.close(master)
                if slave is not None:
                    os.close(slave)

    def test_normal_cleanup(self):
        self.run_case("pipeline")

    def test_sigint_pipeline(self):
        self.run_case("pipeline", signal.SIGINT, 130)

    def test_sigterm_pipeline(self):
        self.run_case("pipeline", signal.SIGTERM, 143)

    def test_sigint_captured(self):
        self.run_case("captured", signal.SIGINT, 130)

    def test_sigterm_captured(self):
        self.run_case("captured", signal.SIGTERM, 143)


if __name__ == "__main__":
    unittest.main(verbosity=2)
