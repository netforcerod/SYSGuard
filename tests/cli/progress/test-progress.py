import errno
import fcntl
import os
import pty
import select
import signal
import struct
import subprocess
import tempfile
import termios
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
ESC = b"\x1b"
COLOR = b"\x1b[1;96m"
CLEAR = b"\r\x1b[2K"


class ProgressTests(unittest.TestCase):

    def run_case(
        self,
        enabled=True,
        stdout_tty=True,
        stderr_tty=True,
        term="xterm-256color",
        locale="C.UTF-8",
        no_color=False,
        cols=80,
        mode="normal",
    ):
        with tempfile.TemporaryDirectory(dir=ROOT) as temp:
            worker_file = Path(temp) / "worker.pid"

            env = os.environ.copy()
            env.update({
                "TERM": term,
                "LC_ALL": locale,
                "WORKER_FILE": str(worker_file),
            })
            env.pop("NO_COLOR", None)

            if no_color:
                env["NO_COLOR"] = "1"

            master = slave = None
            process = None

            try:
                if stdout_tty or stderr_tty:
                    master, slave = pty.openpty()

                    fcntl.ioctl(
                        slave,
                        termios.TIOCSWINSZ,
                        struct.pack("HHHH", 24, cols, 0, 0),
                    )

                process = subprocess.Popen(
                    [
                        "/bin/bash", str(ROOT / "harness.sh"),
                        str(ROOT / "progress.sh"),
                        "1" if enabled else "0",
                        mode,
                    ],
                    stdin=subprocess.DEVNULL,
                    stdout=slave if stdout_tty else subprocess.PIPE,
                    stderr=slave if stderr_tty else subprocess.PIPE,
                    env=env,
                    start_new_session=True,
                )

                if slave is not None:
                    os.close(slave)
                    slave = None

                out, err = process.communicate(timeout=5)

                terminal = bytearray()

                if master is not None:
                    while True:
                        ready, _, _ = select.select([master], [], [], 2)

                        self.assertTrue(
                            ready,
                            "PTY still open after process completion",
                        )

                        try:
                            chunk = os.read(master, 65536)
                        except OSError as exc:
                            if exc.errno == errno.EIO:
                                break
                            raise

                        if not chunk:
                            break

                        terminal.extend(chunk)

                data = (out or b"") + (err or b"") + bytes(terminal)

                worker = worker_file.read_text().strip()

                if worker:
                    with self.assertRaises(ProcessLookupError):
                        os.kill(int(worker), 0)

                expected = 143 if mode == "term" else 17

                self.assertEqual(process.returncode, expected, data)

                return data, worker

            finally:
                if (process is not None
                        and process.returncode is None):
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass

                    process.wait(timeout=5)

                if master is not None:
                    os.close(master)
                if slave is not None:
                    os.close(slave)

    def assert_static(self, **kwargs):
        data, worker = self.run_case(**kwargs)
        self.assertNotIn(ESC, data)
        self.assertEqual(worker, "")
        self.assertIn(b"SCAN_RC=17", data)

    def test_utf8_animation(self):
        data, worker = self.run_case()
        self.assertTrue(worker)
        self.assertIn(COLOR, data)
        self.assertIn("⣾".encode(), data)
        self.assertIn("⣽".encode(), data)

    def test_ascii_fallback(self):
        data, worker = self.run_case(locale="C")
        self.assertTrue(worker)
        self.assertIn(COLOR + b"|", data)

    def test_disabled(self):
        self.assert_static(enabled=False)

    def test_no_color(self):
        self.assert_static(no_color=True)

    def test_dumb_terminal(self):
        self.assert_static(term="dumb")

    def test_no_tty(self):
        self.assert_static(stdout_tty=False, stderr_tty=False)

    def test_stdout_redirected(self):
        self.assert_static(stdout_tty=False)

    def test_stderr_redirected(self):
        self.assert_static(stderr_tty=False)

    def test_very_narrow_terminal(self):
        self.assert_static(cols=8)

    def test_label_truncated(self):
        data, worker = self.run_case(cols=16)
        self.assertTrue(worker)
        self.assertNotIn(b"Controllo in corso...", data)

    def test_repeated_start_and_stop(self):
        data, worker = self.run_case()
        self.assertTrue(worker)
        self.assertNotIn(b"Secondo avvio", data)
        self.assertIn(CLEAR + b"SCAN_RC=17", data)

    def test_original_exit_code(self):
        data, _ = self.run_case()
        self.assertIn(b"SCAN_RC=17", data)

    def test_lock_not_inherited(self):
        data, worker = self.run_case(mode="lock")
        self.assertTrue(worker)
        self.assertIn(b"LOCK_NOT_INHERITED", data)

    def test_term_cleanup(self):
        data, worker = self.run_case(mode="term")
        self.assertTrue(worker)
        self.assertIn(COLOR, data)
        self.assertTrue(data.endswith(CLEAR), data)


if __name__ == "__main__":
    unittest.main(verbosity=2)
