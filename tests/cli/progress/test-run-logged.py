import errno
import os
import pty
import select
import signal
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
COLOR = b"\x1b[1;96m"
CLEAR = b"\r\x1b[2K"
NATIVE = b"NATIVE-FIRST\nNATIVE-LAST\n"


class PipelineTests(unittest.TestCase):

    def run_case(self, tty=True, color=1, mode="normal", rc=17):
        with tempfile.TemporaryDirectory(dir=ROOT) as temp:
            case = Path(temp)

            env = os.environ.copy()
            env.pop("NO_COLOR", None)
            env.update({
                "TERM": "xterm-256color",
                "LC_ALL": "C.UTF-8",
                "CASE_DIR": str(case),
                "COLOR_POLICY": str(color),
                "MODE": mode,
                "NATIVE_RC": str(rc),
            })

            master = slave = process = None

            try:
                if tty:
                    master, slave = pty.openpty()

                process = subprocess.Popen(
                    [
                        "/bin/bash",
                        str(ROOT / "harness-run-logged.sh"),
                        str(ROOT / "run-logged-functions.sh"),
                    ],
                    stdin=subprocess.DEVNULL,
                    stdout=slave if tty else subprocess.PIPE,
                    stderr=slave if tty else subprocess.PIPE,
                    env=env,
                    start_new_session=True,
                )

                if slave is not None:
                    os.close(slave)
                    slave = None

                out, err = process.communicate(timeout=6)
                data = (out or b"") + (err or b"")

                if master is not None:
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

                        data += chunk

                pidfile = case / "worker.pid"
                worker = pidfile.read_text().strip() if pidfile.exists() else ""

                if worker:
                    with self.assertRaises(ProcessLookupError):
                        os.kill(int(worker), 0)

                failure = mode in ("tee-failure", "capture-failure")

                self.assertEqual(
                    process.returncode,
                    1 if failure else rc,
                    data,
                )

                if not failure:
                    self.assertTrue((case / "live-log.ok").exists())
                    self.assertEqual((case / "main.log").read_bytes(), NATIVE)
                    self.assertEqual((case / "output.log").read_bytes(), NATIVE)
                    self.assertIn(f"NATIVE_RC={rc}".encode(), data)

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

    def test_interactive_deferred_output(self):
        data, worker = self.run_case()
        self.assertTrue(worker)
        self.assertIn(COLOR, data)
        self.assertGreater(data.index(b"NATIVE-FIRST"), data.rindex(CLEAR))

    def test_non_interactive(self):
        data, worker = self.run_case(tty=False)
        self.assertEqual(worker, "")
        self.assertNotIn(b"\x1b", data)

    def test_no_color(self):
        data, worker = self.run_case(color=0)
        self.assertEqual(worker, "")
        self.assertNotIn(b"\x1b", data)

    def test_no_progress_requested(self):
        data, worker = self.run_case(mode="no-progress")
        self.assertEqual(worker, "")
        self.assertNotIn(COLOR, data)

    def test_native_success(self):
        data, worker = self.run_case(rc=0)
        self.assertTrue(worker)
        self.assertIn(b"NATIVE_RC=0", data)

    def test_tee_failure_interactive(self):
        data, _ = self.run_case(mode="tee-failure")
        self.assertIn(b"Pipeline di registrazione fallita", data)

    def test_tee_failure_static(self):
        data, worker = self.run_case(tty=False, mode="tee-failure")
        self.assertEqual(worker, "")
        self.assertIn(b"Pipeline di registrazione fallita", data)

    def test_capture_failure_before_progress(self):
        data, worker = self.run_case(mode="capture-failure")
        self.assertEqual(worker, "")
        self.assertNotIn(COLOR, data)
        self.assertIn(b"Preparazione file temporaneo fallita", data)


if __name__ == "__main__":
    unittest.main(verbosity=2)
