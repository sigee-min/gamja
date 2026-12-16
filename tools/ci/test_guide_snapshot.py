"""Exercise the smoke shell functions with a verified local TLS 1.3 edge."""

import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).with_name("smoke_edge.sh").read_text()
FUNCTIONS = SCRIPT[SCRIPT.index("create_guide_snapshot()"):SCRIPT.index("# Compose cannot launch")]
VALID = '{"members":[{"service":"s3","resource":"guide","base_timestamp_ms":42}]}'
REQUEST = bytes(range(256)) * 1024
RESPONSE = REQUEST[::-1]


class GuideSnapshot(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        cls.work = Path(directory.name)
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-subj", "/CN=edge.test", "-addext", "subjectAltName=DNS:edge.test",
            "-keyout", "key.pem", "-out", "data-ca.crt",
        ], cwd=cls.work, check=True, stderr=subprocess.PIPE)
        cls.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        cls.context.minimum_version = ssl.TLSVersion.TLSv1_3
        cls.context.load_cert_chain(cls.work / "data-ca.crt", cls.work / "key.pem")
        cli = cls.work / "gamja"
        cli.write_text("""#!/usr/bin/env python3
import os, pathlib, socket, subprocess, sys
pathlib.Path("pid").write_text(str(os.getpid()))
assert sys.argv[1:-1] == ["--output", "json", "branch", "create", "runbook-snapshot",
                          "--include", "s3:guide", "--addr"]
if os.environ["CASE"] == "exit":
    print(os.environ["OUTPUT"])
    sys.exit(17)
with socket.create_connection(("127.0.0.1", int(sys.argv[-1].split(":")[-1]))) as client:
    # Prepare the payload after connecting so the relay sees tickets before request data.
    request = subprocess.check_output([
        sys.executable, "-c", "import sys; sys.stdout.buffer.write(bytes(range(256))*1024)"
    ])
    client.sendall(request)
    if client.makefile("rb").read(len(request)) != request[::-1]:
        sys.exit(18)
    print(os.environ["OUTPUT"])
""")
        cli.chmod(0o700)

    def run_case(self, case):
        pid = self.work / "pid"
        pid.unlink(missing_ok=True)
        with socket.create_server(("127.0.0.1", 0)) as server:
            server.settimeout(5)
            env = dict(os.environ, WORK=str(self.work), HTTPS_PORT=str(server.getsockname()[1]),
                       PATH=f"{Path(sys.executable).parent}:{os.environ['PATH']}",
                       PUBLIC_HOST="wrong.test" if case == "certificate" else "edge.test",
                       gamja_bin="./gamja", bucket="guide", CASE=case, OUTPUT=VALID)
            with subprocess.Popen(["bash", "-o", "pipefail", "-c", FUNCTIONS +
                                   'create_guide_snapshot | guide_timestamp "$bucket"'],
                                  cwd=self.work, env=env, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE) as process:
                raw, _ = server.accept()
                raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                raw.settimeout(25)
                with raw:
                    if case == "certificate":
                        with self.assertRaises(ssl.SSLError):
                            self.context.wrap_socket(raw, server_side=True)
                        self.assertFalse(pid.exists())
                    else:
                        # Session tickets make the socket readable before any response.
                        with self.context.wrap_socket(raw, server_side=True) as edge:
                            if case != "exit":
                                with edge.makefile("rb") as reader:
                                    self.assertTrue(reader.read(len(REQUEST)) == REQUEST)
                                if case == "truncate":
                                    edge.sendall(RESPONSE[:7])
                                    edge.close()
                                elif case == "success":
                                    for offset in range(0, len(RESPONSE), 997):
                                        edge.sendall(RESPONSE[offset:offset + 997])
                            # Keep the edge open until the CLI and relay both finish.
                            process.wait(timeout=24 if case == "stall" else 5)
                output, errors = process.communicate(timeout=5)
        if case != "certificate":
            with self.assertRaises(ProcessLookupError):
                os.kill(int(pid.read_text()), 0)
        if case == "success":
            self.assertEqual(process.returncode, 0, errors)
            self.assertEqual(output, b"42\n")
        elif case == "exit":
            # Even parseable output must not conceal CLI failure through the pipeline.
            self.assertEqual(process.returncode, 17)
            self.assertEqual(output, b"42\n")
        else:
            self.assertNotEqual(process.returncode, 0)
            self.assertFalse(output)
            if case == "certificate":
                self.assertIn(b"CERTIFICATE_VERIFY_FAILED", errors)
            if case == "stall":
                self.assertIn(b"TimeoutError", errors)

    def test_keep_alive(self):
        self.run_case("success")

    def test_failures(self):
        for case in ("certificate", "exit", "truncate", "stall"):
            with self.subTest(case=case):
                self.run_case(case)

    def test_invalid_output(self):
        for output in ("bad", VALID + VALID, VALID.replace("guide", "other"),
                       VALID.replace("42", "0"), VALID.replace("42", "1.5"),
                       VALID.replace("42", '"42"')):
            result = subprocess.run(["bash", "-c", FUNCTIONS + "guide_timestamp guide"],
                                    input=output.encode(), capture_output=True)
            self.assertNotEqual(result.returncode, 0)
