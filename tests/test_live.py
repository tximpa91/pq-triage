"""Live checks against real local TLS servers. Needs Node.js built with OpenSSL 3.5+."""
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import pq_triage as pq  # noqa: E402

SERVER = """
const tls = require("node:tls"), fs = require("node:fs");
const [dir, curves, max] = process.argv.slice(1);
const s = tls.createServer({ key: fs.readFileSync(dir + "/k.pem"), cert: fs.readFileSync(dir + "/c.pem"),
  ecdhCurve: curves, maxVersion: max }, c => c.end());
s.on("tlsClientError", () => {});
s.listen(0, "127.0.0.1", () => console.log(s.address().port));
"""


def node_ok():
    node = shutil.which("node")
    if not node or not shutil.which("openssl"):
        return False
    version = subprocess.run([node, "-p", "process.versions.openssl"], capture_output=True, text=True).stdout
    return tuple(int(x) for x in version.split("+")[0].split(".")[:2]) >= (3, 5)


pytestmark = pytest.mark.skipif(not node_ok(), reason="needs Node.js with OpenSSL 3.5+")


@pytest.fixture
def serve(tmp_path):
    running = []

    def start(curves, key=("ec", "-pkeyopt", "ec_paramgen_curve:P-256"), max_version="TLSv1.3"):
        subprocess.run(["openssl", "req", "-x509", "-newkey", *key, "-nodes", "-keyout", tmp_path / "k.pem",
                        "-out", tmp_path / "c.pem", "-days", "2", "-subj", "/CN=localhost"], check=True, capture_output=True)
        p = subprocess.Popen(["node", "-e", SERVER, str(tmp_path), curves, max_version], stdout=subprocess.PIPE, text=True)
        running.append(p)
        return f"127.0.0.1:{p.stdout.readline().strip()}"
    yield start
    for p in running:
        p.kill()
        p.wait()


def check(target):
    result = pq.check_live(target)
    assert result["error"] is None, result["error"]
    return [(f["algorithm"], f["action"], f["detail"]) for f in result["findings"]]


def test_hybrid_server(serve):
    kex, cert = check(serve("X25519MLKEM768:X25519"))
    assert kex[1] == pq.LEAVE and "X25519MLKEM768" in kex[2]
    assert cert[:2] == ("ECDSA certificate", pq.PLAN)


def test_classical_server(serve):
    kex, cert = check(serve("X25519:P-256", key=("rsa:2048",)))
    assert kex[1] == pq.NOW and "X25519" in kex[2]
    assert cert[:2] == ("RSA certificate", pq.PLAN)


def test_old_tls_only(serve):
    kex, _ = check(serve("X25519", max_version="TLSv1.2"))
    assert kex[1] == pq.NOW and "no TLS 1.3" in kex[2]


def test_closed_port_is_an_error_not_a_pass():
    assert pq.check_live("127.0.0.1:1")["error"]
