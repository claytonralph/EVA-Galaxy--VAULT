"""VAULT 2.0 SDK for the hash-verified native engine."""
import hashlib
import os
import stat
import tempfile
from contextlib import contextmanager
import json
import platform
import subprocess
from pathlib import Path

__version__ = "2.0.0"
_HASHES = {
    ("Windows", "amd64"): "c9cd26167743f96ca49358b279ab7aba2f25411721ede21d77e4d1c8d01c3aab",
    ("Linux", "amd64"): "d12a16d2bac60ecce54506391ecabfabc0f5b9d8e47a90b200bb11945ac033a0",
    ("Darwin", "amd64"): "73d9a0187c75afe3893f129da2d604953396f50c28e90d4f7ba348340723e8df",
    ("Darwin", "arm64"): "5f3ae2638e9c8dc0137b9baee681fd7ffef3b9d869852e0f0019e2ed7eb1a824",
}

class VaultError(RuntimeError):
    """A refused or failed operation; no credentials are included in this error."""


def _pin(value):
    return isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdefABCDEF" for c in value)


class Client:
    """Use a trusted installation and a private executable temporary directory."""
    def __init__(self, binary, *, acknowledge_experimental=None):
        if acknowledge_experimental is not None and acknowledge_experimental is not True:
            raise VaultError("Engine use declined or invalid options")
        self._binary = Path(binary).resolve(strict=True)
        self._verify()

    def _copy_verified(self, destination=None):
        machine = platform.machine().lower()
        machine = {"x86_64": "amd64", "aarch64": "arm64"}.get(machine, machine)
        expected = _HASHES.get((platform.system(), machine))
        if not expected:
            raise VaultError("Unsupported platform")
        try:
            with self._binary.open("rb") as stream:
                st = os.fstat(stream.fileno())
                if not stat.S_ISREG(st.st_mode) or not 0 < st.st_size <= 64 << 20:
                    raise VaultError("Unsupported engine file")
                digest = hashlib.sha256()
                total = 0
                while True:
                    block = stream.read(1 << 20)
                    if not block:
                        break
                    total += len(block)
                    if total > 64 << 20:
                        raise VaultError("Engine size limit exceeded")
                    digest.update(block)
                    if destination is not None:
                        destination.write(block)
                if total != st.st_size or digest.hexdigest() != expected:
                    raise VaultError("Engine integrity verification failed")
        except OSError:
            raise VaultError("Engine unavailable") from None

    def _verify(self):
        self._copy_verified()

    @contextmanager
    def _stage(self):
        # The original path is never executed after verification. A private
        # stage mitigates installation-path replacement, not same-account compromise.
        with tempfile.TemporaryDirectory(prefix="eva-vault-engine-") as root:
            engine = Path(root) / ("vault-engine.exe" if os.name == "nt" else "vault-engine")
            with engine.open("xb") as destination:
                self._copy_verified(destination)
            if os.name != "nt":
                engine.chmod(0o500)
            yield engine

    def run(self, operation, *, identity_file="", unlock="", password="", contact_file="",
            archive_file="", files=(), mode="", sender_pin="", recipient_pin="",
            workspace="", compress=False, pad=True):
        """Use only personal credentials; pins must be independently confirmed.

        Secrets are sent via stdin, not command-line arguments. Do not log them.
        On interruption preserve the workspace and use VAULT recovery tools.
        """
        exchange = operation in {"exchange-create", "exchange-verify", "exchange-restore"}
        if not exchange and operation not in {"identity-create", "identity-open", "contact-export", "contact-inspect"}:
            raise VaultError("Unsupported operation")
        args = ["-op", operation, "-private-lab", "-private-stdin"]
        needs_identity = operation in {"identity-create", "identity-open", "contact-export", "exchange-create"} or (exchange and mode != "PERSONAL")
        if needs_identity and (not identity_file or not unlock):
            raise VaultError("User identity and unlock required")
        if operation in {"contact-export", "contact-inspect"} and not contact_file:
            raise VaultError("Contact path required")
        files = list(files)
        if exchange:
            if mode not in {"PERSONAL", "QUANTUM", "FORTRESS"} or not _pin(sender_pin):
                raise VaultError("Valid mode and independently confirmed sender pin required")
            if mode != "QUANTUM" and (not password or password == unlock):
                raise VaultError("Distinct archive password required")
            if mode == "QUANTUM" and password:
                raise VaultError("QUANTUM does not accept an archive password")
            args += ["-public-import", "-mode", mode, "-sender-pin", sender_pin]
            if operation == "exchange-create":
                if not files or not workspace:
                    raise VaultError("Files and workspace required")
                if mode != "PERSONAL":
                    if not _pin(recipient_pin) or not contact_file:
                        raise VaultError("Recipient contact and independently confirmed pin required")
                    args += ["-recipient-pin", recipient_pin]
                args += [f"-compress={str(bool(compress)).lower()}", f"-pad={str(bool(pad)).lower()}"]
            elif not archive_file or not contact_file:
                raise VaultError("Archive and sender contact required")
            if operation == "exchange-restore" and not workspace:
                raise VaultError("Output workspace required")
            if workspace:
                args += ["-workspace", str(Path(workspace).absolute())]
        def path(value):
            return str(Path(value).absolute()) if value else ""
        request = dict(identity_file=path(identity_file), unlock=unlock, password=password,
                       contact_file=path(contact_file), archive_file=path(archive_file),
                       files=[path(p) for p in files])
        try:
            with self._stage() as engine:
                result = subprocess.run([str(engine), *args], input=json.dumps(request).encode(), stdout=subprocess.PIPE,
                                        stderr=subprocess.DEVNULL, check=False)
            if result.returncode:
                raise VaultError("VAULT operation failed; preserve any recovery workspace")
            report = json.loads(result.stdout)
        except (OSError, ValueError) as exc:
            raise VaultError("VAULT execution or report invalid") from None
        if (not isinstance(report, dict) or report.get("operation") != operation
                or report.get("lab_only") is not True or report.get("production_ready") is not False
                or report.get("private_lab") is not True or report.get("public_import") is not exchange
                or report.get("error")):
            raise VaultError("Invalid or unsuccessful VAULT report")
        return report
