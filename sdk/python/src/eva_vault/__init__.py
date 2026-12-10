"""Experimental VAULT SDK. Approved for public, non-confidential evaluation only."""
import hashlib
import json
import platform
import subprocess
from pathlib import Path

__version__ = "0.1.0rc1"
_HASHES = {
    ("Windows", "amd64"): "b2c55ccce4d6e90ecfc64937f5f4af0846da1d4bfae9fc6e6fefe6e8bfcb0c93",
    ("Linux", "amd64"): "f9c21fee0c3380135fffddd61288a25fb43ff59e0d179527685464ebe3885833",
    ("Darwin", "amd64"): "fa1afcb4fd8b0d7127f9b1c3d95c9c3f9483e4d61820ba6faddd0c03841ce8df",
    ("Darwin", "arm64"): "9d340748ca239954d7d7747e8d5c3675acda228ab56b30ac41ce866587a41eb9",
}

class VaultError(RuntimeError):
    """A refused or failed operation; no credentials are included in this error."""


def _pin(value):
    return isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdefABCDEF" for c in value)


class Client:
    """Invoke a verified release executable from a stable, trusted local directory."""
    def __init__(self, binary, *, acknowledge_experimental=False):
        if acknowledge_experimental is not True:
            raise VaultError("Experimental public-data-only acknowledgement required")
        self._binary = Path(binary).resolve(strict=True)
        self._verify()

    def _verify(self):
        machine = platform.machine().lower()
        machine = {"x86_64": "amd64", "aarch64": "arm64"}.get(machine, machine)
        expected = _HASHES.get((platform.system(), machine))
        if not expected or not self._binary.is_file():
            raise VaultError("Unsupported platform or unavailable engine")
        with self._binary.open("rb") as stream:
            actual = hashlib.file_digest(stream, "sha256").hexdigest()
        if actual != expected:
            raise VaultError("Engine integrity verification failed")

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
        self._verify()
        args = [str(self._binary), "-op", operation, "-private-lab", "-private-stdin"]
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
            result = subprocess.run(args, input=json.dumps(request).encode(), stdout=subprocess.PIPE,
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
