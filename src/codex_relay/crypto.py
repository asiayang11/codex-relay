"""Secret screening, signed age envelopes, and atomic publication."""

import base64
import binascii
import io
import os
import re
import shutil
import stat
import subprocess
import tempfile
import uuid
import zipfile
from pathlib import Path

from .snapshot import (
    MAX_ARCHIVE, RECIPIENT_PATTERN, RelayError, Snapshot, canonical_json,
    decode_snapshot, digest, encode_snapshot, read_zip,
)

SIGNATURE_NAMESPACE = "codex-relay-v1"
SIGNER_PRINCIPAL = "codex-relay"
MAX_SIGNATURE = 4096
MAX_PACKAGE = MAX_ARCHIVE + MAX_SIGNATURE + 4096
PRIVATE_KEY = re.compile(rb"-----BEGIN(?: [A-Z0-9]+)* PRIVATE KEY-----|AGE-SECRET-KEY-1[A-Z0-9]{20,}")
INLINE_SECRET = re.compile(
    rb"""(?im)^\s*["']?(?:api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|password|authorization|cookie)["']?[ \t]*[:=][ \t]*["']?(?:bearer[ \t]+)?[^\s"']{8,}"""
)


def missing_tools(*names: str) -> list[str]:
    return [name for name in names if not shutil.which(name)]


def run_tool(args: list[str], payload: bytes, *, cwd: Path | None = None,
             env: dict | None = None) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(args, input=payload, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              cwd=cwd, env=env, timeout=60, check=False)
    except (OSError, subprocess.TimeoutExpired):
        raise RelayError(f"无法运行 {args[0]}，请检查安装与配置。") from None


def scan(snapshot: Snapshot) -> None:
    scanner = shutil.which("gitleaks")
    if not scanner:
        raise RelayError("缺少 Gitleaks，未生成备份。")
    # Neither repository rules nor environment overrides may weaken this scan.
    env = {key: value for key, value in os.environ.items() if not key.startswith("GITLEAKS_")}
    with tempfile.TemporaryDirectory(prefix="relay-scan-") as work:
        for index, entry in enumerate(snapshot.entries, 1):
            payload = entry.path.encode() + b"\n" + entry.content
            if PRIVATE_KEY.search(payload) or INLINE_SECRET.search(payload):
                raise RelayError(f"第 {index} 个文件可能含有凭据，请脱敏或移除后重试。")
            scanned = run_tool(
                [scanner, "stdin", "--redact=100", "--no-banner", "--exit-code=23"],
                payload, cwd=Path(work), env=env,
            )
            if scanned.returncode == 23:
                raise RelayError(f"第 {index} 个文件命中泄密规则，请脱敏或移除后重试。")
            if scanned.returncode:
                raise RelayError("Gitleaks 未完成扫描，未生成备份。")


def export_plan(snapshot: Snapshot, recipients: list[str], output: Path) -> str:
    if not 0 < len(recipients) <= 16 or len(recipients) != len(set(recipients)):
        raise RelayError("请选择 1–16 个不同的 age 公钥。")
    if any(not RECIPIENT_PATTERN.fullmatch(item) for item in recipients):
        raise RelayError("MVP 仅支持 age 原生 X25519 公钥。")
    return digest(canonical_json({
        "snapshot": snapshot.identifier,
        "recipients": sorted(recipients),
        "output": str(output),
    }))


def create_package(snapshot: Snapshot, recipients: list[str], signing_key: Path) -> bytes:
    age_args = ["age"]
    for recipient in sorted(recipients):
        age_args.extend(("-r", recipient))
    ciphertext = run_tool(age_args, encode_snapshot(snapshot))
    if ciphertext.returncode or not 0 < len(ciphertext.stdout) <= MAX_ARCHIVE:
        raise RelayError("age 加密失败，请检查接收者公钥。")
    signature = run_tool(
        ["ssh-keygen", "-Y", "sign", "-f", str(signing_key), "-n", SIGNATURE_NAMESPACE],
        ciphertext.stdout,
    )
    if signature.returncode or not 0 < len(signature.stdout) <= MAX_SIGNATURE:
        raise RelayError("OpenSSH 签名失败，请检查专用签名密钥。")
    package = io.BytesIO()
    with zipfile.ZipFile(package, "w", compression=zipfile.ZIP_STORED) as archive:
        archive.writestr("payload.age", ciphertext.stdout)
        archive.writestr("payload.sig", signature.stdout)
    return package.getvalue()


def publish(package: bytes, output: Path) -> Path:
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(prefix=".relay-", dir=output, delete=False) as target:
            temporary = Path(target.name)
            target.write(package)
            target.flush()
            os.fsync(target.fileno())
        destination = output / f"{uuid.uuid4()}.relay"
        os.replace(temporary, destination)
        return destination
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def read_regular(path: Path, limit: int) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
            raise RelayError("请选择普通文件。")
        return source.read(limit + 1)


def pinned_ed25519(path: Path) -> bytes:
    raw = read_regular(path, 1024)
    if len(raw) > 1024 or len(raw.strip().splitlines()) != 1:
        raise RelayError("签名公钥文件必须包含一行 OpenSSH Ed25519 公钥。")
    fields = raw.split()
    if len(fields) < 2 or fields[0] != b"ssh-ed25519":
        raise RelayError("请提供 OpenSSH Ed25519 签名公钥。")
    try:
        key = base64.b64decode(fields[1], validate=True)
        prefix = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"
        if not key.startswith(prefix) or len(key) != len(prefix) + 32:
            raise ValueError
    except (binascii.Error, ValueError):
        raise RelayError("OpenSSH Ed25519 公钥格式无效。") from None
    return b" ".join((fields[0], fields[1]))


def open_package(package: Path, project: str, identity: Path, signer: Path) -> Snapshot:
    blob = read_regular(package, MAX_PACKAGE)
    if len(blob) > MAX_PACKAGE:
        raise RelayError("加密包超出体积上限。")
    files = read_zip(blob, member_limit=2, total_limit=MAX_ARCHIVE + MAX_SIGNATURE,
                     methods={zipfile.ZIP_STORED})
    if set(files) != {"payload.age", "payload.sig"}:
        raise RelayError("加密包缺少密文或签名，或包含多余文件。")
    ciphertext = files["payload.age"]
    signature = files["payload.sig"]
    if not 0 < len(ciphertext) <= MAX_ARCHIVE or not 0 < len(signature) <= MAX_SIGNATURE:
        raise RelayError("密文或签名大小无效。")
    with tempfile.TemporaryDirectory(prefix="relay-verify-") as work:
        allowed = Path(work) / "allowed_signers"
        allowed.write_bytes(SIGNER_PRINCIPAL.encode() + b" " + pinned_ed25519(signer) + b"\n")
        signature_file = Path(work) / "payload.sig"
        signature_file.write_bytes(signature)
        verified = run_tool(
            ["ssh-keygen", "-Y", "verify", "-f", str(allowed), "-I", SIGNER_PRINCIPAL,
             "-n", SIGNATURE_NAMESPACE, "-s", str(signature_file)],
            ciphertext,
        )
    if verified.returncode:
        raise RelayError("签名不匹配，无法确认发布设备。")
    plaintext = run_tool(["age", "-d", "-i", str(identity)], ciphertext)
    if plaintext.returncode or not 0 < len(plaintext.stdout) <= MAX_ARCHIVE:
        raise RelayError("age 解密失败，请检查私钥和备份接收者。")
    return decode_snapshot(plaintext.stdout, project)
