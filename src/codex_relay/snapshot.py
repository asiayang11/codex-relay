"""Collect explicitly selected project text and validate portable snapshots."""

import hashlib
import io
import json
import os
import re
import stat
import struct
import unicodedata
import uuid
import zipfile
import zlib
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

MAX_ENTRY = 2 * 1024 * 1024
MAX_TOTAL = 32 * 1024 * 1024
MAX_ARCHIVE = 36 * 1024 * 1024
MAX_ENTRIES = 256
KINDS = ("file", "preferences", "memory", "history", "handoff", "skill")
SNAPSHOT_SCHEMA = 1
RECIPIENT_PATTERN = re.compile(r"age1[02-9ac-hj-np-z]{58}")
DENIED_NAMES = {
    ".aws", ".codex", ".git", ".gnupg", ".netrc", ".npmrc", ".pypirc",
    ".ssh", "auth.json", "credentials", "credentials.json", "cookies",
    "id_dsa", "id_ecdsa", "id_ed25519", "id_rsa", "secrets.json",
}
DENIED_SUFFIXES = {".age", ".jks", ".key", ".p12", ".pem", ".pfx", ".relay", ".sqlite", ".sqlite3"}


class RelayError(Exception):
    """A failure safe to present to a user."""


@dataclass(frozen=True)
class Entry:
    kind: str
    path: str
    content: bytes

    def metadata(self) -> dict:
        return {
            "kind": self.kind,
            "path": self.path,
            "size": len(self.content),
            "sha256": digest(self.content),
        }


@dataclass(frozen=True)
class Snapshot:
    project: str
    entries: tuple[Entry, ...]

    def manifest(self) -> bytes:
        return canonical_json({
            "schema_version": SNAPSHOT_SCHEMA,
            "project_id": self.project,
            "entries": [entry.metadata() for entry in self.entries],
        })

    @property
    def identifier(self) -> str:
        return digest(self.manifest())


def digest(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def canonical_json(value: object) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def project_id(value: str) -> str:
    try:
        parsed = uuid.UUID(value)
    except (ValueError, AttributeError, TypeError):
        raise RelayError("项目 ID 必须是 UUID。") from None
    if str(parsed) != value or parsed.version != 4:
        raise RelayError("项目 ID 必须是由 relay new-project 生成的 UUIDv4。")
    return value


def validate_path(value: str) -> PurePosixPath:
    if not isinstance(value, str) or not value or len(value.encode()) > 1024:
        raise RelayError("文件路径无效或过长。")
    if any(char in value for char in ("\\", ":", "\0")):
        raise RelayError("文件路径包含不支持的字符。")
    parts = value.split("/")
    for part in parts:
        normalized = unicodedata.normalize("NFKC", part)
        folded = normalized.casefold()
        if (part in {"", ".", ".."} or normalized in {".", ".."}
                or any(char in normalized for char in ("/", "\\", ":"))
                or part.endswith((" ", ".")) or len(part.encode()) > 255
                or any(unicodedata.category(char).startswith("C") for char in part)):
            raise RelayError("文件路径包含不安全的名称。")
        if (folded in DENIED_NAMES or folded.startswith(".env")
                or PurePosixPath(folded).suffix in DENIED_SUFFIXES):
            raise RelayError("选中的路径属于凭据、Codex 私有状态或已有加密包。")
    return PurePosixPath(value)


def read_text(content: bytes) -> str:
    try:
        result = content.decode("utf-8")
    except UnicodeError:
        raise RelayError("MVP 只支持 UTF-8 文本。") from None
    if any(unicodedata.category(char) == "Cc" and char not in "\t\n\r" for char in result):
        raise RelayError("文件包含不支持的控制字符。")
    return result


@contextmanager
def open_selected(root: Path, relative: PurePosixPath, *, directory: bool = False):
    """Open relative to directory descriptors and never follow a selected link."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open(root, flags | os.O_DIRECTORY)
    try:
        for index, part in enumerate(relative.parts):
            want_directory = directory or index < len(relative.parts) - 1
            child = os.open(part, flags | (os.O_DIRECTORY if want_directory else 0), dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def read_selected(root: Path, relative: PurePosixPath) -> bytes:
    with open_selected(root, relative) as fd:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            raise RelayError("仅允许选定独立的普通文件。")
        with os.fdopen(os.dup(fd), "rb") as source:
            content = source.read(MAX_ENTRY + 1)
        after = os.fstat(fd)
        if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
            after.st_size, after.st_mtime_ns, after.st_ctime_ns
        ):
            raise RelayError("文件正在修改，请重新预览。")
    if len(content) > MAX_ENTRY:
        raise RelayError("有文件超过 2 MiB，请拆分后重试。")
    read_text(content)
    return content


def skill_files(root: Path, directory: PurePosixPath):
    pending = [directory]
    seen = 0
    while pending:
        current = pending.pop()
        with open_selected(root, current, directory=True) as fd:
            with os.scandir(fd) as children:
                for child in children:
                    seen += 1
                    if seen > MAX_ENTRIES or len(current.parts) > 32:
                        raise RelayError("Skill 目录超出文件数或目录深度上限。")
                    relative = validate_path((current / child.name).as_posix())
                    if child.is_dir(follow_symlinks=False):
                        pending.append(relative)
                    else:
                        yield relative


def collect(root: Path, project: str, selections: dict[str, list[str]]) -> Snapshot:
    root = root.resolve(strict=True)
    codex_home = Path(os.environ.get("CODEX_HOME") or Path.home() / ".codex").expanduser().resolve()
    if root.is_relative_to(codex_home) or any(part.casefold() in DENIED_NAMES for part in root.parts):
        raise RelayError("源项目不能位于 Codex 私有状态或凭据目录中。")
    entries = []
    total = 0
    for kind in KINDS:
        for value in selections.get(kind, ()):
            relative = validate_path(value)
            if ((root / relative).is_relative_to(codex_home)
                    or kind == "skill" and codex_home.is_relative_to(root / relative)):
                raise RelayError("请先在项目内整理获准的 Codex 资料。")
            paths = [relative]
            if kind == "skill":
                paths = list(skill_files(root, relative))
                if relative / "SKILL.md" not in paths:
                    raise RelayError("选中的 Skill 目录缺少 SKILL.md。")
            for path in paths:
                if len(entries) >= MAX_ENTRIES:
                    raise RelayError("单个备份最多包含 256 个文件。")
                content = read_selected(root, path)
                total += len(content)
                if total > MAX_TOTAL:
                    raise RelayError("单个备份的文本总量不能超过 32 MiB。")
                entries.append(Entry(kind, path.as_posix(), content))
    snapshot = Snapshot(project_id(project), tuple(sorted(entries, key=lambda entry: entry.path)))
    validate_entries(snapshot.entries)
    return snapshot


def validate_entries(entries: tuple[Entry, ...]) -> None:
    if not 0 < len(entries) <= MAX_ENTRIES or sum(len(e.content) for e in entries) > MAX_TOTAL:
        raise RelayError("备份必须包含 1–256 个文件，且总量不超过 32 MiB。")
    directories = {}
    files = set()
    for entry in entries:
        parts = validate_path(entry.path).parts
        normalized = tuple(unicodedata.normalize("NFKC", part).casefold() for part in parts)
        if normalized in files or normalized in directories:
            raise RelayError("备份出现重复文件或文件与目录同名。")
        for length in range(1, len(parts)):
            parent = normalized[:length]
            if parent in files or directories.setdefault(parent, parts[:length]) != parts[:length]:
                raise RelayError("备份出现目录路径冲突。")
        files.add(normalized)
        if entry.kind not in KINDS or len(entry.content) > MAX_ENTRY:
            raise RelayError("备份条目类型无效或体积超限。")
        read_text(entry.content)


def encode_snapshot(snapshot: Snapshot) -> bytes:
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("manifest.json", snapshot.manifest())
        for index, entry in enumerate(snapshot.entries):
            archive.writestr(f"data/{index}", entry.content)
    return output.getvalue()


def read_zip(blob: bytes, *, member_limit: int, total_limit: int,
             methods: set[int]) -> dict[str, bytes]:
    # Check the central-directory bounds before zipfile allocates entry objects.
    try:
        marker, disk, start_disk, count_on_disk, count, size, offset, comment = struct.unpack(
            "<4s4H2LH", blob[-22:]
        )
        if (marker != b"PK\x05\x06" or disk or start_disk or comment
                or not 0 < count == count_on_disk <= member_limit
                or offset + size != len(blob) - 22):
            raise RelayError("归档目录无效或超限。")
        with zipfile.ZipFile(io.BytesIO(blob)) as archive:
            infos = archive.infolist()
            if len(infos) != count or sum(info.file_size for info in infos) > total_limit:
                raise RelayError("归档大小或条目数超限。")
            result = {}
            for info in infos:
                kind = stat.S_IFMT(info.external_attr >> 16)
                if (info.filename in result or info.orig_filename != info.filename
                        or kind not in {0, stat.S_IFREG} or info.is_dir()
                        or info.flag_bits & 1 or info.compress_type not in methods):
                    raise RelayError("归档包含不支持的条目。")
                with archive.open(info) as source:
                    content = source.read(info.file_size + 1)
                if len(content) != info.file_size:
                    raise RelayError("归档条目大小无效。")
                result[info.filename] = content
            return result
    except (zipfile.BadZipFile, ValueError, struct.error, EOFError, RuntimeError, zlib.error):
        raise RelayError("无法读取归档。") from None


def decode_snapshot(blob: bytes, expected_project: str) -> Snapshot:
    files = read_zip(blob, member_limit=MAX_ENTRIES + 1, total_limit=MAX_TOTAL + MAX_ENTRY,
                     methods={zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED})
    try:
        raw = files.pop("manifest.json")
        manifest = json.loads(raw)
        if manifest["schema_version"] != SNAPSHOT_SCHEMA or manifest["project_id"] != expected_project:
            raise RelayError("项目 ID 或备份格式版本不匹配。")
        entries = tuple(
            Entry(item["kind"], item["path"], files.pop(f"data/{index}"))
            for index, item in enumerate(manifest["entries"])
        )
        validate_entries(entries)
        snapshot = Snapshot(expected_project, tuple(sorted(entries, key=lambda entry: entry.path)))
        if files or snapshot.manifest() != raw:
            raise RelayError("清单、文件大小或哈希校验失败。")
        return snapshot
    except (KeyError, TypeError, ValueError, RecursionError):
        raise RelayError("备份清单无效。") from None
