"""The Codex Relay command line."""

import argparse
import os
import sqlite3
import sys
import uuid
from pathlib import Path

from . import catalog, crypto
from .snapshot import KINDS, RelayError, collect, project_id, read_text, validate_path

DEFAULT_STORE = Path.home() / "Library" / "Application Support" / "Codex Relay" / "catalog.sqlite"


def user_path(value: str) -> Path:
    return Path(value).expanduser().absolute()


def make_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="relay", description="本地导出、恢复和检索已选定的 Codex 项目资料。",
    )
    parser.add_argument("--store", type=user_path, default=DEFAULT_STORE, help="私有 SQLite 资料库路径")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("doctor", help="检查所需命令")
    sub.add_parser("new-project", help="生成独立于 Codex 登录的稳定项目 ID")

    exporter = sub.add_parser("export", help="预览或发布签名的 age 加密包")
    exporter.add_argument("root", type=user_path, help="源项目目录")
    exporter.add_argument("--project", required=True)
    exporter.add_argument("--recipient", action="append", required=True, help="age 公钥，可重复")
    exporter.add_argument("--output", type=user_path, required=True, help="已有的备份发布目录")
    exporter.add_argument("--signing-key", type=user_path, help="发布设备的 OpenSSH Ed25519 私钥")
    exporter.add_argument("--approve", help="此次预览显示的完整计划哈希")
    for kind in KINDS:
        hint = "选定项目相对目录，可重复" if kind == "skill" else "选定项目相对文件，可重复"
        exporter.add_argument(f"--{kind}", action="append", default=[], metavar="PATH", help=hint)

    for command, help_text in (
        ("verify", "验签、解密和校验清单，不写入本地资料库"),
        ("import", "校验并保存加密包"),
    ):
        opener = sub.add_parser(command, help=help_text)
        opener.add_argument("package", type=user_path)
        opener.add_argument("--project", required=True)
        opener.add_argument("--identity", type=user_path, required=True, help="本机 age 私钥文件")
        opener.add_argument("--signer", type=user_path, required=True, help="已核对指纹的来源签名公钥")

    sub.add_parser("list", help="列出项目已导入的快照").add_argument("--project", required=True)
    for command, help_text in (
        ("search", "在指定项目的快照中按关键词查找"),
        ("show", "显式查看一份已归档文本"),
        ("continue", "在本地生成新 Codex 聊天的接手说明"),
        ("restore", "在新目录中提取项目文件和待复核的 Skills"),
    ):
        local = sub.add_parser(command, help=help_text)
        local.add_argument("--project", required=True)
        local.add_argument("--snapshot")
        if command == "search":
            local.add_argument("query")
        if command == "show":
            local.add_argument("path")
        if command == "restore":
            local.add_argument("--parent", type=user_path, required=True, help="已存在的恢复父目录")
    return parser


def export(args: argparse.Namespace, project: str) -> int:
    output = args.output.resolve(strict=True)
    if not output.is_dir():
        raise RelayError("备份发布位置必须是已有目录。")
    selections = {kind: getattr(args, kind) for kind in KINDS}
    snapshot = collect(args.root, project, selections)
    approval = crypto.export_plan(snapshot, args.recipient, output)
    if args.approve is not None and args.approve != approval:
        raise RelayError("计划哈希已变化，请重新预览并审核这次内容和接收者。")
    crypto.scan(snapshot)
    if args.approve is None:
        print(f"项目 {project}，共 {len(snapshot.entries)} 项，接收者 {len(args.recipient)} 个。")
        for recipient in sorted(args.recipient):
            print(f"接收者 {recipient}")
        for entry in snapshot.entries:
            print(f"{entry.kind:<12} {len(entry.content):>8} B  {entry.path}")
        print(f"发布目录 {output}")
        print(f"计划哈希 {approval}")
        return 0
    if args.signing_key is None:
        raise RelayError("发布需要 --signing-key。")
    package = crypto.create_package(snapshot, args.recipient, args.signing_key)
    print(crypto.publish(package, output))
    return 0


def read_package(args: argparse.Namespace, project: str) -> int:
    snapshot = crypto.open_package(args.package, project, args.identity, args.signer)
    if args.command == "verify":
        result = "验证通过"
    else:
        with catalog.connect(args.store, write=True) as db:
            result = "已导入" if catalog.save(db, snapshot) else "已存在"
    print(f"{result} {snapshot.identifier}，项目 {project}，共 {len(snapshot.entries)} 项。")
    return 0


def read_local(args: argparse.Namespace, project: str) -> int:
    with catalog.connect(args.store) as db:
        if args.command == "list":
            for identifier, imported_at, count in catalog.inventory(db, project):
                print(f"{identifier}  {imported_at} UTC  {count} 项")
            return 0
        identifier = catalog.select_snapshot(db, project, args.snapshot)
        items = catalog.entries(db, identifier)
    if args.command == "search":
        query = args.query.strip().casefold()
        if not 0 < len(query) <= 200:
            raise RelayError("请输入 1–200 个字符的查询。")
        for entry in items:
            if query in entry.path.casefold() or query in read_text(entry.content).casefold():
                print(f"{entry.kind:<12} {entry.path}")
    elif args.command == "show":
        path = validate_path(args.path).as_posix()
        for entry in items:
            if entry.path == path:
                sys.stdout.write(read_text(entry.content))
                return 0
        raise RelayError("此快照没有指定路径。")
    elif args.command == "continue":
        if not any(entry.kind in {"preferences", "memory", "handoff"} for entry in items):
            raise RelayError("此快照没有已选偏好、Memory 或任务检查点。")
        sys.stdout.write(catalog.handoff(project, items))
    elif args.command == "restore":
        print(catalog.restore(items, args.parent))
    return 0


def main(argv: list[str] | None = None) -> int:
    args = make_parser().parse_args(argv)
    previous_umask = os.umask(0o077)
    try:
        if args.command == "new-project":
            print(uuid.uuid4())
            return 0
        if args.command == "doctor":
            missing = crypto.missing_tools("age", "age-keygen", "ssh-keygen", "gitleaks")
            if not missing:
                print("已找到 age、age-keygen、OpenSSH 和 Gitleaks。")
                return 0
            raise RelayError(f"缺少依赖：{', '.join(missing)}")
        project = project_id(args.project)
        if args.command == "export":
            return export(args, project)
        if args.command in {"import", "verify"}:
            return read_package(args, project)
        return read_local(args, project)
    except RelayError as error:
        print(f"relay: {error}", file=sys.stderr)
    except (OSError, sqlite3.Error, UnicodeError, ValueError):
        print("relay: 文件、目录或资料库不可用。请核对路径、权限和文件格式。", file=sys.stderr)
    finally:
        os.umask(previous_umask)
    return 1
