#!/usr/bin/env python3
"""从社区 YARA 规则仓库导入规则到 ZephyrScan。

支持两种来源：
  1. Git 仓库 URL（如 https://github.com/Yara-Rules/rules）
  2. 本地目录路径

用法：
    python scripts/import_rules.py https://github.com/Yara-Rules/rules
    python scripts/import_rules.py /path/to/local/rules
    python scripts/import_rules.py --list   # 列出当前已导入的规则文件

导入后调用热重载 API 使新规则生效：
    curl -X POST http://localhost:8080/api/v1/rules/reload
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

RULES_DIR = Path("rules")
IMPORTED_DIR = RULES_DIR / "imported"


def is_git_url(source: str) -> bool:
    """判断来源是否为 Git URL。"""
    return source.startswith(("https://", "http://", "git@", "git://"))


def import_from_git(url: str, dest: Path) -> int:
    """从 Git 仓库克隆并导入 .yar 文件。"""
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        print(f"正在克隆 {url} ...")
        result = subprocess.run(
            ["git", "clone", "--depth", "1", url, str(tmp / "repo")],
            capture_output=True,
            text=True,
            timeout=120,
        )
        if result.returncode != 0:
            print(f"错误：git clone 失败\n{result.stderr}", file=sys.stderr)
            return 0

        repo_dir = tmp / "repo"
        return copy_yar_files(repo_dir, dest)


def import_from_local(source: Path, dest: Path) -> int:
    """从本地目录导入 .yar 文件。"""
    if not source.is_dir():
        print(f"错误：{source} 不是目录", file=sys.stderr)
        return 0
    return copy_yar_files(source, dest)


def copy_yar_files(source: Path, dest: Path) -> int:
    """递归查找 .yar 文件并复制到目标目录。"""
    dest.mkdir(parents=True, exist_ok=True)
    count = 0

    for yar_file in sorted(source.rglob("*.yar")):
        # 保持相对路径结构，避免文件名冲突。
        rel = yar_file.relative_to(source)
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(yar_file, target)
        print(f"  导入：{rel}")
        count += 1

    return count


def list_rules() -> None:
    """列出当前所有规则文件。"""
    if not RULES_DIR.exists():
        print("rules/ 目录不存在")
        return

    yar_files = sorted(RULES_DIR.rglob("*.yar"))
    if not yar_files:
        print("未找到 .yar 文件")
        return

    print(f"共 {len(yar_files)} 个规则文件：")
    for f in yar_files:
        size = f.stat().st_size
        print(f"  {f.relative_to(RULES_DIR)}  ({size:,} bytes)")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="从社区 YARA 规则仓库导入规则",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例：
  # 从 Yara-Rules 社区导入
  python scripts/import_rules.py https://github.com/Yara-Rules/rules

  # 从 signature-base 导入
  python scripts/import_rules.py https://github.com/Neo23x0/signature-base

  # 从本地目录导入
  python scripts/import_rules.py /path/to/rules

  # 列出当前规则
  python scripts/import_rules.py --list

  # 导入后热重载
  curl -X POST http://localhost:8080/api/v1/rules/reload
""",
    )
    parser.add_argument("source", nargs="?", help="Git URL 或本地目录路径")
    parser.add_argument("--list", action="store_true", help="列出当前规则文件")
    parser.add_argument("--out", type=Path, default=IMPORTED_DIR, help="导入目标目录")

    args = parser.parse_args()

    if args.list:
        list_rules()
        return 0

    if not args.source:
        parser.print_help()
        return 1

    if is_git_url(args.source):
        count = import_from_git(args.source, args.out)
    else:
        count = import_from_local(Path(args.source), args.out)

    if count == 0:
        print("未找到 .yar 文件")
        return 1

    print(f"\n已导入 {count} 个规则文件到 {args.out}")
    print(f"调用热重载使新规则生效：")
    print(f"  curl -X POST http://localhost:8080/api/v1/rules/reload")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
