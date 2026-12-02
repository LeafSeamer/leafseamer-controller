"""在受保护的本机终端登记 Controller 的首位管理员。"""

import argparse
import getpass
import json
import os
from pathlib import Path
import subprocess
import sys
import uuid
import warnings


class EnrollmentError(Exception):
    pass


REJECTIONS = {
    "identity_already_initialized": "该数据库已经登记了首位管理员",
    "local_administrator_required": "需要本机操作系统管理员权限",
    "identity_migration_required": "该数据库需要显式升级身份存储",
    "password_input": "密码须包含 16 至 4096 个 Unicode 字符",
    "login_input": "登录名格式无效",
}


def read_frame(stream, event):
    line = stream.readline(65537)
    if not line:
        raise EOFError
    if len(line) > 65536 or not line.endswith(b"\n"):
        raise EnrollmentError("未收到完整登记回执，请使用 identity-status 查阅当前状态")
    frame = json.loads(line.decode("utf-8"))
    if not isinstance(frame, dict) or frame.get("event") != event:
        raise EnrollmentError("登记回执格式错误")
    return frame


def enroll(node, directory, mode, login, password):
    cli = Path(__file__).resolve().parents[1] / "dist" / "cli.mjs"
    command = [str(node), "--disallow-code-generation-from-strings", str(cli),
               "enroll-admin", "--data-dir", str(directory)]
    # 使用安装时核对过的 Node。子进程不继承运行时注入选项或诊断输出设置。
    env = {k: os.environ[k] for k in ("SystemRoot", "WINDIR", "TEMP", "TMP", "TMPDIR")
           if k in os.environ}
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, env=env) as child:
        try:
            challenge = read_frame(child.stdout, "initialization_capability")
            request = {"mode": mode, "login": login, "password": password,
                       "token_id": challenge["token_id"], "secret": challenge["secret"]}
            child.stdin.write(json.dumps(request, ensure_ascii=False).encode("utf-8"))
            child.stdin.close()
            receipt = read_frame(child.stdout, "identity_initialized")
            if child.wait(timeout=30) or receipt.get("initialized") is not True or receipt.get("mode") != mode:
                raise EnrollmentError("登记结果未确认")
            return {key: str(uuid.UUID(receipt[key])) for key in
                    ("principal_id", "issuer_id", "issuer_epoch", "transaction_id")}
        except EOFError:
            # EOF 后只解释 CLI 已知的错误码，不转发子进程的原始输出。
            child.wait(timeout=5)
            try:
                failure = json.loads(child.stderr.read(4096))
                message = REJECTIONS[failure["error"]]
            except (ValueError, KeyError, TypeError):
                raise EnrollmentError("登记未确认，请使用 identity-status 查阅当前状态") from None
            raise EnrollmentError(message) from None
        finally:
            if child.poll() is None:
                child.kill()
            child.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--node", required=True, type=Path, help="已核对的 Node 可执行文件绝对路径")
    parser.add_argument("--data-dir", required=True, type=Path, help="已初始化的 Controller 数据目录绝对路径")
    parser.add_argument("--mode", required=True, choices=["standalone", "suite_issuer"])
    args = parser.parse_args()
    if not args.node.is_absolute() or not args.data_dir.is_absolute():
        parser.error("请使用绝对路径")
    if not all(stream.isatty() for stream in (sys.stdin, sys.stdout, sys.stderr)):
        raise EnrollmentError("请在本机交互终端运行")
    login = input("登录名：")
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        password = getpass.getpass("密码：")
        if password != getpass.getpass("再次输入密码："):
            raise EnrollmentError("两次输入的密码不同")
    receipt = enroll(args.node, args.data_dir, args.mode, login, password)
    print(json.dumps(receipt))


if __name__ == "__main__":
    try:
        main()
    except EnrollmentError as error:
        sys.exit(str(error))
    except (OSError, EOFError, ValueError, KeyError, TypeError, KeyboardInterrupt,
            getpass.GetPassWarning, subprocess.SubprocessError):
        sys.exit("登记未确认。请使用 identity-status 查阅当前状态。")
