"""用 Linux 管理员身份运行，参数为安装包目录和 Node 绝对路径。"""

import errno
import json
import os
from pathlib import Path
import pty
import secrets
import select
import subprocess
import sys
import tempfile
import time


def terminal(command, login, password):
    pid, fd = pty.fork()
    if pid == 0:
        os.execv(sys.executable, [sys.executable, "-I", *command])
    transcript = b""
    deadline = time.monotonic() + 30
    inputs = iter([("登录名：", login), ("密码：", password), ("再次输入密码：", password)])
    prompt = next(inputs)
    try:
        while True:
            wait = max(0, deadline - time.monotonic())
            if not select.select([fd], [], [], wait)[0]:
                raise TimeoutError("安装客户端没有按时退出")
            try:
                chunk = os.read(fd, 4096)
            except OSError as error:
                if error.errno != errno.EIO:
                    raise
                break
            if not chunk:
                break
            transcript += chunk
            if prompt and prompt[0].encode() in transcript:
                os.write(fd, prompt[1].encode() + b"\n")
                prompt = next(inputs, None)
        assert prompt is None
    finally:
        os.close(fd)
        if sys.exc_info()[0] is not None:
            try:
                os.kill(pid, 9)
            except ProcessLookupError:
                pass
        _, status = os.waitpid(pid, 0)
    assert password.encode() not in transcript and b"initialization_capability" not in transcript
    return os.waitstatus_to_exitcode(status), transcript.decode()


def client_command(package, node, directory):
    return [str(Path(package) / "tools/enroll_admin.py"), "--node", node,
            "--data-dir", directory, "--mode", "suite_issuer"]


def enroll_and_verify(package, node, directory, login, password):
    command = client_command(package, node, directory)
    status, output = terminal(command, login, password)
    assert status == 0, "登记失败"
    receipt = json.loads(output.splitlines()[-1])
    cli = [node, "--disallow-code-generation-from-strings", str(Path(package) / "dist/cli.mjs")]
    stored = json.loads(subprocess.check_output(cli + ["identity-status", "--data-dir", directory]))
    assert stored["initialized"] and stored["mode"] == "suite_issuer"
    assert set(receipt) == {"issuer_id", "issuer_epoch", "transaction_id", "principal_id"}
    assert all(stored[k] == v for k, v in receipt.items())
    return receipt, stored


def main(package, node):
    cli = [node, "--disallow-code-generation-from-strings", str(Path(package) / "dist/cli.mjs")]
    with tempfile.TemporaryDirectory() as directory:
        db = ["--data-dir", directory]
        for args in [["init-storage", *db], ["migrate-storage", *db, "--to-revision", "2"]]:
            subprocess.run(cli + args, check=True, capture_output=True)
        command = client_command(package, node, directory)
        redirected = subprocess.run([sys.executable, "-I", *command], input=b"", capture_output=True)
        assert redirected.returncode and "交互终端" in redirected.stderr.decode()
        _, original = enroll_and_verify(package, node, directory, "安装管理员", secrets.token_urlsafe(32))
        status, output = terminal(command, "再次登记", secrets.token_urlsafe(32))
        stored = json.loads(subprocess.check_output(cli + ["identity-status", *db]))
        assert status and "已经登记" in output and stored == original
        print("终端登记、回执读回、重复登记、密码隐藏和重定向检查通过")


if __name__ == "__main__":
    if sys.argv[1:2] == ["--existing-database"]:
        credentials = json.load(sys.stdin)
        receipt, _ = enroll_and_verify(*sys.argv[2:], **credentials)
        print(json.dumps(receipt))
    else:
        main(*sys.argv[1:])
