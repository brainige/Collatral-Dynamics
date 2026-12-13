"""Exercise the real Windows opener without printing tokens or command lines."""

import asyncio
import json
import os
import subprocess
from pathlib import Path

from backend.security.browser_launch import LocalBrowserLauncher

PROCESS_SCRIPT = str(Path(__file__).with_name("process_facts.ps1"))


def powershell_executable():
    if os.name != "nt":
        raise RuntimeError("The process probe requires Windows")
    system_root = os.environ.get("SYSTEMROOT")
    if not system_root:
        raise RuntimeError("SystemRoot is required for the process probe")
    return str(Path(system_root) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe")


def command_line_facts(port, token):
    completed = subprocess.run(  # noqa: S603 - fixed local executable, no shell or user arguments
        [
            powershell_executable(),
            "-NoProfile",
            "-File",
            PROCESS_SCRIPT,
        ],
        input=f"{token}\n{port}\n",
        text=True,
        encoding="utf-8",
        capture_output=True,
        timeout=20,
        check=False,
    )
    if completed.returncode != 0:
        return {"process_query_ok": False, "process_query_status": completed.returncode}
    try:
        facts = json.loads(completed.stdout)
    except json.JSONDecodeError:
        return {
            "process_query_ok": False,
            "process_query_status": "invalid JSON",
            "process_query_stdout_empty": not completed.stdout.strip(),
            "process_query_stderr_empty": not completed.stderr.strip(),
        }
    facts["process_query_ok"] = True
    return facts


async def main():
    launcher = LocalBrowserLauncher()
    result = {}
    try:
        await launcher.start()
        url = launcher.launch_url
        token = url.rsplit("#", 1)[1]
        for _ in range(60):
            if launcher.store.session_count == 1:
                break
            await asyncio.sleep(0.25)
        result["session_established"] = launcher.store.session_count == 1
        result.update(command_line_facts(launcher.port, token))
    except Exception as error:
        result["launcher_error_type"] = type(error).__name__
    finally:
        await launcher.stop()
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    asyncio.run(main())
