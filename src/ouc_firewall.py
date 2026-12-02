"""Optional leak-blocker rules for the OpenCode CLI: Windows Defender Firewall on Windows, nftables on Linux.

Windows matches the rule to opencode-cli.exe by program path. Linux firewalls can't match a binary, so the
same guarantee is built the way the kernel expects it: a cgroup v2 the CLI is launched into, and an nftables
rule that rejects everything that cgroup sends anywhere except loopback and the LAN.

install_killswitch() also writes a launcher (DEST_DIR/bin/opencode-killswitch) that puts itself in that cgroup
and execs the real CLI, so the block is scoped to exactly the processes the user started through it.
"""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path

from ouc_common import (
    DEST_DIR,
    FW_RULE_PREFIX,
    IS_LINUX,
    L,
    OLD_FW_RULE_PREFIX,
    find_opencode_cli,
    is_admin,
    run_hidden,
)

CLI_RULE_NAME = f"{FW_RULE_PREFIX}CLI"
OLD_CLI_RULE_NAME = f"{OLD_FW_RULE_PREFIX}CLI"   # made by Opencode Unlimited (before 3.0)
_PUBLIC_RANGES = (
    "0.0.0.0-9.255.255.255,"
    "11.0.0.0-126.255.255.255,"
    "128.0.0.0-172.15.255.255,"
    "172.32.0.0-192.167.255.255,"
    "192.169.0.0-255.255.255.255,"
    "2000::/3"
)

# ---------------------------------------------------------------------------------------------- Linux back-end
NFT_TABLE = "opencodebypass"
NFT_CHAIN = "leakguard"
CGROUP_NAME = "opencodebypass"
CGROUP_PATH = Path("/sys/fs/cgroup") / CGROUP_NAME
LAUNCHER = DEST_DIR / "bin" / "opencode-killswitch"
LAUNCHER_SHIM = DEST_DIR / "bin" / "opencode"


def _nft(*args: str, timeout: float = 10.0):
    return run_hidden(["nft", *args], timeout=timeout)


def _nft_available() -> bool:
    return bool(shutil.which("nft"))


def _cgroup_v2() -> bool:
    try:
        return (Path("/sys/fs/cgroup") / "cgroup.controllers").is_file()
    except OSError:
        return False


def _nft_table_exists() -> bool:
    if not _nft_available():
        return False
    try:
        res = _nft("list", "table", "inet", NFT_TABLE, timeout=6.0)
        return res.returncode == 0
    except Exception:
        return False


def _launcher_script(cli: str) -> str:
    """A shell launcher that joins the leak-blocker cgroup, then execs the real CLI."""
    cg = CGROUP_PATH
    return f"""#!/bin/sh
# opencodebypass leak blocker: keeps the OpenCode CLI inside the cgroup nftables rejects.
# Written by ouc_firewall.py. Remove the killswitch to stop using it.
CG={cg}
if [ -w "$CG/cgroup.procs" ]; then
    printf '%s\\n' "$$" > "$CG/cgroup.procs" 2>/dev/null || true
fi
exec {cli} "$@"
"""


def _install_linux() -> tuple[bool, str]:
    if not _nft_available():
        return False, L("nftables (nft) isn't installed, so there's nothing to add the rule to.",
                        "nftables (nft) no está instalado, así que no hay dónde poner la regla.")
    if not _cgroup_v2():
        return False, L("This system has no cgroup v2, so a per-program rule can't be scoped safely.",
                        "Este sistema no tiene cgroup v2, así que la regla no se puede limitar al programa.")
    cli = find_opencode_cli()
    if not cli:
        return False, L("opencode CLI wasn't found, so there's nothing to block.",
                        "No se encuentra la CLI de opencode, así que no hay nada que bloquear.")

    remove_killswitch()

    try:
        CGROUP_PATH.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        return False, f"can't create the cgroup {CGROUP_PATH}: {exc}"

    # Table + chain: everything the cgroup sends out is rejected unless it stays on this machine or the LAN.
    if _nft("add", "table", "inet", NFT_TABLE).returncode != 0 and not _nft_table_exists():
        return False, "nft couldn't create the table (are you root?)"
    _nft("add", "chain", "inet", NFT_TABLE, NFT_CHAIN,
         "{ type filter hook output priority 0; policy accept; }")
    r4 = _nft("add", "rule", "inet", NFT_TABLE, NFT_CHAIN,
              "socket", "cgroupv2", "level", "1", CGROUP_NAME,
              "ip", "daddr", "!=", "{ 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 }",
              "reject")
    r6 = _nft("add", "rule", "inet", NFT_TABLE, NFT_CHAIN,
              "socket", "cgroupv2", "level", "1", CGROUP_NAME,
              "ip6", "daddr", "!=", "{ ::1/128, fc00::/7, fe80::/10 }",
              "reject")
    if r4.returncode != 0 and r6.returncode != 0:
        _nft("delete", "table", "inet", NFT_TABLE)
        return False, (r4.stderr or r4.stdout or r6.stderr or "nft failed").strip()

    try:
        LAUNCHER.parent.mkdir(parents=True, exist_ok=True)
        LAUNCHER.write_text(_launcher_script(cli), encoding="utf-8")
        LAUNCHER.chmod(0o755)
    except OSError as exc:
        _nft("delete", "table", "inet", NFT_TABLE)
        return False, f"can't write the launcher {LAUNCHER}: {exc}"

    return True, L(f"Leak blocker is on: run {LAUNCHER} instead of opencode to keep it off your own IP.",
                   f"Bloqueo de fugas activado: usa {LAUNCHER} en vez de opencode.")


def _remove_linux() -> tuple[bool, str]:
    ok = True
    if _nft_available() and _nft_table_exists():
        res = _nft("delete", "table", "inet", NFT_TABLE, timeout=8.0)
        ok = res.returncode == 0
    for p in (LAUNCHER,):
        try:
            p.unlink()
        except FileNotFoundError:
            pass
        except OSError:
            ok = False
    try:
        CGROUP_PATH.rmdir()
    except OSError:
        pass   # still has processes in it, or was never created
    if ok:
        return True, L("Leak blocker is off.", "Bloqueo de fugas desactivado.")
    return False, "nft couldn't remove the rule (are you root?)"


def _status_linux() -> bool:
    return _nft_table_exists()


# ---------------------------------------------------------------------------------------------- Windows back-end
def _rule_exists(name: str) -> bool:
    try:
        res = run_hidden(["netsh", "advfirewall", "firewall", "show", "rule", f"name={name}"], timeout=6.0)
        return res.returncode == 0 and name in res.stdout
    except Exception:
        return False


def is_killswitch_installed() -> bool:
    """Return True if the leak-blocker rule exists (new name, or the old pre-3.0 one)."""
    if IS_LINUX:
        return _status_linux()
    return _rule_exists(CLI_RULE_NAME) or _rule_exists(OLD_CLI_RULE_NAME)


def install_killswitch() -> tuple[bool, str]:
    """Install outbound non-loopback/non-LAN block rules for the OpenCode CLI."""
    if not is_admin():
        return False, L("The leak blocker needs administrator permission.",
                        "El bloqueo de fugas necesita permiso de administrador.")

    if IS_LINUX:
        return _install_linux()

    cli = find_opencode_cli()
    if not cli or not cli.lower().endswith(".exe"):
        return False, L("opencode-cli.exe wasn't found, so there's nothing to block.",
                        "No se encuentra opencode-cli.exe, así que no hay nada que bloquear.")

    remove_killswitch()
    res = run_hidden(
        [
            "netsh",
            "advfirewall",
            "firewall",
            "add",
            "rule",
            f"name={CLI_RULE_NAME}",
            "dir=out",
            "action=block",
            f"program={cli}",
            f"remoteip={_PUBLIC_RANGES}",
            "profile=any",
            "enable=yes",
            "description=opencodebypass: force opencode-cli through the local opencodebypass proxy",
        ],
        timeout=10.0,
    )
    if res.returncode == 0:
        return True, L("Leak blocker is on: the OpenCode CLI can't skip opencodebypass anymore.",
                       "Bloqueo de fugas activado: la CLI de OpenCode ya no puede saltarse opencodebypass.")
    return False, (res.stderr or res.stdout).strip() or "netsh failed"


def remove_killswitch() -> tuple[bool, str]:
    """Remove the leak-blocker rules (new and old names)."""
    if not is_admin():
        return False, L("Removing the leak blocker needs administrator permission.",
                        "Quitar el bloqueo de fugas necesita permiso de administrador.")
    if IS_LINUX:
        return _remove_linux()
    for name in (CLI_RULE_NAME, OLD_CLI_RULE_NAME):
        run_hidden(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={name}"], timeout=8.0)
    return True, L("Leak blocker is off.", "Bloqueo de fugas desactivado.")


def main() -> int:
    action = sys.argv[1].lower() if len(sys.argv) > 1 else "status"
    if action == "install":
        ok, msg = install_killswitch()
    elif action == "remove":
        ok, msg = remove_killswitch()
    elif action == "status":
        ok = is_killswitch_installed()
        msg = "installed" if ok else "not installed"
    else:
        print("Usage: ouc_firewall.py [install|remove|status]", file=sys.stderr)
        return 2
    print(msg)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
