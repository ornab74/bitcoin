#!/usr/bin/env python3
"""Control a single, isolated Bitcoin Core regtest node using Python's stdlib.

This controller is part of the private research prototype; its wallet and
transaction rules are upstream regtest rules. The tested source baseline is
Bitcoin Core v32.1, f0de87f040621468b956f01f526a43a010310501. Actual native
execution and its limits are recorded in docs/VALIDATION.md.

Run ``python3 labctl.py --help``. Bitcoin Core executables must be installed
separately. The controller never accepts an RPC host, arbitrary RPC command,
existing wallet, or existing external datadir from the command line.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from typing import Any


RPC_PORT = 28443
RPC_TIMEOUT = 15.0
START_TIMEOUT = 45.0
SENDER_WALLET = "innovation_lab"
RECIPIENT_WALLET = "innovation_recipient"
OWNER = {"schema": 1, "project": "bitcoin-fork-starter", "network": "regtest"}
CONFIG = """# Managed by labctl.py. Local regtest only.
regtest=1
server=1
daemon=0
listen=0
dnsseed=0
fixedseeds=0
discover=0
listenonion=0

[regtest]
connect=0
rpcbind=127.0.0.1
rpcallowip=127.0.0.1
rpcport=28443
# A fresh private chain has no usable fee estimates for the demo transfer.
fallbackfee=0.00001000
"""


class LabError(RuntimeError):
    """A failed prerequisite or operation; safe to display to the operator."""


class RpcError(LabError):
    def __init__(self, method: str, returncode: int, diagnostic: str):
        super().__init__(f"RPC {method} failed (exit {returncode}); inspect the local node log.")
        # Keep diagnostics internal: do not print cookies or arbitrary executable output.
        self.diagnostic = diagnostic

    @property
    def cannot_connect(self) -> bool:
        return "could not connect to the server" in self.diagnostic.lower()

    @property
    def missing_cookie(self) -> bool:
        diagnostic = self.diagnostic.lower()
        return ("could not locate rpc credentials" in diagnostic
                and "no authentication cookie could be found" in diagnostic)

    @property
    def warming_up(self) -> bool:
        return "error code: -28" in self.diagnostic.lower()


class LabController:
    def __init__(self, root: Path, bitcoin_cli: str = "bitcoin-cli", bitcoind: str = "bitcoind"):
        self.root = root.resolve()
        self.state = self.root / ".state"
        self.datadir = self.state / "node"
        self.config = self.datadir / "bitcoin.conf"
        self.marker = self.datadir / ".innovation-lab-owner.json"
        self.bitcoin_cli = bitcoin_cli
        self.bitcoind = bitcoind

    def _check_paths(self) -> None:
        for path in (self.state, self.datadir, self.config, self.marker):
            if path.is_symlink():
                raise LabError(f"Managed path must not be a symbolic link: {path.name}")
        for path in (self.state, self.datadir):
            if path.exists() and not path.is_dir():
                raise LabError(f"Managed directory is not a directory: {path.name}")

    def _check_owner(self) -> None:
        self._check_paths()
        try:
            owner = json.loads(self.marker.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise LabError("Datadir ownership is missing or invalid; refusing to use it.") from exc
        if owner != OWNER:
            raise LabError("Datadir is not owned by this regtest project.")

    def _assert_prepared(self) -> None:
        self._check_owner()
        try:
            existing = self.config.read_text(encoding="utf-8")
        except OSError as exc:
            raise LabError("Managed configuration is missing; run prepare-config.") from exc
        if existing != CONFIG:
            raise LabError("Managed configuration was changed; refusing to use it.")

    @staticmethod
    def _write_new(path: Path, text: str) -> None:
        # O_EXCL prevents silently overwriting an existing file or symlink.
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        descriptor = os.open(path, flags, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(text)

    def prepare_config(self) -> dict[str, Any]:
        self._check_paths()
        if self.datadir.exists() and any(self.datadir.iterdir()):
            self._check_owner()
        else:
            self.state.mkdir(mode=0o700, parents=True, exist_ok=True)
            self.datadir.mkdir(mode=0o700, exist_ok=True)
            self._write_new(self.marker, json.dumps(OWNER, sort_keys=True) + "\n")
        if not self.config.exists():
            self._write_new(self.config, CONFIG)
        self._assert_prepared()
        return {"prepared": True, "chain": "regtest", "datadir": str(self.datadir),
                "config": str(self.config), "rpc_endpoint": f"127.0.0.1:{RPC_PORT}"}

    def _base_args(self) -> list[str]:
        return ["-regtest", f"-datadir={self.datadir}", f"-conf={self.config}"]

    def _rpc(self, method: str, *params: str, wallet: str | None = None,
             timeout: float = RPC_TIMEOUT) -> Any:
        args = [self.bitcoin_cli, *self._base_args(), "-rpcconnect=127.0.0.1",
                f"-rpcport={RPC_PORT}", "-rpcclienttimeout=15"]
        if wallet is not None:
            if wallet not in (SENDER_WALLET, RECIPIENT_WALLET):
                raise LabError("Unknown project wallet.")
            args.append(f"-rpcwallet={wallet}")
        args.extend([method, *params])
        try:
            result = subprocess.run(args, capture_output=True, text=True, check=False,
                                    timeout=max(0.1, timeout), cwd=self.root)
        except FileNotFoundError as exc:
            raise LabError("bitcoin-cli was not found; install the pinned Bitcoin Core build.") from exc
        except subprocess.TimeoutExpired as exc:
            raise LabError(f"RPC {method} exceeded its bounded timeout.") from exc
        except OSError as exc:
            raise LabError("Could not execute bitcoin-cli.") from exc
        if result.returncode:
            raise RpcError(method, result.returncode, result.stderr)
        output = result.stdout.strip()
        try:
            return json.loads(output)
        except ValueError:
            return output

    def _require_regtest(self, timeout: float = RPC_TIMEOUT) -> dict[str, Any]:
        info = self._rpc("getblockchaininfo", timeout=timeout)
        if not isinstance(info, dict) or info.get("chain") != "regtest":
            raise LabError("RPC target is not regtest; refusing the operation.")
        return info

    def _require_isolated(self) -> dict[str, Any]:
        info = self._require_regtest()
        connections = self._rpc("getconnectioncount")
        peers = self._rpc("getpeerinfo")
        if type(connections) is not int or connections != 0 or peers != []:
            raise LabError("Node has peers or an unrecognized connection state; refusing the demo.")
        return info

    def _mutate(self, method: str, *params: str, wallet: str | None = None) -> Any:
        # Recheck immediately before each mutation, not just once at demo entry.
        self._require_isolated()
        return self._rpc(method, *params, wallet=wallet)

    def _is_offline(self, error: RpcError) -> bool:
        if error.cannot_connect:
            return True
        # A first-run CLI fails before connecting because bitcoind has not yet
        # created its cookie. Never treat rejected existing credentials as offline.
        cookie = self.datadir / "regtest" / ".cookie"
        return (error.missing_cookie and not cookie.exists() and not cookie.is_symlink()
                and not cookie.parent.is_symlink())

    def status(self) -> dict[str, Any]:
        self._assert_prepared()
        try:
            info = self._require_regtest()
        except RpcError as exc:
            if self._is_offline(exc):
                return {"running": False, "chain": "regtest",
                        "rpc_endpoint": f"127.0.0.1:{RPC_PORT}"}
            raise
        connections = self._rpc("getconnectioncount")
        return {"running": True, "chain": "regtest", "blocks": info.get("blocks"),
                "bestblockhash": info.get("bestblockhash"), "connections": connections,
                "rpc_endpoint": f"127.0.0.1:{RPC_PORT}"}

    @staticmethod
    def _terminate_child(process: subprocess.Popen[Any]) -> None:
        if process.poll() is not None:
            return
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)

    def start(self) -> dict[str, Any]:
        self.prepare_config()
        process = None
        try:
            self._require_isolated()
            return {"running": True, "chain": "regtest", "already_running": True}
        except RpcError as exc:
            if not (self._is_offline(exc) or exc.warming_up):
                raise
            launch = self._is_offline(exc)
        if launch:
            log_path = self.datadir / "controller-startup.log"
            if log_path.is_symlink():
                raise LabError("Startup log must not be a symbolic link.")
            flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            try:
                with os.fdopen(os.open(log_path, flags, 0o600), "ab") as log:
                    process = subprocess.Popen(
                        [self.bitcoind, *self._base_args(), "-daemon=0", "-server=1"],
                        stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                        cwd=self.root, start_new_session=True, close_fds=True)
            except FileNotFoundError as exc:
                raise LabError("bitcoind was not found; install the pinned Bitcoin Core build.") from exc
            except OSError as exc:
                raise LabError("Could not start bitcoind; inspect the local startup log.") from exc
        deadline = time.monotonic() + START_TIMEOUT
        try:
            while time.monotonic() < deadline:
                if process is not None and process.poll() is not None:
                    raise LabError("bitcoind exited during startup; inspect controller-startup.log.")
                try:
                    self._require_regtest(timeout=min(RPC_TIMEOUT, deadline - time.monotonic()))
                    self._require_isolated()
                    return {"running": True, "chain": "regtest", "already_running": not launch}
                except RpcError as exc:
                    if not (self._is_offline(exc) or exc.warming_up):
                        raise
                time.sleep(0.2)
            raise LabError("Node did not become ready within the startup timeout.")
        except BaseException:
            # Only terminate the process created by this invocation; never trust a PID file.
            if process is not None:
                self._terminate_child(process)
            raise

    def _ensure_wallet(self, name: str) -> None:
        loaded = self._rpc("listwallets")
        if not isinstance(loaded, list):
            raise LabError("Unexpected listwallets response.")
        if name not in loaded:
            directory = self._rpc("listwalletdir")
            if not isinstance(directory, dict) or not isinstance(directory.get("wallets"), list):
                raise LabError("Unexpected listwalletdir response.")
            existing = {item.get("name") for item in directory["wallets"] if isinstance(item, dict)}
            if name in existing:
                self._mutate("loadwallet", name)
            else:
                # Modern Bitcoin Core creates descriptor wallets by default; verify below.
                self._mutate("createwallet", name)
        info = self._rpc("getwalletinfo", wallet=name)
        if not isinstance(info, dict) or info.get("descriptors") is not True:
            raise LabError("Project wallet must be a descriptor wallet.")

    def demo(self) -> dict[str, Any]:
        self._assert_prepared()
        initial = self._require_isolated()
        self._ensure_wallet(SENDER_WALLET)
        self._ensure_wallet(RECIPIENT_WALLET)
        mining_address = self._mutate("getnewaddress", "mining", "bech32", wallet=SENDER_WALLET)
        self._mutate("generatetoaddress", "101", mining_address)
        recipient = self._mutate("getnewaddress", "demo-receipt", "bech32", wallet=RECIPIENT_WALLET)
        txid = self._mutate("sendtoaddress", recipient, "1.00000000", wallet=SENDER_WALLET)
        self._mutate("generatetoaddress", "1", mining_address)
        receipt = self._rpc("gettransaction", txid, wallet=RECIPIENT_WALLET)
        if not isinstance(receipt, dict) or type(receipt.get("confirmations")) is not int:
            raise LabError("Recipient wallet did not return a confirmed transaction record.")
        if receipt["confirmations"] < 1 or receipt.get("amount") != 1:
            raise LabError("Recipient transfer amount or confirmation check failed.")
        final = self._require_isolated()
        return {"chain": "regtest", "initial_height": initial.get("blocks"),
                "final_height": final.get("blocks"), "blocks_mined": 102,
                "sender_wallet": SENDER_WALLET, "recipient_wallet": RECIPIENT_WALLET,
                "recipient_address": recipient, "amount_btc": "1.00000000",
                "txid": txid, "confirmations": receipt["confirmations"], "connections": 0}

    def stop(self) -> dict[str, Any]:
        self._assert_prepared()
        self._require_regtest()
        self._rpc("stop")
        return {"chain": "regtest", "shutdown_requested": True}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bitcoin-cli", default="bitcoin-cli", help="Path to the Bitcoin Core CLI executable")
    parser.add_argument("--bitcoind", default="bitcoind", help="Path to the Bitcoin Core node executable")
    parser.add_argument("command", choices=("prepare-config", "start", "status", "demo", "stop"))
    args = parser.parse_args(argv)
    lab = LabController(Path(__file__).resolve().parent, args.bitcoin_cli, args.bitcoind)
    try:
        result = getattr(lab, args.command.replace("-", "_"))()
    except (LabError, OSError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}), file=sys.stderr)
        return 1
    print(json.dumps({"ok": True, **result}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
