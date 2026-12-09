#!/usr/bin/env python3
"""Observe three temporary Bitcoin Core regtest nodes on loopback.

This demonstrates local P2P connectivity, block relay, and passive health checks.
It does not add a consensus algorithm, establish security, or predict attacks.
Work is bounded to 120 seconds; cleanup has its own bounded process waits.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import ipaddress
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit

WORK_TIMEOUT = 120.0
RPC_TIMEOUT = 5.0
WALLET = "mesh_miner"
PROVENANCE = {"nodes": "IMPORTED", "mined_block_hashes": "IMPORTED", "mining_address": "IMPORTED",
              "assessment": "DERIVED", "elapsed_seconds": "DERIVED", "cleanup": "DERIVED"}


class MeshError(RuntimeError):
    pass


class RpcFailure(MeshError):
    pass


def loopback_peer(address: object) -> bool:
    """Validate a numeric peer endpoint without performing a DNS lookup."""
    try:
        parsed = urlsplit("//" + address)
        return parsed.port is not None and ipaddress.ip_address(parsed.hostname).is_loopback
    except (TypeError, ValueError):
        return False


def assess_snapshots(nodes: list[dict], expected_height: int = 3) -> dict:
    if (not isinstance(nodes, list) or len(nodes) != 3
            or any(not isinstance(node, dict) for node in nodes)
            or {node.get("index") for node in nodes} != {0, 1, 2}):
        raise MeshError("Expected three distinct node snapshots.")
    if any(not isinstance(node.get("getblockchaininfo"), dict)
           or not isinstance(node.get("getnetworkinfo"), dict)
           or not isinstance(node.get("getpeerinfo"), list)
           or type(node.get("p2p_port")) is not int for node in nodes):
        raise MeshError("Incomplete or invalid RPC snapshot schema.")
    ordered = sorted(nodes, key=lambda node: node["index"])
    chains = [node["getblockchaininfo"] for node in ordered]
    if any(chain.get("chain") != "regtest" for chain in chains):
        raise MeshError("Snapshot contains a non-regtest node.")
    peers = [node["getpeerinfo"] for node in ordered]
    if any(not isinstance(group, list) for group in peers):
        raise MeshError("Invalid peer snapshot.")
    if any(not isinstance(peer, dict) or not loopback_peer(peer.get("addr"))
           for group in peers for peer in group):
        raise MeshError("Observed a non-loopback or invalid peer endpoint.")
    heights = [chain.get("blocks") for chain in chains]
    tips = [chain.get("bestblockhash") for chain in chains]
    converged = (all(type(height) is int and height == expected_height for height in heights)
                 and all(isinstance(tip, str) and len(tip) == 64 for tip in tips)
                 and len(set(tips)) == 1)
    ring = all(any(peer.get("addr") == f"127.0.0.1:{ordered[(index + 1) % 3]['p2p_port']}"
                   and peer.get("inbound") is False for peer in group)
               for index, group in enumerate(peers))
    active = all(node["getnetworkinfo"].get("networkactive") is True
                 and node["getnetworkinfo"].get("connections") == len(peers[index])
                 and len(peers[index]) >= 2 for index, node in enumerate(ordered))
    return {"converged": converged, "height": heights[0] if converged else None,
            "shared_tip": tips[0] if converged else None, "loopback_peers_only": True,
            "directed_ring_observed": ring, "network_active": active,
            "healthy_for_this_demo": converged and ring and active,
            "interpretation": "Observed local connectivity and tip agreement; not a proof of security or new consensus."}


def wait_until(predicate, deadline: float, message: str) -> None:
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(min(0.1, max(0.0, deadline - time.monotonic())))
    raise MeshError(message)


def reserve_ports(count: int) -> list[socket.socket]:
    reservations = []
    try:
        for _ in range(count):
            reservation = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            reservations.append(reservation)
            reservation.bind(("127.0.0.1", 0))
        return reservations
    except BaseException:
        for reservation in reservations:
            reservation.close()
        raise


class MeshNode:
    def __init__(self, index: int, datadir: Path, p2p_port: int, rpc_port: int,
                 bitcoind: str, bitcoin_cli: str, deadline: float):
        self.index, self.datadir = index, datadir.resolve()
        self.p2p_port, self.rpc_port = p2p_port, rpc_port
        self.bitcoind, self.bitcoin_cli, self.deadline = bitcoind, bitcoin_cli, deadline
        self.process = None
        self.datadir.mkdir(mode=0o700)
        self.config = self.datadir / "bitcoin.conf"
        self.config.write_text(
            "regtest=1\nserver=1\ndaemon=0\nlisten=1\ndns=0\ndnsseed=0\nfixedseeds=0\n"
            "discover=0\nlistenonion=0\nonlynet=ipv4\npar=1\ndbcache=16\n"
            f"[regtest]\nconnect=0\nbind=127.0.0.1:{p2p_port}\nport={p2p_port}\n"
            f"rpcbind=127.0.0.1\nrpcallowip=127.0.0.1\nrpcport={rpc_port}\n", encoding="utf-8")
        self.config.chmod(0o600)

    def base_args(self) -> list[str]:
        return ["-regtest", f"-datadir={self.datadir}", f"-conf={self.config}"]

    def rpc(self, method: str, *params: str, wallet: str | None = None,
            until: float | None = None):
        remaining = (self.deadline if until is None else until) - time.monotonic()
        if remaining <= 0:
            raise MeshError("RPC deadline exhausted.")
        args = [self.bitcoin_cli, *self.base_args(), "-rpcconnect=127.0.0.1",
                f"-rpcport={self.rpc_port}", "-rpcclienttimeout=5"]
        if wallet is not None:
            if wallet != WALLET:
                raise MeshError("Only the fresh demo wallet is permitted.")
            args.append(f"-rpcwallet={wallet}")
        try:
            result = subprocess.run([*args, method, *params], capture_output=True, text=True,
                                    check=False, timeout=min(RPC_TIMEOUT, remaining))
        except subprocess.TimeoutExpired as error:
            raise MeshError(f"Node {self.index} RPC {method} timed out.") from error
        except OSError as error:
            raise MeshError("Could not execute bitcoin-cli.") from error
        if result.returncode:
            raise RpcFailure(f"Node {self.index} RPC {method} failed (exit {result.returncode}).")
        try:
            return json.loads(result.stdout)
        except ValueError:
            return result.stdout.strip()

    def require_regtest(self, until: float | None = None) -> dict:
        info = self.rpc("getblockchaininfo", until=until)
        if not isinstance(info, dict) or info.get("chain") != "regtest":
            raise MeshError("RPC node is not regtest; refusing mutation.")
        return info

    def mutate(self, method: str, *params: str, wallet: str | None = None,
               until: float | None = None):
        self.require_regtest(until=until)
        return self.rpc(method, *params, wallet=wallet, until=until)

    def start(self) -> None:
        with (self.datadir / "startup.log").open("ab") as log:
            self.process = subprocess.Popen([self.bitcoind, *self.base_args()], stdin=subprocess.DEVNULL,
                                            stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
        ready_deadline = min(self.deadline, time.monotonic() + 30)
        def ready():
            if self.process.poll() is not None:
                raise MeshError(f"Node {self.index} exited during startup.")
            try:
                self.require_regtest(until=ready_deadline)
                return True
            except RpcFailure:
                return False
        wait_until(ready, ready_deadline, f"Node {self.index} startup timed out.")

    def snapshot(self) -> dict:
        return {"index": self.index, "p2p_port": self.p2p_port, "rpc_port": self.rpc_port,
                "getblockchaininfo": self.require_regtest(),
                "getnetworkinfo": self.rpc("getnetworkinfo"), "getpeerinfo": self.rpc("getpeerinfo")}

    def close(self) -> None:
        if self.process is None or self.process.poll() is not None:
            return
        try:
            self.mutate("stop", until=time.monotonic() + 2)
        except MeshError:
            pass
        try:
            self.process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            self.process.terminate()  # Only the Popen handle created by this run.
            try:
                self.process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=2)


def run_demo(bitcoind: str, bitcoin_cli: str, output: Path) -> dict:
    if output.exists() or output.is_symlink():
        raise MeshError("Output already exists; refusing to overwrite it.")
    if not output.parent.is_dir():
        raise MeshError("Output parent directory must already exist.")
    began = time.monotonic()
    deadline = began + WORK_TIMEOUT
    created_at = datetime.now(timezone.utc).isoformat()
    nodes, reservations = [], []
    with tempfile.TemporaryDirectory(prefix=".mesh-", dir=Path(__file__).resolve().parent) as folder:
        try:
            reservations = reserve_ports(6)
            ports = [reservation.getsockname()[1] for reservation in reservations]
            for index in range(3):
                node = MeshNode(index, Path(folder) / f"node{index}", ports[index * 2],
                                ports[index * 2 + 1], bitcoind, bitcoin_cli, deadline)
                nodes.append(node)
                for reservation in reservations[index * 2:index * 2 + 2]:
                    reservation.close()
                node.start()
            for index, node in enumerate(nodes):
                node.mutate("addnode", f"127.0.0.1:{nodes[(index + 1) % 3].p2p_port}", "onetry")
            def ring_ready():
                snapshots = [node.snapshot() for node in nodes]
                health = assess_snapshots(snapshots, expected_height=0)
                return health["directed_ring_observed"] and health["network_active"]
            wait_until(ring_ready, min(deadline, time.monotonic() + 30), "Local ring did not connect.")
            nodes[0].mutate("createwallet", WALLET)
            wallet_info = nodes[0].rpc("getwalletinfo", wallet=WALLET)
            if not isinstance(wallet_info, dict) or wallet_info.get("descriptors") is not True:
                raise MeshError("Fresh wallet is not a descriptor wallet.")
            address = nodes[0].mutate("getnewaddress", "mesh-mining", "bech32", wallet=WALLET)
            mined = nodes[0].mutate("generatetoaddress", "3", address)
            final_snapshots = []
            def converged():
                nonlocal final_snapshots
                final_snapshots = [node.snapshot() for node in nodes]
                return assess_snapshots(final_snapshots)["healthy_for_this_demo"]
            wait_until(converged, min(deadline, time.monotonic() + 30), "Nodes did not converge at height three.")
            report = {"schema_version": 1, "mode": "three_node_loopback_regtest", "created_at_utc": created_at,
                      "provenance": PROVENANCE.copy(),
                      "source_recording_scope": "18:43–20:20: mesh participation and defensive monitoring goals",
                      "mined_block_hashes": mined, "mining_address": address,
                      "nodes": final_snapshots, "assessment": assess_snapshots(final_snapshots)}
        finally:
            for reservation in reservations:
                reservation.close()
            cleanup_error = None
            for node in reversed(nodes):
                try:
                    node.close()
                except (OSError, subprocess.SubprocessError) as error:
                    cleanup_error = error
            if cleanup_error is not None:
                raise MeshError("A task-owned node did not stop within its cleanup timeout.") from cleanup_error
    report["cleanup"] = {"owned_processes_stopped": len(nodes), "temporary_datadirs_removed": True}
    report["elapsed_seconds"] = round(time.monotonic() - began, 3)
    with output.open("x", encoding="utf-8") as handle:
        handle.write(json.dumps(report, indent=2) + "\n")
    return report


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["demo"])
    parser.add_argument("--bitcoind", default="bitcoind")
    parser.add_argument("--bitcoin-cli", default="bitcoin-cli")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        report = run_demo(args.bitcoind, args.bitcoin_cli, args.output)
    except (MeshError, OSError) as error:
        print(json.dumps({"ok": False, "error": str(error)}), file=sys.stderr)
        return 1
    print(json.dumps({"ok": True, "output": str(args.output), "assessment": report["assessment"],
                      "cleanup": report["cleanup"]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
