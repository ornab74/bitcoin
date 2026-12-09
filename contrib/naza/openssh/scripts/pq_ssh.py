#!/usr/bin/env python3
"""Require supported hybrid PQ key exchange for a direct OpenSSH connection.

This is a policy wrapper, not a cryptographic implementation. See
docs/post-quantum-ssh.md for host-key enrollment, server rollout and limits.
"""

import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import threading


PQ_KEX = (
    "mlkem768x25519-sha256",
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
)
CIPHER = "aes256-gcm@openssh.com"
PQ_SIGNATURE = "ssh-mldsa44-ed25519"
MAX_CHECK_STDERR = 128 * 1024
MAX_REPORTED_HANDSHAKES = 8


class PolicyError(Exception):
    """A required capability, input or verification is unavailable."""


def ssh_binary():
    binary = shutil.which("ssh")
    if not binary:
        raise PolicyError("OpenSSH ssh was not found on PATH.")
    return str(Path(binary).resolve())


def query(binary, kind):
    result = subprocess.run(
        [binary, "-Q", kind], capture_output=True, text=True,
        errors="replace", timeout=10, check=False,
    )
    if result.returncode:
        raise PolicyError("The local SSH client cannot report " + kind + ".")
    return set(result.stdout.splitlines())


def capabilities(binary):
    kex = query(binary, "kex")
    ciphers = query(binary, "cipher")
    host_signatures = query(binary, "HostKeyAlgorithms")
    user_signatures = query(binary, "PubkeyAcceptedAlgorithms")
    return {
        "hybrid_pq_kex": [name for name in PQ_KEX if name in kex],
        "aes256_gcm": CIPHER in ciphers,
        "hybrid_pq_host_signatures": PQ_SIGNATURE in host_signatures,
        "hybrid_pq_user_signatures": PQ_SIGNATURE in user_signatures,
        "host_signature_algorithms": sorted(host_signatures),
    }


def select_policy(caps, require_pq_signatures=False):
    # Preserve our preference order and never copy arbitrary query output into
    # an SSH option. An empty intersection must never mean "use defaults".
    kex = [name for name in PQ_KEX if name in caps["hybrid_pq_kex"]]
    if not kex:
        raise PolicyError("No approved hybrid PQ key exchange is supported locally.")
    if not caps["aes256_gcm"]:
        raise PolicyError("The local SSH client does not support AES-256-GCM.")
    if require_pq_signatures and not (
        caps["hybrid_pq_host_signatures"] and caps["hybrid_pq_user_signatures"]
    ):
        raise PolicyError("Hybrid PQ host and user signatures are unavailable locally.")
    return kex


def host_value(value):
    try:
        ipaddress.ip_address(value)
        # Scoped IPv6 identifiers can become option/token syntax; use an
        # ordinary IP address or DNS hostname for this direct-connection tool.
        if "%" not in value:
            return value
    except ValueError:
        pass
    if (
        len(value) <= 253
        and re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9.])?", value)
        and all(label and len(label) <= 63 for label in value.rstrip(".").split("."))
    ):
        return value
    raise argparse.ArgumentTypeError("Use a plain IP address or DNS hostname, without a username or options.")


def user_value(value):
    if re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}", value):
        return value
    raise argparse.ArgumentTypeError("Use a simple SSH account name, without shell characters.")


def port_value(value):
    try:
        number = int(value)
        if 1 <= number <= 65535:
            return number
    except ValueError:
        pass
    raise argparse.ArgumentTypeError("Port must be between 1 and 65535.")


def existing_path(value):
    path = Path(value).expanduser().resolve()
    # OpenSSH expands percent/dollar tokens and parses quoted option values.
    # Refuse these path spellings rather than silently enrolling another file.
    text = path.as_posix()
    if any(char in text for char in ('"', "\\", "%", "$")) or any(
        ord(char) < 32 or ord(char) == 127 for char in text
    ):
        raise PolicyError("Credential paths cannot contain quotes, backslashes, tokens or control characters.")
    if not path.is_file() or path.stat().st_size == 0:
        raise PolicyError("An existing, nonempty identity file and verified known-hosts file are required.")
    return text


def build_command(binary, args, caps):
    kex = select_policy(caps, args.require_pq_signatures)
    host = host_value(args.host)
    user = user_value(args.user)
    port = port_value(str(args.port))
    identity = existing_path(args.identity)
    known_hosts = existing_path(args.known_hosts)
    options = [
        "KexAlgorithms=" + ",".join(kex),
        "Ciphers=" + CIPHER,
        "StrictHostKeyChecking=yes",
        'UserKnownHostsFile="' + known_hosts + '"',
        "GlobalKnownHostsFile=none",
        "VerifyHostKeyDNS=no",
        "UpdateHostKeys=no",
        "ControlMaster=no",
        "ControlPersist=no",
        "ForwardAgent=no",
        "ForwardX11=no",
        "ClearAllForwardings=yes",
        "PermitLocalCommand=no",
        "Compression=no",
        "IdentitiesOnly=yes",
        "PreferredAuthentications=publickey",
        "PasswordAuthentication=no",
        "KbdInteractiveAuthentication=no",
        "GSSAPIAuthentication=no",
        "HostbasedAuthentication=no",
        "ConnectTimeout=15",
        "ConnectionAttempts=1",
    ]
    if args.require_pq_signatures:
        options += [
            "HostKeyAlgorithms=" + PQ_SIGNATURE,
            "PubkeyAcceptedAlgorithms=" + PQ_SIGNATURE,
        ]
    # -F suppresses both user and system configuration: no inherited proxy,
    # Match exec, RemoteCommand, SendEnv or weaker aliases. -S none prevents
    # reuse of a previously authenticated/classical connection.
    argv = [binary, "-F", os.devnull, "-S", "none"]
    for option in options:
        argv += ["-o", option]
    argv += ["-p", str(port), "-l", user, "-i", identity]
    if args.action == "check":
        argv += ["-v", "-T", "-o", "BatchMode=yes", "--", host, "true"]
    else:
        argv += ["--", host]
    return argv


def run_check(command, timeout=30, max_stderr=MAX_CHECK_STDERR):
    """Capture bounded diagnostics; discard all remote stdout.

    A worker drains stderr while the parent enforces the total deadline. A
    remote banner can reach stderr, so neither an unbounded communicate()
    buffer nor a temporary file is suitable here.
    """
    process = subprocess.Popen(
        command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    diagnostic = bytearray()
    overflow = threading.Event()
    reader_failed = threading.Event()

    def read_diagnostics():
        try:
            while True:
                block = process.stderr.read1(8192)
                if not block:
                    break
                if len(diagnostic) + len(block) > max_stderr:
                    overflow.set()
                    process.kill()
                    break
                diagnostic.extend(block)
        except OSError:
            reader_failed.set()

    reader = threading.Thread(target=read_diagnostics, daemon=True)
    reader.start()
    try:
        process.wait(timeout=timeout)
    except (subprocess.TimeoutExpired, KeyboardInterrupt):
        process.kill()
        process.wait()
        raise
    finally:
        reader.join(timeout=1)
        # Do not block on closing a BufferedReader while its worker is still
        # reading. The trusted native client should leave no inherited pipe.
        if not reader.is_alive():
            process.stderr.close()
    if reader.is_alive() or reader_failed.is_set():
        raise PolicyError("SSH diagnostic capture did not complete safely.")
    if overflow.is_set():
        raise PolicyError("SSH diagnostic output exceeded the permitted limit.")
    return process.returncode, diagnostic.decode("utf-8", errors="replace")


def summarize_handshake(log, returncode, require_pq_signatures=False,
                        supported_host_signatures=()):
    """Read selected algorithms, never accept names from proposal listings.

    This is diagnostic evidence from the local OpenSSH process, not remote
    attestation. The command's allowlists enforce policy before sending data.
    Raw diagnostic lines (which can contain identities/addresses) are omitted.
    """
    kex = re.findall(r"^debug1: kex: algorithm: (\S+)\s*$", log, re.MULTILINE)
    host_keys = re.findall(r"^debug1: kex: host key algorithm: (\S+)\s*$", log, re.MULTILINE)
    directions = {}
    for direction in ("server->client", "client->server"):
        directions[direction] = re.findall(
            r"^debug1: kex: " + re.escape(direction)
            + r" cipher: (\S+) MAC: \S+ compression: (\S+)\s*$",
            log, re.MULTILINE,
        )
    authenticated = bool(re.search(
        r'^Authenticated to .+ using "publickey"\.\s*$', log, re.MULTILINE,
    ))
    complete = bool(kex) and len(host_keys) == len(kex) and all(
        len(records) == len(kex) for records in directions.values()
    )
    supported_host_signatures = frozenset(supported_host_signatures)
    crypto_ok = (
        complete
        and all(name in PQ_KEX for name in kex)
        and all(name in supported_host_signatures for name in host_keys)
        and all(cipher == CIPHER and compression == "none"
                for records in directions.values() for cipher, compression in records)
        and (not require_pq_signatures or all(name == PQ_SIGNATURE for name in host_keys))
    )
    passed = returncode == 0 and authenticated and crypto_ok
    return {
        "status": "verified" if passed else "not_verified",
        "scope": "fresh_direct_ssh_connection",
        "authenticated_with_public_key": authenticated,
        "handshakes_observed": len(kex),
        "selected_kex": [name if name in PQ_KEX else "unrecognized"
                         for name in kex[:MAX_REPORTED_HANDSHAKES]],
        "selected_host_key_algorithms": [
            name if name in supported_host_signatures else "unrecognized"
            for name in host_keys[:MAX_REPORTED_HANDSHAKES]
        ],
        "selected_ciphers": {name: [item[0] if item[0] == CIPHER else "unrecognized"
                                     for item in records[:MAX_REPORTED_HANDSHAKES]]
                             for name, records in directions.items()},
        "pq_signatures_required": require_pq_signatures,
        "remote_check_exit_status": returncode,
        "detail": (
            "The fresh connection met the requested SSH transport policy."
            if passed else
            "Verification failed. Check host-key enrollment, key authentication, server algorithms and network access; do not weaken the policy."
        ),
    }


def parser():
    result = argparse.ArgumentParser(description=__doc__)
    commands = result.add_subparsers(dest="action", required=True)
    commands.add_parser("info", help="Report local capability; make no network connection.")
    for action in ("check", "connect"):
        command = commands.add_parser(action, help=(
            "Open a fresh connection, execute only true and report selected algorithms."
            if action == "check" else "Open an interactive session with required PQ KEX."
        ))
        command.add_argument("--host", required=True, type=host_value)
        command.add_argument("--user", required=True, type=user_value)
        command.add_argument("--port", type=port_value, default=22)
        command.add_argument("--identity", required=True)
        command.add_argument("--known-hosts", required=True,
                             help="File containing independently verified server public keys.")
        command.add_argument("--require-pq-signatures", action="store_true",
                             help="Restrict host/user signatures to ssh-mldsa44-ed25519; the server must require public-key authentication.")
    return result


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        binary = ssh_binary()
        caps = capabilities(binary)
        if args.action == "info":
            caps["scope"] = "local_capabilities_only_not_a_connection_test"
            print(json.dumps(caps, indent=2))
            return 0
        command = build_command(binary, args, caps)
        if args.action == "connect":
            # Keep native interactive prompts and terminal behavior. There is
            # deliberately no API for passing arbitrary SSH options/commands.
            os.execv(binary, command)
            return 1  # execv returns only by raising an exception.
        returncode, diagnostics = run_check(command)
        report = summarize_handshake(
            diagnostics, returncode, args.require_pq_signatures,
            caps["host_signature_algorithms"],
        )
        print(json.dumps(report, indent=2))
        return 0 if report["status"] == "verified" else 1
    except (PolicyError, OSError, ValueError, subprocess.TimeoutExpired) as exc:
        # OS/subprocess errors can embed paths or raw diagnostics; avoid
        # printing their payload. PolicyError messages are fixed strings.
        detail = str(exc) if isinstance(exc, PolicyError) else "Local SSH operation failed or timed out."
        print(json.dumps({"status": "not_verified", "detail": detail}, indent=2))
        return 1


if __name__ == "__main__":
    sys.exit(main())
