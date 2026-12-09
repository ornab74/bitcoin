#!/usr/bin/env python3
"""Run the real-node transfer, commitment, tamper, and reorganization checks.

Explicitly mutates only this project's private regtest node. Test blocks and
wallet state remain in the project datadir. A node started here is stopped here;
an already running project node is left running. Never run with live funds.
"""
from __future__ import annotations

import argparse
import copy
import json
from pathlib import Path
import time

import anchorctl
import oraclelab
from labctl import LabController, LabError


def run(output: Path, bitcoin_cli: str, bitcoind: str) -> dict:
    if output.exists() or output.is_symlink():
        raise ValueError("Choose a new output directory for this integration run")
    output.mkdir(parents=True)
    report = {"scope": "actual private regtest integration", "checks": {},
              "physical_claim_verified": False, "success": False}
    report_path = output / "report.json"
    root = Path(__file__).resolve().parent
    lab = LabController(root, bitcoin_cli, bitcoind)
    started_here = False
    run_error = None

    def save():
        report_path.write_text(json.dumps(report, indent=2) + "\n")

    try:
        report["startup"] = lab.start()
        started_here = not report["startup"]["already_running"]
        save()
        report["transfer"] = lab.demo()
        report["checks"]["real_transfer_confirmed"] = True
        save()
        record = oraclelab.make_record()
        anchorctl.write_new(output / "experiment.json", record)
        receipt = anchorctl.anchor(lab, record)
        anchorctl.write_new(output / "anchor-receipt.json", receipt)
        report["anchor"] = anchorctl.verify_anchor(lab, record, receipt)
        report["checks"]["real_psbt_sign_send_mine_verify"] = True
        save()
        different = oraclelab.make_record(seed=8)
        try:
            anchorctl.verify_anchor(lab, different, receipt)
        except ValueError as exc:
            report["checks"]["different_record_rejected"] = str(exc)
        else:
            raise AssertionError("Different record accepted")
        wrong_context = copy.deepcopy(record)
        wrong_context["context"]["chain"] = "main"
        try:
            anchorctl.verify_anchor(lab, wrong_context, receipt)
        except ValueError as exc:
            report["checks"]["wrong_context_rejected"] = str(exc)
        else:
            raise AssertionError("Wrong context accepted")
        save()
        invalidation_error = None
        try:
            # A timeout can arrive after the node has already invalidated it.
            # Begin recovery coverage before issuing the mutation.
            lab._mutate("invalidateblock", receipt["blockhash"])
            if lab._rpc("getblockheader", receipt["blockhash"])["confirmations"] != -1:
                raise AssertionError("Expected inactive anchor block")
            try:
                anchorctl.verify_anchor(lab, record, receipt)
            except (LabError, ValueError) as exc:
                report["checks"]["inactive_block_rejected"] = str(exc)
            else:
                raise AssertionError("Inactive anchor accepted")
        except BaseException as exc:
            invalidation_error = exc
            raise
        finally:
            try:
                lab._mutate("reconsiderblock", receipt["blockhash"])
            except Exception as exc:
                report["restoration_error"] = str(exc)
                # Do not replace the original test/RPC failure with a cleanup error.
                if invalidation_error is None:
                    raise
        report["restored_anchor"] = anchorctl.verify_anchor(lab, record, receipt)
        report["checks"]["restored_active_chain_verified"] = True
        report["success"] = True
    except Exception as exc:
        run_error = exc
        report["error"] = str(exc)
        raise
    finally:
        if started_here:
            report["stopped"] = False
            shutdown_request_error = None
            last_status_error = None
            try:
                report["shutdown"] = lab.stop()
            except Exception as exc:
                shutdown_request_error = str(exc)
            # Even a failed stop RPC can have taken effect. Confirm the outcome
            # through the owned endpoint instead of treating that error as proof.
            for _ in range(30):
                time.sleep(0.2)
                try:
                    status = lab.status()
                    if isinstance(status, dict) and status.get("running") is False:
                        report["stopped"] = True
                        break
                except Exception as exc:
                    # A connection may close between stop and cookie removal.
                    last_status_error = str(exc)
            if not report["stopped"]:
                report["success"] = False
                report["shutdown_error"] = shutdown_request_error or "Node shutdown was not confirmed within the polling limit"
                if last_status_error is not None:
                    report["shutdown_status_error"] = last_status_error
            elif shutdown_request_error is not None:
                report["shutdown_request_error"] = shutdown_request_error
        elif report.get("startup", {}).get("already_running") is True:
            report["preexisting_node_left_running"] = True
        try:
            save()
        except Exception:
            if run_error is None:
                raise
    return report


def main() -> int:
    root = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--bitcoin-cli", default=str(root / ".work/bitcoin/build/bin/bitcoin-cli"))
    parser.add_argument("--bitcoind", default=str(root / ".work/bitcoin/build/bin/bitcoind"))
    args = parser.parse_args()
    try:
        result = run(args.output_dir, args.bitcoin_cli, args.bitcoind)
    except (LabError, ValueError, OSError, AssertionError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}))
        return 1
    print(json.dumps(result, indent=2))
    return 0 if result.get("success") is True else 1


if __name__ == "__main__":
    raise SystemExit(main())
