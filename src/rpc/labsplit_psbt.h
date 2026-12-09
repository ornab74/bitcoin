// Copyright (c) 2026 The Bitcoin Innovation Lab contributors
// Distributed under the MIT software license, see the accompanying COPYING.
#ifndef BITCOIN_RPC_LABSPLIT_PSBT_H
#define BITCOIN_RPC_LABSPLIT_PSBT_H

#include <consensus/labsplit.h>
#include <interfaces/chain.h>
#include <node/context.h>
#include <psbt.h>
#include <rpc/protocol.h>
#include <rpc/server_util.h>
#include <rpc/util.h>
#include <validation.h>

/** Local wallet policy at the observed next-block height, not a consensus rule. */
inline std::optional<LabSplitPSBTContext> ActiveLabSplitPSBTContext(const node::NodeContext& node)
{
    ChainstateManager& chainman = EnsureChainman(node);
    LOCK(cs_main);
    const auto& params = chainman.GetConsensus();
    const CBlockIndex* tip = chainman.ActiveChain().Tip();
    const int next_height = tip ? tip->nHeight + 1 : 0;
    if (!LabSplitActive(params, next_height)) return std::nullopt;
    if (!LabSplitAncestorValid(params, tip)) throw JSONRPCError(RPC_INVALID_PARAMETER, "Lab split PSBT ancestry is not established");
    return LabSplitPSBTContext{1, static_cast<uint32_t>(params.lab_split->height), params.lab_split->anchor, params.lab_split->chain_id};
}

inline std::optional<LabSplitPSBTContext> ActiveLabSplitPSBTContext(interfaces::Chain& chain)
{
    LabSplitPSBTContext context;
    bool active{false}, ancestry_valid{false};
    if (!chain.getLabSplitPSBTContext(context, active, ancestry_valid) || !active) return std::nullopt;
    if (!ancestry_valid) throw JSONRPCError(RPC_INVALID_PARAMETER, "Lab split PSBT ancestry is not established");
    return context;
}

inline void CheckActiveLabSplitPSBT(const PartiallySignedTransaction& psbt, const node::NodeContext& node)
{
    if (!psbt.CheckLabSplitConsistency()) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid lab split PSBT context or UTXO data");
    if (psbt.m_lab_split != ActiveLabSplitPSBTContext(node)) throw JSONRPCError(RPC_INVALID_PARAMETER, "PSBT context differs from the active lab split signing context");
}

inline void CheckActiveLabSplitPSBT(const PartiallySignedTransaction& psbt, interfaces::Chain& chain)
{
    if (!psbt.CheckLabSplitConsistency()) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid lab split PSBT context or UTXO data");
    if (psbt.m_lab_split != ActiveLabSplitPSBTContext(chain)) throw JSONRPCError(RPC_INVALID_PARAMETER, "PSBT context differs from the active lab split signing context");
}

#endif // BITCOIN_RPC_LABSPLIT_PSBT_H
