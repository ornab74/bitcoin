// Copyright (c) 2026 The Bitcoin Innovation Lab contributors
// Distributed under the MIT software license, see the accompanying COPYING.
#ifndef BITCOIN_CONSENSUS_LABSPLIT_H
#define BITCOIN_CONSENSUS_LABSPLIT_H

#include <chain.h>
#include <consensus/params.h>
#include <primitives/transaction.h>

inline bool LabSplitActive(const Consensus::Params& params, int height)
{
    return params.lab_split && height >= params.lab_split->height;
}

inline bool LabSplitDomainValid(const CTransaction& tx, const Consensus::Params& params, int height)
{
    if (!LabSplitActive(params, height)) return tx.split_domain.IsNull();
    return tx.split_domain == params.lab_split->chain_id;
}

inline bool LabSplitAncestorValid(const Consensus::Params& params, const CBlockIndex* prev)
{
    const int height = prev ? prev->nHeight + 1 : 0;
    if (!LabSplitActive(params, height)) return true;
    if (!prev) return false;
    const CBlockIndex* anchor = prev->GetAncestor(params.lab_split->height - 1);
    return anchor && anchor->GetBlockHash() == params.lab_split->anchor;
}

#endif // BITCOIN_CONSENSUS_LABSPLIT_H
