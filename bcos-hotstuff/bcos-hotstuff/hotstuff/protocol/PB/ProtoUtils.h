#pragma once
#include "bcos-hotstuff/hotstuff/protocol/proto/HOTSTUFF.pb.h"
#include "bcos-hotstuff/hotstuff/utilities/HotstuffQuorumCert.h"
#include "bcos-hotstuff/hotstuff/utilities/HotstuffSyncInfo.h"
#include "bcos-crypto/interfaces/crypto/CommonType.h"
#include <bcos-utilities/Common.h>

namespace bcos
{
namespace consensus
{
namespace hotpb = ::bcos::consensus::pb;
inline void toPB(const QuorumCert& in, hotpb::QuorumCert* out){
    out->set_view(in.view());
    out->set_index(in.index());  // 关键修复：序列化 index 字段
    out->set_blockhash(in.hash().data(), bcos::crypto::HashType::SIZE);
    auto agg = in.aggregatedSignature();
    if (!agg.empty())
    {
        out->set_aggregatedsignature(reinterpret_cast<const char*>(agg.data()),
                                        static_cast<int>(agg.size()));
    }
    for (auto idx : in.signerIndices()) { out->add_signerindices(static_cast<int64_t>(idx)); }
    out->set_totalweight(in.totalWeight());
}

inline QuorumCert fromPB(const hotpb::QuorumCert& in)
{
    QuorumCert qc;
    qc.setView(static_cast<ViewType>(in.view()));
    qc.setIndex(static_cast<bcos::protocol::BlockNumber>(in.index()));  // 关键修复：反序列化 index 字段
    if (in.blockhash().size() == static_cast<int>(bcos::crypto::HashType::SIZE))
    {
        qc.setHash(bcos::crypto::HashType(reinterpret_cast<const byte*>(in.blockhash().data()),
                                            bcos::crypto::HashType::SIZE));
    }else{
        qc.setHash(bcos::crypto::HashType());
    }
    if (!in.aggregatedsignature().empty())
    {
        qc.setAggregatedSignature(
            bcos::bytesConstRef(reinterpret_cast<const byte*>(in.aggregatedsignature().data()),
                                in.aggregatedsignature().size()));
    }
    std::vector<IndexType> idxs;
    idxs.reserve(in.signerindices_size());
    for (int i = 0; i < in.signerindices_size(); ++i)
    {
        idxs.push_back(static_cast<IndexType>(in.signerindices(i)));
    }
    qc.setSignerIndices(std::move(idxs));
    qc.setTotalWeight(in.totalweight());
    return qc;
}

inline void toPB(const TimeoutCert& in, hotpb::TimeoutCert* out){
    out->set_view(in.view());
    toPB(in.highQC(), out->mutable_highqc());

    auto agg = in.aggregatedSignature();
    if (!agg.empty())
    {
        out->set_aggregatedsignature(reinterpret_cast<const char*>(agg.data()),
                                        static_cast<int>(agg.size()));
    }

    out->clear_signerindices();
    for (auto idx : in.signerIndices()) out->add_signerindices((int64_t)idx);
}

inline TimeoutCert fromPB(const hotpb::TimeoutCert& in)
{
    TimeoutCert tc;
    tc.setView(static_cast<ViewType>(in.view()));
    tc.setHighQC(fromPB(in.highqc()));

    if (!in.aggregatedsignature().empty())
        tc.setAggregatedSignature(bcos::bytesConstRef(
            reinterpret_cast<byte const*>(in.aggregatedsignature().data()),
            in.aggregatedsignature().size()));
    tc.clearSignerIndices();
    for (int i = 0; i < in.signerindices_size(); ++i)
    {
        tc.addSignerIndex(static_cast<IndexType>(in.signerindices(i)));
    }
    return tc;
}

inline void toPB(const SyncInfo& in, hotpb::SyncInfo* out)
{
    toPB(in.highQC(), out->mutable_highqc());
    if (in.lockedQC())    toPB(*in.lockedQC(),    out->mutable_lockedqc());
    if (in.commitQC())    toPB(*in.commitQC(),    out->mutable_commitqc());
    if (in.timeoutCert()) toPB(*in.timeoutCert(), out->mutable_timeoutcert());
}

inline SyncInfo fromPB(const hotpb::SyncInfo& in)
{
    SyncInfo s;
    if (in.has_highqc())      s.setHighQC(fromPB(in.highqc()));
    if (in.has_lockedqc())    s.setLockedQC(fromPB(in.lockedqc()));
    if (in.has_commitqc())    s.setCommitQC(fromPB(in.commitqc()));
    if (in.has_timeoutcert()) s.setTimeoutCert(fromPB(in.timeoutcert()));
    return s;
}


}
}
