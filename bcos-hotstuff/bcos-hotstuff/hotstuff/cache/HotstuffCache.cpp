#include "HotstuffCache.h"


using namespace bcos;
using namespace bcos::consensus;

// ---------------- Proposal ----------------

void HotstuffCache::putProposal(HotstuffProposalInterface::Ptr p)
{
    if (!p) return;
    std::lock_guard<std::mutex> lock(m_mtx);
    m_propByHash[p->hash()] = p;
    m_propByIndex[p->index()] = p;
}

HotstuffProposalInterface::Ptr HotstuffCache::getProposalByHash(const bcos::crypto::HashType& h) const
{
    std::lock_guard<std::mutex> lock(m_mtx);
    auto it = m_propByHash.find(h);
    return (it == m_propByHash.end()) ? nullptr : it->second;
}

HotstuffProposalInterface::Ptr HotstuffCache::getProposalByIndex(IndexType idx) const
{
    std::lock_guard<std::mutex> lock(m_mtx);
    auto it = m_propByIndex.find(idx);
    return (it == m_propByIndex.end()) ? nullptr : it->second;
}

bool HotstuffCache::hasProposalByHash(const bcos::crypto::HashType& h) const
{
    std::lock_guard<std::mutex> lock(m_mtx);
    return m_propByHash.find(h) != m_propByHash.end();
}

void HotstuffCache::eraseProposalByIndex(IndexType idx)
{
    std::lock_guard<std::mutex> lock(m_mtx);
    auto it = m_propByIndex.find(idx);
    if (it != m_propByIndex.end() && it->second)
    {
        // 直接通过提案的哈希删除
        m_propByHash.erase(it->second->hash());
        m_propByIndex.erase(it);
    }
}

// ---------------- Votes（仅缓存计数/签名，QC 由 Aggregator 产出） ----------------

void HotstuffCache::addVote(VoteMsgInterface::Ptr v)
{
    if (!v) return;
    addVote(v, v->generatedFrom(), std::max<uint64_t>(1, v->weight()));
}

void HotstuffCache::addVote(VoteMsgInterface::Ptr v, IndexType sender, uint64_t w)
{
    if (!v) return;

    HsVoteKey key{v->view(), static_cast<IndexType>(v->index()), v->votedBlockHash()};
    bytes sig(v->voterSignature().begin(), v->voterSignature().end());

    std::lock_guard<std::mutex> lock(m_mtx);
    auto& bucket = m_voteBuckets[key];

    // 去重（一个 sender 对同一 (v,idx,hash) 只能投一次）
    if (!bucket.signers.insert(sender).second) { return; }

    bucket.totalWeight += w;
    if (!sig.empty()) { bucket.sigs.emplace_back(sender, std::move(sig)); }
}

// ---------------- NewView 聚合 ----------------

HsNewViewResult HotstuffCache::addNewView(HotstuffNewViewMsgInterface::Ptr nv)
{
    HsNewViewResult out;
    if (!nv) return out;

    std::lock_guard<std::mutex> lock(m_mtx);
    HsViewKey key{nv->view()};
    auto& b = m_newViewBuckets[key];

    // 合并 SyncInfo（即使已经达到 quorum，也要更新 merged 以获取更高的 QC）
    mergeSyncInfo(b.merged, nv->syncInfo());

    // 如果这个 view 已经触发过 quorum 回调，不再重复触发
    // 但仍然返回当前状态（count 和 merged）
    if (b.quorumReached)
    {
        out.count = b.replicas.size();
        out.merged = b.merged;
        out.reached = false;  // 关键：不再触发回调
        return out;
    }

    // 去重
    if (!b.replicas.insert(nv->generatedFrom()).second)
    {
        out.count = b.replicas.size();
        out.merged = b.merged;
        out.reached = false;  // 重复消息不触发
        return out;
    }

    out.count = b.replicas.size();
    out.merged = b.merged;
    
    HOTSTUFF_LOG(INFO) << "[Cache.addNewView] NewView counted"
                       << LOG_KV("from", nv->generatedFrom())
                       << LOG_KV("view", nv->view())
                       << LOG_KV("count", b.replicas.size())
                       << LOG_KV("threshold", m_quorum);
    
    // 首次达到 quorum 时触发，并标记已触发
    if (b.replicas.size() >= m_quorum)
    {
        out.reached = true;
        b.quorumReached = true;  // 标记：后续不再触发回调
    }
    
    return out;
}

// ---------------- Timeout → TC 聚合 ----------------

std::optional<QuorumCert> HotstuffCache::addTimeout(TimeoutMsgInterface::Ptr t)
{
    if (!t) return std::nullopt;
    return addTimeout(std::move(t), t->generatedFrom(), 1);
}

std::optional<QuorumCert> HotstuffCache::addTimeout(TimeoutMsgInterface::Ptr t, IndexType sender, uint64_t w)
{
    if (!t) return std::nullopt;

    HsViewKey key{t->view()};
    bytes sig(t->timeoutSignature().begin(), t->timeoutSignature().end());

    std::lock_guard<std::mutex> lock(m_mtx);
    auto& b = m_timeoutBuckets[key];

    if (!b.signers.insert(sender).second) { return std::nullopt; }

    b.totalWeight += w;
    if (!sig.empty()) { b.sigs.emplace_back(sender, std::move(sig)); }

    if (!b.tcReady && b.totalWeight >= m_quorum)
    {
        // TC 的 blockHash 可置零（Zero Hash）；index 若需携带 hint，可由上层决定
        bcos::crypto::HashType zero;
        fillQC(b.tc, key.view, /*index*/ 0, zero, b.sigs, b.totalWeight);
        b.tcReady = true;
        return b.tc;
    }
    return std::nullopt;
}

// ---------------- GC ----------------

void HotstuffCache::shrinkTo(IndexType committedHeight)
{
    std::lock_guard<std::mutex> lock(m_mtx);
    IndexType minKept = 0;
    if (committedHeight > 0 && committedHeight > (IndexType)m_keepWindow)
    {
        minKept = committedHeight - (IndexType)m_keepWindow;
    }

    // proposals
    for (auto it = m_propByIndex.begin(); it != m_propByIndex.end(); )
    {
        if (it->first < minKept)
        {
            // 同步删 hash map
            if (it->second) m_propByHash.erase(it->second->hash());  // O(1)
            it = m_propByIndex.erase(it);
        }
        else ++it;
    }

    // vote buckets
    for (auto it = m_voteBuckets.begin(); it != m_voteBuckets.end(); )
    {
        if (it->first.index < minKept) it = m_voteBuckets.erase(it);
        else ++it;
    }
}

void HotstuffCache::shrinkToView(ViewType currentView)
{
    std::lock_guard<std::mutex> lock(m_mtx);

    // 计算保留的最小视图号
    ViewType minKeptView = 0;
    if (currentView > m_viewKeepWindow)
    {
        minKeptView = currentView - m_viewKeepWindow;
    }

    // 清理过期的 timeout buckets
    for (auto it = m_timeoutBuckets.begin(); it != m_timeoutBuckets.end(); )
    {
        if (it->first.view < minKeptView)
            it = m_timeoutBuckets.erase(it);
        else
            ++it;
    }

    // 清理过期的 newView buckets
    for (auto it = m_newViewBuckets.begin(); it != m_newViewBuckets.end(); )
    {
        if (it->first.view < minKeptView)
            it = m_newViewBuckets.erase(it);
        else
            ++it;
    }

    // 同时清理过期视图的 vote buckets（基于视图号）
    for (auto it = m_voteBuckets.begin(); it != m_voteBuckets.end(); )
    {
        if (it->first.view < minKeptView)
            it = m_voteBuckets.erase(it);
        else
            ++it;
    }
}

size_t HotstuffCache::voteCount(ViewType v, IndexType idx, const bcos::crypto::HashType& h) const
{
    std::lock_guard<std::mutex> lock(m_mtx);
    HsVoteKey key{v, idx, h};
    auto it = m_voteBuckets.find(key);
    return (it == m_voteBuckets.end()) ? 0 : it->second.signers.size();
}

// ---------------- Helpers ----------------

void HotstuffCache::mergeSyncInfo(SyncInfo& base, const SyncInfo& in)
{
    auto better = [](const QuorumCert& a, const QuorumCert& b) {
        if (a.view() != b.view()) return a.view() < b.view();
        return a.index() < b.index();
    };
    auto betterTC = [](const TimeoutCert& a, const TimeoutCert& b) {
        return a.view() < b.view();
    };

    // highQC 必须存在（你的 SyncInfo::valid() 等价于 highQC 非空）
    if (in.valid())
    {
        if (!base.valid() || better(base.highQC(), in.highQC()))
        {
            base.setHighQC(in.highQC());
        }
    }

    // commitQC
    if (in.commitQC().has_value())
    {
        if (!base.commitQC().has_value() ||
            better(*base.commitQC(), *in.commitQC()))
        {
            base.setCommitQC(in.commitQC());
        }
    }

    // timeoutCert
    if (in.timeoutCert().has_value())
    {
        if (!base.timeoutCert().has_value() ||
            betterTC(*base.timeoutCert(), *in.timeoutCert()))
        {
            base.setTimeoutCert(in.timeoutCert());
        }
    }
}

bcos::bytes HotstuffCache::buildConcatenatedAggSig(
    const std::vector<std::pair<IndexType, bytes>>& sigs)
{
    // 简单格式：[count:uint32][ (idx:uint32 | len:uint32 | raw)* ]
    bytes out;
    auto put32 = [&](uint32_t v) {
        out.push_back((byte)((v >> 24) & 0xFF));
        out.push_back((byte)((v >> 16) & 0xFF));
        out.push_back((byte)((v >> 8) & 0xFF));
        out.push_back((byte)(v & 0xFF));
    };

    put32((uint32_t)sigs.size());
    for (auto& p : sigs)
    {
        put32((uint32_t)p.first);
        put32((uint32_t)p.second.size());
        out.insert(out.end(), p.second.begin(), p.second.end());
    }
    return out;
}

void HotstuffCache::fillQC(QuorumCert& qc, ViewType v, IndexType index,
    const bcos::crypto::HashType& h,
    const std::vector<std::pair<IndexType, bytes>>& sigs, uint64_t totalWeight)
{
    qc.setView(v);
    qc.setIndex(index);
    qc.setHash(h);

    std::vector<IndexType> idxs;
    idxs.reserve(sigs.size());
    for (auto& p : sigs) idxs.push_back(p.first);
    qc.setSignerIndices(std::move(idxs));
    qc.setTotalWeight(totalWeight);

    auto agg = buildConcatenatedAggSig(sigs);
    qc.setAggregatedSignature(std::move(agg));
}
