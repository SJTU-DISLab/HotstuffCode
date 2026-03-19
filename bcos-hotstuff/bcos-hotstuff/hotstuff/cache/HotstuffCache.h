#pragma once
#include <bcos-utilities/Common.h>
#include <bcos-crypto/interfaces/crypto/CommonType.h>
#include <bcos-framework/consensus/ConsensusTypeDef.h>

#include "../interfaces/HotstuffProposalInterface.h"
#include "../interfaces/HotstuffProposalMsgInterface.h"
#include "../interfaces/HotstuffNewViewMsgInterface.h"
#include "../interfaces/TimeoutMsgInterface.h"
#include "../interfaces/HotstuffVoteMsgInterface.h"

#include "../utilities/HotstuffQuorumCert.h"
#include "../utilities/HotstuffSyncInfo.h"
#include "../utilities/Common.h"


namespace bcos::consensus
{
using ViewType = bcos::consensus::ViewType;
using IndexType = bcos::consensus::IndexType;

// 以 (view, index, hash) 为 key 的投票桶 key
struct HsVoteKey
{
    ViewType view{0};
    IndexType index{0};
    bcos::crypto::HashType hash;

    bool operator==(const HsVoteKey& o) const
    {
        return view == o.view && index == o.index && hash == o.hash;
    }
};

struct HsVoteKeyHasher
{
    size_t operator()(HsVoteKey const& k) const noexcept
    {
        size_t h1 = std::hash<ViewType>{}(k.view);
        size_t h2 = std::hash<IndexType>{}(k.index);
        auto hv = k.hash.asBytes();
        size_t h3 = std::hash<std::string_view>{}(
            std::string_view((const char*)hv.data(), hv.size()));
        size_t seed = 0;
        seed ^= h1 + 0x9e3779b9 + (seed << 6) + (seed >> 2);
        seed ^= h2 + 0x9e3779b9 + (seed << 6) + (seed >> 2);
        seed ^= h3 + 0x9e3779b9 + (seed << 6) + (seed >> 2);
        return seed;
    }
};

// 以 view 为 key 的聚合桶 key
struct HsViewKey
{
    ViewType view{0};
    bool operator==(const HsViewKey& o) const { return view == o.view; }
};

struct HsViewKeyHasher
{
    size_t operator()(HsViewKey const& k) const noexcept
    {
        return std::hash<ViewType>{}(k.view);
    }
};

// Timeout 聚合桶
struct TimeoutBucket
{
    std::unordered_set<IndexType> signers;                // 已签名的副本
    std::vector<std::pair<IndexType, bcos::bytes>> sigs;  // 聚合签名（节点索引，签名）输入
    uint64_t totalWeight{0};                              // 累计权重
    bool tcReady{false};                                  // 达到阈值后标记
    QuorumCert tc;                                        // 产出的 TimeoutCert
};

// NewView 聚合桶
struct NewViewBucket
{
    std::unordered_set<IndexType> replicas;   // 已收到 NewView 的副本
    SyncInfo merged;                          // 合并后的 SyncInfo (挑最高的 highQC 等）
    bool quorumReached{false};                // 是否已经触发过 quorum 回调（防止重复触发）
};

// Vote 聚合桶
struct VoteBucket
{
    std::unordered_set<IndexType> signers;
    std::vector<std::pair<IndexType, bcos::bytes>> sigs;
    uint64_t totalWeight{0};
};

// NewView 聚合的结果
struct HsNewViewResult
{
    bool reached{false};     // 是否达到阈值
    size_t count{0};         // 当前收集到的副本数
    SyncInfo merged;         // 合并后的 SyncInfo
};

class HotstuffCache
{
public:
    using Ptr = std::shared_ptr<HotstuffCache>;

    explicit HotstuffCache(uint64_t quorum, size_t keepWindow = 2)
        : m_quorum(quorum), m_keepWindow(keepWindow)
    {
        HOTSTUFF_LOG(INFO) << "[HotstuffCache] constructed"
                           << LOG_KV("quorum", m_quorum)
                           << LOG_KV("keepWindow", m_keepWindow);
    }
    
    void setQuorum(uint64_t quorum)
    {
        m_quorum = quorum;
        HOTSTUFF_LOG(INFO) << "[HotstuffCache] quorum updated"
                           << LOG_KV("newQuorum", m_quorum);
    }
    
    uint64_t quorum() const { return m_quorum; }

    // --- Proposal 缓存 ---
    void putProposal(HotstuffProposalInterface::Ptr p);
    HotstuffProposalInterface::Ptr getProposalByHash(const bcos::crypto::HashType& h) const;
    HotstuffProposalInterface::Ptr getProposalByIndex(IndexType idx) const;
    bool hasProposalByHash(const bcos::crypto::HashType& h) const;
    void eraseProposalByIndex(IndexType idx);
    void shrinkTo(IndexType committedIndex);
    // 清理过期的 timeout/newView buckets（基于视图号）
    void shrinkToView(ViewType currentView);

    // --- NewView 聚合 ---
    HsNewViewResult addNewView(HotstuffNewViewMsgInterface::Ptr nv);

    // --- Timeout 聚合（可选产出 TC） ---
    std::optional<QuorumCert> addTimeout(TimeoutMsgInterface::Ptr t); // 便捷：sender/weight 内取
    std::optional<QuorumCert> addTimeout(TimeoutMsgInterface::Ptr t, IndexType sender, uint64_t w);

    // --- Vote 聚合（缓存计数，不产出 QC；QC 由 Aggregator 产出） ---
    void addVote(VoteMsgInterface::Ptr v);                            // 便捷：sender/weight 内取
    void addVote(VoteMsgInterface::Ptr v, IndexType sender, uint64_t w);
    size_t voteCount(ViewType v, IndexType idx, const bcos::crypto::HashType& h) const;

    // --- 工具 ---
    static void mergeSyncInfo(SyncInfo& merged, const SyncInfo& incoming);
    static void fillQC(QuorumCert& out, ViewType v, IndexType idx, const bcos::crypto::HashType& h,
                        const std::vector<std::pair<IndexType, bcos::bytes>>& sigs,
                        uint64_t totalWeight);
    static bcos::bytes buildConcatenatedAggSig(const std::vector<std::pair<IndexType, bcos::bytes>>& sigs);

private:
    struct HashTypeHasher
    {
        size_t operator()(const bcos::crypto::HashType& h) const noexcept
        {
            auto b = h.asBytes();
            return std::hash<std::string_view>{}(
                std::string_view((const char*)b.data(), b.size()));
        }
    };

    // 提案缓存
    std::unordered_map<bcos::crypto::HashType, HotstuffProposalInterface::Ptr, HashTypeHasher> m_propByHash;
    std::map<IndexType, HotstuffProposalInterface::Ptr> m_propByIndex;

    // 投票/超时/新视图聚合桶
    std::unordered_map<HsVoteKey, VoteBucket, HsVoteKeyHasher> m_voteBuckets;
    std::unordered_map<HsViewKey, TimeoutBucket, HsViewKeyHasher> m_timeoutBuckets;
    std::unordered_map<HsViewKey, NewViewBucket, HsViewKeyHasher> m_newViewBuckets;

    uint64_t m_quorum{0};
    size_t m_keepWindow{2};          // 提交高度之前保留的安全窗口
    ViewType m_viewKeepWindow{10};   // 视图清理时保留的窗口大小

    // 线程安全
    mutable std::mutex m_mtx;
};

} // namespace bcos::consensus
