#pragma once

#include <bcos-hotstuff/hotstuff/interfaces/HotstuffCodecInterface.h>
#include <bcos-hotstuff/hotstuff/utilities/HotstuffQuorumCert.h>
#include <bcos-hotstuff/hotstuff/utilities/Common.h>

#include <bcos-crypto/interfaces/crypto/CryptoSuite.h>
#include <bcos-crypto/interfaces/crypto/CommonType.h>
#include <bcos-framework/consensus/ConsensusTypeDef.h>

#include <optional>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <mutex>
#include <functional>

namespace bcos::consensus
{

/**
 * HotstuffAggregator
 *  - 汇聚 Vote / Timeout 到达阈值时生成 QC/TC
 *  - 支持计数阈值与权重阈值
 *  - 验签基于 HotStuffCodecInterface 的规范化摘要
 */
class HotstuffAggregator
{
public:
    using Ptr = std::shared_ptr<HotstuffAggregator>;

    struct Params
    {
        size_t   validatorNum{0};
        size_t   quorumThreshold{0};     // 未设置则默认 floor(2N/3)+1
        uint64_t weightThreshold{0};     // 权重制阈值（=0 表示不用权重）
        bool     verifySignature{true};  // 是否在汇聚时验签
    };

    // 从 index -> PublicKey 的解析器（当消息里未携带 voter 公钥时）
    using PubProvider = std::function<bcos::crypto::PublicPtr(IndexType)>;

public:
    HotstuffAggregator(Params p,
        bcos::crypto::CryptoSuite::Ptr crypto,
        HotstuffCodecInterface::Ptr codec);

    void setPubProvider(PubProvider p) { m_pubProvider = std::move(p); }
    void setVerifySignature(bool v) { m_params.verifySignature = v; }
    
    // 动态更新 quorum 阈值（用于 resetConfig 后更新）
    void setQuorumThreshold(size_t threshold) 
    { 
        m_params.quorumThreshold = threshold;
        HOTSTUFF_LOG(INFO) << LOG_DESC("HotstuffAggregator: quorumThreshold updated")
                           << LOG_KV("newThreshold", threshold);
    }
    
    size_t quorumThreshold() const { return m_params.quorumThreshold; }

    // ----------- 投票收敛：生成 QC -----------
    // 返回值：当达到阈值时返回 QC；否则 std::nullopt
    std::optional<QuorumCert> addVote(IndexType from, ViewType view, int64_t index,
        const bcos::crypto::HashType& blockHash, bytesConstRef signature,
        uint64_t weight = 1, bcos::crypto::PublicPtr voterPub = nullptr);

    // ----------- 超时收敛：生成 TC -----------
    // 注意：沿用 QuorumCert 表达 TimeoutCert，hash 字段可存 maybeHighQCHash（若附带）
    std::optional<QuorumCert> addTimeout(IndexType from, ViewType view, int64_t index,
        std::optional<bcos::crypto::HashType> maybeHighQCHash, bytesConstRef signature,
        uint64_t weight = 1, bcos::crypto::PublicPtr voterPub = nullptr);

    // ----------- QC 签名验证 -----------
    // 验证 QC 的聚合签名是否有效
    // 返回值：如果验证通过返回 true，否则返回 false
    bool verifyQC(const QuorumCert& qc);
    
    // 验证单个 Vote 签名（公共方法）
    bool verifyVoteSig(IndexType from, ViewType view, int64_t index,
        const bcos::crypto::HashType& hash, bytesConstRef sig, bcos::crypto::PublicPtr voterPub);
    
    // 验证单个 Timeout 签名（公共方法）
    bool verifyTimeoutSig(IndexType from, ViewType view, int64_t index,
        std::optional<bcos::crypto::HashType> maybeHighQCHash,
        bytesConstRef sig, bcos::crypto::PublicPtr voterPub);

    // 清理老视图
    void pruneBelowView(ViewType v);
    void reset();

private:
    // ----- 内部结构 -----
    struct VoteBucketKey
    {
        ViewType view{0};
        int64_t index{0};
        bcos::crypto::HashType hash;

        bool operator==(const VoteBucketKey& o) const
        {
            return view == o.view && index == o.index && hash == o.hash;
        }
    };
    struct VoteBucketKeyHasher
    {
        size_t operator()(const VoteBucketKey& k) const noexcept;
    };

    struct TimeoutBucketKey
    {
        ViewType view{0};
        int64_t  index{0};
        // 用于规范化摘要；可为空
        std::optional<bcos::crypto::HashType> maybeHighQCHash;

        bool operator==(const TimeoutBucketKey& o) const
        {
            return view == o.view && index == o.index && maybeHighQCHash == o.maybeHighQCHash;
        }
    };
    struct TimeoutBucketKeyHasher
    {
        size_t operator()(const TimeoutBucketKey& k) const noexcept;
    };

    struct Bucket
    {
        // 防重复：fromIndex -> signature bytes
        std::unordered_map<IndexType, bytes> sigs;
        // 冗余存放：投票者索引列表，便于快速做 QC.signerIndices
        std::vector<IndexType> signers;
        uint64_t totalWeight{0};
    };

private:
    // 聚合格式：[u32 count][(u32 idx, u32 len, bytes sig) * count]
    static bytes encodeConcatenatedSigs(const std::vector<IndexType>& indices,
        const std::unordered_map<IndexType, bytes>& sigMap);
    
    // 解析聚合签名格式，返回 (index, signature) 对
    static std::vector<std::pair<IndexType, bytes>> decodeConcatenatedSigs(bytesConstRef aggregatedSig);

    // 到达阈值？
    bool reached(const Bucket& b) const;

private:
    Params m_params;
    bcos::crypto::CryptoSuite::Ptr  m_crypto;
    HotstuffCodecInterface::Ptr     m_codec;
    PubProvider                     m_pubProvider;

    // vote: (view,index,hash) -> bucket
    std::unordered_map<VoteBucketKey, Bucket, VoteBucketKeyHasher> m_voteBuckets;

    // timeout: (view,index,maybeHighQCHash) -> bucket
    std::unordered_map<TimeoutBucketKey, Bucket, TimeoutBucketKeyHasher> m_timeoutBuckets;

    mutable std::mutex m_mtx;
};

} // namespace bcos::consensus
