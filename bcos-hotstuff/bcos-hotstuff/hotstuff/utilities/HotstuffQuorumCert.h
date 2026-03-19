#pragma once
#include <bcos-utilities/Common.h>
#include <bcos-framework/consensus/ConsensusTypeDef.h>
#include <bcos-framework/protocol/ProtocolTypeDef.h>
#include <bcos-crypto/interfaces/crypto/CommonType.h>


namespace bcos
{
namespace consensus
{

/**
 * HotStuff Quorum
 * 证明在某个 view 和 index 上, 对某个 blockHash 收到了 >= 阈值的投票
 * - aggregatedSignature 聚合签名
 * - signerIndices 保存投票者索引
 * - totalWeight 保存已累计权重
 */
class QuorumCert
{
public:
    using Ptr = std::shared_ptr<QuorumCert>;
    QuorumCert() = default;
    ~QuorumCert() = default;

    // 目标区块
    const bcos::crypto::HashType& hash() const { return m_hash; }
    void setHash(const bcos::crypto::HashType& _hash) { m_hash = _hash; }

    // QC 视图
    ViewType view() const { return m_view; }
    void setView(ViewType _view) { m_view = _view; }

    // QC 索引 -> 区块高度
    bcos::protocol::BlockNumber index() const { return m_index; }
    void setIndex(bcos::protocol::BlockNumber _index) { m_index = _index; }

    // 聚合签名 序列化细节交给 Codec
    bcos::bytesConstRef aggregatedSignature() const
    {
        return bcos::bytesConstRef(m_aggregatedSignature.data(), m_aggregatedSignature.size());
    }
    void setAggregatedSignature(bcos::bytesConstRef sig)
    {
        m_aggregatedSignature.assign(sig.begin(), sig.end());
    }
    void setAggregatedSignature(bcos::bytes sig) { m_aggregatedSignature = std::move(sig); }

    // 签名者索引
    const std::vector<IndexType>& signerIndices() const { return m_signerIndices; }
    void setSignerIndices(std::vector<IndexType> idxs) { m_signerIndices = std::move(idxs); }
    void addSignerIndex(IndexType idx) { m_signerIndices.push_back(idx); }

    // 累计权重
    std::uint64_t totalWeight() const { return m_totalWeight; }
    void setTotalWeight(std::uint64_t w) { m_totalWeight = w; }

    // 工具
    bool empty() const { return m_hash == bcos::crypto::HashType(); }

    std::string toString() const
    {
        std::ostringstream ss;
        ss << "QC: { hash = " << m_hash.abridged()
           << ", view = " << m_view
           << ", index = " << m_index
           << ", sig = " << m_aggregatedSignature.size() << "B"
           << ", signers = " << m_signerIndices.size()
           << ", weight = " << m_totalWeight << "}";
        return ss.str();
    }

private:
    bcos::crypto::HashType m_hash{};
    ViewType m_view{0};
    bcos::protocol::BlockNumber m_index{0};
    bcos::bytes m_aggregatedSignature;
    std::vector<IndexType> m_signerIndices;
    std::uint64_t m_totalWeight{0};
};

} // namespace consensus
} // namespace bcos
