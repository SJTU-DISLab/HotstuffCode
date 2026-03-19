#pragma once
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>
#include "HotstuffQuorumCert.h"

namespace bcos
{
namespace consensus
{

class TimeoutCert
{
public:
    using Ptr = std::shared_ptr<TimeoutCert>;
    TimeoutCert() = default;
    ~TimeoutCert() = default;

    // view
    ViewType view() const noexcept { return m_view; }
    void setView(ViewType v) noexcept { m_view = v; }

    // highQC
    // proto: field #2
    const QuorumCert& highQC() const noexcept { return m_highQC; }
    void setHighQC(const QuorumCert& qc) { m_highQC = qc; }
    void setHighQC(QuorumCert&& qc) noexcept { m_highQC = std::move(qc); }

    // aggregatedSignature
    // proto: field #3
    bcos::bytesConstRef aggregatedSignature() const noexcept
    {
        return bcos::bytesConstRef(m_aggregatedSignature.data(), m_aggregatedSignature.size());
    }
    void setAggregatedSignature(bcos::bytesConstRef sig)
    {
        m_aggregatedSignature.assign(sig.begin(), sig.end());
    }
    void setAggregatedSignature(bcos::bytes sig) noexcept
    {
        m_aggregatedSignature = std::move(sig);
    }

    // signerIndices
    const std::vector<IndexType>& signerIndices() const noexcept { return m_signerIndices; }
    void setSignerIndices(std::vector<IndexType> idxs) noexcept { m_signerIndices = std::move(idxs); }
    void addSignerIndex(IndexType idx) { m_signerIndices.push_back(idx); }
    void clearSignerIndices() noexcept { m_signerIndices.clear(); }

    std::optional<std::uint64_t> totalWeight() const noexcept { return m_totalWeight; }
    void setTotalWeight(std::optional<std::uint64_t> w) noexcept { m_totalWeight = w; }

    bool hasSignature() const noexcept { return !m_aggregatedSignature.empty(); }
    std::size_t signerCount() const noexcept { return m_signerIndices.size(); }

    bool empty() const noexcept { return !hasSignature(); }

    std::string toString() const
    {
        std::ostringstream ss;
        ss << "TC: { view = " << m_view
           << ", highQC = (" << m_highQC.toString() << ")"
           << ", sig = " << m_aggregatedSignature.size() << "B"
           << ", signers = " << m_signerIndices.size();
        if (m_totalWeight) ss << ", weight = " << *m_totalWeight;
        ss << "}";
        return ss.str();
    }

    // 可选：等价性（仅做结构性比较；若需要可扩充为常量时间比较）
    bool operator==(const TimeoutCert& r) const noexcept
    {
        return m_view == r.m_view &&
               m_highQC.view() == r.m_highQC.view() &&
               m_highQC.hash() == r.m_highQC.hash() &&
               m_aggregatedSignature == r.m_aggregatedSignature &&
               m_signerIndices == r.m_signerIndices &&
               m_totalWeight == r.m_totalWeight;
    }
    bool operator!=(const TimeoutCert& r) const noexcept { return !(*this == r); }

private:
    ViewType m_view{0};
    QuorumCert m_highQC;
    bcos::bytes m_aggregatedSignature;
    std::vector<IndexType> m_signerIndices;
    std::optional<std::uint64_t> m_totalWeight;
};

// HotStuff 同步信息, 携带网络上“最高可用”的证明, 帮助快速对齐状态
class SyncInfo
{
public:
    using Ptr = std::shared_ptr<SyncInfo>;
    SyncInfo() = default;
    ~SyncInfo() = default;

    // 最高 QC, 通常是 highestQC / highQC
    const QuorumCert& highQC() const { return m_highQC; }
    void setHighQC(const QuorumCert& _qc) { m_highQC = _qc; }
    void setHighQC(QuorumCert&& _qc) noexcept { m_highQC = std::move(_qc); }

    // 最近提交 CommitQC
    const std::optional<QuorumCert>& commitQC() const { return m_commitQC; }
    void setCommitQC(const std::optional<QuorumCert>& _qc) { m_commitQC = _qc; }
    void setCommitQC(std::optional<QuorumCert>&& _qc) noexcept { m_commitQC = std::move(_qc); }


    // LockedQC, 不同实现可选
    const std::optional<QuorumCert>& lockedQC() const { return m_lockedQC; }
    void setLockedQC(const std::optional<QuorumCert>& _qc) { m_lockedQC = _qc; }
    void setLockedQC(std::optional<QuorumCert>&& _qc) noexcept { m_lockedQC = std::move(_qc); }

    // TimeoutCert
    const std::optional<TimeoutCert>& timeoutCert() const { return m_timeoutCert; }
    void setTimeoutCert(const std::optional<TimeoutCert>& _tc) { m_timeoutCert = _tc; }
    void setTimeoutCert(std::optional<TimeoutCert>&& _tc) noexcept { m_timeoutCert = std::move(_tc); }

    // --- 快速有效性判断 ---
    bool valid() const { return !m_highQC.empty(); }

    // --- 便于日志 ---
    std::string toString() const
    {
        std::string s = "SyncInfo{highQC=" + m_highQC.toString();
        s += ", commitQC=" + std::string(m_commitQC ? m_commitQC->toString() : "null");
        s += ", lockedQC=" + std::string(m_lockedQC ? m_lockedQC->toString() : "null");
        s += ", timeoutCert=" + std::string(m_timeoutCert ? m_timeoutCert->toString() : "null") + "}";
        return s;
    }

private:
    QuorumCert m_highQC;
    std::optional<QuorumCert> m_commitQC;
    std::optional<QuorumCert> m_lockedQC;
    std::optional<TimeoutCert> m_timeoutCert;
};

} // namespace consensus
} // namespace bcos
