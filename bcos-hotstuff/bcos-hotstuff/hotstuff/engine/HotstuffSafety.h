#pragma once
#include <bcos-crypto/interfaces/crypto/CommonType.h>
#include <bcos-framework/protocol/ProtocolTypeDef.h>
#include <bcos-framework/consensus/ConsensusTypeDef.h>

#include <bcos-hotstuff/hotstuff/utilities/HotstuffQuorumCert.h>
#include <bcos-hotstuff/hotstuff/utilities/Common.h>
#include <bcos-hotstuff/hotstuff/interfaces/HotstuffProposalInterface.h>

#include <unordered_map>
#include <optional>
#include <vector>
#include <mutex>
#include <string>
#include <cstring>
#include <functional>

namespace bcos::consensus
{

// 用于 unordered_map 的 HashType 哈希器/比较器
struct HashTypeHasher
{
    size_t operator()(bcos::crypto::HashType const& h) const noexcept
    {
        return std::hash<std::string>{}(
            std::string(reinterpret_cast<const char*>(h.data()), bcos::crypto::HashType::SIZE));
    }
};
struct HashTypeEq
{
    bool operator()(bcos::crypto::HashType const& a, bcos::crypto::HashType const& b) const noexcept
    {
        return std::memcmp(a.data(), b.data(), bcos::crypto::HashType::SIZE) == 0;
    }
};

/**
 * HotStuff 安全模块：
 * - 维护 highQC / lockedQC / commitQC / committedHeight
 * - safeToPropose：判断是否安全发起提案
 * - onQC：在形成新 QC 时触发 3-chain 提交推断，返回需提交的提案
 *
 * 使用约定：
 * 1) Engine 在收到 Proposal 时调用 noteProposal(childHash, parentHash, parentQC, childIndex)
 * 2) QC 形成后调用 onQC(newQC, lookupByHash)
 */
class HotstuffSafety
{
public:
    using Ptr = std::shared_ptr<HotstuffSafety>;

    // 初始状态（通常来源于 Storage）
    void init(const QuorumCert& highQC,
                const QuorumCert& lockedQC,
                std::optional<QuorumCert> commitQC,
                bcos::protocol::BlockNumber committedHeight);

    // 记录父子关系 & 父块QC（在收到 Proposal 时调用）
    void noteProposal(const bcos::crypto::HashType& childHash,
                        const bcos::crypto::HashType& parentHash,
                        const QuorumCert& parentQC,
                        bcos::protocol::BlockNumber childIndex);

    // HotStuff 安全：发起某提案前检查（提供提案的 parentQC 即 justifyQC）
    // 条件（二选一）：
    //   1) justifyQC.view > lockedQC.view
    //   2) justifyQC.block 经父链可达 lockedQC.block
    bool safeToPropose(const QuorumCert& justifyQC) const;

    // 兼容 cache/processor 的用法（多余参数不强制使用）
    bool safeToPropose(const QuorumCert& justifyQC,
                        const bcos::crypto::HashType& /*proposalHash*/,
                        bcos::protocol::BlockNumber /*proposalIndex*/) const
    {
        return safeToPropose(justifyQC);
    }

    // 形成新的 QC 后调用：返回需要提交的提案列表（通常最多一个祖父块）
    // lookup: 通过哈希获取已缓存的提案体
    std::vector<HotstuffProposalInterface::Ptr> onQC(
        const QuorumCert& newQC,
        std::function<HotstuffProposalInterface::Ptr(const bcos::crypto::HashType&)> lookup);

    // 外部同步/看到更高 QC 时调用
    // 返回 true 表示更新成功，返回 false 表示 QC 验证失败或 view 更低
    bool updateHighQC(const QuorumCert& qc);

    // 清理过期的父子关系缓存（防止内存无限增长）
    void prune(bcos::protocol::BlockNumber belowHeight);

    // 只读接口（返回拷贝以确保线程安全）
    bcos::protocol::BlockNumber committedHeight() const;
    QuorumCert highQC() const;
    QuorumCert lockedQC() const;
    std::optional<QuorumCert> commitQC() const;

    // 设置 lockedQC 更新时的回调（用于持久化）
    using LockedQCUpdatedCallback = std::function<void(const QuorumCert&)>;
    void setOnLockedQCUpdated(LockedQCUpdatedCallback cb) { m_onLockedQCUpdated = std::move(cb); }

    // 设置 QC 验证器函数（用于在 updateHighQC 时验证 QC 签名）
    using QCVerifier = std::function<bool(const QuorumCert&)>;
    void setQCVerifier(QCVerifier verifier) { m_qcVerifier = std::move(verifier); }

private:
    // 判断 child 是否经由父链可达 ancestor
    bool extends(const bcos::crypto::HashType& child,
                    const bcos::crypto::HashType& ancestor) const;

private:
    mutable std::mutex m_mtx;

    QuorumCert m_highQC;                          // 最高 QC
    QuorumCert m_lockedQC;                        // 当前锁定 QC
    std::optional<QuorumCert> m_commitQC;         // 最近一次提交的 QC（可选）
    bcos::protocol::BlockNumber m_committedHeight{0};

    // 本地缓存：父指针与索引（由 noteProposal() 填充）
    std::unordered_map<bcos::crypto::HashType, bcos::crypto::HashType, HashTypeHasher, HashTypeEq>
        m_parentOf; // child -> parent
    std::unordered_map<bcos::crypto::HashType, bcos::protocol::BlockNumber, HashTypeHasher, HashTypeEq>
        m_indexOf;  // hash  -> index
    std::unordered_map<bcos::crypto::HashType, QuorumCert, HashTypeHasher, HashTypeEq>
        m_parentQCOf; // child -> parentQC

    // lockedQC 更新时的回调
    LockedQCUpdatedCallback m_onLockedQCUpdated;
    
    // QC 验证器
    QCVerifier m_qcVerifier;
};

} // namespace bcos::consensus
