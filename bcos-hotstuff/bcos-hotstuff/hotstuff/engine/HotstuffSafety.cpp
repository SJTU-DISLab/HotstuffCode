#include "HotstuffSafety.h"

namespace bcos::consensus
{

void HotstuffSafety::init(const QuorumCert& highQC,
                            const QuorumCert& lockedQC,
                            std::optional<QuorumCert> commitQC,
                            bcos::protocol::BlockNumber committedHeight)
{
    std::scoped_lock l(m_mtx);
    m_highQC = highQC;
    m_lockedQC = lockedQC;
    m_commitQC = std::move(commitQC);
    m_committedHeight = committedHeight;

    HOTSTUFF_LOG(INFO) << "[Safety.init]"
                        << LOG_KV("high.view", m_highQC.view())
                        << LOG_KV("high.idx", m_highQC.index())
                        << LOG_KV("locked.view", m_lockedQC.view())
                        << LOG_KV("locked.idx", m_lockedQC.index())
                        << LOG_KV("committedHeight", m_committedHeight);
}

void HotstuffSafety::noteProposal(const bcos::crypto::HashType& childHash,
                                    const bcos::crypto::HashType& parentHash,
                                    const QuorumCert& parentQC,
                                    bcos::protocol::BlockNumber childIndex)
{
    std::scoped_lock l(m_mtx);
    m_parentOf[childHash] = parentHash;
    m_indexOf[childHash] = childIndex;
    // 父块索引若未知，补上 childIndex-1（供 3-chain 推断）
    if (!m_indexOf.count(parentHash) && childIndex > 0) { m_indexOf[parentHash] = childIndex - 1; }
    m_parentQCOf[childHash] = parentQC;
    
    HOTSTUFF_LOG(INFO) << "[Safety.noteProposal]"
                       << LOG_KV("child", childHash.abridged())
                       << LOG_KV("parent", parentHash.abridged())
                       << LOG_KV("childIndex", childIndex)
                       << LOG_KV("parentQC.view", parentQC.view())
                       << LOG_KV("mapSize", m_parentOf.size());
}

bool HotstuffSafety::safeToPropose(const QuorumCert& justifyQC) const
{
    std::scoped_lock l(m_mtx);
    // 条件1：视图更高
    if (justifyQC.view() > m_lockedQC.view()) return true;
    // 条件2：父链可达（justifyQC.block >= lockedQC.block）
    if (extends(justifyQC.hash(), m_lockedQC.hash())) return true;
    return false;
}

std::vector<HotstuffProposalInterface::Ptr> HotstuffSafety::onQC(
    const QuorumCert& newQC,
    std::function<HotstuffProposalInterface::Ptr(const bcos::crypto::HashType&)> lookup)
{
    std::vector<HotstuffProposalInterface::Ptr> toCommit;
    std::scoped_lock l(m_mtx);

    HOTSTUFF_LOG(INFO) << "[Safety.onQC] called"
                       << LOG_KV("qc.view", newQC.view())
                       << LOG_KV("qc.hash", newQC.hash().abridged())
                       << LOG_KV("qc.index", newQC.index())
                       << LOG_KV("parentMapSize", m_parentOf.size());

    // highQC 推进
    if (newQC.view() > m_highQC.view() ||
        (newQC.view() == m_highQC.view() && newQC.index() > m_highQC.index()))
    {
        m_highQC = newQC;
    }

    // 找到 parent & grandparent
    auto childHash = newQC.hash();
    auto itP = m_parentOf.find(childHash);
    if (itP == m_parentOf.end())
    {
        HOTSTUFF_LOG(INFO) << "[Safety.onQC] parent not known"
                            << LOG_KV("child", newQC.hash().abridged())
                            << LOG_KV("view", newQC.view())
                            << LOG_KV("index", newQC.index());
        return toCommit;
    }
    const auto& parentHash = itP->second;
    
    HOTSTUFF_LOG(INFO) << "[Safety.onQC] found parent"
                       << LOG_KV("child", childHash.abridged())
                       << LOG_KV("parent", parentHash.abridged());

    // 利用 child 的 justifyQC（parentQC）推进 lockedQC
    auto itPQC = m_parentQCOf.find(childHash);
    if (itPQC != m_parentQCOf.end())
    {
        const auto& parentQC = itPQC->second;
        if (parentQC.view() > m_lockedQC.view())
        {
            m_lockedQC = parentQC;
            HOTSTUFF_LOG(INFO) << "[Safety.lock->parent]"
                                << LOG_KV("locked.view", m_lockedQC.view())
                                << LOG_KV("locked.idx", m_lockedQC.index())
                                << LOG_KV("locked.hash", m_lockedQC.hash().abridged());
            
            // 关键修复：触发 lockedQC 更新回调以便持久化
            if (m_onLockedQCUpdated)
            {
                // 注意：这里不能持有锁调用外部回调，需要先复制再释放锁后调用
                // 但由于 scoped_lock 必须在作用域结束才释放，这里暂时在锁内调用
                // 实际使用中建议回调内部异步处理
                m_onLockedQCUpdated(m_lockedQC);
            }
        }
    }

    // grandparent
    auto itG = m_parentOf.find(parentHash);
    if (itG == m_parentOf.end())
    {
        // 没有祖父，无法形成 3-chain
        HOTSTUFF_LOG(INFO) << "[Safety.onQC] grandparent not known"
                           << LOG_KV("parent", parentHash.abridged());
        return toCommit;
    }
    const auto& grandHash = itG->second;
    
    HOTSTUFF_LOG(INFO) << "[Safety.onQC] found grandparent"
                       << LOG_KV("grand", grandHash.abridged());

    // 计算祖父高度
    bcos::protocol::BlockNumber gIdx = 0;
    auto itIdx = m_indexOf.find(grandHash);
    if (itIdx != m_indexOf.end())
        gIdx = itIdx->second;
    else if (newQC.index() >= 2)
        gIdx = newQC.index() - 2; // 兜底推断

    HOTSTUFF_LOG(INFO) << "[Safety.onQC] checking commit"
                       << LOG_KV("gIdx", gIdx)
                       << LOG_KV("committedHeight", m_committedHeight);

    // 去重：只提交比当前 committedHeight 更高的祖父
    if (gIdx > m_committedHeight)
    {
        m_committedHeight = gIdx;
        m_commitQC = newQC; // 记录最近触发提交的 QC（可按需调整记录对象）

        // 取出祖父提案体（若存在）
        if (lookup)
        {
            auto gp = lookup(grandHash);
            if (gp) toCommit.emplace_back(std::move(gp));
        }

        HOTSTUFF_LOG(INFO) << "[Safety.commit(3-chain)]"
                            << LOG_KV("g.idx", gIdx)
                            << LOG_KV("g.hash", grandHash.abridged())
                            << LOG_KV("child.idx", newQC.index())
                            << LOG_KV("child.view", newQC.view());
    }

    return toCommit;
}

bool HotstuffSafety::updateHighQC(const QuorumCert& qc)
{
    // 关键修复：在更新 highQC 之前，先验证 QC 签名
    // 这防止恶意节点通过发送虚假的 QC 来污染本地状态
    if (m_qcVerifier)
    {
        if (!m_qcVerifier(qc))
        {
            HOTSTUFF_LOG(WARNING) << "[Safety.updateHighQC] REJECTED - invalid QC signature"
                                  << LOG_KV("qc.view", qc.view())
                                  << LOG_KV("qc.hash", qc.hash().abridged())
                                  << LOG_KV("qc.index", qc.index());
            return false;
        }
    }
    
    std::scoped_lock l(m_mtx);
    if (qc.view() > m_highQC.view() ||
        (qc.view() == m_highQC.view() && qc.index() > m_highQC.index()))
    {
        HOTSTUFF_LOG(INFO) << "[Safety.updateHighQC]"
                           << LOG_KV("old.view", m_highQC.view())
                           << LOG_KV("old.hash", m_highQC.hash().abridged())
                           << LOG_KV("new.view", qc.view())
                           << LOG_KV("new.hash", qc.hash().abridged());
        m_highQC = qc;
        return true;
    }
    return false;  // view 更低，没有更新
}

bcos::protocol::BlockNumber HotstuffSafety::committedHeight() const
{
    std::scoped_lock l(m_mtx);
    return m_committedHeight;
}

QuorumCert HotstuffSafety::highQC() const
{
    std::scoped_lock l(m_mtx);
    return m_highQC;  // 返回拷贝以确保线程安全
}

QuorumCert HotstuffSafety::lockedQC() const
{
    std::scoped_lock l(m_mtx);
    return m_lockedQC;  // 返回拷贝以确保线程安全
}

std::optional<QuorumCert> HotstuffSafety::commitQC() const
{
    std::scoped_lock l(m_mtx);
    return m_commitQC;  // 返回拷贝以确保线程安全
}

void HotstuffSafety::prune(bcos::protocol::BlockNumber belowHeight)
{
    std::scoped_lock l(m_mtx);
    for (auto it = m_indexOf.begin(); it != m_indexOf.end(); )
    {
        if (it->second < belowHeight)
        {
            auto& hash = it->first;
            m_parentOf.erase(hash);
            m_parentQCOf.erase(hash);
            it = m_indexOf.erase(it);
        }
        else
        {
            ++it;
        }
    }

    HOTSTUFF_LOG(DEBUG) << "[Safety.prune]"
                        << LOG_KV("belowHeight", belowHeight)
                        << LOG_KV("remaining", m_indexOf.size());
}

bool HotstuffSafety::extends(const bcos::crypto::HashType& child,
                                const bcos::crypto::HashType& ancestor) const
{
    if (std::memcmp(child.data(), ancestor.data(), bcos::crypto::HashType::SIZE) == 0)
        return true;

    auto cur = child;
    for (int step = 0; step < 1024; ++step)
    {
        auto it = m_parentOf.find(cur);
        if (it == m_parentOf.end()) break;
        if (std::memcmp(it->second.data(), ancestor.data(), bcos::crypto::HashType::SIZE) == 0)
            return true;
        cur = it->second;
    }
    return false;
}

} // namespace bcos::consensus
