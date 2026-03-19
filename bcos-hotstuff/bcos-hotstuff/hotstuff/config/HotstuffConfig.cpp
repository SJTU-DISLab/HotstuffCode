#include "HotstuffConfig.h"

using namespace bcos;
using namespace bcos::consensus;
using namespace bcos::protocol;
using namespace bcos::ledger;

void HotstuffConfig::resetConfig(LedgerConfig::Ptr _ledgerConfig, bool _syncedBlock)
{
    // 关键修复：无论是否 early return，都应该通知 sealer 重置
    // 当其他节点的 proposal 被提交时，本节点的 pending 交易需要被恢复
    // 否则这些交易将永久丢失，导致客户端超时
    auto blockNumber = _ledgerConfig->blockNumber();
    HOTSTUFF_LOG(INFO) << LOG_DESC("[HotstuffConfig] notifying sealer reset")
                       << LOG_KV("committedIndex", blockNumber);
    notifyResetSealing(blockNumber);

    // 1) 若账本高度未推进则直接返回
    bcos::protocol::BlockNumber committedIndex = 0;
    if (m_committedProposal){
        committedIndex = m_committedProposal->index();
    }
    if (_ledgerConfig->blockNumber() <= committedIndex && committedIndex > 0)
    {
        return;
    }

    HOTSTUFF_LOG(INFO) << METRIC << LOG_DESC("resetConfig")
                        << LOG_KV("committedIndex", _ledgerConfig->blockNumber())
                        << LOG_KV("hash", _ledgerConfig->hash().abridged())
                        << LOG_KV("blockTxLimit", _ledgerConfig->blockTxCountLimit())
                        << LOG_KV("consensusNodes", _ledgerConfig->mutableConsensusNodeList().size());

    // 设置已提交提案
    auto committedProposal = m_messageFactory->createProposal();
    committedProposal->setIndex(_ledgerConfig->blockNumber());
    committedProposal->setHash(_ledgerConfig->hash());
    setCommittedProposal(committedProposal);
    
    // 更新 storage 中的 lastCommittedHash，用于后续区块的 parentInfo
    if (m_storage)
    {
        m_storage->setLastCommittedHash(_ledgerConfig->hash());
    }
    
    // 设置区块交易上限
    setBlockTxCountLimit(_ledgerConfig->blockTxCountLimit());

    // 设置共识/观察节点名单
    bcos::consensus::ConsensusNodeList consensusList; 
    bcos::consensus:: ConsensusNodeList observerList;
    consensusList = _ledgerConfig->consensusNodeList();
    observerList = _ledgerConfig->observerNodeList();
    for (auto& node : _ledgerConfig->candidateSealerNodeList()) {
        observerList.push_back(node);
    }
    setConsensusNodeList(consensusList);
    setObserverNodeList(observerList);

    setFeatures(_ledgerConfig->features());

    // 阈值刷新
    updateQuorum();

    // 5) 通知 txpool/网关 等最新状态
    if (m_stateNotifier)
    {
        m_stateNotifier(_ledgerConfig->blockNumber(), _ledgerConfig->hash());
    }

    // 6) 通知同步模块（同步推进不再重复回调）
    if (m_newBlockNotifier && !_syncedBlock)
    {
        m_newBlockNotifier(_ledgerConfig, [_ledgerConfig](auto&& _e) {
            if (_e)
            {
                HOTSTUFF_LOG(WARNING)
                    << LOG_DESC("notify new block to sync failed")
                    << LOG_KV("number", _ledgerConfig->blockNumber())
                    << LOG_KV("hash", _ledgerConfig->hash().abridged())
                    << LOG_KV("code", _e->errorCode())
                    << LOG_KV("msg", _e->errorMessage());
            }
        });
    }

    // 7) 视图计时
    if (m_pacemaker)
    {
        m_pacemaker->arm(view(), (int64_t)consensusTimeout());
    }

    HOTSTUFF_LOG(INFO) << LOG_DESC("[HotstuffConfig] reset done") << printCurrentState();
}

void HotstuffConfig::updateQuorum()
{
    if (m_singlePointConsensus)
    {
        m_totalQuorum = 1;
        m_maxFaultyQuorum = 0;
        m_minRequiredQuorum = 1;
        return;
    }

    // 计算权重总和
    uint64_t total = 0;
    {
        ReadGuard g(x_consensusNodeList);
        for (auto const& n : m_consensusNodeList) { total += n.voteWeight; }
    }
    m_totalQuorum.store(total);

    // BFT 阈值：f = floor((W-1)/3)，通过票 = W - f（≈ 2f+1）
    uint64_t f = (total > 0 ? (total - 1) / 3 : 0);
    m_maxFaultyQuorum.store(f);
    m_minRequiredQuorum.store(total - f);

    HOTSTUFF_LOG(INFO) << LOG_DESC("[HotstuffConfig] updateQuorum")
                        << LOG_KV("total", m_totalQuorum)
                        << LOG_KV("f", m_maxFaultyQuorum)
                        << LOG_KV("minRequired", m_minRequiredQuorum);
    
    // 关键修复：同步更新 Aggregator 的 quorum 阈值
    // 这确保在 resetConfig 后，Aggregator 使用正确的阈值进行 QC 验证
    if (m_aggregator)
    {
        m_aggregator->setQuorumThreshold(m_minRequiredQuorum.load());
        HOTSTUFF_LOG(INFO) << LOG_DESC("HotstuffAggregator: quorumThreshold updated")
                           << LOG_KV("newThreshold", m_minRequiredQuorum.load());
    }
    
    // 关键修复：同步更新 Pacemaker 的 quorum 阈值
    // 这确保 NewView 收敛也使用正确的阈值
    if (m_pacemaker)
    {
        m_pacemaker->setQuorumThreshold(m_minRequiredQuorum.load());
        HOTSTUFF_LOG(INFO) << LOG_DESC("Pacemaker: quorumThreshold updated")
                           << LOG_KV("newThreshold", m_minRequiredQuorum.load());
    }
    
    // 关键修复：同步更新 Cache 的 quorum 阈值
    // 这确保 NewView 计数也使用正确的阈值
    if (m_cache)
    {
        m_cache->setQuorum(m_minRequiredQuorum.load());
        HOTSTUFF_LOG(INFO) << LOG_DESC("HotstuffCache: quorum updated")
                           << LOG_KV("newQuorum", m_minRequiredQuorum.load());
    }
}

void HotstuffConfig::tryNotifySealerForView(ViewType v, size_t maxTxsToSeal, size_t retryTime)
{
    // 只有当前节点是 leader 才触发
    if (leaderFor(v) != nodeIndex()) { return; }
    if (!m_sealProposalNotifier) { return; }

    // 关键修复：使用 Safety 的 committedHeight 计算起始高度
    // 这与 tryPropose 和 handleProposal 保持一致
    bcos::protocol::BlockNumber startIndex = 0;
    if (m_safety)
    {
        startIndex = m_safety->committedHeight() + 1;
    }
    else if (committedProposal())
    {
        // 降级：如果 Safety 不可用，使用 committedProposal
        startIndex = committedProposal()->index() + 1;
    }
    auto endIndex = startIndex; // 单块

    HOTSTUFF_LOG(INFO) << LOG_DESC("[HotstuffConfig] notify sealer")
                        << LOG_KV("view", v)
                        << LOG_KV("leader", nodeIndex())
                        << LOG_KV("index", startIndex)
                        << LOG_KV("maxTxsToSeal", maxTxsToSeal)
                        << LOG_KV("retryTime", retryTime);

    auto self = weak_from_this();
    m_sealProposalNotifier(startIndex, endIndex, maxTxsToSeal,
        [self, v, maxTxsToSeal, retryTime, startIndex](Error::Ptr e) {
            if (e)
            {
                HOTSTUFF_LOG(WARNING) << LOG_DESC("notify sealer failed")
                                      << LOG_KV("code", e->errorCode())
                                      << LOG_KV("msg", e->errorMessage())
                                      << LOG_KV("index", startIndex)
                                      << LOG_KV("retryRemaining", retryTime);
                // 重试机制
                if (retryTime > 0)
                {
                    if (auto cfg = self.lock())
                    {
                        std::this_thread::sleep_for(std::chrono::milliseconds(100));
                        cfg->tryNotifySealerForView(v, maxTxsToSeal, retryTime - 1);
                    }
                }
            }
        });
}

void HotstuffConfig::notifyResetSealing(bcos::protocol::BlockNumber consIdx)
{
    auto self = weak_from_this();
    notifyResetSealing([self, consIdx]() {
        if (auto cfg = self.lock())
        {
            // 重置后按新的起点重新通知 sealer
            // 关键修复：使用 blockTxCountLimit() 而不是 0
            // 如果传入 0，会导致 sealer 的 m_maxTxsPerBlock 被设为 0，
            // 从而生成空区块或覆盖之前正确的配置
            (void)consIdx;
            cfg->tryNotifySealerForView(cfg->view(), cfg->blockTxCountLimit());
        }
    });
}

void HotstuffConfig::notifyResetSealing(std::function<void()> cb )
{
    if (m_sealerResetNotifier)
    {
        m_sealerResetNotifier([cb = std::move(cb)](Error::Ptr) {
            if (cb) cb();
        });
    }
    else
    {
        if (cb) cb();
    }
}


std::string HotstuffConfig::printCurrentState() const
{
    std::ostringstream ss;
    auto committedPtr = const_cast<HotstuffConfig*>(this)->committedProposal();
    auto committedIdx = committedPtr ? static_cast<long long>(committedPtr->index()) : -1LL;
    ss << LOG_KV("view", view())
        << LOG_KV("toView", toView())
        << LOG_KV("leader", currentLeader())
        << LOG_KV("committed", committedIdx)
        << LOG_KV("consTimeout(ms)", consensusTimeout())
        << LOG_KV("minRequiredQuorum", m_minRequiredQuorum)
        << LOG_KV("nodeIdx", nodeIndex())
        << LOG_KV("nodeId", (nodeID() ? nodeID()->shortHex() : "null"));
    return ss.str();
}
