#pragma once
#include <bcos-utilities/Common.h>
#include <bcos-crypto/interfaces/crypto/CommonType.h>
#include <bcos-crypto/interfaces/crypto/CryptoSuite.h>
#include <bcos-crypto/interfaces/crypto/KeyPairInterface.h>

#include "../interfaces/HotstuffMessageFactory.h"
#include "../interfaces/HotstuffCodecInterface.h"
#include "../interfaces/HotstuffProposalMsgInterface.h"
#include "../interfaces/HotstuffNewViewMsgInterface.h"
#include "../interfaces/TimeoutMsgInterface.h"
#include "../interfaces/HotstuffVoteMsgInterface.h"
#include "../interfaces/HotstuffProposalInterface.h"

#include "../utilities/HotstuffQuorumCert.h"
#include "../utilities/HotstuffSyncInfo.h"
#include "../utilities/Common.h"

#include "HotstuffCache.h"
#include "../engine/HotstuffSafety.h"
#include "../engine/Pacemaker.h"
#include "../engine/HotstuffAggregator.h"

namespace bcos::consensus
{
/**
 *  HotstuffCacheProcessor
 *  - 把来自网络/引擎的消息放入 HotstuffCache
 *  - 达到阈值时（QC/TC/NewView）回调上层
 *  - 领导者将收到的 Vote 交给 Aggregator 聚合出 QC
 *  - 与 Pacemaker.h 保持接口一致：使用 handleNewView()/onHighQC()/onTimeoutCert()
 */
class HotstuffCacheProcessor
{
public:
    using Ptr = std::shared_ptr<HotstuffCacheProcessor>;

    struct Handlers
    {
        // --- 向网络发送（可选，当前类内部不直接使用） ---
        std::function<void(HotstuffProposalMsgInterface::Ptr)> sendProposal;
        std::function<void(std::shared_ptr<bcos::consensus::VoteMsgInterface>)> sendVote;
        std::function<void(HotstuffNewViewMsgInterface::Ptr)> sendNewView;
        std::function<void(TimeoutMsgInterface::Ptr)> sendTimeout;

        // --- 本地事件 ---
        std::function<void(const QuorumCert&)> onQCReady;     // 聚合出 QC
        std::function<void(const SyncInfo&)>  onTCReady;      // 聚合出 TC
        std::function<void(const SyncInfo&)>  onNewViewQuorum;// 收敛到新视图

        // 需要上层补块（缺提案体）
        std::function<void(const bcos::crypto::HashType&)> requestProposalByHash;

        // 提交
        std::function<void(const std::vector<HotstuffProposalInterface::Ptr>&)> onCommit;
        
        // 区块验证（可选，用于验证提案中的区块内容）
        // 如果设置了此回调，handleProposal 将在投票前验证区块
        std::function<void(HotstuffProposalInterface::Ptr, std::function<void(bool)>)> checkProposal;
    };

public:
    HotstuffCacheProcessor(HotstuffCache::Ptr cache,
        std::shared_ptr<HotstuffSafety> safety,
        std::shared_ptr<Pacemaker> pacemaker,
        std::shared_ptr<HotstuffAggregator> aggregator,
        std::shared_ptr<HotstuffMessageFactory> factory,
        std::shared_ptr<HotstuffCodecInterface> codec,
        bcos::crypto::CryptoSuite::Ptr crypto,
        bcos::crypto::KeyPairInterface::Ptr keyPair,
        std::function<IndexType()> selfIndexGetter)
      : m_cache(std::move(cache)),
        m_safety(std::move(safety)),
        m_pacemaker(std::move(pacemaker)),
        m_aggregator(std::move(aggregator)),
        m_factory(std::move(factory)),
        m_codec(std::move(codec)),
        m_crypto(std::move(crypto)),
        m_keyPair(std::move(keyPair)),
        m_selfIndexGetter(std::move(selfIndexGetter))
    {
        // 默认领导者判断：使用 pacemaker 的 leaderOf(view)
        m_isLocalLeader = [this](ViewType v, int64_t /*index*/) -> bool {
            return (m_pacemaker && m_pacemaker->leaderOf(v) == selfIndex());
        };
    }
    
    // 动态获取当前节点的 index（每次调用都从 config 获取最新值）
    IndexType selfIndex() const
    {
        return m_selfIndexGetter ? m_selfIndexGetter() : 0;
    }

    void setHandlers(Handlers h) { m_handlers = std::move(h); }
    void setIsLocalLeaderFn(std::function<bool(ViewType,int64_t)> f) { m_isLocalLeader = std::move(f); }
    void registerCommittedProposalNotifier(std::function<void(bcos::protocol::BlockNumber, std::function<void(Error::Ptr)>)> _committedProposalNotifier)
    {
        m_committedProposalNotifier = std::move(_committedProposalNotifier);
    }


    // --------- 处理各类消息 ---------
    void handleProposal(HotstuffProposalMsgInterface::Ptr msg);
    void handleVote(std::shared_ptr<bcos::consensus::VoteMsgInterface> vote);
    void handleNewView(HotstuffNewViewMsgInterface::Ptr nv);
    void handleTimeout(TimeoutMsgInterface::Ptr tm);

    // 外部通知：某轮已形成 QC
    void onQCFormed(const QuorumCert& qc);

    // GC：清理过期的缓存数据
    void shrinkTo(int64_t committedHeight) { m_cache->shrinkTo(committedHeight); }
    void shrinkToView(ViewType currentView) { m_cache->shrinkToView(currentView); }
    // 同时清理高度和视图相关的缓存（包括 Safety 的父子关系缓存）
    void shrink(int64_t committedHeight, ViewType currentView) {
        m_cache->shrinkTo(committedHeight);
        m_cache->shrinkToView(currentView);
        if (m_safety) m_safety->prune(committedHeight);
    }

private:
    // 通过 hash 获取提案（供 Safety/提交时查找）
    HotstuffProposalInterface::Ptr fetchProposal(const bcos::crypto::HashType& h);

    // 从 QC 反推 3-chain 可提交链（借助 Safety）
    void tryCommitByQC(const QuorumCert& qc);

private:
    HotstuffCache::Ptr m_cache;
    std::shared_ptr<HotstuffSafety> m_safety;
    std::shared_ptr<Pacemaker> m_pacemaker;
    std::shared_ptr<HotstuffAggregator> m_aggregator;

    std::shared_ptr<HotstuffMessageFactory> m_factory;
    std::shared_ptr<HotstuffCodecInterface> m_codec;

    bcos::crypto::CryptoSuite::Ptr m_crypto;
    bcos::crypto::KeyPairInterface::Ptr m_keyPair;
    std::function<IndexType()> m_selfIndexGetter;

    Handlers m_handlers;

    // 由外部注入：判断本节点是否为 (view,index) 的领导者（默认用 pacemaker->leaderOf(view)）
    std::function<bool(ViewType,int64_t)> m_isLocalLeader;
    std::function<void(bcos::protocol::BlockNumber, std::function<void(Error::Ptr)>)> m_committedProposalNotifier;
};

} // namespace bcos::consensus
