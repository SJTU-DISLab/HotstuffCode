#pragma once
#include <bcos-framework/consensus/StateMachineInterface.h>
#include <bcos-framework/front/FrontServiceInterface.h>
#include <bcos-framework/ledger/LedgerConfig.h>
#include <bcos-framework/ledger/LedgerTypeDef.h>
#include <bcos-framework/protocol/BlockFactory.h>
#include <bcos-framework/protocol/ProtocolTypeDef.h>

#include <bcos-pbft/core/ConsensusConfig.h>
#include "bcos-hotstuff/hotstuff/utilities/Common.h"
#include "bcos-hotstuff/hotstuff/interfaces/HotstuffMessageFactory.h"
#include "bcos-hotstuff/hotstuff/interfaces/HotstuffCodecInterface.h"
#include "bcos-hotstuff/hotstuff/interfaces/HotstuffStorage.h"
#include "bcos-hotstuff/hotstuff/engine/HotstuffSafety.h"
#include "bcos-hotstuff/hotstuff/engine/Pacemaker.h"
#include "bcos-hotstuff/hotstuff/engine/HotstuffAggregator.h"
#include "bcos-hotstuff/hotstuff/cache/HotstuffCache.h"

#include <bcos-crypto/interfaces/crypto/CryptoSuite.h>
#include <bcos-utilities/Common.h>


namespace bcos::consensus
{

/**
 * HotStuff 的全局共识配置与依赖注入容器
 */
class HotstuffConfig : public ConsensusConfig, public std::enable_shared_from_this<HotstuffConfig>
{
public:
    using Ptr = std::shared_ptr<HotstuffConfig>;

    HotstuffConfig(bcos::crypto::CryptoSuite::Ptr _cryptoSuite,
        bcos::crypto::KeyPairInterface::Ptr _keyPair,
        std::shared_ptr<HotstuffMessageFactory> _messageFactory,
        std::shared_ptr<HotstuffCodecInterface> _codec,
        std::shared_ptr<bcos::front::FrontServiceInterface> _front,
        StateMachineInterface::Ptr _stateMachine,
        HotstuffStorage::Ptr _storage,
        std::shared_ptr<HotstuffSafety> _safety,
        std::shared_ptr<Pacemaker> _pacemaker,
        std::shared_ptr<HotstuffAggregator> _aggregator,
        bcos::protocol::BlockFactory::Ptr _blockFactory)
      : ConsensusConfig(std::move(_keyPair)),
        m_cryptoSuite(std::move(_cryptoSuite)),
        m_messageFactory(std::move(_messageFactory)),
        m_codec(std::move(_codec)),
        m_front(std::move(_front)),
        m_stateMachine(std::move(_stateMachine)),
        m_storage(std::move(_storage)),
        m_safety(std::move(_safety)),
        m_pacemaker(std::move(_pacemaker)),
        m_aggregator(std::move(_aggregator)),
        m_blockFactory(std::move(_blockFactory)),
        m_connectedNodeList(std::make_shared<bcos::crypto::NodeIDSet>())
    {}

    ~HotstuffConfig() override = default;

    // ---------- 生命周期 ----------
    void stop()
    {
        if (m_pacemaker) m_pacemaker->stop();
        if (m_stateMachine) m_stateMachine->stop();
        if (m_storage) m_storage->stop();
    }

    // reset 共识运行参数
    virtual void resetConfig(bcos::ledger::LedgerConfig::Ptr _ledgerConfig, bool _syncedBlock = false);

    // ---------- 阈值/领导者/视图 ----------
    uint64_t minRequiredQuorum() const override { return m_minRequiredQuorum; }
    uint64_t maxFaultyQuorum() const { return m_maxFaultyQuorum.load(); }


    virtual ViewType view() const { return m_view; }
    virtual void setView(ViewType v) { m_view.store(v); }

    virtual ViewType toView() const { return m_toView; }
    virtual void setToView(ViewType v) { m_toView.store(v); }
    virtual void incToView(ViewType inc) { m_toView += inc; }

    // HotStuff 的 leader = view % N
    IndexType leaderFor(ViewType v) const
    {
        auto n = m_consensusNodeNum.load();
        if (n == 0) { return NON_CONSENSUS_NODE; }
        return (IndexType)(v % n);
    }
    IndexType currentLeader() const { return leaderFor(view()); }


    void setTxsSize(uint64_t s) { 
        m_txsSize.store(s);
        // Trigger sealing when transactions arrive (for "no tx, no block" behavior)
        if (s > 0 && m_onTxsReceivedCallback)
        {
            m_onTxsReceivedCallback();
        }
    }
    
    void setOnTxsReceivedCallback(std::function<void()> callback)
    {
        m_onTxsReceivedCallback = std::move(callback);
    }

    // ---------- 依赖组件 ----------
    bcos::crypto::CryptoSuite::Ptr cryptoSuite() { return m_cryptoSuite; }
    std::shared_ptr<HotstuffMessageFactory> messageFactory() { return m_messageFactory; }
    std::shared_ptr<HotstuffCodecInterface> codec() { return m_codec; }
    std::shared_ptr<bcos::front::FrontServiceInterface> frontService() { return m_front; }


    StateMachineInterface::Ptr stateMachine() { return m_stateMachine; }
    HotstuffStorage::Ptr storage() { return m_storage; }
    std::shared_ptr<HotstuffSafety> safety() { return m_safety; }
    std::shared_ptr<Pacemaker> pacemaker() { return m_pacemaker; }
    std::shared_ptr<HotstuffAggregator> aggregator() { return m_aggregator; }
    bcos::protocol::BlockFactory::Ptr blockFactory() const noexcept { return m_blockFactory; }
    
    // 设置 Aggregator（由 Engine 在创建后调用，确保 updateQuorum 能更新阈值）
    void setAggregator(std::shared_ptr<HotstuffAggregator> aggregator) 
    { 
        m_aggregator = std::move(aggregator); 
    }
    
    // 设置 Safety（由 Engine 在创建后调用，确保 tryNotifySealerForView 能获取正确的 committedHeight）
    void setSafety(std::shared_ptr<HotstuffSafety> safety)
    {
        m_safety = std::move(safety);
    }
    
    // 设置 Pacemaker（由 Engine 在创建后调用，确保 updateQuorum 能更新阈值）
    void setPacemaker(std::shared_ptr<Pacemaker> pacemaker)
    {
        m_pacemaker = std::move(pacemaker);
    }
    
    // 设置 Cache（由 Engine 在创建后调用，确保 updateQuorum 能更新阈值）
    void setCache(HotstuffCache::Ptr cache)
    {
        m_cache = std::move(cache);
    }

    // ---------- 超时 / 计时 ----------
    void setConsensusTimeout(uint64_t _consensusTimeout) override
    {
        ConsensusConfig::setConsensusTimeout(_consensusTimeout);
        if (m_pacemaker) { m_pacemaker->arm(view(), (int64_t)_consensusTimeout); }
    }

    // Sealer/状态/区块通知
    // 通知 Sealer 打包
    void registerSealProposalNotifier(std::function<void(size_t, size_t, size_t, std::function<void(Error::Ptr)>)> f)
    {
        m_sealProposalNotifier = std::move(f);
    }

    // 通知状态变更 to TxPool
    void registerStateNotifier(
        std::function<void(bcos::protocol::BlockNumber, crypto::HashType const&)> f)
    {
        m_stateNotifier = std::move(f);
    }

    // 通知新区块 to Sync
    void registerNewBlockNotifier(
        std::function<void(bcos::ledger::LedgerConfig::Ptr, std::function<void(Error::Ptr)>)> f)
    {
        m_newBlockNotifier = std::move(f);
    }

    // 重置 Sealer
    void registerSealerResetNotifier(std::function<void(std::function<void(Error::Ptr)>)> f)
    {
        m_sealerResetNotifier = std::move(f);
    }
    
    // 注意：不提供 registerTxPoolResetNotifier 和 notifyResetTxPool
    // 因为在运行时调用 asyncResetTxPool 会导致已 commit 但未删除的交易被重新放回 txpool
    // 正确的做法是：
    // 1. 在启动时调用一次 asyncResetTxPool（在 HotstuffInitializer::init() 中完成）
    // 2. 运行时通过 notifyResetSealing -> resetSealing -> clearPendingTxs 只重置 sealer 持有的交易

    // 故障节点判定
    void registerFaultyDiscriminator(
        std::function<bool(bcos::crypto::NodeIDPtr)> _faultyDiscriminator)
    {
        m_faultyDiscriminator = std::move(_faultyDiscriminator);
    }

    // 交易状态同步
    void registerTxsStatusSyncHandler(std::function<void()> const& _txsStatusSyncHandler)
    {
        m_txsStatusSyncHandler = _txsStatusSyncHandler;
    }

    // 连接节点集
    void setConnectedNodeList(bcos::crypto::NodeIDSet const& s)
    {
        WriteGuard g(x_connectedNodeList);
        *m_connectedNodeList = s;
    }
    bcos::crypto::NodeIDSet connectedNodeList() const
    {
        ReadGuard g(x_connectedNodeList);
        return *m_connectedNodeList;
    }

    void setCommittedProposal(ProposalInterface::Ptr _committedProposal) override
    {
        ConsensusConfig::setCommittedProposal(_committedProposal);

        auto progressedIndex = _committedProposal ? _committedProposal->index() + 1 : 0;
        if (progressedIndex > m_expectedCheckPoint) { m_expectedCheckPoint = progressedIndex; }
        if (progressedIndex > m_lowWaterMark)       { setLowWaterMark(progressedIndex); }
        if (m_stateNotifier && _committedProposal)
        {
            m_stateNotifier(_committedProposal->index(), _committedProposal->hash());
        }
    }

    int64_t highWaterMark() const { return m_progressedIndex + m_waterMarkLimit; }
    int64_t lowWaterMark() const { return m_lowWaterMark.load(); }
    void setLowWaterMark(bcos::protocol::BlockNumber _index) { m_lowWaterMark = _index; }

    int64_t expectedCheckPoint() const { return m_expectedCheckPoint.load(); }
    void setExpectedCheckPoint(bcos::protocol::BlockNumber _expectedCheckPoint)
    {
        auto committed = committedProposal();
        auto base = committed ? committed->index() + 1 : 0;
        m_expectedCheckPoint = std::max(base, _expectedCheckPoint);
    }

    void resetToView()
    {
        m_toView.store(m_view.load());
        setTimeoutState(false);
        // HotStuff 下由 pacemaker 重新布防
        if (m_pacemaker) m_pacemaker->arm(m_view.load(), consensusTimeout());
    }

    void setTimeoutState(bool b) { m_timeoutState.store(b); }
    bool timeout() const { return m_timeoutState.load(); }


    void resetTimeoutState(bool incTimeout = true)
    {
        setTimeoutState(true);
        if (incTimeout) { incToView(1); }
        if (m_pacemaker) m_pacemaker->arm(toView(), consensusTimeout());
    }

    void resetNewViewState(ViewType v)
    {
        if (m_view > v) return;
        if (!m_startRecovered.load()) m_startRecovered.store(true);
        setTimeoutState(false);
        setView(v);
        setToView(v);
        if (m_pacemaker) m_pacemaker->arm(v, consensusTimeout());
    }

    // ---------- 打包触发（当前节点是 leader 时） ----------
    // retryTime: 失败时的重试次数，默认为 3 次
    void tryNotifySealerForView(ViewType v, size_t maxTxsToSeal, size_t retryTime = 3);

    void notifyResetSealing(bcos::protocol::BlockNumber consIdx);
    void notifyResetSealing(std::function<void()> cb = nullptr);

    bcos::protocol::BlockNumber sealStartIndex() const
    {
        auto start = m_expectedCheckPoint.load();
        ReadGuard g(x_committedProposal);
        if (m_committedProposal) start = std::max(start, m_committedProposal->index() + 1);
        return start;
    }

    void setMinSealTime(int64_t v) noexcept { m_minSealTime = v; }
    void setPipeLineSize(int64_t v) noexcept { m_waterMarkLimit = v; }

    int64_t checkPointTimeoutInterval() const { return m_checkPointTimeoutInterval; }
    void setCheckPointTimeoutInterval(int64_t _timeoutInterval)
    {
        m_checkPointTimeoutInterval = _timeoutInterval;
    }

    void setConsensusType(ledger::ConsensusType _type) { m_type = _type; }
    ledger::ConsensusType consensusType() const noexcept { return m_type; }

    void setConsensusNodeList(ConsensusNodeList _consensusNodeList) override
    {
        if (!m_singlePointConsensus)
        {
            ConsensusConfig::setConsensusNodeList(_consensusNodeList);
            if (!m_consensusNodeListUpdated)
            {
                return;
            }
            if (committedProposal())
            {
                notifyResetSealing(sealStartIndex());
            }
        }
    }

    // ---------- 打印 ----------
    std::string printCurrentState() const;

protected:
    void updateQuorum() override;

    void tryToSyncTxs(); // 调用该函数向 Peer 请求补齐交易


    // 加密算法套件
    bcos::crypto::CryptoSuite::Ptr m_cryptoSuite;
    // Hotstuff 消息构造器
    std::shared_ptr<HotstuffMessageFactory> m_messageFactory;
    // Hotstuff 编解码器
    std::shared_ptr<HotstuffCodecInterface> m_codec;
    // 前置网络收发
    std::shared_ptr<bcos::front::FrontServiceInterface> m_front;
    // 状态机
    StateMachineInterface::Ptr m_stateMachine;
    // Hotstuff 持久化存储
    HotstuffStorage::Ptr m_storage;

    std::shared_ptr<HotstuffSafety> m_safety;
    std::shared_ptr<Pacemaker> m_pacemaker;
    std::shared_ptr<HotstuffAggregator> m_aggregator;
    HotstuffCache::Ptr m_cache;  // NewView 计数缓存
    bcos::protocol::BlockFactory::Ptr m_blockFactory;

    // 仲裁阈值
    std::atomic<uint64_t> m_maxFaultyQuorum{0}; // 最大拜占庭节点数 f
    std::atomic<uint64_t> m_totalQuorum{0}; // 总票数 N
    std::atomic<uint64_t> m_minRequiredQuorum{0}; // 最小通过阈值 2*f+1

    // 视图
    std::atomic<ViewType> m_view{0}; // 当前视图
    std::atomic<ViewType> m_toView{0}; // 目标视图

    // 水位
    std::atomic<bcos::protocol::BlockNumber> m_expectedCheckPoint = {0}; // 预期检查点 Sealer 和共识只关注检查点之后的提案
    std::atomic<bcos::protocol::BlockNumber> m_lowWaterMark = {0}; // 低水位
    int64_t m_waterMarkLimit = 50; // 水位窗口大小

    // 区块 seal 起止
    std::atomic<bcos::protocol::BlockNumber> m_sealStartIndex = {0};
    std::atomic<bcos::protocol::BlockNumber> m_sealEndIndex = {0};
    
    std::atomic<size_t> m_txsSize{0}; // 交易池快照


    // 超时
    std::atomic_bool m_timeoutState = {false};
    std::atomic_bool m_startRecovered = {false};
    std::atomic<int64_t> m_checkPointTimeoutInterval = {10000};
    std::atomic<int64_t> m_minSealTime = {10000};
    const unsigned c_networkTimeoutInterval = 3000;

    bcos::ledger::ConsensusType m_type = bcos::ledger::ConsensusType::HOTSTUFF_TYPE;

    // 等待控制
    // notify the sealer to reseal new block until m_waitResealUntil stable committed
    std::atomic<bcos::protocol::BlockNumber> m_waitResealUntil = {0};
    // notify the sealer to seal new block until m_waitSealUntil committed
    std::atomic<bcos::protocol::BlockNumber> m_waitSealUntil = {0};

    // 回调
    std::function<void(size_t, size_t, size_t, std::function<void(Error::Ptr)>)> m_sealProposalNotifier;
    std::function<void(std::function<void(Error::Ptr)>)> m_sealerResetNotifier;
    // 注意：移除了 m_txPoolResetNotifier，因为运行时不应调用 asyncResetTxPool
    std::function<void(bcos::protocol::BlockNumber, crypto::HashType const&)> stateNotifier() { return m_stateNotifier; }
    std::function<void(bcos::ledger::LedgerConfig::Ptr, std::function<void(Error::Ptr)>)> m_newBlockNotifier;
    std::function<bool(bcos::crypto::NodeIDPtr)> m_faultyDiscriminator;
    std::function<void()> m_txsStatusSyncHandler;
    std::function<void()> m_onTxsReceivedCallback;  // Callback when transactions arrive

    // 连接节点集
    std::shared_ptr<bcos::crypto::NodeIDSet> m_connectedNodeList;
    mutable SharedMutex x_connectedNodeList;
    mutable RecursiveMutex m_mutex;

protected:
    std::function<void(bcos::protocol::BlockNumber, crypto::HashType const&)> m_stateNotifier;
};

}  // namespace bcos::consensus
