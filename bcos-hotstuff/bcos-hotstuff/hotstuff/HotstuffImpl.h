#pragma once

#include "engine/HotstuffEngine.h"
#include "config/HotstuffConfig.h"
#include "interfaces/HotstuffMessageFactory.h"
#include "interfaces/HotstuffProposalInterface.h"

#include <bcos-framework/consensus/ConsensusInterface.h>
#include <bcos-framework/ledger/LedgerInterface.h>
#include <bcos-framework/protocol/Block.h>
#include <bcos-crypto/interfaces/crypto/CryptoSuite.h>
#include <bcos-utilities/Error.h>

#include <atomic>
#include <memory>
#include <functional>

namespace bcos::consensus
{

// HotStuff 版本的 ConsensusInterface 适配器
class HotstuffImpl : public ConsensusInterface
{
public:
    using Ptr = std::shared_ptr<HotstuffImpl>;

    HotstuffImpl(std::shared_ptr<HotstuffEngine> engine,
                 HotstuffConfig::Ptr cfg,
                 std::shared_ptr<HotstuffMessageFactory> msgFactory)
      : m_engine(std::move(engine)), m_cfg(std::move(cfg)), m_msgFactory(std::move(msgFactory))
    {}

    ~HotstuffImpl() override { stop(); }

    // ---- lifecycle ----
    void start() override;
    void stop() override;

    // ---- Sealer -> Consensus（提交待提案区块）----
    void asyncSubmitProposal(bool _containSysTxs, const protocol::Block& _proposal,
        bcos::protocol::BlockNumber _proposalIndex, bcos::crypto::HashType const& _proposalHash,
        std::function<void(Error::Ptr)> _onProposalSubmitted) override;

    // ---- 状态/视图/对外消息 ----
    void asyncGetPBFTView(std::function<void(Error::Ptr, ViewType)> _onGetView) override;

    // Front/P2P -> Consensus：收到网络消息
    void asyncNotifyConsensusMessage(bcos::Error::Ptr _error, std::string const& _id,
        bcos::crypto::NodeIDPtr _nodeID, bytesConstRef _data,
        std::function<void(Error::Ptr _error)> _onRecv) override;

    // ---- 区块校验 / 同步事件 ----
    void asyncCheckBlock(bcos::protocol::Block::Ptr _block,
        std::function<void(Error::Ptr, bool)> _onVerifyFinish) override;

    void asyncNotifyNewBlock(bcos::ledger::LedgerConfig::Ptr _ledgerConfig,
        std::function<void(Error::Ptr)> _onRecv) override;

    void notifyHighestSyncingNumber(bcos::protocol::BlockNumber _blockNumber) override;

    HotstuffEngine::Ptr hotstuffEngine() { return m_engine; }


    // notify the sealer seal Proposal
    void registerSealProposalNotifier(
        std::function<void(size_t, size_t, size_t, std::function<void(Error::Ptr)>)>
            _sealProposalNotifier)
    {
        m_engine->hotstuffConfig()->registerSealProposalNotifier(_sealProposalNotifier);
    }

    // notify the sealer the latest blockNumber
    void registerStateNotifier(
        std::function<void(bcos::protocol::BlockNumber, crypto::HashType const&)> _stateNotifier)
    {
        m_engine->hotstuffConfig()->registerStateNotifier(std::move(_stateNotifier));
    }
    // the sync module notify the consensus module the new block
    void registerNewBlockNotifier(
        std::function<void(bcos::ledger::LedgerConfig::Ptr, std::function<void(Error::Ptr)>)>
            _newBlockNotifier)
    {
        m_engine->hotstuffConfig()->registerNewBlockNotifier(_newBlockNotifier);
    }

    void registerFaultyDiscriminator(
        std::function<bool(bcos::crypto::NodeIDPtr)> _faultyDiscriminator)
    {
        m_engine->hotstuffConfig()->registerFaultyDiscriminator(_faultyDiscriminator);
    }

    // handler to notify the consensusing proposal index to the sync module
    void registerCommittedProposalNotifier(
        std::function<void(bcos::protocol::BlockNumber, std::function<void(Error::Ptr)>)>
            _committedProposalNotifier)
    {
        m_engine->registerCommittedProposalNotifier(_committedProposalNotifier);
    }

    // handler to notify the sealer reset the sealing proposals
    void registerSealerResetNotifier(
        std::function<void(std::function<void(Error::Ptr)>)> _sealerResetNotifier)
    {
        m_engine->hotstuffConfig()->registerSealerResetNotifier(_sealerResetNotifier);
    }
    
    // 注意：移除了 registerTxPoolResetNotifier
    // 因为运行时调用 asyncResetTxPool 会导致已 commit 但未删除的交易被重新放回 txpool
    // 启动时的 asyncResetTxPool 在 HotstuffInitializer::init() 中完成

    // handler to broadcast empty-txs status and try to request txs from peers
    void registerTxsStatusSyncHandler(std::function<void()> const& _txsStatusSyncHandler)
    {
        m_engine->hotstuffConfig()->registerTxsStatusSyncHandler(_txsStatusSyncHandler);
    }



    // ---- 访问配置/状态 ----
    ConsensusNodeList consensusNodeList() const override { return m_cfg->consensusNodeList(); }
    uint64_t nodeIndex() const override { return m_cfg->nodeIndex(); }

    consensus::ConsensusConfigInterface::ConstPtr consensusConfig() const override { return m_cfg; }

    void asyncGetConsensusStatus(
        std::function<void(Error::Ptr, std::string)> _onGetConsensusStatus) override;

    void notifyConnectedNodes(bcos::crypto::NodeIDSet const& _connectedNodes,
        std::function<void(Error::Ptr)> _onResponse) override
    {
        m_cfg->setConnectedNodeList(_connectedNodes);
        if (_onResponse) _onResponse(nullptr);
    }

    void enableAsMasterNode(bool _isMasterNode);

    bool masterNode() const { return m_masterNode.load(); }

    void registerVersionInfoNotification(
        std::function<void(uint32_t _version)> _versionNotification)
    {
        m_cfg->registerVersionInfoNotification(std::move(_versionNotification));
    }

    uint32_t compatibilityVersion() const override { return m_cfg->compatibilityVersion(); }

    // HotStuff 无此概念，保持接口对齐：做空实现即可
    void clearExceptionProposalState(bcos::protocol::BlockNumber) override {}

    bool shouldRotateSealers(protocol::BlockNumber) const override { return false; }

    void setLedger(ledger::LedgerInterface::Ptr ledger);

    void asyncNotifyTxsSize(uint64_t _txsSize, std::function<void(Error::Ptr)> _onRecvResponse);

    // HotStuff 特有：允许外部覆写“如何把区块封装为 HotStuff 提案”
    using ToHotstuffProposalFn = std::function<HotstuffProposalInterface::Ptr(
        const protocol::Block&, bcos::protocol::BlockNumber, const bcos::crypto::HashType&)>;
    void setToHotstuffProposalFn(ToHotstuffProposalFn f) { m_toHotstuffProposal = std::move(f); }

private:
    std::shared_ptr<HotstuffEngine> m_engine;
    HotstuffConfig::Ptr m_cfg;
    std::shared_ptr<HotstuffMessageFactory> m_msgFactory;

    std::atomic_bool m_running{false};
    std::atomic_bool m_masterNode{false};

    // 可注入的区块->提案转换器；若未设置则走默认（使用 m_msgFactory 构建）
    ToHotstuffProposalFn m_toHotstuffProposal;
};

} // namespace bcos::consensus
