#include "HotstuffImpl.h"
#include <json/json.h>

using namespace bcos;
using namespace bcos::consensus;

// ---------------- lifecycle ----------------

void HotstuffImpl::start()
{
    if (m_running.exchange(true))
    {
        HOTSTUFF_LOG(INFO) << LOG_DESC("Hotstuff already started");
        return;
    }
    m_engine->start();
    HOTSTUFF_LOG(INFO) << LOG_DESC("Start Hotstuff");
}

void HotstuffImpl::stop()
{
    if (!m_running.exchange(false))
    {
        HOTSTUFF_LOG(INFO) << LOG_DESC("Hotstuff already stopped");
        return;
    }
    m_engine->stop();
    HOTSTUFF_LOG(INFO) << LOG_DESC("Stop Hotstuff");
}


// ---------------- submit proposal ----------------

void HotstuffImpl::asyncSubmitProposal(bool /*_containSysTxs*/, const protocol::Block& proposal,
    bcos::protocol::BlockNumber proposalIndex, bcos::crypto::HashType const& proposalHash,
    std::function<void(Error::Ptr)> _onProposalSubmitted)
{
    // 预先编码头部和body，避免在 lambda 中捕获引用导致悬空引用问题
    auto& mutableProposal = const_cast<bcos::protocol::Block&>(proposal);
    
    auto encodedHeader = std::make_shared<bcos::bytes>();
    mutableProposal.blockHeader()->encode(*encodedHeader);
    
    auto encodedBody = std::make_shared<bcos::bytes>();
    mutableProposal.encode(*encodedBody);
    
    // 拷贝 hash 以避免悬空引用
    auto hashCopy = std::make_shared<bcos::crypto::HashType>(proposalHash);

    // builder 可以被重复调用直到成功发送提案
    // 使用 weak_ptr 避免循环引用
    HotstuffEngine::BuildProposalFn builder =
        [msgFactory = m_msgFactory, proposalIndex, hashCopy, encodedHeader, encodedBody](
            int64_t /*index*/, const bcos::crypto::HashType& /*parentHash*/) -> HotstuffProposalInterface::Ptr {
            // 使用 message factory 封装
            if (!msgFactory) { return nullptr; }
            auto p = msgFactory->createProposal();
            p->setIndex(proposalIndex);
            p->setHash(*hashCopy);

            // 使用预先编码的数据（拷贝以支持重复调用）
            if (!encodedHeader->empty()) { 
                bcos::bytes headerCopy = *encodedHeader;
                p->setData(std::move(headerCopy)); 
            }
            if (!encodedBody->empty()) { 
                bcos::bytes bodyCopy = *encodedBody;
                p->setExtraData(std::move(bodyCopy)); 
            }

            return p;
        };

    m_engine->setBuildProposalFn(std::move(builder));
    bool success = m_engine->tryPropose(); // 若当前非 leader，则不会广播，但 builder 已设置好

    if (_onProposalSubmitted) 
    {
        if (success)
        {
            // Proposal 已成功广播
            _onProposalSubmitted(nullptr);
        }
        else
        {
            // 当前不是 leader 或其他原因导致 proposal 未发送
            // 返回错误，让 Sealer 知道交易需要返回 txpool
            auto error = BCOS_ERROR_PTR(-1, "tryPropose failed: not leader or not safe to propose");
            _onProposalSubmitted(error);
        }
    }
}

// ---------------- status / view ----------------

void HotstuffImpl::asyncGetPBFTView(std::function<void(Error::Ptr, ViewType)> _onGetView)
{
    if (_onGetView) _onGetView(nullptr, m_cfg->view());
}

void HotstuffImpl::asyncGetConsensusStatus(
    std::function<void(Error::Ptr, std::string)> _onGetConsensusStatus)
{
    Json::Value s;
    s["nodeID"] = (m_cfg->nodeID() ? m_cfg->nodeID()->shortHex() : "null");
    s["index"] = (Json::UInt64)m_cfg->nodeIndex();
    s["consensusNodesNum"] = (Json::UInt64)m_cfg->consensusNodeList().size();
    s["minRequiredQuorum"] = (Json::UInt64)m_cfg->minRequiredQuorum();
    s["maxFaultyQuorum"] = (Json::UInt64)m_cfg->maxFaultyQuorum();

    if (m_cfg->committedProposal())
    {
        s["blockNumber"] = (Json::UInt64)m_cfg->committedProposal()->index();
        s["hash"] = m_cfg->committedProposal()->hash().abridged();
    }
    else
    {
        s["blockNumber"] = (Json::UInt64)0;
        s["hash"] = "null";
    }

    s["view"] = (Json::UInt64)m_cfg->view();
    s["connectedNodeCount"] = (Json::UInt64)m_cfg->connectedNodeList().size();
    s["leaderIndex"] = (Json::UInt64)m_cfg->currentLeader();

    Json::FastWriter fw;
    if (_onGetConsensusStatus) _onGetConsensusStatus(nullptr, fw.write(s));
}

// ---------------- network entry ----------------

void HotstuffImpl::asyncNotifyConsensusMessage(bcos::Error::Ptr /*_error*/, std::string const& /*_id*/,
    bcos::crypto::NodeIDPtr /*_nodeID*/, bytesConstRef _data,
    std::function<void(Error::Ptr _error)> _onRecv)
{
    m_engine->onReceiveRaw(_data); // RawMessage 解包 + 路由
    if (_onRecv) _onRecv(nullptr);
}

// ---------------- block check / sync events ----------------

void HotstuffImpl::asyncCheckBlock(
    bcos::protocol::Block::Ptr /*_block*/, std::function<void(Error::Ptr, bool)> _onVerifyFinish)
{
    // 可接入 PBFT 的 BlockValidator；此处暂默认通过
    if (_onVerifyFinish) _onVerifyFinish(nullptr, true);
}

void HotstuffImpl::asyncNotifyNewBlock(
    bcos::ledger::LedgerConfig::Ptr _ledgerConfig, std::function<void(Error::Ptr)> _onRecv)
{
    m_cfg->resetConfig(std::move(_ledgerConfig), /*_syncedBlock*/ false);
    if (_onRecv) _onRecv(nullptr);
}

void HotstuffImpl::notifyHighestSyncingNumber(bcos::protocol::BlockNumber _blockNumber)
{
    m_cfg->setSyncingHighestNumber(_blockNumber);
}

// ---------------- misc ----------------

void HotstuffImpl::enableAsMasterNode(bool _isMasterNode)
{
    if (m_masterNode == _isMasterNode)
    {
        HOTSTUFF_LOG(INFO) << LOG_DESC("enableAsMasterNode: unchanged")
                           << LOG_KV("master", _isMasterNode);
        return;
    }
    if (!m_masterNode)
    {
        HOTSTUFF_LOG(INFO) << LOG_DESC("switch to backup: clear caches (if needed)");
        // 如需：可在 engine 暴露 clearAllCache() 再调用
    }
    m_cfg->enableAsMasterNode(_isMasterNode);
    // 由上层决定是否需要在切主时做更多动作
    m_masterNode.store(_isMasterNode);

    if (_isMasterNode)
    {
        // make sure the current leader starts sealing immediately after master switch
        m_cfg->tryNotifySealerForView(m_cfg->view(), m_cfg->blockTxCountLimit());
    }
}

void HotstuffImpl::setLedger(ledger::LedgerInterface::Ptr /*ledger*/)
{
    // 如需下发给 storage/engine，可在此接线
}

void HotstuffImpl::asyncNotifyTxsSize(
    uint64_t _txsSize, std::function<void(Error::Ptr)> _onRecvResponse)
{
    m_cfg->setTxsSize(_txsSize);
    if (_onRecvResponse) _onRecvResponse(nullptr);
}
