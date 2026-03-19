#pragma once

#include <memory>
#include <functional>
#include <optional>
#include <vector>
#include <atomic>

#include "../interfaces/HotstuffBaseMessageInterface.h"
#include "../interfaces/HotstuffMessageFactory.h"
#include "../interfaces/HotstuffCodecInterface.h"
#include "../interfaces/HotstuffProposalMsgInterface.h"
#include "../interfaces/HotstuffVoteMsgInterface.h"
#include "../interfaces/HotstuffNewViewMsgInterface.h"
#include "../interfaces/TimeoutMsgInterface.h"
#include "../interfaces/HotstuffProposalInterface.h"
#include "../interfaces/HotstuffStorage.h"

#include "../config/HotstuffConfig.h"
#include "../utilities/HotstuffQuorumCert.h"
#include "../utilities/HotstuffSyncInfo.h"
#include "../utilities/Common.h"

#include "../cache/HotstuffCache.h"
#include "../cache/HotstuffCacheProcessor.h"

#include "HotstuffSafety.h"
#include "Pacemaker.h"
#include "HotstuffAggregator.h"
#include <bcos-pbft/core/ConsensusEngine.h>


#include <bcos-crypto/interfaces/crypto/CryptoSuite.h>
#include <bcos-crypto/interfaces/crypto/KeyPairInterface.h>
#include <bcos-utilities/Common.h>
#include <mutex>

namespace bcos::consensus
{

class HotstuffEngine : public ConsensusEngine, public std::enable_shared_from_this<HotstuffEngine>
{
public:
    using Ptr = std::shared_ptr<HotstuffEngine>;

    struct NetHandlers
    {
        // 广播（用于 Proposal / Timeout）
        std::function<void(MessageType, const bcos::bytes&)> broadcast;

        // 发给 leader（用于 Vote / NewView）
        std::function<void(IndexType /*leaderIdx*/, MessageType, const bcos::bytes&)> sendToLeader;
    };

    using BuildProposalFn = std::function<HotstuffProposalInterface::Ptr(
        int64_t index, const bcos::crypto::HashType& parentHash)>;

public:
    HotstuffEngine(HotstuffConfig::Ptr cfg,
        std::shared_ptr<HotstuffMessageFactory> factory,
        std::shared_ptr<HotstuffCodecInterface> codec,
        HotstuffStorage::Ptr storage,
        bcos::crypto::CryptoSuite::Ptr crypto,
        bcos::crypto::KeyPairInterface::Ptr keyPair);

    // 生命周期
    void start();
    void stop();
    
    std::shared_ptr<HotstuffConfig> hotstuffConfig() { return m_cfg; }


    // 网络接口
    void setNetwork(NetHandlers n) { m_net = std::move(n); }

    // 由上层提供的构块函数（leader 提案时取块）
    void setBuildProposalFn(BuildProposalFn f) {
        std::lock_guard<std::mutex> lock(m_proposeMtx);
        m_buildProposal = std::move(f);
    }

    // ---- 消息入口（可直接传 RawMessage）----
    void onReceiveRaw(bytesConstRef raw);

    // 细分入口
    void onProposal(HotstuffProposalMsgInterface::Ptr);
    void onVote(std::shared_ptr<bcos::consensus::VoteMsgInterface>);
    void onNewView(HotstuffNewViewMsgInterface::Ptr);
    void onTimeout(TimeoutMsgInterface::Ptr);
    void onReqBlock(HotstuffProposalMsgInterface::Ptr);
    void onRespBlock(HotstuffProposalMsgInterface::Ptr);

    // 外部事件触发提案（仅 leader 生效）
    // 返回值：true 表示成功发送 proposal，false 表示未发送（非 leader 或其他原因）
    bool tryPropose();
    
    // 清空 buildProposal，用于视图切换时防止旧 builder 被使用
    void clearBuildProposal()
    {
        std::lock_guard<std::mutex> lock(m_proposeMtx);
        m_buildProposal = nullptr;
    }

    void registerCommittedProposalNotifier(
        std::function<void(bcos::protocol::BlockNumber, std::function<void(Error::Ptr)>)>
            _committedProposalNotifier)
    {
        if (m_proc)
        {
            m_proc->registerCommittedProposalNotifier(std::move(_committedProposalNotifier));
        }
    }
private:
    // 统一发送：编码并选择广播/单播
    void send(MessageType t, HotstuffBaseMessageInterface::Ptr m,
        std::optional<IndexType> leader = std::nullopt);

    // 连接 CacheProcessor 的回调
    void wireProcessor();

    // 是否本地是 (view, idx) 的 leader（通常只随 view）
    bool isLocalLeader(ViewType v, int64_t idx) const;

private:
    // --- 依赖 ---
    HotstuffConfig::Ptr m_cfg;
    std::shared_ptr<HotstuffMessageFactory> m_factory;
    std::shared_ptr<HotstuffCodecInterface> m_codec;
    HotstuffStorage::Ptr m_storage;

    bcos::crypto::CryptoSuite::Ptr m_crypto;
    bcos::crypto::KeyPairInterface::Ptr m_keyPair;

    // --- 组件 ---
    std::shared_ptr<HotstuffSafety> m_safety;
    std::shared_ptr<Pacemaker> m_pacemaker;
    std::shared_ptr<HotstuffAggregator> m_aggregator;
    HotstuffCache::Ptr m_cache;
    std::shared_ptr<HotstuffCacheProcessor> m_proc;

    // 网络回调 & 构块回调
    NetHandlers m_net;
    BuildProposalFn m_buildProposal;
    
    // 保护 tryPropose 和 m_buildProposal 的互斥锁
    mutable std::mutex m_proposeMtx;

    std::atomic_bool m_started{false};
};

} // namespace bcos::consensus
