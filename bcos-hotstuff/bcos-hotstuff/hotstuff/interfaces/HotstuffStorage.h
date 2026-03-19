#pragma once
#include "bcos-framework/ledger/LedgerConfig.h"
#include "bcos-framework/protocol/Block.h"
#include "bcos-framework/protocol/BlockHeader.h"
#include "bcos-framework/protocol/ProtocolTypeDef.h"
#include "../interfaces/HotstuffProposalInterface.h"
#include "../utilities/HotstuffQuorumCert.h"

#include <bcos-utilities/Common.h>
#include <bcos-utilities/Error.h>


namespace bcos
{
namespace consensus
{
/*
 * HotStuff 存储接口
 * - CommittedHeight / HighQC / LockedQC / CommitQC / TimeoutCert
 * - 提案缓存与检索
 * - 回放窗口加载、提交、裁剪
 * - 提交回调
 */
class HotstuffStorage
{
public:
    using Ptr = std::shared_ptr<HotstuffStorage>;
    HotstuffStorage() = default;
    virtual ~HotstuffStorage() {}

    virtual bcos::protocol::BlockNumber loadCommittedHeight() = 0;
    virtual std::optional<QuorumCert> loadHighQC() = 0;
    virtual std::optional<QuorumCert> loadLockedQC() = 0;
    virtual std::optional<QuorumCert> loadCommitQC() = 0;
    virtual std::optional<TimeoutCert> loadTimeoutCert() = 0;

    // 设置最后提交的区块 hash（用于 parentInfo 初始化）
    virtual void setLastCommittedHash(const bcos::crypto::HashType& _hash) = 0;

    // 加载当前状态
    virtual HotstuffProposalListPtr loadState(bcos::protocol::BlockNumber _committedIndex) = 0;

    // 提案缓存
    virtual void asyncSaveProposal(
        HotstuffProposalInterface::Ptr _proposal,
        std::function<void(Error::Ptr&&)> _onWrite) = 0;
    // 提案检索
    virtual void asyncGetProposalByHash(
        const bcos::crypto::HashType& _hash,
        std::function<void(Error::Ptr&&, HotstuffProposalInterface::Ptr)> _onRead) = 0;

    // QC 持久化
    virtual void asyncPersistQC(const QuorumCert& _qc, std::function<void(Error::Ptr&&)> _onWrite) = 0;
    // 更新 HighQC
    virtual void asyncPersistHighQC(const QuorumCert& _highQC, std::function<void(Error::Ptr&&)> _onWrite) = 0;
    // 更新 CommitQC
    // virtual void asyncPersistCommitQC(const QuorumCert& _commitQC, std::function<void(Error::Ptr&&)> _onWrite) = 0;
    
    // 更新 LockedQC
    virtual void asyncPersistLockedQC(const QuorumCert& _lockedQC, std::function<void(Error::Ptr&&)> _onWrite) = 0;
    // 持久化 TimeoutCert
    virtual void asyncPersistTimeoutCert(const TimeoutCert& _tc, std::function<void(Error::Ptr&&)> _onWrite) = 0;

    // 单个提交(更新 CommittedHeight / CommitQC / LockedQC / HighQC)
    virtual void asyncCommitProposal(
        HotstuffProposalInterface::Ptr _committedProposal,
        std::function<void(Error::Ptr&&)> _onCommitted = {}) = 0;
    // 批量提交
    virtual void asyncCommitProposals(
        HotstuffProposalList _committedList,
        std::function<void(Error::Ptr&&)> _onCommitted = {}) = 0;

    // 读取最近提交的若干提案
    virtual void asyncGetCommittedProposals(
        bcos::protocol::BlockNumber _start,
        size_t _offset,
        std::function<void(HotstuffProposalListPtr)> _onSuccess) = 0;

    // 事件回调
    virtual void registerFinalizeHandler(
        std::function<void(bcos::ledger::LedgerConfig::Ptr, bool)> _finalizeHandler) = 0;
    virtual void registerOnCommitFailed(
        std::function<void(bcos::Error::Ptr&&, HotstuffProposalInterface::Ptr)> _onCommitFailed) = 0;
    virtual void pruneBefore(bcos::protocol::BlockNumber height,
        std::function<void(Error::Ptr&&)> _onWrite = {}) = 0;
    
    // 生命周期
    virtual void stop() {}
};
}  // namespace consensus
}  // namespace bcos
