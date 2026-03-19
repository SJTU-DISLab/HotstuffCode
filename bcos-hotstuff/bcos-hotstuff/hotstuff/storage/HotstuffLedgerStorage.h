#pragma once
#include "bcos-hotstuff/hotstuff/interfaces/HotstuffStorage.h"
#include "bcos-hotstuff/hotstuff/interfaces/HotstuffMessageFactory.h"
#include "bcos-hotstuff/hotstuff/interfaces/HotstuffCodecInterface.h"
#include "bcos-hotstuff/hotstuff/utilities/Common.h"
#include "bcos-hotstuff/hotstuff/utilities/HotstuffQuorumCert.h"

#include <bcos-framework/dispatcher/SchedulerInterface.h>
#include <bcos-framework/protocol/BlockFactory.h>
#include <bcos-framework/storage/KVStorageHelper.h>
#include <bcos-utilities/ThreadPool.h>

#include <mutex>
#include <unordered_map>

namespace bcos::consensus
{

/**
 * HotStuff 的持久化实现，风格参考 PBFT 的 LedgerStorage：
 * - 提交窗口落盘：max_committed_proposal、index->proposal
 * - 启动恢复：从 _stabledIndex 之后取未提交窗口
 * - 区块提交：scheduler->commitBlock 后回调 finalize
 * - 额外：QC/HighQC/LockedQC/TimeoutCert 的简单持久化（便于恢复和 SyncInfo 回传）
 */
class HotstuffLedgerStorage : public HotstuffStorage,
                              public std::enable_shared_from_this<HotstuffLedgerStorage>
{
public:
    using Ptr = std::shared_ptr<HotstuffLedgerStorage>;

    HotstuffLedgerStorage(bcos::scheduler::SchedulerInterface::Ptr _scheduler,
        std::shared_ptr<bcos::storage::KVStorageHelper> _kv,
        bcos::protocol::BlockFactory::Ptr _blockFactory,
        HotstuffMessageFactory::Ptr _msgFactory,
        HotstuffCodecInterface::Ptr _codec)
      : m_scheduler(std::move(_scheduler)),
        m_kv(std::move(_kv)),
        m_blockFactory(std::move(_blockFactory)),
        m_msgFactory(std::move(_msgFactory)),
        m_codec(std::move(_codec))
    {
        // 建立提交/元数据/QC 三张“KV 表”
        createKVTable(m_commitDB);
        createKVTable(m_metaDB);
        // createKVTable(m_qcDB);

        // 单线程提交池
        m_commitWorker = std::make_shared<ThreadPool>("hotstuff.commit", 1);
    }

    ~HotstuffLedgerStorage() override { stop(); }

    // 生命周期
    void stop() override
    {
        if (m_commitWorker) { m_commitWorker->stop(); }
    }

    // 初始化父区块 hash（用于第一个区块的 parentInfo）
    void setLastCommittedHash(const bcos::crypto::HashType& _hash) override
    {
        m_lastCommittedHash = _hash;
        HOTSTUFF_STORAGE_LOG(INFO) << LOG_DESC("setLastCommittedHash")
                                   << LOG_KV("hash", _hash.abridged());
    }

    void createKVTable(std::string const& _dbName);

    // 恢复窗口 (和 PBFT 一致)
    HotstuffProposalListPtr loadState(bcos::protocol::BlockNumber _committedIndex) override;

    // 基本高度 (Hotstuff 内部独有, 对外暴露已提交区块高度接口)
    bcos::protocol::BlockNumber loadCommittedHeight() override { return fetchMaxCommittedIndex(); }

    // 读取当前持久化的关键 QC (Hotstuff 独有)
    std::optional<QuorumCert> loadHighQC() override         { return getQC(mkMetaKey("highQC"));   }
    std::optional<QuorumCert> loadLockedQC() override       { return getQC(mkMetaKey("lockedQC")); }
    std::optional<QuorumCert> loadCommitQC() override       { return getQC(mkMetaKey("commitQC")); }
    std::optional<TimeoutCert> loadTimeoutCert() override   { return getTC(mkMetaKey("timeoutQC")); }

    void asyncPersistHighQC(const QuorumCert& qc,
        std::function<void(Error::Ptr&&)> cb) override { putQC(mkMetaKey("highQC"), qc, std::move(cb)); }
    void asyncPersistLockedQC(const QuorumCert& qc,
        std::function<void(Error::Ptr&&)> cb) override { putQC(mkMetaKey("lockedQC"), qc, std::move(cb)); }
    void asyncPersistTimeoutCert(const TimeoutCert& tc,
        std::function<void(Error::Ptr&&)> cb) override { putTC(mkMetaKey("timeoutQC"), tc, std::move(cb)); }
    
    // 归档某个高度的 QC
    void asyncPersistQC(const QuorumCert& qc,
        std::function<void(Error::Ptr&&)> cb) override
    {
        auto key = mkQCKey(qc.index());
        putQC(key, qc, std::move(cb));
    }

    // 提案缓存 (按 Hash)
    void asyncSaveProposal(HotstuffProposalInterface::Ptr _p,
        std::function<void(Error::Ptr&&)> _onWrite) override
    {
        auto key = mkPropKey(_p->index());
        auto data = _p->encode(); // PB 编码由 Proposal 实现
        
        // 同时存储 hash -> index 映射 (便于后续按 hash 查找)
        {
            std::lock_guard<std::mutex> lock(m_hashToIndexMutex);
            m_hashToIndex[_p->hash()] = _p->index();
        }
        // 持久化 hash -> index 映射
        auto hashKey = mkHashKey(_p->hash());
        auto idxStr = boost::lexical_cast<std::string>(_p->index());
        auto idxBytes = std::make_shared<bytes>(idxStr.begin(), idxStr.end());
        asyncPut(m_metaDB, hashKey, std::move(idxBytes), {});
        
        asyncPut(m_metaDB, key, std::move(data), std::move(_onWrite));
    }

    void asyncGetProposalByHash(const bcos::crypto::HashType& _hash,
        std::function<void(Error::Ptr&&, HotstuffProposalInterface::Ptr)> _onRead) override
    {
        // 首先尝试从内存缓存中查找 index
        bcos::protocol::BlockNumber idx = 0;
        bool found = false;
        {
            std::lock_guard<std::mutex> lock(m_hashToIndexMutex);
            auto it = m_hashToIndex.find(_hash);
            if (it != m_hashToIndex.end())
            {
                idx = it->second;
                found = true;
            }
        }
        
        if (found)
        {
            // 直接根据 index 读取 proposal
            asyncGetProposalByIndex(idx, std::move(_onRead));
            return;
        }
        
        // 缓存中没有，尝试从持久化存储中读取 hash -> index 映射
        auto hashKey = mkHashKey(_hash);
        auto self = weak_from_this();
        m_kv->asyncGet(m_metaDB, hashKey,
            [self, _hash, _onRead = std::move(_onRead)](Error::UniquePtr&& e, std::string_view&& v) mutable {
                auto s = self.lock();
                if (!s)
                {
                    if (_onRead) _onRead(nullptr, nullptr);
                    return;
                }
                if (e || v.empty())
                {
                    HOTSTUFF_STORAGE_LOG(DEBUG) << LOG_DESC("asyncGetProposalByHash: hash not found")
                                                << LOG_KV("hash", _hash.abridged());
                    if (_onRead) _onRead(nullptr, nullptr);
                    return;
                }
                try
                {
                    auto idx = boost::lexical_cast<bcos::protocol::BlockNumber>(std::string(v));
                    // 更新内存缓存
                    {
                        std::lock_guard<std::mutex> lock(s->m_hashToIndexMutex);
                        s->m_hashToIndex[_hash] = idx;
                    }
                    s->asyncGetProposalByIndex(idx, std::move(_onRead));
                }
                catch (std::exception const& ex)
                {
                    HOTSTUFF_STORAGE_LOG(WARNING) << LOG_DESC("asyncGetProposalByHash parse idx failed")
                                                  << LOG_KV("hash", _hash.abridged())
                                                  << LOG_KV("error", boost::diagnostic_information(ex));
                    if (_onRead) _onRead(nullptr, nullptr);
                }
            });
    }
    
    // 根据 index 异步读取 proposal
    void asyncGetProposalByIndex(bcos::protocol::BlockNumber _idx,
        std::function<void(Error::Ptr&&, HotstuffProposalInterface::Ptr)> _onRead)
    {
        auto propKey = mkPropKey(_idx);
        auto self = weak_from_this();
        m_kv->asyncGet(m_metaDB, propKey,
            [self, _idx, _onRead = std::move(_onRead)](Error::UniquePtr&& e, std::string_view&& v) mutable {
                auto s = self.lock();
                if (!s)
                {
                    if (_onRead) _onRead(nullptr, nullptr);
                    return;
                }
                if (e)
                {
                    HOTSTUFF_STORAGE_LOG(WARNING) << LOG_DESC("asyncGetProposalByIndex failed")
                                                  << LOG_KV("idx", _idx)
                                                  << LOG_KV("code", e->errorCode())
                                                  << LOG_KV("msg", e->errorMessage());
                    if (_onRead) _onRead(std::move(e), nullptr);
                    return;
                }
                if (v.empty())
                {
                    HOTSTUFF_STORAGE_LOG(DEBUG) << LOG_DESC("asyncGetProposalByIndex: empty")
                                                << LOG_KV("idx", _idx);
                    if (_onRead) _onRead(nullptr, nullptr);
                    return;
                }
                try
                {
                    auto proposalData = bytesConstRef((byte const*)v.data(), v.size());
                    auto proposal = s->m_msgFactory->createProposal(proposalData);
                    if (_onRead) _onRead(nullptr, proposal);
                }
                catch (std::exception const& ex)
                {
                    HOTSTUFF_STORAGE_LOG(WARNING) << LOG_DESC("asyncGetProposalByIndex decode failed")
                                                  << LOG_KV("idx", _idx)
                                                  << LOG_KV("error", boost::diagnostic_information(ex));
                    if (_onRead) _onRead(nullptr, nullptr);
                }
            });
    }

    // 提交 (基本与 PBFT 一致, 增加了可选回调)
    void asyncCommitProposal(HotstuffProposalInterface::Ptr _committed,
        std::function<void(Error::Ptr&&)> _onCommitted = {}) override;
    void asyncCommitProposals(HotstuffProposalList _committedList,
        std::function<void(Error::Ptr&&)> _onCommitted = {}) override;

    // 已提交提案读取 (与 PBFT 一致)
    void asyncGetCommittedProposals(bcos::protocol::BlockNumber _start, size_t _offset,
        std::function<void(HotstuffProposalListPtr)> _onSuccess) override;

    // 注册区块提交完成后的通知回调 (与 PBFT 一致)
    void registerFinalizeHandler(
        std::function<void(bcos::ledger::LedgerConfig::Ptr, bool)> f) override
    {
        m_finalizeHandler = std::move(f);
    }
    // 提交失败回调 (Hotstuff 独有)
    void registerOnCommitFailed(
        std::function<void(bcos::Error::Ptr&&, HotstuffProposalInterface::Ptr)> f) override
    {
        m_onCommitFailed = std::move(f);
    }
    void pruneBefore(bcos::protocol::BlockNumber height,
        std::function<void(Error::Ptr&&)> _onWrite = {}) override;

    // 清理旧的已提交提案备份 (与 PBFT 一致)
    void asyncRemoveStabledCheckPoint(size_t _stabledIndex);

protected:
    // KV 辅助类: 把一段 bytes 数据异步写入 KV 表中
    void asyncPut(std::string const& db, std::string const& key,
        bytesPointer val, std::function<void(Error::Ptr&&)> cb);
    // KV 辅助类: 异步删除
    void asyncRemove(std::string const& db, std::string const& key);

    // 异步读取当前持久化的最大已提交区块高度
    bcos::protocol::BlockNumber fetchMaxCommittedIndex();
    // 异步更新最大高度
    void asyncUpdateMaxCommittedIndex(bcos::protocol::BlockNumber idx);

    // Key 构造器
    static std::string mkIdxKey(bcos::protocol::BlockNumber idx)  { return boost::lexical_cast<std::string>(idx); }
    static std::string mkPropKey(bcos::protocol::BlockNumber idx) { return std::string("PH#") + boost::lexical_cast<std::string>(idx); }
    static std::string mkQCKey(bcos::protocol::BlockNumber idx)   { return std::string("QC#") + boost::lexical_cast<std::string>(idx); }
    static std::string mkMetaKey(std::string const& name)         { return std::string("META#") + name; }
    static std::string mkHashKey(const bcos::crypto::HashType& hash) { return std::string("HASH#") + hash.hex(); }

    // 把内存中的 QC 用 codec 编码成 PB 二进制后, 异步写入 m_metaDB 的指定 key
    void putQC(std::string const& key, const QuorumCert& qc, std::function<void(Error::Ptr&&)> cb);
    // 从 m_metaDB 读取 PB 二进制, 通过 codec 解码成 QuorumCert 返回
    std::optional<QuorumCert> getQC(std::string const& key);
    void putTC(std::string const& key, const TimeoutCert& tc, std::function<void(Error::Ptr&&)> cb);
    std::optional<TimeoutCert> getTC(std::string const& key);

    // 区块提交
    void commitStable(HotstuffProposalInterface::Ptr _p,
        bcos::protocol::BlockHeader::Ptr _header,
        bcos::protocol::Block::Ptr _block);

    // 提交收尾
    void onCommitted(size_t txs,
        bcos::protocol::BlockHeader::Ptr _header,
        bcos::ledger::LedgerConfig::Ptr _ledgerConfig);

    // 依赖
    bcos::scheduler::SchedulerInterface::Ptr m_scheduler; // 调度器 -> 向主账本提交区块
    std::shared_ptr<bcos::storage::KVStorageHelper> m_kv; // 底层 KV 存储帮助类 -> 备份区块
    bcos::protocol::BlockFactory::Ptr m_blockFactory;
    HotstuffMessageFactory::Ptr m_msgFactory;
    HotstuffCodecInterface::Ptr m_codec;

    // 表名与关键键
    std::string m_commitDB = "hotstuffCommitDB"; // index->proposal 及 max idx
    std::string m_metaDB   = "hotstuffMetaDB";   // max_committed_proposal / HighQC / LockedQC...
    //std::string m_qcDB     = "hotstuffQCDB";
    std::string m_maxCommittedKey = "max_committed_proposal";

    // 已提交窗口恢复
    std::atomic<int64_t> m_maxCommittedProposalIndex{0};
    std::atomic_bool     m_maxCommittedFetched{false};
    HotstuffProposalListPtr m_stateProposals{nullptr};
    std::atomic_bool     m_stateFetched{false};

    size_t               m_timeout = 10000;

    // 线程池（提交回调）
    std::shared_ptr<ThreadPool> m_commitWorker;

    // 条件变量
    boost::condition_variable m_signalled;
    boost::mutex              x_signalled;

    // hash -> index 内存缓存 (用于 asyncGetProposalByHash)
    mutable std::mutex m_hashToIndexMutex;
    std::unordered_map<bcos::crypto::HashType, bcos::protocol::BlockNumber> m_hashToIndex;
    
    // 上一个已提交区块的 hash (用于设置 parentInfo)
    bcos::crypto::HashType m_lastCommittedHash{};

    // 回调
    std::function<void(bcos::ledger::LedgerConfig::Ptr, bool)> m_finalizeHandler;
    std::function<void(bcos::Error::Ptr&&, HotstuffProposalInterface::Ptr)> m_onCommitFailed;
};

} // namespace bcos::consensus
