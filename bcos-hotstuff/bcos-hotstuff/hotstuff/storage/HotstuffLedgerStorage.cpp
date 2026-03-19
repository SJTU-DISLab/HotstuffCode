#include "HotstuffLedgerStorage.h"

#include <bcos-framework/protocol/CommonError.h>
#include <bcos-framework/protocol/ProtocolTypeDef.h>
#include <bcos-framework/storage/Table.h>
#include <bcos-utilities/Error.h>
#include <bcos-utilities/Exceptions.h>

using namespace bcos;
using namespace bcos::consensus;
using namespace bcos::protocol;
using namespace bcos::ledger;
using namespace bcos::storage;


HotstuffProposalListPtr HotstuffLedgerStorage::loadState(BlockNumber _committedIndex)
{
    m_maxCommittedFetched = false;
    (void)fetchMaxCommittedIndex();

    // 等待获取 同步
    auto startT = utcSteadyTime();
    while (utcSteadyTime() - startT < m_timeout)
    {
        if (m_maxCommittedFetched) break;
        boost::unique_lock<boost::mutex> l(x_signalled);
        m_signalled.wait_for(l, boost::chrono::milliseconds(10));
    }
    if (!m_maxCommittedFetched)
    {
        HOTSTUFF_STORAGE_LOG(WARNING) << LOG_DESC("loadState: fetch maxCommittedProposalIndex timeout");
        BOOST_THROW_EXCEPTION(InitHotstuffException()
                              << errinfo_comment("loadState: fetch maxCommittedProposalIndex timeout"));
    }

    if (m_maxCommittedProposalIndex <= _committedIndex)
    {
        HOTSTUFF_STORAGE_LOG(INFO) << LOG_DESC("loadState: nothing to recover")
                                   << LOG_KV("maxCommitted", m_maxCommittedProposalIndex)
                                   << LOG_KV("committedIndex", _committedIndex);
        m_maxCommittedProposalIndex = _committedIndex;
        return nullptr;
    }

    auto offset = (m_maxCommittedProposalIndex - _committedIndex);
    HOTSTUFF_STORAGE_LOG(INFO) << LOG_DESC("loadState: recover committed proposals")
                               << LOG_KV("start", _committedIndex + 1)
                               << LOG_KV("end",   m_maxCommittedProposalIndex)
                               << LOG_KV("size",  offset);

    m_stateFetched = false;
    auto self = weak_from_this();
    asyncGetCommittedProposals(_committedIndex + 1, (size_t)offset,
        [self](HotstuffProposalListPtr list) {
            try
            {
                auto storage = self.lock();
                if (!storage) return;
                if (list){
                    storage->m_stateProposals = list;
                }
                storage->m_stateFetched = true;
                storage->m_signalled.notify_all();
            }
            catch (std::exception const& e)
            {
                HOTSTUFF_STORAGE_LOG(WARNING)
                    << LOG_DESC(
                           "The committedProposals have been received, but the "
                           "callback is called exception")
                    << LOG_KV("message", boost::diagnostic_information(e));
            }
        });

    startT = utcSteadyTime();
    while (utcSteadyTime() - startT < m_timeout)
    {
        if (m_stateFetched) break;
        boost::unique_lock<boost::mutex> l(x_signalled);
        m_signalled.wait_for(l, boost::chrono::milliseconds(10));
    }
    if (!m_stateFetched)
    {
        HOTSTUFF_STORAGE_LOG(WARNING) << LOG_DESC("loadState: fetch committed proposals timeout");
        BOOST_THROW_EXCEPTION(InitHotstuffException()
                              << errinfo_comment("loadState: fetch committed proposals timeout"));
    }
    if (!m_stateProposals || m_stateProposals->empty())
    {
        m_maxCommittedProposalIndex = _committedIndex;
    }
    return m_stateProposals;
}

void HotstuffLedgerStorage::asyncGetCommittedProposals(
    BlockNumber _start, size_t _offset, std::function<void(HotstuffProposalListPtr)> _onSuccess)
{
    if (_start > m_maxCommittedProposalIndex)
    {
        HOTSTUFF_STORAGE_LOG(WARNING) << LOG_DESC("asyncGetCommittedProposals invalid range")
                                      << LOG_KV("maxCommitted", m_maxCommittedProposalIndex)
                                      << LOG_KV("start", _start);
        return;
    }

    auto keys = std::make_shared<std::vector<std::string>>();
    auto endIndex = std::min<int64_t>(_start + static_cast<BlockNumber>(_offset) - 1,
                                      (int64_t)m_maxCommittedProposalIndex.load());
    for (int64_t i = _start; i <= endIndex; ++i) keys->push_back(mkIdxKey(i));

    auto self = weak_from_this();
    m_kv->asyncGetBatch(m_commitDB, keys,
        [self, _onSuccess](Error::UniquePtr&& e, std::shared_ptr<std::vector<std::string>>&& vals) {
            if (e)
            {
                HOTSTUFF_STORAGE_LOG(WARNING) << LOG_DESC("asyncGetCommittedProposals get-batch failed")
                                              << LOG_KV("code", e->errorCode())
                                              << LOG_KV("msg",  e->errorMessage());
                if (_onSuccess) { _onSuccess(nullptr); }
                return;
            }
            try
            {
                auto s = self.lock(); if (!s) return;
                auto list = std::make_shared<HotstuffProposalList>();
                for (auto const& v : *vals)
                {
                    if (v.empty())
                    {
                        HOTSTUFF_STORAGE_LOG(INFO) 
                        << LOG_DESC("asyncGetCommittedProposals: empty value")
                        << LOG_KV("valuesSize", vals->size());
                        _onSuccess(nullptr);
                        return;
                    }
                    auto proposalData = bytesConstRef((byte const*)v.data(), v.size());
                    list->push_back(s->m_msgFactory->createProposal(proposalData));
                }
                _onSuccess(list);
                HOTSTUFF_STORAGE_LOG(INFO) << LOG_DESC("asyncGetCommittedProposals success")
                                           << LOG_KV("proposals", list->size());
            }
            catch (std::exception const& ex)
            {
                HOTSTUFF_STORAGE_LOG(WARNING)
                    << "asyncGetCommittedProposals exception: " << boost::diagnostic_information(ex);
            }
        });
}

void HotstuffLedgerStorage::asyncCommitProposal(
    HotstuffProposalInterface::Ptr _committed, std::function<void(Error::Ptr&&)> _onCommitted)
{
    if (m_maxCommittedProposalIndex.load() >= _committed->index())
    {
        if (_onCommitted) _onCommitted(nullptr);
        return;
    }
    m_maxCommittedProposalIndex.store(_committed->index());

    HOTSTUFF_STORAGE_LOG(INFO) << LOG_DESC("asyncCommitProposal write")
                               << LOG_KV("index", _committed->index())
                               << LOG_KV("hash",  _committed->hash().abridged());

    asyncUpdateMaxCommittedIndex(_committed->index());

    auto encoded = _committed->encode();
    auto self = weak_from_this();
    asyncPut(m_commitDB, mkIdxKey(_committed->index()), std::move(encoded),
        [self, _committed, _onCommitted](Error::Ptr&& err) {
            if (err)
            {
                HOTSTUFF_STORAGE_LOG(WARNING) << LOG_DESC("asyncCommitProposal put failed")
                                              << LOG_KV("index", _committed->index())
                                              << LOG_KV("code", err->errorCode())
                                              << LOG_KV("msg",  err->errorMessage());
            }
            if (_onCommitted) _onCommitted(std::move(err));
        });

    auto header = m_blockFactory->blockHeaderFactory()->createBlockHeader(_committed->data());
    auto block  = m_blockFactory->createBlock(_committed->extraData());
    
    // 关键修复：设置 parentInfo 时，永远使用 m_lastCommittedHash（上一个已提交区块的 header hash）
    // 而不是 justifyQC->hash()（提案 hash）。
    // 
    // 原因：在 Chained HotStuff 中，同一个 block index 可能有多个不同 view 的 proposal，
    // 每个 proposal 都有不同的 hash（等于其 block header hash）。当 view 超时时，
    // 新 leader 会为同一个 index 创建新的 proposal。
    // 
    // justifyQC 指向的是被投票的 parent proposal 的 hash，但这个 proposal 可能和
    // 最终被提交的 parent block 是不同 view 的 proposal（hash 不同）。
    // 
    // 因此，parentInfo 应该使用 m_lastCommittedHash，它是在 commitStable 成功后
    // 用 ledgerCfg->hash() 更新的，代表真正被提交的 parent block header hash。
    if (header->number() > 0)
    {
        ParentInfoList parentInfoList;
        ParentInfo parentInfo{
            .blockNumber = header->number() - 1,
            .blockHash = m_lastCommittedHash
        };
        parentInfoList.push_back(parentInfo);
        header->setParentInfo(parentInfoList);
        header->calculateHash(*m_blockFactory->cryptoSuite()->hashImpl());
        
        HOTSTUFF_STORAGE_LOG(INFO) << LOG_DESC("asyncCommitProposal: set parentInfo from lastCommittedHash")
                                   << LOG_KV("blockNumber", header->number())
                                   << LOG_KV("parentNumber", header->number() - 1)
                                   << LOG_KV("parentHash", m_lastCommittedHash.abridged());
    }
    
    // 关键修复: 在设置完 parentInfo 之后再将 header 设置到 block 中
    // 因为 setBlockHeader 会复制 header 的内容，所以必须在修改完 header 后调用
    block->setBlockHeader(header);

    m_commitWorker->enqueue([self, _committed, header, block]() {
        auto s = self.lock(); if (!s) return;
        s->commitStable(_committed, header, block);
    });
}

void HotstuffLedgerStorage::asyncCommitProposals(
    HotstuffProposalList _committedList, std::function<void(Error::Ptr&&)> _onCommitted)
{
    if (_committedList.empty())
    {
        if (_onCommitted) _onCommitted(nullptr);
        return;
    }
    auto self = weak_from_this();
    auto it = std::make_shared<size_t>(0);
    auto done = std::make_shared<std::function<void()>>();
    *done = [self, it, done, list = std::move(_committedList), _onCommitted]() mutable {
        auto s = self.lock(); if (!s) return;
        if (*it >= list.size())
        {
            if (_onCommitted) _onCommitted(nullptr);
            return;
        }
        s->asyncCommitProposal(list[*it], [self, it, done, _onCommitted](Error::Ptr&& e) {
            if (e) { if (_onCommitted) _onCommitted(std::move(e)); return; }
            (*it)++; (*done)();
        });
    };
    (*done)();
}

void HotstuffLedgerStorage::commitStable(
    HotstuffProposalInterface::Ptr _p, BlockHeader::Ptr _header, Block::Ptr _block)
{
    auto self = weak_from_this();
    auto startT = utcTime();
    
    // 安全检查1：验证区块号的连续性
    // 当前区块号应该等于上一个已提交区块号 + 1
    auto expectedBlockNumber = m_maxCommittedProposalIndex.load();
    if (_header->number() != expectedBlockNumber)
    {
        HOTSTUFF_STORAGE_LOG(ERROR) << LOG_DESC("commitStable: CRITICAL - block number mismatch!")
                                    << LOG_KV("expectedBlockNumber", expectedBlockNumber)
                                    << LOG_KV("actualBlockNumber", _header->number())
                                    << LOG_KV("proposalHash", _p->hash().abridged());
        // 注意：这是一个严重的逻辑错误，不应该发生
        // 在生产环境中，应该触发告警或停止共识
        if (m_onCommitFailed)
        {
            auto err = BCOS_ERROR_PTR(-1, 
                "commitStable: block number mismatch, expected=" + 
                std::to_string(expectedBlockNumber) + 
                ", actual=" + std::to_string(_header->number()));
            m_onCommitFailed(std::move(err), _p);
        }
        return;
    }
    
    // 安全检查2：验证 parentInfo 的正确性（对于非创世区块）
    auto parentInfoView = _header->parentInfo();
    if (_header->number() > 0 && !parentInfoView.empty())
    {
        auto parentInfo = *parentInfoView.begin();
        if (parentInfo.blockHash != m_lastCommittedHash)
        {
            HOTSTUFF_STORAGE_LOG(WARNING) << LOG_DESC("commitStable: parentHash mismatch, this may indicate a chain fork")
                                          << LOG_KV("blockNumber", _header->number())
                                          << LOG_KV("expectedParentHash", m_lastCommittedHash.abridged())
                                          << LOG_KV("actualParentHash", parentInfo.blockHash.abridged())
                                          << LOG_KV("proposalHash", _p->hash().abridged());
            // 注意：这可能是正常的情况（在 Chained HotStuff 中，某些 view 的 proposal 可能被跳过）
            // 但为了安全起见，我们记录警告
            // 由于我们在 asyncCommitProposal 中已经正确设置了 parentInfo，
            // 这个检查应该始终通过。如果失败，说明有更深层的问题。
        }
    }
    
    HOTSTUFF_STORAGE_LOG(INFO) << LOG_DESC("commitStable: executing block first")
                               << LOG_KV("blockNumber", _header->number())
                               << LOG_KV("hash", _header->hash().abridged());
    
    // 首先执行区块，然后再提交
    // verify=false 因为共识已经验证过签名
    m_scheduler->executeBlock(_block, false, 
        [_p, _header, _block, self, startT](Error::Ptr&& execErr, BlockHeader::Ptr executedHeader, bool) {
        auto s = self.lock(); if (!s) return;
        
        if (execErr)
        {
            HOTSTUFF_STORAGE_LOG(ERROR) << LOG_DESC("commitStable executeBlock failed")
                                        << LOG_KV("code", execErr->errorCode())
                                        << LOG_KV("msg", execErr->errorMessage())
                                        << LOG_KV("blockNumber", _header->number());
            if (s->m_onCommitFailed) s->m_onCommitFailed(std::move(execErr), _p);
            return;
        }
        
        HOTSTUFF_STORAGE_LOG(INFO) << LOG_DESC("commitStable: executeBlock success, now committing")
                                   << LOG_KV("blockNumber", _header->number());
        
        // 执行成功后，使用执行后的 header 进行提交
        auto headerToCommit = executedHeader ? executedHeader : _header;
        
        s->m_scheduler->commitBlock(headerToCommit, [_p, _header, _block, self, startT](Error::Ptr&& err, LedgerConfig::Ptr ledgerCfg) {
        try
        {
            auto s = self.lock(); if (!s) return;

            if (err)
            {
                HOTSTUFF_STORAGE_LOG(ERROR) << LOG_DESC("commitStable commitBlock failed")
                                            << LOG_KV("code", err->errorCode())
                                            << LOG_KV("msg",  err->errorMessage())
                                            << LOG_KV("proposalIndex",  _header->number())
                                            << LOG_KV("timecost", utcTime() - startT);
                if (s->m_onCommitFailed) s->m_onCommitFailed(std::move(err), _p);
                return;
            }

            assert(ledgerCfg);
            
            // 更新 lastCommittedHash 用于下一个区块的 parentInfo
            s->m_lastCommittedHash = ledgerCfg->hash();
            
            if (auto executorVersion = ledgerCfg->executorVersion(); executorVersion > 0)
            {
                HOTSTUFF_STORAGE_LOG(INFO) << "Use executor version: " << executorVersion;
                s->m_scheduler->setVersion(executorVersion, ledgerCfg);
            }

            auto perTx = 
                (double)(utcTime() - startT) / (double)std::max<size_t>(1, _block->transactionsHashSize());
            HOTSTUFF_STORAGE_LOG(INFO) 
                << METRIC << LOG_DESC("commitStable ok")
                << LOG_KV("index",  _header->number())
                << LOG_KV("hash", ledgerCfg->hash().abridged())
                << LOG_KV("txs", _block->transactionsHashSize())
                << LOG_KV("timecost",  (utcTime() - startT))
                << LOG_KV("ms/tx", perTx);

            auto txs = _block->transactionsHashSize();
            s->m_commitWorker->enqueue([self, txs, _header, ledgerCfg]() {
                auto s2 = self.lock(); if (!s2) return;
                s2->onCommitted(txs, _header, ledgerCfg);
            });
        }
        catch (std::exception const& ex)
        {
            HOTSTUFF_STORAGE_LOG(WARNING)
                << "commitStable callback exception: " << boost::diagnostic_information(ex);
        }
    });
    }); // 闭合 executeBlock 的回调
}

void HotstuffLedgerStorage::onCommitted(
    size_t _txs, BlockHeader::Ptr _header, LedgerConfig::Ptr _ledgerConfig)
{
    _ledgerConfig->setSealerId(_header->sealer());
    _ledgerConfig->setTxsSize(_txs);
    _ledgerConfig->setBlockNumber(_header->number());
    _ledgerConfig->setHash(_header->hash());

    if (m_finalizeHandler) m_finalizeHandler(_ledgerConfig, false);

    static constexpr BlockNumber kKeep = 5;
    if (_header->number() > kKeep)
    {
        asyncRemoveStabledCheckPoint(_header->number() - kKeep);
    }
}

void HotstuffLedgerStorage::asyncRemoveStabledCheckPoint(size_t _stabledIndex)
{
    HOTSTUFF_STORAGE_LOG(INFO) << LOG_DESC("asyncRemoveStabledCheckPoint")
                               << LOG_KV("index", _stabledIndex);
    asyncRemove(m_commitDB, mkIdxKey(static_cast<BlockNumber>(_stabledIndex)));
}

void HotstuffLedgerStorage::pruneBefore(bcos::protocol::BlockNumber height,
    std::function<void(Error::Ptr&&)> _onWrite)
{
    // 清理持久化存储中的旧数据 (commitDB 和 metaDB 中的 proposal 数据)
    HOTSTUFF_STORAGE_LOG(INFO) << LOG_DESC("pruneBefore")
                               << LOG_KV("height", height);

    // 清理内存中的 hash -> index 映射 (低于 height 的)
    {
        std::lock_guard<std::mutex> lock(m_hashToIndexMutex);
        for (auto it = m_hashToIndex.begin(); it != m_hashToIndex.end();)
        {
            if (it->second < height)
            {
                // 同时删除持久化的 hash -> index 映射
                asyncRemove(m_metaDB, mkHashKey(it->first));
                // 删除持久化的 proposal 数据
                asyncRemove(m_metaDB, mkPropKey(it->second));
                // 删除 commit 数据
                asyncRemove(m_commitDB, mkIdxKey(it->second));
                // 删除 QC 数据
                asyncRemove(m_metaDB, mkQCKey(it->second));
                it = m_hashToIndex.erase(it);
            }
            else
            {
                ++it;
            }
        }
    }

    if (_onWrite)
    {
        _onWrite(nullptr);
    }
}

void HotstuffLedgerStorage::createKVTable(std::string const& _dbName)
{
    auto ret = std::make_shared<std::promise<Error::UniquePtr>>();
    auto future = ret->get_future();
    std::string valueFields = "value";
    m_kv->storage()->asyncCreateTable(
        _dbName, valueFields, [_dbName, ret](Error::UniquePtr&& _error, std::optional<Table>&&) {
            if (_error && _error->errorCode() != bcos::storage::StorageError::TableExists)
            {
                HOTSTUFF_STORAGE_LOG(WARNING) << LOG_DESC("createKVTable failed") << LOG_KV("table", _dbName)
                                              << LOG_KV("code",  _error->errorCode()) << LOG_KV("msg",   _error->errorMessage());
                ret->set_value(std::move(_error));
                return;
            }
            ret->set_value(nullptr);
            HOTSTUFF_STORAGE_LOG(INFO) << LOG_DESC("createKVTable ok") << LOG_KV("table", _dbName);
        });
    auto error = future.get();
    if (error)
    {
        BOOST_THROW_EXCEPTION(
            InitHotstuffException() << errinfo_comment(
                "Create HotStuff backup DB failed, code = " + std::to_string(error->errorCode()) +
                ", msg = " + error->errorMessage()));
    }
}

void HotstuffLedgerStorage::asyncPut(
    std::string const& db, std::string const& key, bytesPointer val,
    std::function<void(Error::Ptr&&)> cb)
{
    auto startT = utcTime();
    m_kv->asyncPut(db, key, std::string((const char*)val->data(), val->size()),
        [db, key, val, cb = std::move(cb), startT](Error::UniquePtr&& e) mutable {
            if (!e)
            {
                HOTSTUFF_STORAGE_LOG(INFO) << LOG_DESC("asyncPut ok")
                                           << LOG_KV("dbName", db)
                                           << LOG_KV("key", key)
                                           << LOG_KV("timecost", (utcTime() - startT))
                                           << LOG_KV("dataSize", val->size());
                if (cb) cb(nullptr);
                return;
            }
            HOTSTUFF_STORAGE_LOG(WARNING) << LOG_DESC("asyncPut failed")
                                          << LOG_KV("dbName", db)
                                          << LOG_KV("key", key)
                                          << LOG_KV("code", e->errorCode())
                                          << LOG_KV("msg",  e->errorMessage());
            if (cb) cb(std::move(e));
            // 不要重试
        });
}

void HotstuffLedgerStorage::asyncRemove(std::string const& db, std::string const& key)
{
    m_kv->asyncRemove(db, key, [db, key](const Error::Ptr& e) {
        if (!e)
        {
            HOTSTUFF_STORAGE_LOG(INFO) << LOG_DESC("asyncRemove ok") << LOG_KV("dbName", db)
                                       << LOG_KV("key", key);
            return;
        }
        HOTSTUFF_STORAGE_LOG(WARNING) << LOG_DESC("asyncRemove failed") << LOG_KV("dbName", db)
                                      << LOG_KV("key", key) << LOG_KV("msg", e->toString());
    });
}

bcos::protocol::BlockNumber HotstuffLedgerStorage::fetchMaxCommittedIndex()
{
    auto self = weak_from_this();
    m_kv->asyncGet(m_metaDB, m_maxCommittedKey,
        [self](Error::UniquePtr&& e, std::string_view&& v) {
            try
            {
                auto s = self.lock(); if (!s) { return; }
                if (e)
                {
                    HOTSTUFF_STORAGE_LOG(WARNING) << LOG_DESC("fetchMaxCommittedIndex failed")
                                                  << LOG_KV("code", e->errorCode())
                                                  << LOG_KV("msg",  e->errorMessage());
                    s->m_maxCommittedFetched = true;
                    s->m_signalled.notify_all();
                    return;
                }
                if (v.empty())
                {
                    s->m_maxCommittedFetched = true;
                    s->m_signalled.notify_all();
                    return;
                }
                auto maxIdx = boost::lexical_cast<int64_t>(std::string(v));
                if (s->m_maxCommittedProposalIndex < maxIdx)
                {
                    s->m_maxCommittedProposalIndex = maxIdx;
                }
                s->m_maxCommittedFetched = true;
                s->m_signalled.notify_all();
                HOTSTUFF_STORAGE_LOG(INFO) << LOG_DESC("fetchMaxCommittedIndex ok")
                                           << LOG_KV("maxCommitted", s->m_maxCommittedProposalIndex);
            }
            catch (std::exception const& ex)
            {
                HOTSTUFF_STORAGE_LOG(WARNING)
                    << "fetchMaxCommittedIndex exception: " << boost::diagnostic_information(ex);
            }
        });
    return m_maxCommittedProposalIndex.load();
}

void HotstuffLedgerStorage::asyncUpdateMaxCommittedIndex(BlockNumber idx)
{
    auto s = boost::lexical_cast<std::string>(idx);
    auto valBytes = std::make_shared<bytes>(s.begin(), s.end());
    asyncPut(m_metaDB, m_maxCommittedKey, std::move(valBytes), {});
}


void HotstuffLedgerStorage::putQC(
    std::string const& key, const QuorumCert& qc, std::function<void(Error::Ptr&&)> cb)
{
    if (!m_codec)
    {
        if (cb) cb(nullptr);
        return;
    }
    auto bytes = m_codec->encodeQuorumCert(qc);
    asyncPut(m_metaDB, key, std::move(bytes), std::move(cb));
}
std::optional<QuorumCert> HotstuffLedgerStorage::getQC(std::string const& key)
{
    if (!m_codec) return std::nullopt;

    std::optional<QuorumCert> out;
    auto done = std::make_shared<std::promise<void>>();
    auto future = done->get_future();

    m_kv->asyncGet(m_metaDB, key,
        [this, &out, done](Error::UniquePtr&& e, std::string_view&& v) {
            if (!e && !v.empty())
            {
                auto ref = bytesConstRef((const byte*)v.data(), v.size());
                out = m_codec->decodeQuorumCert(ref);
            }
            done->set_value();
        });
    future.wait();
    return out;
}

void HotstuffLedgerStorage::putTC(
    std::string const& key, const TimeoutCert& tc, std::function<void(Error::Ptr&&)> cb)
{
    if (!m_codec)
    {
        if (cb) cb(nullptr);
        return;
    }
    auto bytes = m_codec->encodeTimeoutCert(tc);
    asyncPut(m_metaDB, key, std::move(bytes), std::move(cb));
}

std::optional<TimeoutCert> HotstuffLedgerStorage::getTC(std::string const& key)
{
    if (!m_codec) return std::nullopt;

    std::optional<TimeoutCert> out;
    auto done = std::make_shared<std::promise<void>>();
    auto future = done->get_future();

    m_kv->asyncGet(m_metaDB, key,
        [this, &out, done](Error::UniquePtr&& e, std::string_view&& v) {
            if (!e && !v.empty())
            {
                auto ref = bytesConstRef((const byte*)v.data(), v.size());
                out = m_codec->decodeTimeoutCert(ref);
            }
            done->set_value();
        });
    future.wait();
    return out;
}
