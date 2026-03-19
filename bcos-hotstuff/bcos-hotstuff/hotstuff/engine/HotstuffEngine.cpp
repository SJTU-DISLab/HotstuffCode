#include "HotstuffEngine.h"
#include <bcos-utilities/Exceptions.h>
#include <bcos-pbft/core/Common.h>  // for NON_CONSENSUS_NODE

using namespace bcos;
using namespace bcos::consensus;


// ---------------- ctor ----------------

HotstuffEngine::HotstuffEngine(HotstuffConfig::Ptr cfg,
    std::shared_ptr<HotstuffMessageFactory> factory,
    std::shared_ptr<HotstuffCodecInterface> codec,
    HotstuffStorage::Ptr storage,
    bcos::crypto::CryptoSuite::Ptr crypto,
    bcos::crypto::KeyPairInterface::Ptr keyPair)
    : ConsensusEngine("HotstuffEngine", 10),
        m_cfg(std::move(cfg)),
    m_factory(std::move(factory)),
    m_codec(std::move(codec)),
    m_storage(std::move(storage)),
    m_crypto(std::move(crypto)),
    m_keyPair(std::move(keyPair))
{
    auto quorum = m_cfg->minRequiredQuorum();

    // Cache
    m_cache = std::make_shared<HotstuffCache>(quorum);

    // Safety - 创建后需要从 Storage 恢复 QC 状态
    m_safety = std::make_shared<HotstuffSafety>();
    
    // 关键修复：将 Safety 注册到 Config 中
    // 这样 tryNotifySealerForView 能获取正确的 committedHeight
    m_cfg->setSafety(m_safety);
    
    // 从 Storage 恢复 Safety 的 QC 状态
    if (m_storage)
    {
        auto highQC = m_storage->loadHighQC();
        auto lockedQC = m_storage->loadLockedQC();
        auto commitQC = m_storage->loadCommitQC();
        auto committedHeight = m_storage->loadCommittedHeight();
        
        HOTSTUFF_LOG(INFO) << LOG_DESC("HotstuffEngine: restoring Safety state from Storage")
                           << LOG_KV("highQC.view", highQC ? (int64_t)highQC->view() : -1)
                           << LOG_KV("lockedQC.view", lockedQC ? (int64_t)lockedQC->view() : -1)
                           << LOG_KV("commitQC.view", commitQC ? (int64_t)commitQC->view() : -1)
                           << LOG_KV("committedHeight", committedHeight);
        
        m_safety->init(
            highQC.value_or(QuorumCert{}),
            lockedQC.value_or(QuorumCert{}),
            commitQC,
            committedHeight);
    }
    
    // 关键修复：设置 lockedQC 更新时的持久化回调
    if (m_storage)
    {
        m_safety->setOnLockedQCUpdated([storage = m_storage](const QuorumCert& qc) {
            storage->asyncPersistLockedQC(qc, [](Error::Ptr&& err) {
                if (err)
                {
                    HOTSTUFF_LOG(WARNING) << LOG_DESC("asyncPersistLockedQC failed")
                                          << LOG_KV("code", err->errorCode())
                                          << LOG_KV("msg", err->errorMessage());
                }
            });
        });
    }

    // Pacemaker
    Pacemaker::Params pm{};
    pm.validatorNum    = static_cast<size_t>(m_cfg->consensusNodeList().size());
    pm.quorumThreshold = quorum;
    pm.selfIndex       = m_cfg->nodeIndex();
    pm.baseTimeoutMs   = m_cfg->consensusTimeout();
    pm.maxTimeoutMs    = std::max<uint64_t>(pm.baseTimeoutMs * 10, pm.baseTimeoutMs); // 兜底
    pm.backoffFactor   = 2;
    m_pacemaker = std::make_shared<Pacemaker>(pm);

    // 设置 leaderFunc 使用 HotstuffConfig 的 leaderFor，确保动态获取共识节点数
    m_pacemaker->setLeaderFunc([cfg = m_cfg](ViewType v) -> IndexType {
        return cfg->leaderFor(v);
    });
    
    // 关键修复：将 Pacemaker 注册到 Config 中
    // 这样 resetConfig -> updateQuorum 时能更新 Pacemaker 的阈值
    m_cfg->setPacemaker(m_pacemaker);
    
    // 关键修复：将 Cache 注册到 Config 中
    // 这样 resetConfig -> updateQuorum 时能更新 Cache 的阈值
    m_cfg->setCache(m_cache);

    // Aggregator
    HotstuffAggregator::Params ap{};
    ap.validatorNum    = pm.validatorNum;
    ap.quorumThreshold = quorum;
    ap.weightThreshold = 0;
    ap.verifySignature = true;
    m_aggregator = std::make_shared<HotstuffAggregator>(ap, m_crypto, m_codec);
    
    // 关键修复：将 Aggregator 注册到 Config 中
    // 这样 resetConfig -> updateQuorum 时能更新 Aggregator 的阈值
    m_cfg->setAggregator(m_aggregator);

    // 关键修复：设置 Aggregator 的 pubProvider，用于验证签名时获取投票者的公钥
    // 这是 QC 签名验证能够工作的前提条件
    m_aggregator->setPubProvider([cfg = m_cfg](IndexType idx) -> bcos::crypto::PublicPtr {
        auto nodeList = cfg->consensusNodeList();
        if (idx < nodeList.size())
        {
            auto pub = nodeList[idx].nodeID;
            HOTSTUFF_LOG(DEBUG) << LOG_DESC("pubProvider: returning public key")
                                << LOG_KV("idx", idx)
                                << LOG_KV("nodeListSize", nodeList.size())
                                << LOG_KV("pubKey", pub ? pub->hex().substr(0, 16) + "..." : "null");
            return pub;
        }
        HOTSTUFF_LOG(WARNING) << LOG_DESC("pubProvider: invalid node index")
                              << LOG_KV("idx", idx)
                              << LOG_KV("nodeListSize", nodeList.size());
        return nullptr;
    });

    // 关键修复：设置 Safety 的 QC 验证器
    // 这确保在 updateHighQC 时会验证 QC 签名，防止恶意节点污染本地状态
    m_safety->setQCVerifier([aggregator = m_aggregator](const QuorumCert& qc) {
        return aggregator->verifyQC(qc);
    });

    // CacheProcessor
    // 关键修复：传递一个动态获取 nodeIndex 的 lambda，而不是静态值
    // 这样在 consensusNodeList 排序后更新 nodeIndex 时，CacheProcessor 能获取到正确的值
    m_proc = std::make_shared<HotstuffCacheProcessor>(
        m_cache, m_safety, m_pacemaker, m_aggregator, m_factory, m_codec, m_crypto, m_keyPair,
        [cfg = m_cfg]() -> IndexType { return cfg->nodeIndex(); });

    wireProcessor();
}

// ---------------- lifecycle ----------------

void HotstuffEngine::start()
{
    if (m_started.exchange(true)) return;

    HOTSTUFF_LOG(INFO) << LOG_DESC("HotstuffEngine.start") << m_cfg->printCurrentState();

    // Register callback for when transactions arrive (for "no tx, no block" behavior)
    m_cfg->setOnTxsReceivedCallback([self = weak_from_this()]() {
        auto s = self.lock();
        if (!s) return;
        
        auto v = s->m_cfg->view();
        if (!s->isLocalLeader(v, 0)) return;
        
        HOTSTUFF_LOG(INFO) << LOG_DESC("onTxsReceived: triggering sealing")
                           << LOG_KV("view", v);
        
        // Notify sealer to prepare proposals
        s->m_cfg->tryNotifySealerForView(v, s->m_cfg->blockTxCountLimit());
    });

    // Pacemaker: 进入视图 → 向 leader 发送 NewView，若本地为 leader 则尝试 propose
    m_pacemaker->onEnterView([self = weak_from_this()](ViewType v, const SyncInfo& sync) {
        if (auto s = self.lock())
        {
            // reflect the active view so leader election / sealing stay in sync with pacemaker
            s->m_cfg->setView(v);
            s->m_cfg->setToView(v);
            s->m_cfg->setTimeoutState(false);
            
            // 关键修复：使用 Safety 的 committedHeight 计算 nextIdx
            // 这与 tryPropose 和 handleProposal 保持一致
            auto nextIdx = s->m_safety->committedHeight() + 1;
            s->m_cfg->notifyResetSealing(nextIdx);
            
            // 同时清空 engine 中的 buildProposal，避免旧的 builder 被使用
            s->clearBuildProposal();
            
            // 注意：不要在这里调用 notifyResetTxPool()！
            // notifyResetTxPool 会重置所有 sealed 交易，包括已经被 commit 但还没从 txpool 删除的交易。
            // 正确的做法是通过 notifyResetSealing -> clearPendingTxs 只重置当前 sealer 持有的交易。

            // 发送 NewView 消息给该视图的 leader（携带本地已知的最高 QC）
            auto nv = s->m_factory->createNewViewMsg();
            nv->setMessageType(MessageType::NewViewMsg);
            nv->setVersion(0);
            nv->setView(v);
            nv->setTimestamp(nowMs());
            nv->setGeneratedFrom(s->m_cfg->nodeIndex());
            
            // 关键修复：始终使用 Safety 模块的 highQC，而不是 sync 中的 QC
            // 因为 sync 可能来自 TimeoutCert，其中的 "highQC" 实际上是 TC 的内容，
            // 而不是有效的投票 QC。Safety 的 highQC 保证是经过签名验证的有效 QC。
            SyncInfo nvSync;
            nvSync.setHighQC(s->m_safety->highQC());
            nv->setSyncInfo(nvSync);
            
            auto leader = s->m_cfg->leaderFor(v);
            HOTSTUFF_LOG(INFO) << LOG_DESC("onEnterView: sending NewView")
                               << LOG_KV("view", v)
                               << LOG_KV("leader", leader)
                               << LOG_KV("highQC.view", nvSync.highQC().view());
            s->send(MessageType::NewViewMsg, nv, leader);

            // ask the sealer to prepare proposals
            s->m_cfg->tryNotifySealerForView(v, s->m_cfg->blockTxCountLimit());
            
            // 如果本节点是 leader，尝试 propose
            // 如果 builder 尚未设置，tryPropose 会静默返回
            // Sealer 完成打包后会再次调用 tryPropose
            // 注意：leader 应该等待收到足够的 NewView 后再 propose（通过 onNewViewQuorum）
            // 但为了兼容性，这里仍然尝试一次
            if (s->isLocalLeader(v, /*idx*/0)) { s->tryPropose(); }
        }
    });

    // Pacemaker: 本地超时 → 广播 TimeoutMsg
    m_pacemaker->onLocalTimeout([self = weak_from_this()](ViewType view) {
    auto s = self.lock();
    if (!s) { return; }

    try
    {
        auto tm = s->m_factory->createTimeoutMsg();
        tm->setMessageType(MessageType::TimeoutMsg);
        tm->setVersion(0);
        tm->setView(view);

        // 关键修复：使用 Safety 的 committedHeight 计算 nextIdx
        // 这与 tryPropose 和 handleProposal 保持一致
        auto nextIdx = s->m_safety->committedHeight() + 1;
        tm->setIndex(nextIdx);
        tm->setTimestamp(nowMs());
        tm->setGeneratedFrom(s->m_cfg->nodeIndex());

        std::optional<QuorumCert> maybeHQ;
        try { maybeHQ = s->m_safety->highQC(); }
        catch (...) {}

        auto digest = s->m_codec->digestForTimeout(view, nextIdx, maybeHQ);
        auto sig = s->m_crypto->signatureImpl()->sign(*s->m_keyPair, digest);
        bcos::bytesConstRef sigRef(sig->data(), sig->size());
        tm->setTimeoutSignature(sigRef);

        s->send(MessageType::TimeoutMsg, tm);
    }
    catch (const std::exception& e)
    {
        HOTSTUFF_LOG(ERROR) << "[Engine.onLocalTimeout] exception"
                            << LOG_KV("view", view) << LOG_KV("what", e.what());
    }
    });

    // 从 highQC 启动（若无状态，默认 0）
    ViewType v0 = 0;
    QuorumCert hqc;
    if (m_safety) {
        hqc = m_safety->highQC();
        v0 = static_cast<ViewType>(hqc.view() + 1);
    }
    SyncInfo s0;
    s0.setHighQC(hqc);
    m_pacemaker->startAt(v0, s0);
}

void HotstuffEngine::stop()
{
    if (!m_started.exchange(false)) return;
    if (m_pacemaker) m_pacemaker->stop();
    HOTSTUFF_LOG(INFO) << LOG_DESC("HotstuffEngine.stop");
}

// ---------------- proc wiring ----------------

void HotstuffEngine::wireProcessor()
{
    // 是否本地为 leader
    m_proc->setIsLocalLeaderFn([this](ViewType v, int64_t idx) {
        return this->isLocalLeader(v, idx);
    });

    HotstuffCacheProcessor::Handlers h;

    h.sendProposal = [this](HotstuffProposalMsgInterface::Ptr m) {
        this->send(MessageType::ProposalMsg, m);
    };
    h.sendVote = [this](std::shared_ptr<bcos::consensus::VoteMsgInterface> m) {
        // Vote 发送给该视图 leader
        auto leader = this->m_cfg->leaderFor(m->view());
        this->send(MessageType::VoteMsg, m, std::optional<IndexType>(leader));
    };
    h.sendNewView = [this](HotstuffNewViewMsgInterface::Ptr m) {
        auto leader = this->m_cfg->leaderFor(m->view());
        this->send(MessageType::NewViewMsg, m, std::optional<IndexType>(leader));
    };
    h.sendTimeout = [this](TimeoutMsgInterface::Ptr m) {
        this->send(MessageType::TimeoutMsg, m);
    };

    // QC/TC 新产生（提交与 pacemaker 推进在 processor 内已触发）
    h.onQCReady = [this](const QuorumCert& qc) {
        // 更新本地 highQC
        m_safety->updateHighQC(qc);
        
        HOTSTUFF_LOG(INFO) << LOG_DESC("onQCReady: QC formed, advancing to next view")
                           << LOG_KV("qc.view", qc.view())
                           << LOG_KV("qc.hash", qc.hash().abridged());
        
        // 持久化 highQC，便于节点重启后恢复
        if (m_storage)
        {
            m_storage->asyncPersistHighQC(qc, [](Error::Ptr&& err) {
                if (err)
                {
                    HOTSTUFF_LOG(WARNING) << LOG_DESC("asyncPersistHighQC failed")
                                          << LOG_KV("code", err->errorCode())
                                          << LOG_KV("msg", err->errorMessage());
                }
            });
        }
        
        // 清理 Cache 中旧视图的 vote/newView buckets，防止内存泄漏
        m_cache->shrinkToView(static_cast<ViewType>(qc.view()));
        
        // 关键修复：当 leader 形成新的 QC 后，广播给所有节点
        // 这解决了以下问题：其他节点可能还停在旧视图，不知道 QC 已经形成
        // 通过广播 NewView 消息（包含新的 highQC），让所有节点都能更新 highQC 并进入新视图
        // 注意：这里使用广播而不是发给 leader，因为我们需要通知所有节点
        if (m_factory)
        {
            auto nextView = static_cast<ViewType>(qc.view() + 1);
            auto nv = m_factory->createNewViewMsg();
            nv->setMessageType(MessageType::NewViewMsg);
            nv->setVersion(0);
            nv->setView(nextView);
            nv->setTimestamp(nowMs());
            nv->setGeneratedFrom(m_cfg->nodeIndex());
            
            SyncInfo sync;
            sync.setHighQC(qc);
            nv->setSyncInfo(sync);
            
            HOTSTUFF_LOG(INFO) << LOG_DESC("onQCReady: broadcasting NewView with new QC")
                               << LOG_KV("nextView", nextView)
                               << LOG_KV("highQC.view", qc.view())
                               << LOG_KV("highQC.hash", qc.hash().abridged());
            
            // 广播给所有节点（不指定 leader 参数）
            this->send(MessageType::NewViewMsg, nv);
        }
        
        // 让 Pacemaker 进入下一个视图
        // 这会触发 onEnterView 回调，从而：
        // 1. 重置 sealer 状态
        // 2. 清空旧的 buildProposal
        // 3. 通知新 leader 生成新的 proposal
        m_pacemaker->onHighQC(qc);
    };
    h.onTCReady = [this](const SyncInfo& /*tc*/) {
        // 可按需扩展
    };

    // 达到新视图法定（领导者收到足够 NewView）
    h.onNewViewQuorum = [this](const SyncInfo& /*sync*/) {
        auto view = this->m_cfg->view();
        this->m_cfg->tryNotifySealerForView(view, this->m_cfg->blockTxCountLimit());
        if (this->isLocalLeader(view, /*idx*/0)) { this->tryPropose(); }
    };

    // 缺块补齐（交由上层网络层实现）
    h.requestProposalByHash = [this](const bcos::crypto::HashType& h) {
        HOTSTUFF_LOG(INFO) << LOG_DESC("requestProposalByHash") << LOG_KV("hash", h.abridged());
        if (this->m_factory)
        {
            auto req = this->m_factory->createProposalMsg();
            req->setMessageType(MessageType::ReqBlockMsg);
            req->setHash(h);
            req->setView(this->m_cfg->view());
            req->setGeneratedFrom(this->m_cfg->nodeIndex());
            this->send(MessageType::ReqBlockMsg, req);
        }
    };

    // 3-chain 提交回调（交由 storage）
    h.onCommit = [this](const std::vector<HotstuffProposalInterface::Ptr>& props) {
        HOTSTUFF_LOG(INFO) << LOG_DESC("onCommit callback")
                           << LOG_KV("propsCount", props.size());
        for (auto& p : props) {
            if (p) {
                HOTSTUFF_LOG(INFO) << LOG_DESC("onCommit: committing proposal")
                                   << LOG_KV("index", p->index())
                                   << LOG_KV("hash", p->hash().abridged());
                
                // 关键修复: 更新 committedProposal，这样后续提案的 index 才会递增！
                auto currentCommitted = this->m_cfg->committedProposal();
                if (!currentCommitted || p->index() > currentCommitted->index())
                {
                    this->m_cfg->setCommittedProposal(p);
                    HOTSTUFF_LOG(INFO) << LOG_DESC("onCommit: updated committedProposal")
                                       << LOG_KV("newIndex", p->index());
                    
                    // 关键修复: 清理 Safety 模块中过期的父子关系缓存，防止内存无限增长
                    // 保留最近 10 个区块的数据用于 3-chain 验证
                    constexpr bcos::protocol::BlockNumber kSafetyKeepWindow = 10;
                    if (p->index() > kSafetyKeepWindow)
                    {
                        this->m_safety->prune(p->index() - kSafetyKeepWindow);
                    }
                    
                    // 清理 Cache 中过期的提案数据
                    this->m_cache->shrinkTo(p->index());
                }
            }
            this->m_storage->asyncCommitProposal(p, {});
        }
    };

    m_proc->setHandlers(std::move(h));
}

// ---------------- helpers ----------------

bool HotstuffEngine::isLocalLeader(ViewType v, int64_t /*idx*/) const
{
    auto leader = m_cfg->leaderFor(v);
    // 如果没有共识节点，leaderFor 返回 NON_CONSENSUS_NODE，不是任何节点的 leader
    if (leader == NON_CONSENSUS_NODE) { return false; }
    return leader == m_cfg->nodeIndex();
}

void HotstuffEngine::send(MessageType t, HotstuffBaseMessageInterface::Ptr m,
    std::optional<IndexType> leader)
{
    if (!m_codec) {
        HOTSTUFF_LOG(WARNING) << LOG_DESC("send: m_codec is null");
        return;
    }
    auto payload = m_codec->encode(m, /*version*/0);
    if (!payload) {
        HOTSTUFF_LOG(WARNING) << LOG_DESC("send: encode returned null");
        return;
    }

    if (leader.has_value())
    {
        if (m_net.sendToLeader) {
            HOTSTUFF_LOG(INFO) << LOG_DESC("send: sendToLeader")
                                << LOG_KV("leader", *leader)
                                << LOG_KV("payloadSize", payload->size());
            m_net.sendToLeader(*leader, t, *payload);
        } else {
            HOTSTUFF_LOG(WARNING) << LOG_DESC("send: sendToLeader callback not set");
        }
    }
    else
    {
        if (m_net.broadcast) {
            HOTSTUFF_LOG(INFO) << LOG_DESC("send: broadcast")
                                << LOG_KV("msgType", static_cast<int>(t))
                                << LOG_KV("payloadSize", payload->size());
            m_net.broadcast(t, *payload);
        } else {
            HOTSTUFF_LOG(WARNING) << LOG_DESC("send: broadcast callback not set");
        }
    }
}

// ---------------- external triggers ----------------

bool HotstuffEngine::tryPropose()
{
    // 使用互斥锁保护整个提案过程，防止多线程同时调用导致 double-free
    std::lock_guard<std::mutex> lock(m_proposeMtx);
    
    // 仅领导者提案
    auto v = m_cfg->view();
    if (!isLocalLeader(v, /*idx*/0)) return false;

    // 取 highQC（justify）- 现在返回拷贝以确保线程安全
    QuorumCert justify = m_safety->highQC();
    
    HOTSTUFF_LOG(INFO) << LOG_DESC("tryPropose: got highQC")
                       << LOG_KV("view", v)
                       << LOG_KV("justify.view", justify.view())
                       << LOG_KV("justify.hash", justify.hash().abridged())
                       << LOG_KV("justify.index", justify.index());

    // Safety 检查：确保提案安全
    if (!m_safety->safeToPropose(justify))
    {
        HOTSTUFF_LOG(WARNING) << LOG_DESC("tryPropose: not safe to propose")
                              << LOG_KV("view", v)
                              << LOG_KV("justify.view", justify.view());
        // 注意：不清空 builder，保留给下次尝试
        return false;
    }

    // 关键修复：使用 Safety 的 committedHeight 计算下一个 index
    // 这确保与 handleProposal 的检查使用相同的数据源
    // 之前使用 m_cfg->committedProposal() 会导致状态不同步：
    // - Safety 的 committedHeight 在 3-chain 触发时立即更新
    // - Config 的 committedProposal 只在 onCommit 回调时更新（可能因 lookup 失败而不更新）
    int64_t index = m_safety->committedHeight() + 1;
    
    HOTSTUFF_LOG(INFO) << LOG_DESC("tryPropose: calculated index")
                       << LOG_KV("index", index)
                       << LOG_KV("safetyCommittedHeight", m_safety->committedHeight())
                       << LOG_KV("cfgCommittedIndex", m_cfg->committedProposal() ? m_cfg->committedProposal()->index() : -1);

    // 由外部构建区块 - 先检查再调用，由锁保护
    if (!m_buildProposal)
    {
        HOTSTUFF_LOG(WARNING) << LOG_DESC("tryPropose ignored (no BuildProposalFn)");
        return false;
    }
    
    // 注意：不要在这里清空 builder！
    // 只有在成功广播后才清空，否则保留给下次视图切换时重试
    auto builder = m_buildProposal;
    
    auto parentHash = justify.hash(); // 若为创世，按你的实现处理空值
    auto prop = builder(index, parentHash);
    if (!prop)
    {
        HOTSTUFF_LOG(WARNING) << LOG_DESC("tryPropose buildProposal returned null");
        return false;
    }

    // 组装 ProposalMsg
    auto msg = m_factory->createProposalMsg();
    msg->setMessageType(MessageType::ProposalMsg);
    msg->setVersion(0);
    msg->setView(v);
    msg->setIndex(prop->index());
    msg->setTimestamp(nowMs());
    msg->setGeneratedFrom(m_cfg->nodeIndex());
    msg->setHash(prop->hash());
    msg->setConsensusProposal(prop);
    msg->setJustifyQC(justify);
    
    // 关键修复：将 justifyQC 也设置到 proposal 中，以便后续 commit 时能获取到父区块信息
    auto justifyQCPtr = std::make_shared<QuorumCert>(justify);
    prop->setJustifyQC(justifyQCPtr);

    // 缓存 & 记录父子关系（供 Safety 用）
    m_cache->putProposal(prop);
    m_safety->noteProposal(prop->hash(), parentHash, justify, prop->index());

    // 广播
    send(MessageType::ProposalMsg, msg);
    
    // 关键修复：只有在成功广播后才清空 builder
    // 这样如果下次视图切换本节点还是 leader，不会重复提案
    m_buildProposal = nullptr;
    
    HOTSTUFF_LOG(INFO) << LOG_DESC("tryPropose success: proposal broadcasted")
                       << LOG_KV("view", v)
                       << LOG_KV("index", prop->index())
                       << LOG_KV("hash", prop->hash().abridged());
    
    return true;
}

// ---------------- message entrypoints ----------------

void HotstuffEngine::onReceiveRaw(bytesConstRef raw)
{
    HOTSTUFF_LOG(INFO) << LOG_DESC("onReceiveRaw")
                        << LOG_KV("rawSize", raw.size());
    if (!m_codec) {
        HOTSTUFF_LOG(WARNING) << LOG_DESC("onReceiveRaw: m_codec is null");
        return;
    }
    auto any = m_codec->decode(raw);
    if (!any) {
        HOTSTUFF_LOG(WARNING) << LOG_DESC("onReceiveRaw: decode returned null");
        return;
    }

    HOTSTUFF_LOG(INFO) << LOG_DESC("onReceiveRaw: decoded message")
                        << LOG_KV("msgType", static_cast<int>(any->messageType()));

    switch (any->messageType())
    {
    case MessageType::ProposalMsg:
        onProposal(std::dynamic_pointer_cast<HotstuffProposalMsgInterface>(any));
        break;
    case MessageType::VoteMsg:
        onVote(std::dynamic_pointer_cast<bcos::consensus::VoteMsgInterface>(any));
        break;
    case MessageType::NewViewMsg:
        onNewView(std::dynamic_pointer_cast<HotstuffNewViewMsgInterface>(any));
        break;
    case MessageType::TimeoutMsg:
        onTimeout(std::dynamic_pointer_cast<TimeoutMsgInterface>(any));
        break;
    case MessageType::ReqBlockMsg:
        onReqBlock(std::dynamic_pointer_cast<HotstuffProposalMsgInterface>(any));
        break;
    case MessageType::RespBlockMsg:
        onRespBlock(std::dynamic_pointer_cast<HotstuffProposalMsgInterface>(any));
        break;
    default:
        HOTSTUFF_LOG(WARNING) << LOG_DESC("onReceiveRaw: unknown messageType");
        break;
    }
}

void HotstuffEngine::onProposal(HotstuffProposalMsgInterface::Ptr m)
{
    if (!m) return;
    HOTSTUFF_LOG(INFO) << LOG_DESC("onProposal received")
                        << LOG_KV("view", m->view()) << LOG_KV("index", m->index())
                        << LOG_KV("hash", m->hash().abridged());

    // 记录父子关系（供 Safety）
    if (m->consensusProposal())
    {
        m_safety->noteProposal(
            m->consensusProposal()->hash(),
            m->justifyQC().hash(),
            m->justifyQC(),
            m->consensusProposal()->index());
    }

    m_proc->handleProposal(std::move(m));
}

void HotstuffEngine::onVote(std::shared_ptr<bcos::consensus::VoteMsgInterface> m)
{
    if (!m) return;
    HOTSTUFF_LOG(INFO) << LOG_DESC("onVote received")
                       << LOG_KV("from", m->generatedFrom())
                       << LOG_KV("view", m->view()) 
                       << LOG_KV("index", m->index())
                       << LOG_KV("hash", m->votedBlockHash().abridged())
                       << LOG_KV("myIndex", m_cfg->nodeIndex())
                       << LOG_KV("leaderForView", m_cfg->leaderFor(m->view()));
    m_proc->handleVote(std::move(m));
}

void HotstuffEngine::onNewView(HotstuffNewViewMsgInterface::Ptr m)
{
    if (!m) return;
    HOTSTUFF_LOG(INFO) << LOG_DESC("onNewView received")
                       << LOG_KV("from", m->generatedFrom())
                       << LOG_KV("view", m->view())
                       << LOG_KV("highQC.view", m->syncInfo().highQC().view());
    m_proc->handleNewView(std::move(m));
}

void HotstuffEngine::onTimeout(TimeoutMsgInterface::Ptr m)
{
    if (!m) return;
    HOTSTUFF_LOG(TRACE) << LOG_DESC("onTimeout") << LOG_KV("view", m->view());
    m_proc->handleTimeout(std::move(m));
}

void HotstuffEngine::onReqBlock(HotstuffProposalMsgInterface::Ptr m)
{
    if (!m) return;
    HOTSTUFF_LOG(INFO) << LOG_DESC("onReqBlock") << LOG_KV("hash", m->hash().abridged())
                       << LOG_KV("from", m->generatedFrom());

    auto prop = m_cache->getProposalByHash(m->hash());
    if (prop)
    {
        auto resp = m_factory->createProposalMsg();
        resp->setMessageType(MessageType::RespBlockMsg);
        resp->setConsensusProposal(prop);
        resp->setHash(prop->hash());
        resp->setView(m->view());
        resp->setGeneratedFrom(m_cfg->nodeIndex());
        
        // 发送给请求者
        send(MessageType::RespBlockMsg, resp, std::optional<IndexType>(m->generatedFrom()));
    }
    else
    {
        HOTSTUFF_LOG(WARNING) << LOG_DESC("onReqBlock: proposal not found") << LOG_KV("hash", m->hash().abridged());
    }
}

void HotstuffEngine::onRespBlock(HotstuffProposalMsgInterface::Ptr m)
{
    if (!m) return;
    HOTSTUFF_LOG(INFO) << LOG_DESC("onRespBlock") << LOG_KV("hash", m->hash().abridged());
    onProposal(m);
}
