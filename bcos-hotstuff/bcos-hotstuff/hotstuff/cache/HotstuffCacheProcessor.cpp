#include "HotstuffCacheProcessor.h"
#include <bcos-utilities/Error.h>

using namespace bcos;
using namespace bcos::consensus;

namespace
{
inline int64_t nowMs() { return (int64_t)bcos::utcTime(); }
}

// ---------- helpers ----------

HotstuffProposalInterface::Ptr HotstuffCacheProcessor::fetchProposal(
    const bcos::crypto::HashType& h)
{
    auto p = m_cache->getProposalByHash(h);
    // if (!p && m_handlers.requestProposalByHash) { m_handlers.requestProposalByHash(h); }
    return p;
}

void HotstuffCacheProcessor::tryCommitByQC(const QuorumCert& qc)
{
    // 依赖 Safety：根据新 QC 更新 locked/commit，返回需要提交的提案链
    std::vector<HotstuffProposalInterface::Ptr> toCommit;

    auto lookup = [this](const bcos::crypto::HashType& h) {
        return this->fetchProposal(h);
    };

    if (m_safety)
    {
        // 这里假设 Safety 暴露 onQC(qc, lookup) → vector<ProposalPtr>
        toCommit = m_safety->onQC(qc, lookup);
    }

    if (!toCommit.empty() && m_handlers.onCommit)
    {
        m_handlers.onCommit(toCommit);
    }

    // 通知外部最新提交高度，便于同步模块更新进度
    if (!toCommit.empty() && m_committedProposalNotifier)
    {
        auto last = toCommit.back();
        if (last)
        {
            m_committedProposalNotifier(
                last->index(), [](Error::Ptr /*_e*/) {});
        }
    }
}

// ---------- message handlers ----------

void HotstuffCacheProcessor::handleProposal(HotstuffProposalMsgInterface::Ptr msg)
{
    if (!msg) return;

    auto proposalView = msg->view();
    auto proposalFrom = msg->generatedFrom();
    auto proposalIndex = msg->index();
    
    HOTSTUFF_LOG(INFO) << LOG_DESC("handleProposal")
                              << LOG_KV("view", proposalView)
                              << LOG_KV("from", proposalFrom)
                              << LOG_KV("index", proposalIndex)
                              << LOG_KV("hash", msg->hash().abridged())
                              << LOG_KV("justifyQC.view", msg->justifyQC().view())
                              << LOG_KV("justifyQC.hash", msg->justifyQC().hash().abridged());

    // 关键修复1：验证提案是否来自正确的 leader
    // 计算该 view 应该由哪个节点作为 leader
    if (m_pacemaker)
    {
        auto expectedLeader = m_pacemaker->leaderOf(proposalView);
        if (proposalFrom != expectedLeader)
        {
            HOTSTUFF_LOG(WARNING) << LOG_DESC("handleProposal: REJECTED - not from expected leader")
                                  << LOG_KV("view", proposalView)
                                  << LOG_KV("from", proposalFrom)
                                  << LOG_KV("expectedLeader", expectedLeader)
                                  << LOG_KV("hash", msg->hash().abridged());
            return;
        }
        
        HOTSTUFF_LOG(INFO) << LOG_DESC("handleProposal: leader verified")
                           << LOG_KV("view", proposalView)
                           << LOG_KV("leader", proposalFrom);
        
        // 关键修复2：验证提案的 view 是否与当前 pacemaker view 一致或更高
        // 允许接收当前视图或更高视图的提案（更高的用于同步追赶）
        auto currentView = m_pacemaker->currentView();
        if (proposalView < currentView)
        {
            HOTSTUFF_LOG(WARNING) << LOG_DESC("handleProposal: REJECTED - proposal view too old")
                                  << LOG_KV("proposalView", proposalView)
                                  << LOG_KV("currentView", currentView)
                                  << LOG_KV("hash", msg->hash().abridged());
            return;
        }
    }
    
    // 关键修复3：验证提案的 index 是否合理
    // 提案的 index 应该大于当前已提交的高度
    if (m_safety)
    {
        auto committedHeight = m_safety->committedHeight();
        if (proposalIndex <= committedHeight)
        {
            HOTSTUFF_LOG(WARNING) << LOG_DESC("handleProposal: REJECTED - proposal index too low")
                                  << LOG_KV("proposalIndex", proposalIndex)
                                  << LOG_KV("committedHeight", committedHeight)
                                  << LOG_KV("hash", msg->hash().abridged());
            return;
        }
        
        // 同时验证 index 不能跳跃太多（防止恶意提案）
        // 正常情况下 index = committedHeight + 1, 允许一定的容差用于追赶
        constexpr int64_t kMaxIndexGap = 100;
        if (proposalIndex > committedHeight + kMaxIndexGap)
        {
            HOTSTUFF_LOG(WARNING) << LOG_DESC("handleProposal: REJECTED - proposal index gap too large")
                                  << LOG_KV("proposalIndex", proposalIndex)
                                  << LOG_KV("committedHeight", committedHeight)
                                  << LOG_KV("gap", proposalIndex - committedHeight)
                                  << LOG_KV("hash", msg->hash().abridged());
            return;
        }
    }
    
    // 关键修复4：验证 justifyQC 的签名
    // 非创世提案（justifyQC 非空）必须验证 justifyQC 的签名有效性
    const auto& justifyQC = msg->justifyQC();
    if (!justifyQC.empty() && m_aggregator)
    {
        if (!m_aggregator->verifyQC(justifyQC))
        {
            HOTSTUFF_LOG(WARNING) << LOG_DESC("handleProposal: REJECTED - invalid justifyQC signature")
                                  << LOG_KV("proposalView", proposalView)
                                  << LOG_KV("justifyQC.view", justifyQC.view())
                                  << LOG_KV("justifyQC.hash", justifyQC.hash().abridged())
                                  << LOG_KV("hash", msg->hash().abridged());
            return;
        }
        
        HOTSTUFF_LOG(INFO) << LOG_DESC("handleProposal: justifyQC signature verified")
                           << LOG_KV("justifyQC.view", justifyQC.view())
                           << LOG_KV("justifyQC.hash", justifyQC.hash().abridged());
    }

    // 更新 safety 的 highQC（提案中的 justifyQC 可能比本地已知的更高）
    if (m_safety)
    {
        m_safety->updateHighQC(msg->justifyQC());
    }
    
    // 关键修复：收到提案中更高的 justifyQC 时，通知 Pacemaker 推进视图
    // 根据 HotStuff 协议，收到 view=v 的 QC 后应该进入 view=v+1
    if (m_pacemaker && !justifyQC.empty())
    {
        m_pacemaker->onHighQC(justifyQC);
    }

    // 1) 保存提案体（便于后续投票/提交）
    auto prop = msg->consensusProposal();
    if (prop) 
    { 
        // 关键修复：将 justifyQC 设置到 proposal 中，以便后续 commit 时能获取到父区块信息
        auto justifyQCPtr = std::make_shared<QuorumCert>(msg->justifyQC());
        prop->setJustifyQC(justifyQCPtr);
        
        m_cache->putProposal(prop); 
    }
    else
    {
        // 理论上 ProposalMsg 必带提案体；若没有，尝试上层补块
        HOTSTUFF_LOG(WARNING) << LOG_DESC("handleProposal: no proposal body, requesting");
        if (m_handlers.requestProposalByHash) m_handlers.requestProposalByHash(msg->hash());
        return;
    }
    
    // 关键修复：在 follower 收到 proposal 后，也尝试基于 justifyQC 触发 3-chain commit
    // 这是解决 follower 节点无法 commit 区块的关键
    // 之前只有 leader 在 handleVote 中收集到足够 votes 形成 QC 后才会调用 tryCommitByQC
    // 现在 follower 收到包含 justifyQC 的 proposal 时也会尝试 commit
    if (!justifyQC.empty())
    {
        tryCommitByQC(justifyQC);
    }

    // 记录父子关系（供 Safety 的 3-chain 规则使用）
    if (m_safety && prop)
    {
        m_safety->noteProposal(
            prop->hash(),
            msg->justifyQC().hash(),
            msg->justifyQC(),
            prop->index());
    }

    // 2) 安全规则：是否接受并投票
    bool okToVote = true;
    if (m_safety)
    {
        okToVote = m_safety->safeToPropose(msg->justifyQC(), prop->hash(), prop->index());
    }
    if (!okToVote) {
        HOTSTUFF_LOG(WARNING) << LOG_DESC("handleProposal: not safe to vote")
                                     << LOG_KV("hash", prop->hash().abridged());
        return;
    }

    // 3) 如果设置了区块验证回调，先验证区块内容再投票
    auto sendVoteFunc = [this, msg, prop]() {
        HOTSTUFF_LOG(INFO) << LOG_DESC("handleProposal: voting")
                           << LOG_KV("hash", prop->hash().abridged());

        // 生成并发送 Vote
        if (m_factory && m_crypto && m_keyPair && m_handlers.sendVote)
        {
            // 关键修复：动态获取当前的 selfIndex，而不是使用构造时缓存的值
            // 因为 consensusNodeList 在排序后，节点的 index 可能会变化
            auto currentSelfIndex = selfIndex();
            
            auto vote = m_factory->populateFrom(
                MessageType::VoteMsg,
                /*version*/ 0,
                msg->view(),
                nowMs(),
                /*from*/ currentSelfIndex,
                /*index*/ static_cast<int64_t>(prop->index()),
                /*hash*/  prop->hash(),
                /*codec*/ m_codec,
                m_crypto,
                m_keyPair,
                /*selfPub*/ m_keyPair->publicKey(),
                /*weight*/ 1);

            m_handlers.sendVote(vote);
        }
    };

    if (m_handlers.checkProposal)
    {
        // 异步验证区块内容
        auto propHash = prop->hash();
        m_handlers.checkProposal(prop, [sendVoteFunc, propHash](bool valid) {
            if (valid)
            {
                sendVoteFunc();
            }
            else
            {
                HOTSTUFF_LOG(WARNING) << LOG_DESC("handleProposal: checkProposal failed, not voting")
                                      << LOG_KV("hash", propHash.abridged());
            }
        });
    }
    else
    {
        // 没有设置验证回调，直接投票
        sendVoteFunc();
    }
}

void HotstuffCacheProcessor::handleVote(std::shared_ptr<bcos::consensus::VoteMsgInterface> vote)
{
    if (!vote) return;

    // 如果我是该轮领导者 → 交给 Aggregator 聚合
    const bool iAmLeader = m_isLocalLeader ? m_isLocalLeader(vote->view(), vote->index()) : false;

    if (iAmLeader && m_aggregator)
    {
        // 展开为聚合器的标准参数签名
        auto maybeQC = m_aggregator->addVote(
            /*from*/       vote->generatedFrom(),
            /*view*/       vote->view(),
            /*index*/      vote->index(),
            /*blockHash*/  vote->votedBlockHash(),
            /*signature*/  vote->voterSignature(),
            /*weight*/     vote->weight(),
            /*voter*/      vote->voter());

        if (maybeQC)
        {
            HOTSTUFF_LOG(INFO) << LOG_DESC("handleVote: QC formed!")
                               << LOG_KV("qcView", maybeQC->view())
                               << LOG_KV("qcHash", maybeQC->hash().abridged())
                               << LOG_KV("qcIndex", maybeQC->index());
            
            // 回调 QC 产出事件
            if (m_handlers.onQCReady) m_handlers.onQCReady(*maybeQC);

            // 驱动安全与 3-chain 提交
            tryCommitByQC(*maybeQC);

            // 驱动 pacemaker（推进 view/超时管理）
            if (m_pacemaker) m_pacemaker->onHighQC(*maybeQC);
        }
    }

    // 非领导者也缓存统计（用于诊断/窗口统计）
    m_cache->addVote(vote);
}

void HotstuffCacheProcessor::handleNewView(HotstuffNewViewMsgInterface::Ptr nv)
{
    if (!nv) return;

    HOTSTUFF_LOG(INFO) << LOG_DESC("handleNewView received")
                       << LOG_KV("from", nv->generatedFrom())
                       << LOG_KV("view", nv->view())
                       << LOG_KV("highQC.view", nv->syncInfo().highQC().view())
                       << LOG_KV("highQC.hash", nv->syncInfo().highQC().hash().abridged());

    // 关键修复：在接受 NewView 中的 highQC 之前，先验证其签名
    // 这防止恶意节点通过 NewView 消息发送虚假的 QC 来污染网络
    const auto& inQC = nv->syncInfo().highQC();
    if (!inQC.empty() && inQC.view() > 0 && m_aggregator)
    {
        if (!m_aggregator->verifyQC(inQC))
        {
            HOTSTUFF_LOG(WARNING) << LOG_DESC("handleNewView: REJECTED - invalid highQC signature")
                                  << LOG_KV("from", nv->generatedFrom())
                                  << LOG_KV("highQC.view", inQC.view())
                                  << LOG_KV("highQC.hash", inQC.hash().abridged());
            return;  // 拒绝整个 NewView 消息
        }
        
        HOTSTUFF_LOG(INFO) << LOG_DESC("handleNewView: highQC signature verified")
                           << LOG_KV("highQC.view", inQC.view())
                           << LOG_KV("highQC.hash", inQC.hash().abridged());
    }

    // 更新 safety 的 highQC（如果收到的 QC 更高）
    // 注意：updateHighQC 内部也会验证，这里的验证是防止无效消息进入 pacemaker
    if (m_safety)
    {
        m_safety->updateHighQC(inQC);
    }
    
    // 关键修复：收到更高的 QC 时，通知 Pacemaker 推进视图
    // 根据 HotStuff 协议，收到 view=v 的 QC 后应该进入 view=v+1
    if (m_pacemaker && !inQC.empty())
    {
        m_pacemaker->onHighQC(inQC);
    }

    // 1) 喂给 pacemaker 进行视图收敛与推进（去重、阈值判断在 pacemaker 内部）
    if (m_pacemaker)
    {
        m_pacemaker->handleNewView(
            /*from*/ nv->generatedFrom(),
            /*view*/ nv->view(),
            /*sync*/ nv->syncInfo());
    }

    // 2) 本地缓存也做一次合并统计（若你仍依赖本地统计触发 onNewViewQuorum 回调）
    auto r = m_cache->addNewView(nv);
    if (r.reached && m_handlers.onNewViewQuorum)
    {
        HOTSTUFF_LOG(INFO) << LOG_DESC("handleNewView: quorum reached")
                           << LOG_KV("view", nv->view());
        m_handlers.onNewViewQuorum(r.merged);
    }
}

void HotstuffCacheProcessor::handleTimeout(TimeoutMsgInterface::Ptr tm)
{
    if (!tm) return;

    HOTSTUFF_LOG(INFO) << LOG_DESC("handleTimeout received")
                       << LOG_KV("from", tm->generatedFrom())
                       << LOG_KV("view", tm->view())
                       << LOG_KV("index", tm->index());

    // 注意：Timeout 消息的签名验证在 addTimeout 聚合时进行
    // 这里不再单独验证，因为：
    // 1. timeoutSignature 是用于 TC 聚合的签名，其摘要计算需要完整的 highQC
    // 2. 在 handleTimeout 被调用时，消息已经通过了 BaseMessage 层的签名验证
    // 3. 在 addTimeout 中，aggregator 会验证每个签名后再聚合

    auto maybeTC = m_cache->addTimeout(tm);
    if (maybeTC)
    {
        // 关键修复：TimeoutCert 的 highQC 应该是空的或者来自 timeout 消息中的最高 QC
        // 而不是把 TC 本身当作 highQC！maybeTC 是通过 timeout 签名聚合形成的，
        // 其 hash 是 timeout 消息中的 maybeHighQCHash，但这不是一个有效的投票 QC。
        // 
        // TC 的作用是证明有足够多的节点在某个 view 超时了，让网络可以进入下一个 view，
        // 而不是提供一个有效的 justifyQC。新 leader 应该使用自己的 Safety.highQC()
        // 作为 justifyQC，而不是 TC 中的任何内容。
        SyncInfo si;
        TimeoutCert tc;
        tc.setView(maybeTC->view());
        // 注意：不要设置 tc.setHighQC(*maybeTC)！
        // TC 的 highQC 字段应该保持空，或者正确地设置为 timeout 消息中携带的真实 highQC
        // 当前实现中，maybeTC 来自 aggregator 的 addTimeout 返回，它的 hash 是 maybeHighQCHash
        // 但它不是一个有效的 QC（没有投票签名）
        tc.setAggregatedSignature(maybeTC->aggregatedSignature());
        tc.setSignerIndices(maybeTC->signerIndices());
        tc.setTotalWeight(maybeTC->totalWeight());
        si.setTimeoutCert(std::move(tc));  // 把 TC 塞到 SyncInfo 里
        // 通知上层（若有）
        if (m_handlers.onTCReady) m_handlers.onTCReady(si);
        // 驱动 pacemaker：收到/合并出 TimeoutCert 进入新视图
        if (m_pacemaker) m_pacemaker->onTimeoutCert(tm->view(), si);
    }
}

void HotstuffCacheProcessor::onQCFormed(const QuorumCert& qc)
{
    if (m_handlers.onQCReady) m_handlers.onQCReady(qc);
    tryCommitByQC(qc);
    if (m_pacemaker) m_pacemaker->onHighQC(qc);
}
