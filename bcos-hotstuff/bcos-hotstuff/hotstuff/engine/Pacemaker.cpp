#include "Pacemaker.h"

#include <algorithm>
#include <cmath>
#include <thread>
#include <chrono>

namespace bcos::consensus
{

static size_t defaultQuorum(size_t N)
{
    // 2f+1 = floor(2N/3) + 1
    return (2 * N) / 3 + 1;
}

Pacemaker::Pacemaker(Params p) : m_params(std::move(p))
{
    if (m_params.quorumThreshold == 0)
    {
        m_params.quorumThreshold = defaultQuorum(m_params.validatorNum);
    }

    if (!m_leaderFunc)
    {
        // 默认轮转选主
        m_leaderFunc = [N = m_params.validatorNum](ViewType v) -> IndexType {
            if (N == 0) return 0;
            return static_cast<IndexType>(v % N);
        };
    }
}

void Pacemaker::startAt(ViewType view0, const SyncInfo& sync0)
{
    enterViewInternal(view0, sync0);
}

void Pacemaker::handleNewView(IndexType from, ViewType view, const SyncInfo& sync)
{
    {
        std::scoped_lock lk(m_nvMtx);
        auto& set = m_newViewSenders[view];
        // 去重
        if (!set.insert(from).second) { 
            HOTSTUFF_LOG(DEBUG) << "[Pacemaker.handleNewView] duplicate NewView ignored"
                                << LOG_KV("from", from)
                                << LOG_KV("view", view);
            return; 
        }

        // 汇聚更"高"的 SyncInfo（这里的策略很朴素：优先高 highQC.view/index）
        auto& agg = m_newViewSyncJoined[view];
        const auto& cur = agg.highQC();
        const auto& in  = sync.highQC();
        if (in.view() > cur.view() || (in.view() == cur.view() && in.index() > cur.index()))
        {
            agg = sync;
        }

        HOTSTUFF_LOG(INFO) << "[Pacemaker.handleNewView] NewView counted"
                           << LOG_KV("from", from)
                           << LOG_KV("view", view)
                           << LOG_KV("count", set.size())
                           << LOG_KV("threshold", m_params.quorumThreshold)
                           << LOG_KV("currentView", m_view.load());

        if (set.size() < m_params.quorumThreshold) { return; }
        
        HOTSTUFF_LOG(INFO) << "[Pacemaker.handleNewView] quorum reached, will enterView"
                           << LOG_KV("view", view)
                           << LOG_KV("count", set.size());
    }

    // 达到阈值，进入该视图
    // 读取聚合后的 SyncInfo
    SyncInfo chosen;
    {
        std::scoped_lock lk(m_nvMtx);
        chosen = m_newViewSyncJoined[view];
        // 清理旧的收敛记录
        for (auto it = m_newViewSenders.begin(); it != m_newViewSenders.end(); )
        {
            if (it->first < view)
            {
                m_newViewSyncJoined.erase(it->first);  // 同时清理 syncJoined
                it = m_newViewSenders.erase(it);
            }
            else ++it;
        }
    }

    enterViewInternal(view, chosen);
}

void Pacemaker::onHighQC(const QuorumCert& qc)
{
    auto cur = m_view.load();
    if (qc.view() >= cur)
    {
        // 直接推进到 qc.view + 1
        SyncInfo sync;
        sync.setHighQC(qc);
        enterViewInternal(static_cast<ViewType>(qc.view() + 1), sync);
    }
}

void Pacemaker::onTimeoutCert(ViewType view, const SyncInfo& sync)
{
    if (view >= m_view.load())
    {
        enterViewInternal(static_cast<ViewType>(view + 1), sync);
    }
}

IndexType Pacemaker::leaderOf(ViewType v) const
{
    return m_leaderFunc ? m_leaderFunc(v) : 0;
}

void Pacemaker::arm(ViewType view, uint64_t timeoutMs)
{
    // 关键修复：如果 Pacemaker 已停止，不再布防新的定时器
    if (m_stopped.load())
    {
        HOTSTUFF_LOG(INFO) << "[Pacemaker.arm] skipped - pacemaker stopped"
                           << LOG_KV("view", view);
        return;
    }
    
    m_armedView.store(view);
    auto myGen = ++m_timerGen;

    std::thread([this, view, timeoutMs, myGen]() {
        std::this_thread::sleep_for(std::chrono::milliseconds(timeoutMs));
        // 仍是同一代、同一视图且没有被 cancel/enterView 覆盖，且没有停止
        if (myGen == m_timerGen.load() && view == m_armedView.load() && !m_stopped.load())
        {
            HOTSTUFF_LOG(WARNING) << "[Pacemaker.timeout]"
                                  << LOG_KV("view", view)
                                  << LOG_KV("ms", timeoutMs);
            if (m_onTimeout) m_onTimeout(view);
            // 增加退避层级并重新布防
            {
                std::scoped_lock lk(m_backoffMtx);
                m_backoffCount[view] += 1;
            }
            armForCurrentView();
        }
    }).detach();
}

void Pacemaker::cancel(ViewType view)
{
    if (m_armedView.load() == view)
    {
        ++m_timerGen; // bump generation，终止旧 timer 的有效性
        m_armedView.store(std::numeric_limits<ViewType>::max());
    }
}

void Pacemaker::stop()
{
    // 关键修复：首先设置停止标志，阻止任何新的定时器线程被创建
    m_stopped.store(true);
    
    // 使所有旧定时器失效
    ++m_timerGen;
    m_armedView.store(std::numeric_limits<ViewType>::max());

    // 清理状态
    {
        std::scoped_lock lk(m_nvMtx);
        m_newViewSenders.clear();
        m_newViewSyncJoined.clear();
    }
    {
        std::scoped_lock lk(m_backoffMtx);
        m_backoffCount.clear();
    }

    HOTSTUFF_LOG(INFO) << "[Pacemaker.stop]";
}

void Pacemaker::enterViewInternal(ViewType view, const SyncInfo& sync)
{
    auto cur = m_view.load();
    if (view <= cur) { 
        HOTSTUFF_LOG(DEBUG) << "[Pacemaker.enterViewInternal] skipped - view not advancing"
                            << LOG_KV("requestedView", view)
                            << LOG_KV("currentView", cur);
        return; 
    }

    // 终止旧的计时器
    cancel(cur);

    m_view.store(view);

    // 关键修复：清理旧视图的数据，防止内存无限增长
    {
        std::scoped_lock lk(m_nvMtx);
        // 清理比当前视图更低的 NewView 收敛数据
        for (auto it = m_newViewSenders.begin(); it != m_newViewSenders.end(); )
        {
            if (it->first < view)
            {
                m_newViewSyncJoined.erase(it->first);
                it = m_newViewSenders.erase(it);
            }
            else
            {
                ++it;
            }
        }
    }
    
    {
        std::scoped_lock lk(m_backoffMtx);
        // 清理旧视图的退避计数，保留当前和未来的
        for (auto it = m_backoffCount.begin(); it != m_backoffCount.end(); )
        {
            if (it->first < view)
            {
                it = m_backoffCount.erase(it);
            }
            else
            {
                ++it;
            }
        }
        // 初始化当前视图的退避计数
        m_backoffCount[view] = 0;
    }

    HOTSTUFF_LOG(INFO) << "[Pacemaker.enterView]"
                       << LOG_KV("view", view)
                       << LOG_KV("leader", leaderOf(view));

    // 进入视图回调（Engine 可据此：若自己是 leader 则发 Proposal）
    if (m_onEnterView) m_onEnterView(view, sync);

    // 为该视图布防超时计时器
    armForCurrentView();
}

uint64_t Pacemaker::nextTimeoutFor(ViewType view)
{
    uint32_t k = 0;
    {
        std::scoped_lock lk(m_backoffMtx);
        auto it = m_backoffCount.find(view);
        if (it != m_backoffCount.end()) k = it->second;
    }

    // base * factor^k，clamp 至 max
    long double t = static_cast<long double>(m_params.baseTimeoutMs);
    for (uint32_t i = 0; i < k; ++i) t *= static_cast<long double>(m_params.backoffFactor);

    auto ms = static_cast<uint64_t>(std::min<long double>(t, m_params.maxTimeoutMs));
    return std::max<uint64_t>(ms, m_params.baseTimeoutMs);
}

void Pacemaker::armForCurrentView()
{
    auto v  = m_view.load();
    auto ms = nextTimeoutFor(v);
    arm(v, ms);
}

} // namespace bcos::consensus
