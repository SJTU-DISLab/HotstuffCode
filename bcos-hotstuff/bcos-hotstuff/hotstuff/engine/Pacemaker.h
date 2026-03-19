#pragma once

#include <bcos-hotstuff/hotstuff/utilities/HotstuffQuorumCert.h>
#include <bcos-hotstuff/hotstuff/utilities/HotstuffSyncInfo.h>
#include <bcos-hotstuff/hotstuff/utilities/Common.h>
#include <bcos-framework/consensus/ConsensusTypeDef.h>
#include <bcos-crypto/interfaces/crypto/CommonType.h>

namespace bcos::consensus
{

/**
 * Pacemaker：负责 HotStuff 的视图推进与超时
 *
 * —— Engine 使用建议：
 *  - startAt(view0, sync0)：以创世/高 QC 启动
 *  - handleNewView(from, view, sync)：收到 NewView 时喂给它
 *  - onHighQC(qc)：看到更高的 QC 时喂给它（可触发进入 qc.view+1）
 *  - 超时由 pacemaker 内部定时器触发，回调 onLocalTimeout(view)
 *
 * 回调：
 *  - onEnterView(view, sync)：“进入视图”事件（由 Engine 判断是否为 leader，然后择机发提案）
 *  - onLocalTimeout(view)：本地视图超时（由 Engine 组装 TimeoutMsg 广播；聚合后进入新视图）
 */
class Pacemaker
{
public:
    using Ptr = std::shared_ptr<Pacemaker>;

    // 选主函数：默认 round-robin（view % N），可注入自定义策略
    using LeaderFunc = std::function<IndexType(ViewType)>;

    // 进入视图与超时回调
    using EnterViewCb = std::function<void(ViewType /*view*/, const SyncInfo& /*sync*/)>; 
    using TimeoutCb   = std::function<void(ViewType /*view*/)>;

    struct Params
    {
        size_t       validatorNum{0};    // 共识节点数 N
        size_t       quorumThreshold{0}; // 阈值，默认 floor(2N/3)+1
        IndexType    selfIndex{0};       // 自己在共识列表中的索引
        uint64_t     baseTimeoutMs{3000};
        uint64_t     maxTimeoutMs{30000};
        uint32_t     backoffFactor{2};   // 指数退避因子
    };

public:
    explicit Pacemaker(Params p);

    void setLeaderFunc(LeaderFunc f) { m_leaderFunc = std::move(f); }
    void onEnterView(EnterViewCb cb) { m_onEnterView = std::move(cb); }
    void onLocalTimeout(TimeoutCb cb){ m_onTimeout   = std::move(cb); }

    // 动态更新 quorum 阈值（用于 resetConfig 后更新）
    void setQuorumThreshold(size_t threshold) { m_params.quorumThreshold = threshold; }
    size_t quorumThreshold() const { return m_params.quorumThreshold; }

    // 从某个视图启动（通常是 highQC.view + 1）
    void startAt(ViewType view0, const SyncInfo& sync0);

    // 收到 NewView（注意：去重 by from）
    void handleNewView(IndexType from, ViewType view, const SyncInfo& sync);

    // 收到/得知更高 QC（例如来自 proposal 的 justify 或外部同步）
    // 若 qc.view >= currentView，则进入 qc.view + 1
    void onHighQC(const QuorumCert& qc);

    // （可选）接收 TC/TimeoutCert 驱动进入新视图
    void onTimeoutCert(ViewType view, const SyncInfo& sync);

    // 只读
    ViewType currentView() const { return m_view.load(); }
    IndexType leaderOf(ViewType v) const; // 调用注入的策略或默认轮转

    // 手动控制计时器（通常不直接调用，交由内部维护）
    void arm(ViewType view, uint64_t timeoutMs);
    void cancel(ViewType view);

    // 停止 Pacemaker，使所有定时器失效
    void stop();

private:
    void enterViewInternal(ViewType view, const SyncInfo& sync);
    uint64_t nextTimeoutFor(ViewType view);    // 指数退避
    void armForCurrentView();                  // 使用 nextTimeoutFor() 重新布防计时器

private:
    Params m_params;

    std::atomic<ViewType> m_view{0};
    std::atomic<bool> m_stopped{false}; // 停止标志，防止 stop 后仍创建新定时器线程

    // NewView 收敛：view -> { senders }
    mutable std::mutex m_nvMtx;
    std::unordered_map<ViewType, std::unordered_set<IndexType>> m_newViewSenders;
    std::unordered_map<ViewType, SyncInfo> m_newViewSyncJoined; // 收敛后的 SyncInfo（取更“高”的）

    // 超时控制
    std::atomic<uint64_t> m_timerGen{0}; // 取消/重置用的世代号
    std::atomic<ViewType> m_armedView{std::numeric_limits<ViewType>::max()};

    // 每个视图的失败计数（用于指数退避）
    mutable std::mutex m_backoffMtx;
    std::unordered_map<ViewType, uint32_t> m_backoffCount;

    // 策略与回调
    LeaderFunc  m_leaderFunc;
    EnterViewCb m_onEnterView;
    TimeoutCb   m_onTimeout;
};

} // namespace bcos::consensus
