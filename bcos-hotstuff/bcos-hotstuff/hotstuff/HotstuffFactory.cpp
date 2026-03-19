#include "HotstuffFactory.h"
#include "utilities/Common.h"

using namespace bcos;
using namespace bcos::consensus;
using namespace bcos::protocol;

HotstuffImpl::Ptr HotstuffFactory::createHotstuff()
{
    // 1) Message factory - 传入 crypto 以便正确反序列化投票消息中的公钥
    HOTSTUFF_LOG(INFO) << LOG_DESC("create HotstuffMessageFactory");
    auto msgFactory = std::make_shared<HotstuffMessageFactoryImpl>(m_cryptoSuite);

    // 2) Codec
    HOTSTUFF_LOG(INFO) << LOG_DESC("create HotstuffCodec(PB)");
    auto codec = std::make_shared<HotstuffCodec>(m_cryptoSuite, m_keyPair);

    // 3) Storage（提交/回放/QC/TC 持久化）
    HOTSTUFF_LOG(INFO) << LOG_DESC("create HotstuffLedgerStorage");
    auto hsStorage = std::make_shared<HotstuffLedgerStorage>(
        m_scheduler, m_storage, m_blockFactory, msgFactory, codec);

    // 4) Config（注意：此处给 safety/pacemaker/aggregator 传 nullptr，避免与 engine 内部重复）
    HOTSTUFF_LOG(INFO) << LOG_DESC("create HotstuffConfig");
    std::shared_ptr<StateMachineInterface> stateMachine = nullptr; // 如需可替换
    std::shared_ptr<HotstuffSafety> safety = nullptr;
    std::shared_ptr<Pacemaker> pacemaker = nullptr;
    std::shared_ptr<HotstuffAggregator> aggregator = nullptr;

    auto cfg = std::make_shared<HotstuffConfig>(
        m_cryptoSuite,
        m_keyPair,
        msgFactory,
        codec,
        m_frontService,
        stateMachine,
        hsStorage,
        safety,
        pacemaker,
        aggregator,
        m_blockFactory);

    // 5) Engine（内部自建 Safety/Pacemaker/Aggregator/Cache/Processor）
    HOTSTUFF_LOG(INFO) << LOG_DESC("create HotstuffEngine");
    auto engine = std::make_shared<HotstuffEngine>(
        cfg, msgFactory, codec, hsStorage, m_cryptoSuite, m_keyPair);

    // 5.1) 关键修复：注册 finalizeHandler，让区块提交后触发 resetConfig
    // 这会调用 notifyResetSealing，将未使用的 pending 交易放回 txpool
    HOTSTUFF_LOG(INFO) << LOG_DESC("register finalizeHandler");
    hsStorage->registerFinalizeHandler(
        [weakCfg = std::weak_ptr<HotstuffConfig>(cfg)](
            bcos::ledger::LedgerConfig::Ptr _ledgerConfig, bool _syncedBlock) {
            auto config = weakCfg.lock();
            if (!config)
            {
                return;
            }
            HOTSTUFF_LOG(INFO) << LOG_DESC("finalizeHandler: calling resetConfig")
                               << LOG_KV("blockNumber", _ledgerConfig->blockNumber())
                               << LOG_KV("syncedBlock", _syncedBlock);
            config->resetConfig(std::move(_ledgerConfig), _syncedBlock);
        });

    // 6) Impl（ConsensusInterface 适配层）
    HOTSTUFF_LOG(INFO) << LOG_DESC("create HotstuffImpl");
    auto impl = std::make_shared<HotstuffImpl>(engine, cfg, msgFactory);
    impl->setLedger(m_ledger);

    // 你也可以在这里给 impl 注入一个默认的区块->提案转换器
    // impl->setToHotstuffProposalFn(...);

    return impl;
}
