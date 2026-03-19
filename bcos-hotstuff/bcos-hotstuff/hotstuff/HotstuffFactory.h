#pragma once
#include "HotstuffImpl.h"

// HotStuff 组件
#include "config/HotstuffConfig.h"
#include "engine/HotstuffEngine.h"
#include "protocol/PB/HotstuffCodec.h"
#include "protocol/PB/HotstuffMessageFactoryImpl.h"
#include "storage/HotstuffLedgerStorage.h"

// FISCO 依赖
#include <bcos-framework/dispatcher/SchedulerInterface.h>
#include <bcos-framework/front/FrontServiceInterface.h>
#include <bcos-framework/ledger/LedgerInterface.h>
#include <bcos-framework/protocol/BlockFactory.h>
#include <bcos-framework/txpool/TxPoolInterface.h>
#include <bcos-framework/protocol/TransactionSubmitResult.h>
#include <bcos-framework/protocol/TransactionSubmitResultFactory.h>
#include <bcos-framework/storage/KVStorageHelper.h>

// Crypto
#include <bcos-crypto/interfaces/crypto/CryptoSuite.h>
#include <bcos-crypto/interfaces/crypto/KeyPairInterface.h>


namespace bcos::consensus
{

// 与 PBFTFactory 同职责：把 HotStuff 的所有部件装配起来
class HotstuffFactory : public std::enable_shared_from_this<HotstuffFactory>
{
public:
    using Ptr = std::shared_ptr<HotstuffFactory>;

    HotstuffFactory(bcos::crypto::CryptoSuite::Ptr _cryptoSuite,
        bcos::crypto::KeyPairInterface::Ptr _keyPair,
        std::shared_ptr<bcos::front::FrontServiceInterface> _frontService,
        std::shared_ptr<bcos::storage::KVStorageHelper> _storage,
        std::shared_ptr<bcos::ledger::LedgerInterface> _ledger,
        bcos::scheduler::SchedulerInterface::Ptr _scheduler,
        bcos::txpool::TxPoolInterface::Ptr _txpool,
        bcos::protocol::BlockFactory::Ptr _blockFactory,
        bcos::protocol::TransactionSubmitResultFactory::Ptr _txResultFactory)
      : m_cryptoSuite(std::move(_cryptoSuite)),
        m_keyPair(std::move(_keyPair)),
        m_frontService(std::move(_frontService)),
        m_storage(std::move(_storage)),
        m_ledger(std::move(_ledger)),
        m_scheduler(std::move(_scheduler)),
        m_txpool(std::move(_txpool)),
        m_blockFactory(std::move(_blockFactory)),
        m_txResultFactory(std::move(_txResultFactory))
    {}

    virtual ~HotstuffFactory() = default;

    // 产出一个可直接用于框架的共识对象（实现 ConsensusInterface）
    virtual HotstuffImpl::Ptr createHotstuff();

protected:
    // 注入的外部依赖
    bcos::crypto::CryptoSuite::Ptr m_cryptoSuite;
    bcos::crypto::KeyPairInterface::Ptr m_keyPair;
    std::shared_ptr<bcos::front::FrontServiceInterface> m_frontService;
    std::shared_ptr<bcos::storage::KVStorageHelper> m_storage;
    std::shared_ptr<bcos::ledger::LedgerInterface> m_ledger;
    bcos::scheduler::SchedulerInterface::Ptr m_scheduler;
    bcos::txpool::TxPoolInterface::Ptr m_txpool;
    bcos::protocol::BlockFactory::Ptr m_blockFactory;
    bcos::protocol::TransactionSubmitResultFactory::Ptr m_txResultFactory;
};

} // namespace bcos::consensus
