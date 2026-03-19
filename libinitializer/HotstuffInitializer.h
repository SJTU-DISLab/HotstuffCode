#pragma once
#include "bcos-framework/rpc/RPCInterface.h"
#include "libinitializer/ProtocolInitializer.h"
#include <bcos-framework/consensus/ConsensusInterface.h>
#include <bcos-framework/dispatcher/SchedulerInterface.h>
#include <bcos-framework/election/LeaderElectionInterface.h>
#include <bcos-framework/front/FrontServiceInterface.h>
#include <bcos-framework/multigroup/GroupInfo.h>
#include <bcos-framework/multigroup/GroupInfoCodec.h>
#include <bcos-framework/protocol/MemberInterface.h>
#include <bcos-framework/sealer/SealerInterface.h>
#include <bcos-framework/storage/StorageInterface.h>
#include <bcos-framework/sync/BlockSyncInterface.h>
#include <bcos-framework/txpool/TxPoolInterface.h>
#include <bcos-ledger/Ledger.h>
#include <bcos-tool/NodeTimeMaintenance.h>

namespace bcos
{   
namespace sealer
{
class Sealer;
}
namespace sync
{
class BlockSync;
}
namespace consensus
{
class HotstuffImpl;
}

namespace initializer
{
class HotstuffInitializer : public std::enable_shared_from_this<HotstuffInitializer>
{
public:
    using Ptr = std::shared_ptr<HotstuffInitializer>;
    HotstuffInitializer(const HotstuffInitializer&) = default;
    HotstuffInitializer(HotstuffInitializer&&) = delete;
    HotstuffInitializer& operator=(const HotstuffInitializer&) = default;
    HotstuffInitializer& operator=(HotstuffInitializer&&) = delete;
    HotstuffInitializer(bcos::protocol::NodeArchitectureType _nodeArchType,
        bcos::tool::NodeConfig::Ptr _nodeConfig, ProtocolInitializer::Ptr _protocolInitializer,
        bcos::txpool::TxPoolInterface::Ptr _txpool, std::shared_ptr<bcos::ledger::Ledger> _ledger,
        bcos::scheduler::SchedulerInterface::Ptr _scheduler,
        bcos::storage::StorageInterface::Ptr _storage,
        bcos::front::FrontServiceInterface::Ptr _frontService,
        bcos::tool::NodeTimeMaintenance::Ptr _nodeTimeMaintenance);
        
    virtual ~HotstuffInitializer() { stop(); }

    virtual void init();

    virtual void start();
    virtual void stop();

    bcos::txpool::TxPoolInterface::Ptr txpool();
    bcos::sync::BlockSyncInterface::Ptr blockSync();
    bcos::consensus::ConsensusInterface::Ptr hotstuff();
    bcos::sealer::SealerInterface::Ptr sealer();

    bcos::protocol::BlockFactory::Ptr blockFactory() const
    {
        return m_protocolInitializer->blockFactory();
    }

    bcos::crypto::KeyFactory::Ptr keyFactory() { return m_protocolInitializer->keyFactory(); }

    bcos::group::GroupInfo::Ptr groupInfo() { return m_groupInfo; }
    bcos::group::ChainNodeInfo::Ptr nodeInfo() { return m_nodeInfo; }
    virtual void onGroupInfoChanged();
    virtual void initNotificationHandlers(bcos::rpc::RPCInterface::Ptr _rpc);

protected:
    virtual void initChainNodeInfo(bcos::protocol::NodeArchitectureType _nodeArchType,
        bcos::tool::NodeConfig::Ptr _nodeConfig);
    virtual void createSealer();
    virtual void createHotstuff();
    virtual void createSync();
    virtual void registerHandlers();
    static std::string generateGenesisConfig(bcos::tool::NodeConfig::Ptr _nodeConfig);
    std::string generateIniConfig(bcos::tool::NodeConfig::Ptr _nodeConfig);

    void syncGroupNodeInfo();
    virtual void initConsensusFailOver(bcos::crypto::KeyInterface::Ptr _nodeID);

    bcos::protocol::NodeArchitectureType m_nodeArchType;
    bcos::tool::NodeConfig::Ptr m_nodeConfig;
    ProtocolInitializer::Ptr m_protocolInitializer;

    bcos::txpool::TxPoolInterface::Ptr m_txpool;

    std::shared_ptr<bcos::ledger::Ledger> m_ledger;
    bcos::scheduler::SchedulerInterface::Ptr m_scheduler;
    bcos::storage::StorageInterface::Ptr m_storage;
    bcos::front::FrontServiceInterface::Ptr m_frontService;

    std::shared_ptr<bcos::sealer::Sealer> m_sealer;
    std::shared_ptr<bcos::sync::BlockSync> m_blockSync;
    std::shared_ptr<bcos::consensus::HotstuffImpl> m_hotstuff;

    bcos::group::GroupInfo::Ptr m_groupInfo;
    bcos::group::ChainNodeInfo::Ptr m_nodeInfo;

    bcos::group::GroupInfoCodec::Ptr m_groupInfoCodec;
    bcos::protocol::MemberFactoryInterface::Ptr m_memberFactory;
    bcos::election::LeaderElectionInterface::Ptr m_leaderElection;
    bcos::tool::NodeTimeMaintenance::Ptr m_nodeTimeMaintenance;
};
}
}