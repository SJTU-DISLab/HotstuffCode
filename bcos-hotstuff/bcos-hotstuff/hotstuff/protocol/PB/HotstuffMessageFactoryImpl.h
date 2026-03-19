#pragma once
#include "bcos-hotstuff/hotstuff/interfaces/HotstuffMessageFactory.h"

#include "HotstuffProposal.h"
#include "HotstuffProposalMessage.h"
#include "HotstuffVoteMessage.h"
#include "HotstuffNewViewMessage.h"
#include "HotstuffTimeoutMessage.h"

#include "bcos-hotstuff/hotstuff/interfaces/HotstuffCodecInterface.h"
#include "bcos-hotstuff/hotstuff/utilities/HotstuffQuorumCert.h"
#include "bcos-hotstuff/hotstuff/utilities/HotstuffSyncInfo.h"

#include <bcos-pbft/core/Proposal.h>   // 如命名不同请替换为你的实现类头

namespace bcos::consensus
{

class HotstuffMessageFactoryImpl : public HotstuffMessageFactory
{
public:
    using Ptr = std::shared_ptr<HotstuffMessageFactoryImpl>;
    HotstuffMessageFactoryImpl() = default;
    explicit HotstuffMessageFactoryImpl(bcos::crypto::CryptoSuite::Ptr crypto) : m_crypto(std::move(crypto)) {}
    ~HotstuffMessageFactoryImpl() override {}
    
    void setCrypto(bcos::crypto::CryptoSuite::Ptr crypto) { m_crypto = std::move(crypto); }
    // create*
    HotstuffProposalMsgInterface::Ptr createProposalMsg() override
    {
        return std::make_shared<HotstuffProposalMessage>();
    }
    HotstuffProposalMsgInterface::Ptr createProposalMsg(bcos::crypto::CryptoSuite::Ptr, bytesConstRef _data) override
    {
        auto m = std::make_shared<HotstuffProposalMessage>();
        m->decode(_data);
        return m;
    }

    VoteMsgInterface::Ptr createVoteMsg() override
    {
        auto m = std::make_shared<HotstuffVoteMessage>();
        if (m_crypto) m->setCryptoSuite(m_crypto);
        return m;
    }
    VoteMsgInterface::Ptr createVoteMsg(bytesConstRef _data) override
    {
        auto m = std::make_shared<HotstuffVoteMessage>();
        if (m_crypto)
        {
            m->decode(_data, m_crypto);
        }
        else
        {
            m->decode(_data);
        }
        return m;
    }

    HotstuffNewViewMsgInterface::Ptr createNewViewMsg() override
    {
        return std::make_shared<HotstuffNewViewMessage>();
    }
    HotstuffNewViewMsgInterface::Ptr createNewViewMsg(bytesConstRef _data) override
    {
        auto m = std::make_shared<HotstuffNewViewMessage>();
        m->decode(_data);
        return m;
    }

    TimeoutMsgInterface::Ptr createTimeoutMsg() override
    {
        return std::make_shared<HotstuffTimeoutMessage>();
    }
    TimeoutMsgInterface::Ptr createTimeoutMsg(bytesConstRef _data) override
    {
        auto m = std::make_shared<HotstuffTimeoutMessage>();
        m->decode(_data);
        return m;
    }

    HotstuffProposalInterface::Ptr createProposal() override
    {
        return std::make_shared<HotstuffProposal>();
    }
    HotstuffProposalInterface::Ptr createProposal(bytesConstRef _data) override
    {
        auto p = std::make_shared<HotstuffProposal>();
        p->decode(_data);
        return p;
    }

private:
    bcos::crypto::CryptoSuite::Ptr m_crypto;
};

} // namespace bcos::consensus
