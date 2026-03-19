#pragma once
#include <bcos-pbft/core/Proposal.h>                              // base Proposal
#include "bcos-hotstuff/hotstuff/interfaces/HotstuffProposalInterface.h"
#include "bcos-hotstuff/hotstuff/protocol/proto/HOTSTUFF.pb.h"
#include <bcos-pbft/core/proto/Consensus.pb.h>
#include "bcos-hotstuff/hotstuff/utilities/HotstuffQuorumCert.h"
#include "ProtoUtils.h"
#include <bcos-crypto/interfaces/crypto/CryptoSuite.h>
#include <bcos-protocol/Common.h>
#include <bcos-utilities/Common.h>

#include <memory>
#include <utility>

namespace bcos::consensus
{

class HotstuffProposal : public Proposal, virtual public HotstuffProposalInterface
{
public:
    using Ptr = std::shared_ptr<HotstuffProposal>;

    HotstuffProposal() : Proposal()
    {
        m_hsRaw = std::make_shared<pb::HotstuffRawProposal>();
        if (rawProposal())
        {
            m_hsRaw->mutable_proposal()->CopyFrom(*rawProposal());
        }
    }

    explicit HotstuffProposal(bytesConstRef _data) : Proposal()
    {
        m_hsRaw = std::make_shared<pb::HotstuffRawProposal>();
        decode(_data);
    }

    explicit HotstuffProposal(std::shared_ptr<pb::HotstuffRawProposal> _hsRaw)
        : Proposal(std::make_shared<RawProposal>(_hsRaw->proposal()))
    {
        m_hsRaw = std::move(_hsRaw);
        if (m_hsRaw->has_justifyqc())
        {
            m_justifyQC = std::make_shared<QuorumCert>(fromPB(m_hsRaw->justifyqc()));
        }
    }

    ~HotstuffProposal() override = default;
    
    // HotstuffProposalInterface
    QuorumCert::Ptr justifyQC() const override { return m_justifyQC; }
    void setJustifyQC(QuorumCert::Ptr _qc) override
    {
        m_justifyQC = std::move(_qc);
        if (m_justifyQC)
        {
            toPB(*m_justifyQC, m_hsRaw->mutable_justifyqc());
        }
        else
        {
            m_hsRaw->clear_justifyqc();
        }
    }

    // Proposer Signature
    bytesConstRef proposerSignature() const override
    {
        auto const& s = m_hsRaw->proposersignature();
        return {reinterpret_cast<byte const*>(s.data()), s.size()};
    }
    void setProposerSignature(bytesConstRef _sig) override
    {
        m_hsRaw->set_proposersignature(reinterpret_cast<const char*>(_sig.data()),
                                        static_cast<int>(_sig.size()));
    }

    // Proposer identity
    bcos::crypto::PublicPtr proposer() const override { return m_proposer; }
    void setProposer(bcos::crypto::PublicPtr _proposer) override
    {
        m_proposer = std::move(_proposer);
        if (m_proposer)
        {
            auto v = m_proposer->encode();
            m_hsRaw->set_proposer(reinterpret_cast<const char*>(v.data()),
                                    static_cast<int>(v.size()));
        }
        else
        {
            m_hsRaw->clear_proposer();
        }
    }

    // 编解码: 仅负责 RawProposal/JustifyQC/签名/提议者封装
    bytesPointer encode() const override
    {
        if (!m_rawProposal)
        {
            HOTSTUFF_LOG(WARNING) << LOG_DESC("HotstuffProposal::encode: m_rawProposal is null");
            return nullptr;
        }
        if (!m_hsRaw)
        {
            HOTSTUFF_LOG(WARNING) << LOG_DESC("HotstuffProposal::encode: m_hsRaw is null");
            return nullptr;
        }

        m_hsRaw->mutable_proposal()->CopyFrom(*m_rawProposal);
        if (m_justifyQC) { toPB(*m_justifyQC, m_hsRaw->mutable_justifyqc()); }
        return bcos::protocol::encodePBObject(m_hsRaw);
    }

    void decode(bytesConstRef _data) override
    {
        bcos::protocol::decodePBObject(m_hsRaw, _data);
        setRawProposal(std::make_shared<RawProposal>(m_hsRaw->proposal()));

        if (m_hsRaw->has_justifyqc())
        {
            m_justifyQC = std::make_shared<QuorumCert>(fromPB(m_hsRaw->justifyqc()));
        }
        else
        {
            m_justifyQC.reset();
        }

    }

    std::shared_ptr<pb::HotstuffRawProposal> hotstuffRaw() { return m_hsRaw; }

    HotstuffProposalInterface::Ptr withoutData() const override
    {
        auto p = std::make_shared<HotstuffProposal>();
        p->setIndex(index());
        p->setHash(hash());
        p->setSealerId(const_cast<HotstuffProposal*>(this)->sealerId());
        p->setSystemProposal(systemProposal());

        if (m_justifyQC)
        {
            p->setJustifyQC(std::make_shared<QuorumCert>(*m_justifyQC));
        }
        auto sig = proposerSignature();
        if (sig.size() > 0) { p->setProposerSignature(sig); }
        if (m_proposer) { p->setProposer(m_proposer); }

        return p;
    }
private:
    std::shared_ptr<pb::HotstuffRawProposal>    m_hsRaw;
    QuorumCert::Ptr                           m_justifyQC;
    bcos::crypto::PublicPtr                   m_proposer;
};

} // namespace bcos::consensus
