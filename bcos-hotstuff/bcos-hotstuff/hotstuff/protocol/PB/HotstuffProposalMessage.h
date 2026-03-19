#pragma once
#include "bcos-hotstuff/hotstuff/interfaces/HotstuffProposalMsgInterface.h"
#include "HotstuffProposal.h"
#include "HotstuffBaseMessage.h"
#include "ProtoUtils.h"
#include "bcos-hotstuff/hotstuff/protocol/proto/HOTSTUFF.pb.h"
#include <bcos-pbft/core/Proposal.h>
#include "bcos-hotstuff/hotstuff/utilities/HotstuffQuorumCert.h"
#include "bcos-hotstuff/hotstuff/utilities/HotstuffSyncInfo.h"

#include <bcos-crypto/interfaces/crypto/CryptoSuite.h>
#include <bcos-crypto/interfaces/crypto/KeyPairInterface.h>
#include <bcos-protocol/Common.h>
#include <bcos-utilities/Common.h>

namespace bcos::consensus
{

namespace hotpb = ::bcos::consensus::pb;

class HotstuffProposalMessage : public HotstuffBaseMessage, public HotstuffProposalMsgInterface
{
public:
    using Ptr = std::shared_ptr<HotstuffProposalMessage>;

    HotstuffProposalMessage()
        : HotstuffBaseMessage(),
        m_pb(std::make_shared<hotpb::ProposalMsg>())
    {
        setMessageType(MessageType::ProposalMsg);
    }

    explicit HotstuffProposalMessage(std::shared_ptr<hotpb::ProposalMsg> _pb)
        : HotstuffBaseMessage(),
        m_pb(std::move(_pb))
    {
        if (m_pb && m_pb->has_message())
        {
            setBaseMessage(std::make_shared<hotpb::BaseMessage>(m_pb->message()));
            deserializeToObject();
        }
        importFromPB();
        setMessageType(MessageType::ProposalMsg);
    }

    ~HotstuffProposalMessage() override = default;

    // HotstuffProposalMsgInterface
    void setConsensusProposal(HotstuffProposalInterface::Ptr _proposal) override
    {
        m_proposal = std::move(_proposal);
    }
    HotstuffProposalInterface::Ptr consensusProposal() const override { return m_proposal; }

    const QuorumCert& justifyQC() const override { return m_justifyQC; }
    void setJustifyQC(const QuorumCert& _qc) override { m_justifyQC = std::move(_qc); }

    bcos::bytesConstRef leaderSignature() const override
    {
        return {m_leaderSig.data(), m_leaderSig.size()};
    }
    void setLeaderSignature(bcos::bytesConstRef _sig) override
    {
        m_leaderSig.assign(_sig.begin(), _sig.end());
    }

    // 去掉 Proposal 本体, 复用 BaseMessage, 附带 QC 与 leaderSig
    HotstuffProposalMsgInterface::Ptr populateWithoutProposal() override
    {
        auto out = std::make_shared<HotstuffProposalMessage>(m_pb);

        out->setBaseMessage(std::make_shared<hotpb::BaseMessage>(*this->baseMessage()));
        out->setMessageType(this->messageType());

        out->setJustifyQC(this->m_justifyQC);
        if (!m_leaderSig.empty())
        {
            out->setLeaderSignature({m_leaderSig.data(), m_leaderSig.size()});
        }
        return out;
    }

    bytesPointer encode(bcos::crypto::CryptoSuite::Ptr /*_crypto*/,
                        bcos::crypto::KeyPairInterface::Ptr /*_keyPair*/) const override
    {
        hotpb::ProposalMsg out;
        *out.mutable_message() = *baseMessage();

        if (m_proposal)
        {
            hotpb::HotstuffRawProposal raw;

            // RawProposal: 通过提案实现自身编码得到 pb
            if (auto rawBytes = m_proposal->encode(); rawBytes && !rawBytes->empty())
            {
                auto hsRawPB = std::make_shared<hotpb::HotstuffRawProposal>();
                bcos::protocol::decodePBObject(hsRawPB, bytesConstRef(rawBytes->data(), rawBytes->size()));
                raw = *hsRawPB;
            }

            // 序列化 justifyQC 到消息中
            toPB(m_justifyQC, raw.mutable_justifyqc());

            if (!m_leaderSig.empty())
            {
                raw.set_proposersignature(reinterpret_cast<const char*>(m_leaderSig.data()),
                                            static_cast<int>(m_leaderSig.size()));
            }

            if (auto prop = m_proposal->proposer())
            {
                auto v = prop->encode();
                raw.set_proposer(reinterpret_cast<const char*>(v.data()), static_cast<int>(v.size()));
            }

            *out.mutable_proposal() = std::move(raw);
        }

        return bcos::protocol::encodePBObject(std::make_shared<hotpb::ProposalMsg>(std::move(out)));
    }

    void decode(bytesConstRef _data) override
    {
        m_pb = std::make_shared<hotpb::ProposalMsg>();
        bcos::protocol::decodePBObject(m_pb, _data);

        if (m_pb->has_message())
        {
            setBaseMessage(std::make_shared<hotpb::BaseMessage>(m_pb->message()));
            deserializeToObject();
        }
        importFromPB();
    }

    std::string toDebugString() const override
    {
        std::ostringstream ss;
        ss << LOG_KV("type", messageType())
            << LOG_KV("fromNode", from() ? from()->shortHex() : "null")
            << LOG_KV("hasProposal", (bool)m_proposal)
            << LOG_KV("justifyQC.view", m_justifyQC.view());
        return ss.str();
    }

private:
    void importFromPB()
    {
        m_proposal.reset();
        m_leaderSig.clear();
        m_justifyQC = QuorumCert();

        if (!m_pb) { return; }

        if (m_pb->has_proposal())
        {
            auto const& p = m_pb->proposal();

            if (p.has_justifyqc()) { m_justifyQC = fromPB(p.justifyqc()); }

            if (!p.proposersignature().empty())
            {
                auto& sig = p.proposersignature();
                m_leaderSig.assign(reinterpret_cast<const byte*>(sig.data()),
                                    reinterpret_cast<const byte*>(sig.data()) + sig.size());
            }

            if (p.has_proposal())
            {
                auto hsRaw = std::make_shared<hotpb::HotstuffRawProposal>(p);
                m_proposal = std::make_shared<HotstuffProposal>(hsRaw);

                if (!m_leaderSig.empty()) { m_proposal->setProposerSignature(leaderSignature()); }
            }
        }
    }

private:
    std::shared_ptr<hotpb::ProposalMsg>   m_pb;
    HotstuffProposalInterface::Ptr     m_proposal;
    QuorumCert                         m_justifyQC;
    bcos::bytes                        m_leaderSig;
};

} // namespace bcos::consensus
