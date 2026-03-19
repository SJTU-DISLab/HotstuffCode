#pragma once
#include "HotstuffBaseMessageInterface.h"
#include "HotstuffProposalInterface.h"
#include "../utilities/HotstuffQuorumCert.h"
#include <bcos-utilities/Common.h>


namespace bcos
{
namespace consensus
{
class HotstuffProposalMsgInterface : virtual public HotstuffBaseMessageInterface
{
public:
    using Ptr = std::shared_ptr<HotstuffProposalMsgInterface>;
    HotstuffProposalMsgInterface() = default;
    virtual ~HotstuffProposalMsgInterface() {}

    virtual void setConsensusProposal(HotstuffProposalInterface::Ptr _consensusProposal) = 0;
    virtual HotstuffProposalInterface::Ptr consensusProposal() const = 0;

    virtual const QuorumCert& justifyQC() const = 0;
    virtual void setJustifyQC(const QuorumCert& _qc) = 0;

    virtual bcos::bytesConstRef leaderSignature() const = 0;
    virtual void setLeaderSignature(bcos::bytesConstRef _leaderSignature) = 0;

    // 复制一份去除 Proposal 本体的数据 -> 轻量广播
    virtual HotstuffProposalMsgInterface::Ptr populateWithoutProposal() = 0;
};
}  // namespace consensus
}  // namespace bcos
