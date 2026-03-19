#pragma once
#include "../utilities/Common.h"
#include "../utilities/HotstuffQuorumCert.h"
#include <bcos-framework/consensus/ProposalInterface.h>
#include <bcos-crypto/interfaces/crypto/CommonType.h>
#include <bcos-utilities/Common.h>

namespace bcos
{
namespace consensus
{
class HotstuffProposalInterface : virtual public ProposalInterface
{
public:
    using Ptr = std::shared_ptr<HotstuffProposalInterface>;
    HotstuffProposalInterface() = default;
    ~HotstuffProposalInterface() override {}

    // 冗余身份
    virtual bcos::crypto::PublicPtr proposer() const = 0;
    virtual void setProposer(bcos::crypto::PublicPtr _proposer) = 0;

    // Hotstuff:justifyQC
    virtual QuorumCert::Ptr justifyQC() const = 0;
    virtual void setJustifyQC(QuorumCert::Ptr _justifyQC) = 0;

    // 提案者对提案摘要的签名
    virtual bcos::bytesConstRef proposerSignature() const = 0;
    virtual void setProposerSignature(bcos::bytesConstRef _proposerSignature) = 0;

    // 生成轻量副本 剥离 data/extraData
    virtual Ptr withoutData() const = 0;
};
using HotstuffProposalList = std::vector<HotstuffProposalInterface::Ptr>;
using HotstuffProposalListPtr = std::shared_ptr<HotstuffProposalList>;

template <typename T>
inline std::string printHotstuffProposal(T _proposal)
{
    std::ostringstream stringstream;
    stringstream << LOG_KV("propHash", _proposal->hash().abridged())
                 << LOG_KV("propIndex", _proposal->index());
    return stringstream.str();
}
}  // namespace consensus
}  // namespace bcos
