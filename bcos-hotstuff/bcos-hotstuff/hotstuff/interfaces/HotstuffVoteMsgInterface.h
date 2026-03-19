#pragma once
#include "HotstuffBaseMessageInterface.h"
#include <bcos-crypto/interfaces/crypto/CommonType.h>
#include <bcos-framework/consensus/ConsensusTypeDef.h>
#include <bcos-utilities/Common.h>

namespace bcos
{
namespace consensus
{
class VoteMsgInterface : virtual public HotstuffBaseMessageInterface
{
public:
    using Ptr = std::shared_ptr<VoteMsgInterface>;
    VoteMsgInterface() = default;
    virtual ~VoteMsgInterface() {}

    virtual const bcos::crypto::HashType& votedBlockHash() const = 0;
    virtual void setVotedBlockHash(const bcos::crypto::HashType& _hash) = 0;

    // 签名
    virtual bcos::bytesConstRef voterSignature() const = 0;
    virtual void setVoterSignature(bcos::bytesConstRef _sig) = 0;

    // 投票者身份与权重
    virtual bcos::crypto::PublicPtr voter() const = 0;
    virtual void setVoter(bcos::crypto::PublicPtr _voter) = 0;

    virtual IndexType voterIndex() const = 0;
    virtual void setVoterIndex(IndexType _voterIndex) = 0;

    virtual uint64_t weight() const = 0;
    virtual void setWeight(uint64_t _weight) = 0;
};
}  // namespace consensus
}  // namespace bcos
