#pragma once
#include <bcos-framework/Common.h>                        // BCOS_LOG / LOG_BADGE
#include <bcos-framework/consensus/ConsensusTypeDef.h>    // ViewType / IndexType
#include <bcos-utilities/Exceptions.h>

#define HOTSTUFF_LOG(LEVEL) \
    BCOS_LOG(LEVEL) << LOG_BADGE("CONSENSUS") << LOG_BADGE("HOTSTUFF")
#define HOTSTUFF_STORAGE_LOG(LEVEL) \
    BCOS_LOG(LEVEL) << LOG_BADGE("CONSENSUS") << LOG_BADGE("HOTSTUFF") << LOG_BADGE("STORAGE")

namespace bcos::consensus
{
enum MessageType : std::uint32_t
{
    ProposalMsg  = 0x00,
    VoteMsg      = 0x01,
    NewViewMsg   = 0x02,
    TimeoutMsg   = 0x03,

    ReqBlockMsg  = 0x04,
    RespBlockMsg = 0x05,
};

inline const char* toString(MessageType t) noexcept
{
    switch (t)
    {
    case ProposalMsg:  return "ProposalMsg";
    case VoteMsg:      return "VoteMsg";
    case NewViewMsg:   return "NewViewMsg";
    case TimeoutMsg:   return "TimeoutMsg";
    case ReqBlockMsg:  return "ReqBlockMsg";
    case RespBlockMsg: return "RespBlockMsg";
    default:           return "Unknown";
    }
}

DERIVE_BCOS_EXCEPTION(UnknownHotstuffMsgType);
DERIVE_BCOS_EXCEPTION(InitHotstuffException);

} // namespace bcos::consensus
