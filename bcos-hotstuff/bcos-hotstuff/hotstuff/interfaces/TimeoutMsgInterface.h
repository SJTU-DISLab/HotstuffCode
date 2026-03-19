#pragma once
#include "HotstuffBaseMessageInterface.h"
#include "../utilities/HotstuffSyncInfo.h"
#include <bcos-utilities/Common.h>

namespace bcos
{
namespace consensus
{
class TimeoutMsgInterface : virtual public HotstuffBaseMessageInterface
{
public:
    using Ptr = std::shared_ptr<TimeoutMsgInterface>;
    TimeoutMsgInterface() = default;
    virtual ~TimeoutMsgInterface() {}

    // 签名
    virtual bcos::bytesConstRef timeoutSignature() const = 0;
    virtual void setTimeoutSignature(bcos::bytesConstRef _timeoutSignature) = 0;

    // 附带 SyncInfo
    virtual const std::optional<SyncInfo>& attachedSyncInfo() const = 0;
    virtual void setAttachedSyncInfo(std::optional<SyncInfo> const& _sync) = 0;
    virtual void setAttachedSyncInfo(std::optional<SyncInfo>&& _sync) = 0;
};
}  // namespace consensus
}  // namespace bcos
