#pragma once
#include "HotstuffBaseMessageInterface.h"
#include "../utilities/HotstuffSyncInfo.h"
#include <bcos-utilities/Common.h>

namespace bcos
{
namespace consensus
{
class HotstuffNewViewMsgInterface : virtual public HotstuffBaseMessageInterface
{
public:
    using Ptr = std::shared_ptr<HotstuffNewViewMsgInterface>;
    HotstuffNewViewMsgInterface() = default;
    virtual ~HotstuffNewViewMsgInterface() {}

    virtual const SyncInfo& syncInfo() const = 0;
    virtual void setSyncInfo(SyncInfo const& _sync) = 0;
    virtual void setSyncInfo(SyncInfo&& _sync) = 0;

    // 签名
    virtual bcos::bytesConstRef replicaSignature() const = 0;
    virtual void setReplicaSignature(bcos::bytesConstRef _replicaSignature) = 0;
};
}  // namespace consensus
}  // namespace bcos
