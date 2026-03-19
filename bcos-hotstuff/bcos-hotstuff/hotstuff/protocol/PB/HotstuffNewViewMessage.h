#pragma once
#include "bcos-hotstuff/hotstuff/interfaces/HotstuffNewViewMsgInterface.h"
#include "HotstuffBaseMessage.h"
#include "bcos-hotstuff/hotstuff/protocol/proto/HOTSTUFF.pb.h"
#include "bcos-hotstuff/hotstuff/utilities/HotstuffQuorumCert.h"
#include "bcos-hotstuff/hotstuff/utilities/HotstuffSyncInfo.h"
#include "ProtoUtils.h"

#include <bcos-crypto/interfaces/crypto/CryptoSuite.h>
#include <bcos-crypto/interfaces/crypto/KeyPairInterface.h>
#include <bcos-protocol/Common.h>
#include <bcos-utilities/Common.h>


namespace bcos::consensus
{

namespace hotpb = ::bcos::consensus::pb;

class HotstuffNewViewMessage : public HotstuffBaseMessage, public HotstuffNewViewMsgInterface
{
public:
    using Ptr = std::shared_ptr<HotstuffNewViewMessage>;

    HotstuffNewViewMessage()
        : HotstuffBaseMessage(),
        m_pb(std::make_shared<hotpb::NewViewMsg>())
    {
        setMessageType(MessageType::NewViewMsg);
    }

    explicit HotstuffNewViewMessage(std::shared_ptr<hotpb::NewViewMsg> _pb)
        : HotstuffBaseMessage(),
        m_pb(std::move(_pb))
    {
        if (m_pb && m_pb->has_message())
        {
            setBaseMessage(std::make_shared<hotpb::BaseMessage>(m_pb->message()));
            deserializeToObject();
        }
        importFromPB();
        setMessageType(MessageType::NewViewMsg);
    }

    ~HotstuffNewViewMessage() override = default;

    // HotstuffNewViewMsgInterface
    const SyncInfo& syncInfo() const override { return m_sync; }
    void setSyncInfo(SyncInfo const& _sync) override { m_sync = _sync; }
    void setSyncInfo(SyncInfo&& _sync) override { m_sync = std::move(_sync); }

    bcos::bytesConstRef replicaSignature() const override
    {
        return {m_replicaSig.data(), m_replicaSig.size()};
    }
    void setReplicaSignature(bcos::bytesConstRef _sig) override
    {
        m_replicaSig.assign(_sig.begin(), _sig.end());
    }

    // 编解码, 不负责生成 replicaSignature
    bytesPointer encode(bcos::crypto::CryptoSuite::Ptr /*_crypto*/,
                        bcos::crypto::KeyPairInterface::Ptr /*_keyPair*/) const override
    {
        hotpb::NewViewMsg out;
        *out.mutable_message() = *baseMessage();
        toPB(m_sync, out.mutable_sync());

        if (!m_replicaSig.empty())
        {
            out.set_replicasignature(reinterpret_cast<const char*>(m_replicaSig.data()),
                                        static_cast<int>(m_replicaSig.size()));
        }

        return bcos::protocol::encodePBObject(std::make_shared<hotpb::NewViewMsg>(std::move(out)));
    }

    void decode(bytesConstRef _data) override
    {
        m_pb = std::make_shared<hotpb::NewViewMsg>();
        bcos::protocol::decodePBObject(m_pb, _data);

        if (m_pb->has_message())
        {
            setBaseMessage(std::make_shared<hotpb::BaseMessage>(m_pb->message()));
            deserializeToObject();
        }
        importFromPB();
    }

private:
    void importFromPB()
    {
        m_replicaSig.clear();
        m_sync = SyncInfo{};

        if (!m_pb) { return; }

        if (m_pb->has_sync()) { m_sync = fromPB(m_pb->sync()); }
        if (!m_pb->replicasignature().empty())
        {
            auto& s = m_pb->replicasignature();
            m_replicaSig.assign(reinterpret_cast<const byte*>(s.data()),
                                reinterpret_cast<const byte*>(s.data()) + s.size());
        }
    }

private:
    std::shared_ptr<hotpb::NewViewMsg> m_pb;
    SyncInfo                        m_sync;
    bcos::bytes                     m_replicaSig;
};

} // namespace bcos::consensus
