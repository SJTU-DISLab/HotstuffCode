#pragma once
#include "bcos-hotstuff/hotstuff/interfaces/TimeoutMsgInterface.h"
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

class HotstuffTimeoutMessage : public HotstuffBaseMessage, public TimeoutMsgInterface
{
public:
    using Ptr = std::shared_ptr<HotstuffTimeoutMessage>;

    HotstuffTimeoutMessage()
        : HotstuffBaseMessage(),
        m_pb(std::make_shared<hotpb::TimeoutMsg>())
    {
        setMessageType(MessageType::TimeoutMsg);
    }

    explicit HotstuffTimeoutMessage(std::shared_ptr<hotpb::TimeoutMsg> _pb)
        : HotstuffBaseMessage(),
        m_pb(std::move(_pb))
    {
        if (m_pb && m_pb->has_message())
        {
            setBaseMessage(std::make_shared<hotpb::BaseMessage>(m_pb->message()));
            deserializeToObject();
        }
        importFromPB();
        setMessageType(MessageType::TimeoutMsg);
    }

    ~HotstuffTimeoutMessage() override = default;

    // TimeoutMsgInterface
    bcos::bytesConstRef timeoutSignature() const override
    {
        return {m_tcSig.data(), m_tcSig.size()};
    }
    void setTimeoutSignature(bcos::bytesConstRef _tcSig) override
    {
        m_tcSig.assign(_tcSig.begin(), _tcSig.end());
    }

    const std::optional<SyncInfo>& attachedSyncInfo() const override { return m_attached; }
    void setAttachedSyncInfo(std::optional<SyncInfo> const& _syncInfo) override
    {
        m_attached = _syncInfo;
    }
    void setAttachedSyncInfo(std::optional<SyncInfo>&& _syncInfo) override
    {
        m_attached = std::move(_syncInfo);
    }

    bytesPointer encode(bcos::crypto::CryptoSuite::Ptr _crypto,
                        bcos::crypto::KeyPairInterface::Ptr _keyPair) const override
    {
        hotpb::TimeoutMsg out;

        auto base = *baseMessage();
        base.clear_signaturehash();
        base.clear_signaturedata();

        auto baseBytes =
            bcos::protocol::encodePBObject(std::make_shared<hotpb::BaseMessage>(base));
        auto sigHash = _crypto->hashImpl()->hash(bytesConstRef(baseBytes->data(), baseBytes->size()));
        base.set_signaturehash(sigHash.data(), bcos::crypto::HashType::SIZE);

        auto sig = _crypto->signatureImpl()->sign(*_keyPair, sigHash);
        base.set_signaturedata(reinterpret_cast<const char*>(sig->data()),
                                static_cast<int>(sig->size()));

        *out.mutable_message() = std::move(base);

        if (m_attached)
        {
            hotpb::SyncInfo pbSync;
            toPB(*m_attached, &pbSync);
            *out.mutable_sync() = std::move(pbSync);
        }

        if (!m_tcSig.empty())
        {
            out.set_timeoutsignature(reinterpret_cast<const char*>(m_tcSig.data()),
                                        static_cast<int>(m_tcSig.size()));
        }

        return bcos::protocol::encodePBObject(std::make_shared<hotpb::TimeoutMsg>(std::move(out)));
    }

    void decode(bytesConstRef _data) override
    {
        m_pb = std::make_shared<hotpb::TimeoutMsg>();
        bcos::protocol::decodePBObject(m_pb, _data);

        if (m_pb->has_message())
        {
            setBaseMessage(std::make_shared<hotpb::BaseMessage>(m_pb->message()));
            deserializeToObject();
        }
        importFromPB();
    }

    // 顶层 BaseMessage 的签名数据（用于 envelope 验签）
    bytesConstRef signatureData() const override
    {
        auto& sig = baseMessage()->signaturedata();
        return {reinterpret_cast<const byte*>(sig.data()), sig.size()};
    }

    bcos::crypto::HashType const& signatureDataHash() const override
    {
        return m_signatureDataHash;
    }

private:
    void importFromPB()
    {
        m_tcSig.clear();
        m_attached.reset();
        m_signatureDataHash = bcos::crypto::HashType();

        if (!m_pb) { return; }

        auto const& sdh = m_pb->message().signaturehash();
        if (sdh.size() >= static_cast<int>(bcos::crypto::HashType::SIZE))
        {
            m_signatureDataHash = bcos::crypto::HashType(
                reinterpret_cast<const byte*>(sdh.data()), bcos::crypto::HashType::SIZE);
        }

        if (m_pb->has_sync()) m_attached = fromPB(m_pb->sync());

        if (!m_pb->timeoutsignature().empty())
        {
            auto& s = m_pb->timeoutsignature();
            m_tcSig.assign(reinterpret_cast<const byte*>(s.data()),
                            reinterpret_cast<const byte*>(s.data()) + s.size());
        }
    }

private:
    std::shared_ptr<hotpb::TimeoutMsg> m_pb;
    std::optional<SyncInfo>         m_attached;
    bcos::bytes                     m_tcSig;
    bcos::crypto::HashType          m_signatureDataHash;
};

} // namespace bcos::consensus
