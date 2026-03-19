#pragma once
#include "bcos-hotstuff/hotstuff/interfaces/HotstuffBaseMessageInterface.h"
#include "bcos-hotstuff/hotstuff/protocol/proto/HOTSTUFF.pb.h"
#include "bcos-hotstuff/hotstuff/utilities/Common.h"

#include <bcos-utilities/Common.h>
#include <bcos-protocol/Common.h>

#include <cstdint>
#include <memory>
#include <sstream>
#include <string>
#include <utility>

namespace bcos::consensus
{

namespace hotpb = ::bcos::consensus::pb;

class HotstuffBaseMessage : virtual public HotstuffBaseMessageInterface
{
public:
    using Ptr = std::shared_ptr<HotstuffBaseMessage>;

    HotstuffBaseMessage(): m_baseMessage(std::make_shared<hotpb::BaseMessage>()),
        m_createTime(bcos::utcTime())
    {}

    explicit HotstuffBaseMessage(std::shared_ptr<hotpb::BaseMessage> _baseMessage)
        : m_baseMessage(std::move(_baseMessage)),
        m_createTime(bcos::utcTime())
    {
        HotstuffBaseMessage::deserializeToObject();
    }

    ~HotstuffBaseMessage() override {}

    // 只读域
    int64_t timestamp() const override { return m_baseMessage->timestamp(); }
    int32_t version() const override { return m_baseMessage->version(); }
    ViewType view() const override { return static_cast<ViewType>(m_baseMessage->view()); }
    int64_t index() const override { return m_baseMessage->index(); }
    IndexType generatedFrom() const override { return static_cast<IndexType>(m_baseMessage->generatedfrom()); }
    MessageType messageType() const override { return m_messageType; }
    bcos::crypto::HashType const& hash() const override { return m_hash; }

    // 写域
    void setTimestamp(int64_t _timestamp) override { m_baseMessage->set_timestamp(_timestamp); }
    void setVersion(int32_t _version) override { m_baseMessage->set_version(_version); }
    void setView(ViewType _view) override { m_baseMessage->set_view(_view); }
    void setIndex(int64_t _index) override { m_baseMessage->set_index(_index); }
    void setGeneratedFrom(IndexType _generatedFrom) override { m_baseMessage->set_generatedfrom(_generatedFrom); }
    void setMessageType(MessageType _messageType) override { m_messageType = _messageType; }

    void setHash(bcos::crypto::HashType const& _hash) override
    {
        m_hash = _hash;
        m_baseMessage->set_hash(m_hash.data(), bcos::crypto::HashType::SIZE);
    }

    // ---- 编解码（BaseMessage 直编直解，不在此处做签名）----
    bytesPointer encode(
        bcos::crypto::CryptoSuite::Ptr, bcos::crypto::KeyPairInterface::Ptr) const override
    {
        return bcos::protocol::encodePBObject(m_baseMessage);
    }
    bytesPointer encode() const { return bcos::protocol::encodePBObject(m_baseMessage); }

    void decode(bytesConstRef _data) override
    {
        bcos::protocol::decodePBObject(m_baseMessage, _data);
        HotstuffBaseMessage::deserializeToObject();
    }

    bytesConstRef signatureData() const override
    {
        auto const& sig = m_baseMessage->signaturedata();
        return bytesConstRef((byte const*)sig.data(), sig.size());
    }

    bcos::crypto::HashType const& signatureDataHash() const override { return m_dataHash; }

    void setSignatureData(bytes&& _signatureData) override
    {
        m_baseMessage->set_signaturedata((std::move(_signatureData)).data(),
                                            static_cast<int>(_signatureData.size()));
    }
    void setSignatureData(bytes const& _signatureData) override
    {
        m_baseMessage->set_signaturedata(_signatureData.data(),
                                            static_cast<int>(_signatureData.size()));
    }
    void setSignatureDataHash(bcos::crypto::HashType const& _hash) override
    {
        m_dataHash = _hash;
        m_baseMessage->set_signaturehash(_hash.data(), bcos::crypto::HashType::SIZE);
    }

    bool verifySignature(
        bcos::crypto::CryptoSuite::Ptr _cryptoSuite, bcos::crypto::PublicPtr _pubKey) const override
    {
        return _cryptoSuite->signatureImpl()->verify(_pubKey, signatureDataHash(), signatureData());
    }

    // ---- 其他 ----
    void setFrom(bcos::crypto::PublicPtr _from) override { m_from = _from; }
    bcos::crypto::PublicPtr from() const override { return m_from; }
    uint64_t liveTimeInMilliseconds() const override { return bcos::utcTime() - m_createTime; }
    std::string toDebugString() const override
    {
        std::ostringstream oss;
        oss << LOG_KV("type", m_messageType)
            << LOG_KV("fromNode", m_from ? m_from->shortHex() : "null");
        return oss.str();
    }

protected:
    virtual void deserializeToObject() // 反序列化: 二进制 -> 对象
    {
        auto const& hashData = m_baseMessage->hash();
        if (hashData.size() >= static_cast<int>(bcos::crypto::HashType::SIZE))
        {
            m_hash = bcos::crypto::HashType((byte const*)(hashData.c_str()),
                                            bcos::crypto::HashType::SIZE);
        }

        auto const& signatureDataHash = m_baseMessage->signaturehash();
        if (signatureDataHash.size() >= static_cast<int>(bcos::crypto::HashType::SIZE))
        {
            m_dataHash = bcos::crypto::HashType((byte const*)(signatureDataHash.c_str()),
                                                bcos::crypto::HashType::SIZE);
        }
    }

    std::shared_ptr<hotpb::BaseMessage> baseMessage() { return m_baseMessage; }
    std::shared_ptr<hotpb::BaseMessage> baseMessage() const { return m_baseMessage; }
    void setBaseMessage(std::shared_ptr<hotpb::BaseMessage> _baseMessage) { m_baseMessage = _baseMessage; }

    std::shared_ptr<hotpb::BaseMessage> m_baseMessage;
    bcos::crypto::HashType           m_hash;
    MessageType                      m_messageType{MessageType::ProposalMsg};
    bcos::crypto::HashType           m_dataHash;

    bcos::crypto::PublicPtr          m_from;
    uint64_t                         m_createTime{0};
};

} // namespace bcos::consensus
