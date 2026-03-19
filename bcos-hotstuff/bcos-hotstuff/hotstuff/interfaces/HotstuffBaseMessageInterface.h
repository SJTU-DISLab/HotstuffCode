#pragma once
#include "../utilities/Common.h"
#include <bcos-crypto/interfaces/crypto/CommonType.h>
#include <bcos-crypto/interfaces/crypto/CryptoSuite.h>
#include <bcos-crypto/interfaces/crypto/KeyPairInterface.h>
#include <bcos-framework/consensus/ConsensusTypeDef.h>
#include <bcos-utilities/Common.h>


namespace bcos
{
namespace consensus
{
class HotstuffBaseMessageInterface
{
public:
    using Ptr = std::shared_ptr<HotstuffBaseMessageInterface>;
    HotstuffBaseMessageInterface() = default;
    virtual ~HotstuffBaseMessageInterface() = default;

    // 读字段
    virtual int64_t timestamp() const = 0;
    virtual int32_t version() const = 0;
    virtual ViewType view() const = 0;
    virtual int64_t index() const = 0; // = block height
    virtual IndexType generatedFrom() const = 0;
    virtual MessageType messageType() const = 0;
    virtual bcos::crypto::HashType const& hash() const = 0;

    // 写字段
    virtual void setTimestamp(int64_t _timestamp) = 0;
    virtual void setVersion(int32_t _version) = 0;
    virtual void setView(ViewType _view) = 0;
    virtual void setIndex(int64_t _index) = 0;
    virtual void setGeneratedFrom(IndexType _generatedFrom) = 0;
    virtual void setMessageType(MessageType _messageType) = 0;
    virtual void setHash(bcos::crypto::HashType const& _hash) = 0;

    // 编解码
    virtual bytesPointer encode(bcos::crypto::CryptoSuite::Ptr _cryptoSuite,
        bcos::crypto::KeyPairInterface::Ptr _keyPair) const = 0;
    virtual void decode(bytesConstRef _data) = 0;

    // 签名相关
    virtual bytesConstRef signatureData() const = 0;
    virtual bcos::crypto::HashType const& signatureDataHash() const = 0;

    virtual void setSignatureData(bytes&& _signatureData) = 0;
    virtual void setSignatureData(bytes const& _signatureData) = 0;
    virtual void setSignatureDataHash(bcos::crypto::HashType const& _hash) = 0;

    // 验签
    virtual bool verifySignature(
        bcos::crypto::CryptoSuite::Ptr _cryptoSuite, bcos::crypto::PublicPtr _pubKey) const = 0;

    // 消息发送者
    virtual void setFrom(bcos::crypto::PublicPtr _from) = 0;
    virtual bcos::crypto::PublicPtr from() const = 0;

    // 消息存活时间/Debug
    virtual uint64_t liveTimeInMilliseconds() const = 0;
    virtual std::string toDebugString() const = 0;
};

inline std::string printHotstuffMsgInfo(HotstuffBaseMessageInterface::Ptr _hotstuffMsg)
{
    std::ostringstream stringstream;
    stringstream << LOG_KV("reqHash", _hotstuffMsg->hash().abridged())
                 << LOG_KV("reqIndex", _hotstuffMsg->index())
                 << LOG_KV("reqV", _hotstuffMsg->view())
                 << LOG_KV("fromIdx", _hotstuffMsg->generatedFrom())
                 << LOG_KV("wait(ms)", _hotstuffMsg->liveTimeInMilliseconds());
#ifdef DEBUG
    stringstream << _hotstuffMsg->toDebugString();
#endif
    return stringstream.str();
}
}  // namespace consensus
}  // namespace bcos
