#include "HotstuffCodec.h"
#include "bcos-hotstuff/hotstuff/utilities/Common.h"  // for HOTSTUFF_LOG

using namespace bcos;
using namespace bcos::consensus;
using namespace bcos::crypto;
namespace hotpb = ::bcos::consensus::pb;

bytesPointer HotstuffCodec::encode(HotstuffBaseMessageInterface::Ptr _msg, int32_t _version) const
{
    hotpb::RawMessage out;
    out.set_version(_version);

    bytesPointer payload;
    if (auto p = std::dynamic_pointer_cast<HotstuffProposalMessage>(_msg))
    {
        out.set_type(static_cast<int32_t>(MessageType::ProposalMsg));
        payload = p->encode(m_crypto, m_keyPair);
    }
    else if (auto v = std::dynamic_pointer_cast<HotstuffVoteMessage>(_msg))
    {
        out.set_type(static_cast<int32_t>(MessageType::VoteMsg));
        payload = v->encode(m_crypto, m_keyPair);
    }
    else if (auto nv = std::dynamic_pointer_cast<HotstuffNewViewMessage>(_msg))
    {
        out.set_type(static_cast<int32_t>(MessageType::NewViewMsg));
        payload = nv->encode(m_crypto, m_keyPair);
    }
    else if (auto tm = std::dynamic_pointer_cast<HotstuffTimeoutMessage>(_msg))
    {
        out.set_type(static_cast<int32_t>(MessageType::TimeoutMsg));
        payload = tm->encode(m_crypto, m_keyPair);
    }
    else
    {
        BOOST_THROW_EXCEPTION(
            UnknownHotstuffMsgType() << bcos::errinfo_comment("HotstuffCodec.encode: unknown message type"));
    }

    // 检查 payload 是否为空，避免解引用空指针
    if (!payload || payload->empty())
    {
        HOTSTUFF_LOG(WARNING) << LOG_DESC("HotstuffCodec::encode: payload is null or empty");
        return nullptr;
    }

    out.set_payload(reinterpret_cast<const char*>(payload->data()),
                        static_cast<int>(payload->size()));

    return bcos::protocol::encodePBObject(std::make_shared<hotpb::RawMessage>(std::move(out)));
}

HotstuffBaseMessageInterface::Ptr HotstuffCodec::decode(bytesConstRef _data) const
{
    auto raw = std::make_shared<hotpb::RawMessage>();
    bcos::protocol::decodePBObject(raw, _data);

    auto type = static_cast<MessageType>(raw->type());
    bytesConstRef payload(reinterpret_cast<const byte*>(raw->payload().data()),
                            raw->payload().size());

    switch (type)
    {
    case MessageType::ProposalMsg:
    {
        auto m = std::make_shared<HotstuffProposalMessage>();
        m->decode(payload);
        return m;
    }
    case MessageType::VoteMsg:
    {
        auto m = std::make_shared<HotstuffVoteMessage>();
        m->setCryptoSuite(m_crypto);
        m->decode(payload);
        return m;
    }
    case MessageType::NewViewMsg:
    {
        auto m = std::make_shared<HotstuffNewViewMessage>();
        m->decode(payload);
        return m;
    }
    case MessageType::TimeoutMsg:
    {
        auto m = std::make_shared<HotstuffTimeoutMessage>();
        m->decode(payload);
        return m;
    }
    default:
        BOOST_THROW_EXCEPTION(
            UnknownHotstuffMsgType() << bcos::errinfo_comment("HotstuffCodec.decode: unknown RawMessage.type"));
    }
}
