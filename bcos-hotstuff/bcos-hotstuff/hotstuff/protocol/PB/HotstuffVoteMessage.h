#pragma once
#include "bcos-hotstuff/hotstuff/interfaces/HotstuffVoteMsgInterface.h"
#include "HotstuffBaseMessage.h"
#include "bcos-hotstuff/hotstuff/protocol/proto/HOTSTUFF.pb.h"

#include <bcos-crypto/interfaces/crypto/CryptoSuite.h>
#include <bcos-crypto/interfaces/crypto/KeyFactory.h>
#include <bcos-protocol/Common.h>
#include <bcos-utilities/Common.h>

namespace bcos::consensus
{

namespace hotpb = ::bcos::consensus::pb;

class HotstuffVoteMessage : public HotstuffBaseMessage, public VoteMsgInterface
{
public:
    using Ptr = std::shared_ptr<HotstuffVoteMessage>;

    HotstuffVoteMessage()
        : HotstuffBaseMessage(),
        m_pb(std::make_shared<hotpb::VoteMsg>())
    {
        setMessageType(MessageType::VoteMsg);
    }

    explicit HotstuffVoteMessage(std::shared_ptr<hotpb::VoteMsg> _pb)
        : HotstuffBaseMessage(),
        m_pb(std::move(_pb))
    {
        if (m_pb && m_pb->has_message())
        {
            setBaseMessage(std::make_shared<hotpb::BaseMessage>(m_pb->message()));
            deserializeToObject();
        }
        importFromPB();
        setMessageType(MessageType::VoteMsg);
    }

    void setCryptoSuite(bcos::crypto::CryptoSuite::Ptr _crypto) { m_crypto = std::move(_crypto); }
    bcos::crypto::CryptoSuite::Ptr cryptoSuite() const { return m_crypto; }

    void decode(bytesConstRef _data, bcos::crypto::CryptoSuite::Ptr _crypto)
    {
        m_crypto = std::move(_crypto);
        decode(_data);
    }

    // VoteMsgInterface
    const bcos::crypto::HashType& votedBlockHash() const override { return m_votedHash; }
    void setVotedBlockHash(const bcos::crypto::HashType& _hash) override { m_votedHash = _hash; }

    bcos::bytesConstRef voterSignature() const override
    {
        return bcos::bytesConstRef(m_voterSig.data(), m_voterSig.size());
    }
    void setVoterSignature(bcos::bytesConstRef _sig) override
    {
        m_voterSig.assign(_sig.begin(), _sig.end());
    }

    bcos::crypto::PublicPtr voter() const override { return m_voter; }
    void setVoter(bcos::crypto::PublicPtr _voter) override { m_voter = std::move(_voter); }

    IndexType voterIndex() const override { return m_voterIndex; }
    void setVoterIndex(IndexType _voterIndex) override { m_voterIndex = _voterIndex; }

    uint64_t weight() const override { return m_weight; }
    void setWeight(uint64_t _weight) override { m_weight = _weight; }

    // 原始 voter 字节
    bcos::bytesConstRef voterRaw() const
    {
        return bcos::bytesConstRef(m_voterRaw.data(), m_voterRaw.size());
    }

    // 编码：签 BaseMessage + 写入投票载荷
    bytesPointer encode(bcos::crypto::CryptoSuite::Ptr _crypto,
                        bcos::crypto::KeyPairInterface::Ptr _keyPair) const override
    {
        hotpb::VoteMsg out;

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

        // 载荷
        out.set_votedblockhash(reinterpret_cast<const char*>(m_votedHash.data()),
                                bcos::crypto::HashType::SIZE);

        if (!m_voterSig.empty())
            out.set_votersignature(reinterpret_cast<const char*>(m_voterSig.data()),
                                    static_cast<int>(m_voterSig.size()));

        if (m_voter)
        {
            auto id = m_voter->encode();
            out.set_voter(reinterpret_cast<const char*>(id.data()), static_cast<int>(id.size()));
        }

        out.set_weight(static_cast<uint64_t>(m_weight));
        out.set_voterindex(static_cast<int64_t>(m_voterIndex));

        return bcos::protocol::encodePBObject(std::make_shared<hotpb::VoteMsg>(std::move(out)));
    }

    // 解码
    void decode(bytesConstRef _data) override
    {
        m_pb = std::make_shared<hotpb::VoteMsg>();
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
        m_votedHash = bcos::crypto::HashType();
        m_voterSig.clear();
        m_voter.reset();
        m_voterRaw.clear();
        m_weight = 0;
        m_voterIndex = 0;

        if (!m_pb) { return; }

        auto const& h = m_pb->votedblockhash();
        if (h.size() == static_cast<int>(bcos::crypto::HashType::SIZE))
        {
            m_votedHash = bcos::crypto::HashType(reinterpret_cast<const byte*>(h.data()),
                                                    bcos::crypto::HashType::SIZE);
        }

        if (!m_pb->votersignature().empty())
        {
            auto& s = m_pb->votersignature();
            m_voterSig.assign(reinterpret_cast<const byte*>(s.data()),
                                reinterpret_cast<const byte*>(s.data()) + s.size());
        }

        if (!m_pb->voter().empty())
        {
            auto& v = m_pb->voter();
            m_voterRaw.assign(reinterpret_cast<const byte*>(v.data()),
                                reinterpret_cast<const byte*>(v.data()) + v.size());

            if (m_crypto && m_crypto->keyFactory())
            {
                try
                {
                    m_voter = m_crypto->keyFactory()->createKey(
                        bytesConstRef(m_voterRaw.data(), m_voterRaw.size()));
                }
                catch (...)
                {
                    m_voter.reset();
                }
            }
        }

        m_weight = m_pb->weight();
        m_voterIndex = static_cast<IndexType>(m_pb->voterindex());
    }

private:
    std::shared_ptr<hotpb::VoteMsg>  m_pb;
    
    bcos::crypto::HashType        m_votedHash;
    bcos::bytes                   m_voterSig;
    bcos::crypto::PublicPtr       m_voter;
    uint64_t                      m_weight{0};
    IndexType                     m_voterIndex{0};

    bcos::bytes                   m_voterRaw;
    bcos::crypto::CryptoSuite::Ptr m_crypto;
};

} // namespace bcos::consensus
