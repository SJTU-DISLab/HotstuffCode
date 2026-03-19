#pragma once
#include "bcos-hotstuff/hotstuff/interfaces/HotstuffCodecInterface.h"
#include "bcos-hotstuff/hotstuff/interfaces/HotstuffMessageFactory.h"
#include "bcos-hotstuff/hotstuff/utilities/Common.h"

#include "bcos-hotstuff/hotstuff/protocol/proto/HOTSTUFF.pb.h"

#include "HotstuffProposalMessage.h"
#include "HotstuffVoteMessage.h"
#include "HotstuffNewViewMessage.h"
#include "HotstuffTimeoutMessage.h"
#include "ProtoUtils.h"


#include <bcos-crypto/interfaces/crypto/CryptoSuite.h>
#include <bcos-crypto/interfaces/crypto/KeyPairInterface.h>
#include <bcos-utilities/Common.h>
#include <bcos-protocol/Common.h>

namespace bcos::consensus
{

namespace hotpb = ::bcos::consensus::pb;

class HotstuffCodec : public HotstuffCodecInterface
{
public:
    using Ptr = std::shared_ptr<HotstuffCodec>;
    explicit HotstuffCodec(bcos::crypto::CryptoSuite::Ptr crypto,
                           bcos::crypto::KeyPairInterface::Ptr keyPair = nullptr)
        : m_crypto(std::move(crypto)), m_keyPair(std::move(keyPair)) {}

    // RawMessage 编解码
    bytesPointer encode(HotstuffBaseMessageInterface::Ptr _msg, int32_t _version = 0) const override;
    HotstuffBaseMessageInterface::Ptr decode(bytesConstRef _data) const override;

    std::pair<MessageType, int32_t> peekTypeAndVersion(bytesConstRef _data) const override
    {
        auto raw = std::make_shared<hotpb::RawMessage>();
        bcos::protocol::decodePBObject(raw, _data);
        return {static_cast<MessageType>(raw->type()), raw->version()};
    }

    bytesPointer encodeQuorumCert(const QuorumCert& _qc, int32_t) const override
    {
        hotpb::QuorumCert pbQC; toPB(_qc, &pbQC);
        return bcos::protocol::encodePBObject(std::make_shared<hotpb::QuorumCert>(pbQC));
    }
    QuorumCert decodeQuorumCert(bytesConstRef _data) const override
    {
        auto pbQC = std::make_shared<hotpb::QuorumCert>();
        bcos::protocol::decodePBObject(pbQC, _data);
        return fromPB(*pbQC);
    }
    bytesPointer encodeSyncInfo(const SyncInfo& _s, int32_t) const override
    {
        hotpb::SyncInfo pbS; toPB(_s, &pbS);
        return bcos::protocol::encodePBObject(std::make_shared<hotpb::SyncInfo>(pbS));
    }
    SyncInfo decodeSyncInfo(bytesConstRef _data) const override
    {
        auto pbS = std::make_shared<hotpb::SyncInfo>();
        bcos::protocol::decodePBObject(pbS, _data);
        return fromPB(*pbS);
    }

    bytesPointer encodeTimeoutCert(const TimeoutCert& _tc, int32_t) const override
    {
        hotpb::TimeoutCert pbTC;
        toPB(_tc, &pbTC);
        return bcos::protocol::encodePBObject(std::make_shared<hotpb::TimeoutCert>(pbTC));
    }
    TimeoutCert decodeTimeoutCert(bytesConstRef _data) const override
    {
        auto pbTC = std::make_shared<hotpb::TimeoutCert>();
        bcos::protocol::decodePBObject(pbTC, _data);
        return fromPB(*pbTC);
    }

    // 规范化摘要
    bcos::crypto::HashType digestForProposal(ViewType _view, int64_t _index,
        const bcos::crypto::HashType& _blockHash, const QuorumCert& _justifyQC) const override
    {
        static const char* TAG = "HS-PROPOSE";
        bytes buf; buf.insert(buf.end(), TAG, TAG + std::strlen(TAG));
        putBE64(buf, _view);
        putBE64(buf, _index);
        buf.insert(buf.end(), _blockHash.data(), _blockHash.data() + bcos::crypto::HashType::SIZE);

        hotpb::QuorumCert pbQC; toPB(_justifyQC, &pbQC);
        auto qcBytes = bcos::protocol::encodePBObject(std::make_shared<hotpb::QuorumCert>(pbQC));
        buf.insert(buf.end(), qcBytes->begin(), qcBytes->end());

        return m_crypto->hashImpl()->hash(bytesConstRef(buf.data(), buf.size()));
    }

    bcos::crypto::HashType digestForVote(ViewType _view, int64_t _index,
        const bcos::crypto::HashType& _votedBlockHash) const override
    {
        static const char* TAG = "HS-VOTE";
        bytes buf; buf.insert(buf.end(), TAG, TAG + std::strlen(TAG));
        putBE64(buf, _view);
        putBE64(buf, _index);
        buf.insert(buf.end(), _votedBlockHash.data(),
                    _votedBlockHash.data() + bcos::crypto::HashType::SIZE);
        return m_crypto->hashImpl()->hash(bytesConstRef(buf.data(), buf.size()));
    }

    bcos::crypto::HashType digestForTimeout(ViewType _view, int64_t _index,
        const std::optional<QuorumCert>& maybeHighQC) const override
    {
        static const char* TAG = "HS-TIMEOUT";
        bytes buf; buf.insert(buf.end(), TAG, TAG + std::strlen(TAG));
        putBE64(buf, _view);
        putBE64(buf, _index);
        if (maybeHighQC)
        {
            buf.push_back((byte)1);
            hotpb::QuorumCert pbQC; toPB(*maybeHighQC, &pbQC);
            auto qcBytes = bcos::protocol::encodePBObject(std::make_shared<hotpb::QuorumCert>(std::move(pbQC)));
            buf.insert(buf.end(), qcBytes->begin(), qcBytes->end());
        }
        else
        {
            buf.push_back((byte)0);
        }
        return m_crypto->hashImpl()->hash(bytesConstRef(buf.data(), buf.size()));
    }

    bcos::crypto::HashType digestForNewView(ViewType _newView,
        int64_t _indexHint, const QuorumCert& _highQC) const override
    {
        static const char* TAG = "HS-NEWVIEW";
        bytes buf; buf.insert(buf.end(), TAG, TAG + std::strlen(TAG));
        putBE64(buf, _newView);
        putBE64(buf, _indexHint);

        hotpb::QuorumCert pbQC; toPB(_highQC, &pbQC);
        auto qcBytes = bcos::protocol::encodePBObject(std::make_shared<hotpb::QuorumCert>(pbQC));
        buf.insert(buf.end(), qcBytes->begin(), qcBytes->end());

        return m_crypto->hashImpl()->hash(bytesConstRef(buf.data(), buf.size()));
    }

private:
    static void putBE64(bytes& out, std::int64_t v)// 将 64 位整数以大端序格式写入字节数组
    {
        for (int i = 7; i >= 0; --i)
            out.push_back((byte)((std::uint64_t)v >> (i * 8)));
    }

private:
    bcos::crypto::CryptoSuite::Ptr m_crypto;
    bcos::crypto::KeyPairInterface::Ptr m_keyPair;
};

} // namespace bcos::consensus
