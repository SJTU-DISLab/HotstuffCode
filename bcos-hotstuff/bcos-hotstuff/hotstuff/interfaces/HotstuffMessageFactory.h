#pragma once
#include <bcos-crypto/interfaces/crypto/CryptoSuite.h>
#include <bcos-crypto/interfaces/crypto/KeyPairInterface.h>
#include <bcos-crypto/interfaces/crypto/CommonType.h>
#include <bcos-framework/consensus/ConsensusTypeDef.h>
#include <bcos-framework/protocol/ProtocolTypeDef.h>
#include <bcos-utilities/Common.h>

#include "HotstuffProposalMsgInterface.h"
#include "HotstuffVoteMsgInterface.h"
#include "HotstuffNewViewMsgInterface.h"
#include "TimeoutMsgInterface.h"
#include "HotstuffProposalInterface.h"
#include "HotstuffCodecInterface.h"

#include "../utilities/Common.h"
#include "../utilities/HotstuffSyncInfo.h"
#include "../utilities/HotstuffQuorumCert.h"

namespace bcos
{
namespace consensus
{
class HotstuffMessageFactory
{
public:
    using Ptr = std::shared_ptr<HotstuffMessageFactory>;
    HotstuffMessageFactory() = default;
    virtual ~HotstuffMessageFactory() {}

    // 基础创建
    virtual HotstuffProposalMsgInterface::Ptr createProposalMsg() = 0;
    virtual HotstuffProposalMsgInterface::Ptr createProposalMsg(
        bcos::crypto::CryptoSuite::Ptr _cryptoSuite, bytesConstRef _data) = 0;

    virtual VoteMsgInterface::Ptr createVoteMsg() = 0;
    virtual VoteMsgInterface::Ptr createVoteMsg(bytesConstRef _data) = 0;

    virtual HotstuffNewViewMsgInterface::Ptr createNewViewMsg() = 0;
    virtual HotstuffNewViewMsgInterface::Ptr createNewViewMsg(bytesConstRef _data) = 0;

    virtual TimeoutMsgInterface::Ptr createTimeoutMsg() = 0;
    virtual TimeoutMsgInterface::Ptr createTimeoutMsg(bytesConstRef _data) = 0;

    virtual HotstuffProposalInterface::Ptr createProposal() = 0;
    virtual HotstuffProposalInterface::Ptr createProposal(bytesConstRef _data) = 0;

    // ProposalMsg
    virtual HotstuffProposalMsgInterface::Ptr populateFrom(
        MessageType _type,
        int32_t _version,
        ViewType _view,
        int64_t _timestamp,
        IndexType _generatedFrom,
        HotstuffProposalInterface::Ptr _proposal,
        const QuorumCert& _justifyQC,
        const HotstuffCodecInterface::Ptr& _codec,
        bcos::crypto::CryptoSuite::Ptr _crypto,
        bcos::crypto::KeyPairInterface::Ptr _keyPair,
        bool _needSign = true)
    {
        auto msg = createProposalMsg();
        // 基础字段
        msg->setMessageType(_type);
        msg->setVersion(_version);
        msg->setView(_view);
        msg->setTimestamp(_timestamp);
        msg->setGeneratedFrom(_generatedFrom);
        msg->setHash(_proposal->hash());
        msg->setIndex(_proposal->index());

        // HotStuff 专有域
        msg->setConsensusProposal(_proposal);
        msg->setJustifyQC(_justifyQC);

        if (_needSign)
        {
            auto digest = _codec->digestForProposal(_view, _proposal->index(), _proposal->hash(), _justifyQC);
            auto sig = _crypto->signatureImpl()->sign(*_keyPair, digest);
            msg->setLeaderSignature(bytesConstRef(sig->data(), sig->size()));
        }

        return msg;
    }

    virtual VoteMsgInterface::Ptr populateFrom(
        MessageType _type,
        int32_t _version,
        ViewType _view,
        int64_t _timestamp,
        IndexType _generatedFrom,
        int64_t _index,
        const bcos::crypto::HashType& _votedBlockHash,
        const HotstuffCodecInterface::Ptr& _codec,
        bcos::crypto::CryptoSuite::Ptr _crypto,
        bcos::crypto::KeyPairInterface::Ptr _keyPair,
        bcos::crypto::PublicPtr _selfPub = nullptr,
        uint64_t _weight = 1)
    {
        auto msg = createVoteMsg();
        msg->setMessageType(_type);
        msg->setVersion(_version);
        msg->setView(_view);
        msg->setTimestamp(_timestamp);
        msg->setGeneratedFrom(_generatedFrom);
        msg->setIndex(_index);

        msg->setVotedBlockHash(_votedBlockHash);
        if (_selfPub) { msg->setVoter(_selfPub); }
        msg->setWeight(_weight);

        auto digest = _codec->digestForVote(_view, _index, _votedBlockHash);
        auto sig = _crypto->signatureImpl()->sign(*_keyPair, digest);
        msg->setVoterSignature(bytesConstRef(sig->data(), sig->size()));

        return msg;
    }

    virtual HotstuffNewViewMsgInterface::Ptr populateFrom(
        MessageType _type,
        int32_t _version,
        ViewType _newView,
        int64_t _timestamp,
        IndexType _generatedFrom,
        const SyncInfo& _syncInfo,
        const HotstuffCodecInterface::Ptr& _codec,
        bcos::crypto::CryptoSuite::Ptr _crypto,
        bcos::crypto::KeyPairInterface::Ptr _keyPair)
    {
        auto msg = createNewViewMsg();
        msg->setMessageType(_type);
        msg->setVersion(_version);
        msg->setView(_newView);
        msg->setTimestamp(_timestamp);
        msg->setGeneratedFrom(_generatedFrom);
        msg->setIndex(_syncInfo.highQC().index());
        msg->setSyncInfo(_syncInfo);

        // NewView 应签 "NEWVIEW" 规范化摘要，而不是 Proposal
        auto digest = _codec->digestForNewView(_newView, _syncInfo.highQC().index(), _syncInfo.highQC());
        auto sig = _crypto->signatureImpl()->sign(*_keyPair, digest);
        msg->setReplicaSignature(bytesConstRef(sig->data(), sig->size()));

        return msg;
    }

    virtual TimeoutMsgInterface::Ptr populateFrom(
        MessageType _type,
        int32_t _version,
        ViewType _view,                 // ★ 修复拼写: ViewType
        int64_t _timestamp,
        IndexType _generatedFrom,
        int64_t _index,                 // ★ 必需：规范化摘要参与字段
        std::optional<QuorumCert> _maybeHighQC,
        std::optional<SyncInfo> _attached,
        const HotstuffCodecInterface::Ptr& _codec,
        bcos::crypto::CryptoSuite::Ptr _crypto,
        bcos::crypto::KeyPairInterface::Ptr _keyPair)
    {
        auto msg = createTimeoutMsg();
        msg->setMessageType(_type);
        msg->setVersion(_version);
        msg->setView(_view);
        msg->setTimestamp(_timestamp);
        msg->setGeneratedFrom(_generatedFrom);
        msg->setIndex(_index);
        if (_attached) { msg->setAttachedSyncInfo(std::move(*_attached)); }

        auto digest = _codec->digestForTimeout(_view, _index, _maybeHighQC);
        auto sig = _crypto->signatureImpl()->sign(*_keyPair, digest);
        msg->setTimeoutSignature(bytesConstRef(sig->data(), sig->size()));

        return msg;
    }

    virtual HotstuffProposalInterface::Ptr populateFrom(
        HotstuffProposalInterface::Ptr _src, bool _withData = true)
    {
        auto p = createProposal();
        p->setIndex(_src->index());
        p->setHash(_src->hash());
        p->setSealerId(_src->sealerId());
        p->setSystemProposal(_src->systemProposal());
        p->setJustifyQC(_src->justifyQC());
        p->setProposer(_src->proposer());
        p->setProposerSignature(_src->proposerSignature());

        if (_withData)
        {
            p->setData(_src->data());
            p->setExtraData(_src->extraData());
        }
        return p;
    }
};
}  // namespace consensus
}  // namespace bcos
