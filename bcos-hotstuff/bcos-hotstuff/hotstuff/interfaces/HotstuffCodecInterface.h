#pragma once
#include "HotstuffBaseMessageInterface.h"
#include "../utilities/HotstuffQuorumCert.h"
#include "../utilities/HotstuffSyncInfo.h"
#include "../utilities/Common.h"
#include <bcos-utilities/Common.h>


namespace bcos
{
namespace consensus
{
/*
 * Hotstuff 编解码/摘要接口
 * - encode()/decode()：结构编解码，不验签
 * - encode/decode QuorumCert/SyncInfo 便于单独持久化与在 NewView/Timeout 携带
 * - digestForXxx()：全网一致的规范化摘要规则（用于签名/验签）
 * - peekTypeAndVersion()：仅窥头，快速路由
 */
class HotstuffCodecInterface
{
public:
    using Ptr = std::shared_ptr<HotstuffCodecInterface>;
    HotstuffCodecInterface() = default;
    virtual ~HotstuffCodecInterface() = default;

    // 通用消息编解码
    virtual bcos::bytesPointer encode(HotstuffBaseMessageInterface::Ptr _htfMessage, int32_t _version = 0) const = 0;
    virtual HotstuffBaseMessageInterface::Ptr decode(bcos::bytesConstRef _data) const = 0;

    // QC 编解码
    virtual bcos::bytesPointer encodeQuorumCert(const QuorumCert& _qc, int32_t _version = 0) const = 0;
    virtual QuorumCert decodeQuorumCert(bcos::bytesConstRef _data) const = 0;
    
    // TimeoutCert 编解码
    virtual bcos::bytesPointer encodeTimeoutCert(const TimeoutCert& _tc, int32_t _version = 0) const = 0;
    virtual TimeoutCert decodeTimeoutCert(bcos::bytesConstRef _data) const = 0;

    // SyncInfo 编解码
    virtual bcos::bytesPointer encodeSyncInfo(const SyncInfo& _sync, int32_t _version = 0) const = 0;
    virtual SyncInfo decodeSyncInfo(bcos::bytesConstRef _data) const = 0;

    // 头部窥探 —— 在不解码整包的情况下得到消息类型和版本号
    virtual std::pair<MessageType, int32_t> peekTypeAndVersion(bcos::bytesConstRef _data) const = 0;

    // HotStuff 规范化哈希摘要
    virtual bcos::crypto::HashType digestForProposal(ViewType _view, int64_t _index,
        const bcos::crypto::HashType& _blockHash, const QuorumCert& _justifyQC) const = 0;

    virtual bcos::crypto::HashType digestForVote(ViewType _view, int64_t _index,
        const bcos::crypto::HashType& _votedBlockHash) const = 0;

    virtual bcos::crypto::HashType digestForTimeout(ViewType _view, int64_t _index,
        const std::optional<QuorumCert>& maybeHighQC) const = 0;

    virtual bcos::crypto::HashType digestForNewView(ViewType _newView, int64_t _indexHint,
        const QuorumCert& _highQC) const = 0;
};
}  // namespace consensus
}  // namespace bcos
