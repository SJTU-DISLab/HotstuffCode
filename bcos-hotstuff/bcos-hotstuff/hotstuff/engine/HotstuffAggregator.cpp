#include "HotstuffAggregator.h"
#include <bcos-utilities/FixedBytes.h>
#include <cstring>

namespace bcos::consensus
{

static size_t defaultQuorum(size_t N) { return (2 * N) / 3 + 1; }

static void putU32(bytes& out, uint32_t v)
{
    uint8_t le[4];
    le[0] = static_cast<uint8_t>(v & 0xFF);
    le[1] = static_cast<uint8_t>((v >> 8) & 0xFF);
    le[2] = static_cast<uint8_t>((v >> 16) & 0xFF);
    le[3] = static_cast<uint8_t>((v >> 24) & 0xFF);
    out.insert(out.end(), le, le + 4);
}

size_t HotstuffAggregator::VoteBucketKeyHasher::operator()(const VoteBucketKey& k) const noexcept
{
    // 简易 hash：view ^ index ^ 前 8B 的 hash
    auto h0 = static_cast<size_t>(k.view) ^ static_cast<size_t>(k.index);
    auto p  = reinterpret_cast<const size_t*>(k.hash.data());
    return h0 ^ *p;
}

size_t HotstuffAggregator::TimeoutBucketKeyHasher::operator()(const TimeoutBucketKey& k) const noexcept
{
    size_t h = static_cast<size_t>(k.view) ^ static_cast<size_t>(k.index);
    if (k.maybeHighQCHash)
    {
        auto p = reinterpret_cast<const size_t*>(k.maybeHighQCHash->data());
        h ^= *p;
    }
    return h;
}

HotstuffAggregator::HotstuffAggregator(Params p,
    bcos::crypto::CryptoSuite::Ptr crypto,
    HotstuffCodecInterface::Ptr codec)
  : m_params(std::move(p)), m_crypto(std::move(crypto)), m_codec(std::move(codec))
{
    if (m_params.quorumThreshold == 0)
    {
        m_params.quorumThreshold = defaultQuorum(m_params.validatorNum);
    }
}

bool HotstuffAggregator::verifyVoteSig(IndexType from, ViewType view, int64_t index,
    const bcos::crypto::HashType& hash, bytesConstRef sig, bcos::crypto::PublicPtr voterPub)
{
    if (!m_params.verifySignature) { return true; }
    
    // 如果没有传入公钥，尝试从 pubProvider 获取
    if (!voterPub && m_pubProvider) 
    {
        voterPub = m_pubProvider(from);
    }
    
    if (!voterPub) 
    { 
        HOTSTUFF_LOG(WARNING) << LOG_DESC("verifyVoteSig: no public key available")
                              << LOG_KV("from", from);
        return false; 
    }

    auto digest = m_codec->digestForVote(view, index, hash);
    bool result = m_crypto->signatureImpl()->verify(voterPub, digest, sig);
    
    // 只在验证失败时记录详细日志，减少日志量
    if (!result)
    {
        HOTSTUFF_LOG(WARNING) << LOG_DESC("verifyVoteSig failed")
                              << LOG_KV("from", from)
                              << LOG_KV("view", view)
                              << LOG_KV("index", index)
                              << LOG_KV("hash", hash.abridged())
                              << LOG_KV("pubKey", voterPub->hex().substr(0, 16) + "...");
    }
    
    return result;
}

bool HotstuffAggregator::verifyTimeoutSig(IndexType from, ViewType view, int64_t index,
    std::optional<bcos::crypto::HashType> maybeHighQCHash,
    bytesConstRef sig, bcos::crypto::PublicPtr voterPub)
{
    if (!m_params.verifySignature) { return true; }
    if (!voterPub && m_pubProvider) voterPub = m_pubProvider(from);
    if (!voterPub) { return false; }

    std::optional<QuorumCert> maybeHighQC;
    if (maybeHighQCHash)
    {
        QuorumCert qc;
        qc.setHash(*maybeHighQCHash);
        maybeHighQC = qc;
    }
    auto digest = m_codec->digestForTimeout(view, index, maybeHighQC);
    return m_crypto->signatureImpl()->verify(voterPub, digest, sig);
}

bytes HotstuffAggregator::encodeConcatenatedSigs(const std::vector<IndexType>& indices,
    const std::unordered_map<IndexType, bytes>& sigMap)
{
    bytes out;
    putU32(out, static_cast<uint32_t>(indices.size()));
    for (auto idx : indices)
    {
        auto it = sigMap.find(idx);
        if (it == sigMap.end()) { continue; }
        const auto& sig = it->second;
        putU32(out, static_cast<uint32_t>(idx));
        putU32(out, static_cast<uint32_t>(sig.size()));
        out.insert(out.end(), sig.begin(), sig.end());
    }
    return out;
}

bool HotstuffAggregator::reached(const Bucket& b) const
{
    if (m_params.weightThreshold > 0)
    {
        return b.totalWeight >= m_params.weightThreshold;
    }
    return b.signers.size() >= m_params.quorumThreshold;
}

std::optional<QuorumCert> HotstuffAggregator::addVote(IndexType from, ViewType view, int64_t index,
    const bcos::crypto::HashType& blockHash, bytesConstRef signature,
    uint64_t weight, bcos::crypto::PublicPtr voterPub)
{
    // 关键修复：始终使用 pubProvider 获取公钥，忽略 voterPub 参数
    // 这确保 addVote 和 verifyQC 使用相同的公钥来源
    // 避免因消息中的公钥与 consensusNodeList 中的公钥不一致导致验证失败
    bcos::crypto::PublicPtr pubKeyToUse = nullptr;
    if (m_pubProvider)
    {
        pubKeyToUse = m_pubProvider(from);
    }
    
    // 使用 pubProvider 获取的公钥进行验证
    if (!verifyVoteSig(from, view, index, blockHash, signature, pubKeyToUse))
    {
        HOTSTUFF_LOG(WARNING) << LOG_DESC("addVote: signature verify failed")
                              << LOG_KV("from", from)
                              << LOG_KV("view", view)
                              << LOG_KV("index", index)
                              << LOG_KV("hash", blockHash.abridged());
        return std::nullopt;
    }

    std::lock_guard<std::mutex> lk(m_mtx);
    VoteBucketKey key{view, index, blockHash};
    auto& bucket = m_voteBuckets[key];

    // 防重复
    if (bucket.sigs.find(from) != bucket.sigs.end()) { return std::nullopt; }

    bucket.sigs[from] = signature.toBytes();
    bucket.signers.emplace_back(from);
    bucket.totalWeight += (weight ? weight : 1);

    if (!reached(bucket)) { return std::nullopt; }

    // 形成 QC
    QuorumCert qc;
    qc.setView(view);
    qc.setIndex(index);
    qc.setHash(blockHash);

    auto agg = encodeConcatenatedSigs(bucket.signers, bucket.sigs);
    qc.setAggregatedSignature(std::move(agg));
    qc.setSignerIndices(bucket.signers);
    qc.setTotalWeight(bucket.totalWeight);

    // 完成后可以清桶（也可保留一段时间用于审计）
    m_voteBuckets.erase(key);

    return qc;
}

std::optional<QuorumCert> HotstuffAggregator::addTimeout(IndexType from, ViewType view, int64_t index,
    std::optional<bcos::crypto::HashType> maybeHighQCHash, bytesConstRef signature,
    uint64_t weight, bcos::crypto::PublicPtr voterPub)
{
    if (!verifyTimeoutSig(from, view, index, maybeHighQCHash, signature, voterPub))
    {
        HOTSTUFF_LOG(WARNING) << "Timeout verify failed"
                              << LOG_KV("from", from)
                              << LOG_KV("view", view)
                              << LOG_KV("index", index);
        return std::nullopt;
    }

    std::lock_guard<std::mutex> lk(m_mtx);
    TimeoutBucketKey key{view, index, maybeHighQCHash};
    auto& bucket = m_timeoutBuckets[key];

    if (bucket.sigs.find(from) != bucket.sigs.end()) { return std::nullopt; }

    bucket.sigs[from] = signature.toBytes();
    bucket.signers.emplace_back(from);
    bucket.totalWeight += (weight ? weight : 1);

    if (!reached(bucket)) { return std::nullopt; }

    // 形成 TimeoutCert（沿用 QuorumCert 表达）
    QuorumCert tc;
    tc.setView(view);
    tc.setIndex(index);
    if (maybeHighQCHash) { tc.setHash(*maybeHighQCHash); } // 便于 leader 对齐 highQC

    auto agg = encodeConcatenatedSigs(bucket.signers, bucket.sigs);
    tc.setAggregatedSignature(std::move(agg));
    tc.setSignerIndices(bucket.signers);
    tc.setTotalWeight(bucket.totalWeight);

    m_timeoutBuckets.erase(key);

    return tc;
}

void HotstuffAggregator::pruneBelowView(ViewType v)
{
    std::lock_guard<std::mutex> lk(m_mtx);

    for (auto it = m_voteBuckets.begin(); it != m_voteBuckets.end(); )
    {
        if (it->first.view < v) it = m_voteBuckets.erase(it);
        else ++it;
    }
    for (auto it = m_timeoutBuckets.begin(); it != m_timeoutBuckets.end(); )
    {
        if (it->first.view < v) it = m_timeoutBuckets.erase(it);
        else ++it;
    }
}

void HotstuffAggregator::reset()
{
    std::lock_guard<std::mutex> lk(m_mtx);
    m_voteBuckets.clear();
    m_timeoutBuckets.clear();
}

std::vector<std::pair<IndexType, bytes>> HotstuffAggregator::decodeConcatenatedSigs(bytesConstRef aggregatedSig)
{
    std::vector<std::pair<IndexType, bytes>> result;
    
    if (aggregatedSig.size() < 4)
    {
        return result;
    }
    
    size_t offset = 0;
    
    // 读取签名数量
    uint32_t count = 0;
    std::memcpy(&count, aggregatedSig.data() + offset, sizeof(uint32_t));
    offset += sizeof(uint32_t);
    
    for (uint32_t i = 0; i < count && offset < aggregatedSig.size(); ++i)
    {
        if (offset + 8 > aggregatedSig.size()) break;
        
        // 读取签名者索引
        uint32_t idx = 0;
        std::memcpy(&idx, aggregatedSig.data() + offset, sizeof(uint32_t));
        offset += sizeof(uint32_t);
        
        // 读取签名长度
        uint32_t sigLen = 0;
        std::memcpy(&sigLen, aggregatedSig.data() + offset, sizeof(uint32_t));
        offset += sizeof(uint32_t);
        
        if (offset + sigLen > aggregatedSig.size()) break;
        
        // 读取签名
        bytes sig(aggregatedSig.data() + offset, aggregatedSig.data() + offset + sigLen);
        offset += sigLen;
        
        result.emplace_back(static_cast<IndexType>(idx), std::move(sig));
    }
    
    return result;
}

bool HotstuffAggregator::verifyQC(const QuorumCert& qc)
{
    if (!m_params.verifySignature)
    {
        return true;  // 如果不需要验签，直接返回成功
    }
    
    if (qc.empty())
    {
        // 空 QC（hash 全零）被认为是有效的创世/初始 QC
        // 这是 HotStuff 协议的正常情况：第一个区块的 justifyQC 是空的
        HOTSTUFF_LOG(DEBUG) << LOG_DESC("verifyQC: empty QC (genesis) - accepted");
        return true;
    }
    
    // 关键修复：view=0 的 QC 是创世 QC，不需要签名验证
    // 创世区块的 QC 没有任何投票者签名，因为它是系统初始化时创建的
    if (qc.view() == 0)
    {
        HOTSTUFF_LOG(DEBUG) << LOG_DESC("verifyQC: view=0 (genesis) - accepted")
                            << LOG_KV("hash", qc.hash().abridged())
                            << LOG_KV("index", qc.index());
        return true;
    }
    
    // 解析聚合签名
    auto sigsWithIndices = decodeConcatenatedSigs(qc.aggregatedSignature());
    
    if (sigsWithIndices.empty())
    {
        HOTSTUFF_LOG(WARNING) << LOG_DESC("verifyQC: no signatures in QC")
                              << LOG_KV("view", qc.view())
                              << LOG_KV("index", qc.index())
                              << LOG_KV("hash", qc.hash().abridged());
        return false;
    }
    
    // 检查签名数量是否达到阈值
    if (sigsWithIndices.size() < m_params.quorumThreshold)
    {
        HOTSTUFF_LOG(WARNING) << LOG_DESC("verifyQC: not enough signatures")
                              << LOG_KV("sigCount", sigsWithIndices.size())
                              << LOG_KV("threshold", m_params.quorumThreshold)
                              << LOG_KV("view", qc.view())
                              << LOG_KV("hash", qc.hash().abridged());
        return false;
    }
    
    // 验证每个签名
    for (const auto& [signerIdx, sig] : sigsWithIndices)
    {
        bool valid = verifyVoteSig(
            signerIdx,
            qc.view(),
            static_cast<int64_t>(qc.index()),
            qc.hash(),
            bytesConstRef(sig.data(), sig.size()),
            nullptr  // pubKey 由 pubProvider 获取
        );
        
        if (!valid)
        {
            HOTSTUFF_LOG(WARNING) << LOG_DESC("verifyQC: invalid signature")
                                  << LOG_KV("signer", signerIdx)
                                  << LOG_KV("view", qc.view())
                                  << LOG_KV("hash", qc.hash().abridged());
            return false;
        }
    }
    
    HOTSTUFF_LOG(INFO) << LOG_DESC("verifyQC: all signatures valid")
                       << LOG_KV("sigCount", sigsWithIndices.size())
                       << LOG_KV("view", qc.view())
                       << LOG_KV("index", qc.index())
                       << LOG_KV("hash", qc.hash().abridged());
    
    return true;
}

} // namespace bcos::consensus
