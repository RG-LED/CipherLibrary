/* ========================================================================== */
/**
 * @file    slhdsa.h
 * @brief   SLH-DSA class
 */
/* ========================================================================== */
/* written by R&G-LED                                                         */
/* ========================================================================== */

#if !defined(_SLHDSA_H_)
#define _SLHDSA_H_

#include "slhdsadefs.h"
#include "slhdsahash.h"

template<UINT32 N, UINT32 MAX_HEIGHT>
struct SlhDsaTreeWorkspace
{
    UINT8 nodes[MAX_HEIGHT + 1][N];
};

class CSlhDsaBase
{
public:
    enum PreHash
    {
        Pure = 0,
        SHA224,
        SHA256,
        SHA384,
        SHA512,
        SHA512_224,
        SHA512_256,
        SHA3_224,
        SHA3_256,
        SHA3_384,
        SHA3_512,
        SHAKE128,
        SHAKE256
    };

protected:
    static constexpr SIZE_T MAX_HASH = 64;

    struct SlhDsaParams
    {
        INT32 h;
        INT32 d;
        INT32 h_prime;
        INT32 a;
        INT32 k;
        INT32 m;
    };

    SIZE_T MakePrehash(UINT8 out[], UINT8 oid[11], const UINT8 * msg, SIZE_T msglen, PreHash hash);

    static const SlhDsaParams m_paramTable[3][2];
};

template<SlhDsaHash HASH, SlhDsaSecurity SECURITY>
class CSlhDsa : public CSlhDsaBase
{
private:
    static constexpr UINT32 N =
        (SECURITY == SlhDsaSecurity::S128) ? 16 :
        (SECURITY == SlhDsaSecurity::S192) ? 24 : 32;

    static constexpr UINT32 MAX_HEIGHT =
        (SECURITY == SlhDsaSecurity::S128) ? 12 : 14;

    static constexpr UINT32 MAX_H_PRIME = 9;
    static constexpr UINT32 MAX_K = 35;
    static constexpr UINT32 MAX_A = 14;
    static constexpr UINT32 MAX_M = 49;

    static constexpr UINT32 WOTS_W = 16;
    static constexpr UINT32 WOTS_LOGW = 4;
    static constexpr UINT32 WOTS_LEN = 2 * N + 3;

    using Hash = CSlhDsaHash<HASH, SECURITY>;

public:
    explicit CSlhDsa(SlhDsaVariant variant) : CSlhDsaBase()
    {
        m_param = &m_paramTable[(INT32)SECURITY][(INT32)variant];
    }

    VOID KeyGen(UINT8 sk[N * 4], UINT8 pk[N * 2], const UINT8 seed[N * 3])
    {
        slh_keygen_internal( sk, pk, seed, seed + N, seed + N * 2);
    }

    SIZE_T GetSignLength() const
    {
        return N * (1 + m_param->k * (m_param->a + 1) + m_param->h + m_param->d * WOTS_LEN);
    }

    BOOL Sign(
        UINT8 sig[],
        const UINT8 * msg,
        SIZE_T msglen,
        const UINT8 * ctx,
        SIZE_T ctxlen,
        const UINT8 sk[N * 4],
        const UINT8 * addrnd = NULL)
    {
        if ( ctxlen > 255 )
        {
            return FALSE;
        }

        UINT8 pre[2 + 256];
        pre[0] = 0;
        pre[1] = (UINT8)ctxlen;
        memcpy(pre + 2, ctx, ctxlen);
        slh_sign_internal(sig, pre, ctxlen + 2, msg, msglen, sk, addrnd);
        return TRUE;
    }

    BOOL Sign(
        UINT8 sig[],
        const UINT8 * msg,
        SIZE_T msglen,
        const UINT8 * ctx,
        SIZE_T ctxlen,
        const UINT8 sk[N * 4],
        PreHash hash,
        const UINT8 * addrnd = NULL)
    {
        if ( ctxlen > 255 )
        {
            return FALSE;
        }

        if ( hash == PreHash::Pure )
        {
            return Sign(sig, msg, msglen, ctx, ctxlen, sk, addrnd);
        }

        UINT8 msghash[MAX_HASH];
        UINT8 pre[2 + 255 + 11];
        pre[0] = 1;
        pre[1] = (UINT8)ctxlen;
        memcpy(pre + 2, ctx, ctxlen);

        msglen = MakePrehash(msghash, pre + 2 + ctxlen, msg, msglen, hash);
        if ( msglen == 0 )
        {
            return FALSE;
        }
        slh_sign_internal(sig, pre, ctxlen + 2 + 11, msghash, msglen, sk, addrnd);
        return TRUE;
    }

    BOOL Verify(
        const UINT8 * msg,
        SIZE_T msglen,
        const UINT8 sig[],
        SIZE_T siglen,
        const UINT8 * ctx,
        SIZE_T ctxlen,
        const UINT8 pk[N * 2],
        PreHash hash = PreHash::Pure)
    {
        if ( ctxlen > 255 )
        {
            return FALSE;
        }

        UINT8 msghash[MAX_HASH];
        UINT8 pre[2 + 255 + 11];
        SIZE_T prelen = 2 + ctxlen;
        pre[1] = (UINT8)ctxlen;
        memcpy(pre + 2, ctx, ctxlen);
        if ( hash == PreHash::Pure )
        {
            pre[0] = 0;
        }
        else
        {
            pre[0] = 1;
            msglen = MakePrehash(msghash, pre + prelen, msg, msglen, hash);
            if ( msglen == 0 )
            {
                return FALSE;
            }
            msg = msghash;
            prelen += 11;
        }
        return slh_verify_internal(pre, prelen, msg, msglen, sig, siglen, pk);
    }

private:
    VOID chain(
        UINT8 out[N],
        const UINT8 in[N],
        UINT32 start,
        UINT32 steps,
        const UINT8 pkseed[N],
        SlhDsaAddress adrs)
    {
        if ( start > 15 || steps > 15 - start )
        {
            return;
        }

        memcpy(out, in, N);

        for ( UINT32 j = start; j < start + steps; j++ )
        {
            adrs.SetHash(j);
            Hash::F(out, pkseed, adrs, out);
        }
    }

    VOID wots_pkGen(
        UINT8 out[N],
        const UINT8 skseed[N],
        const UINT8 pkseed[N],
        SlhDsaAddress adrs)
    {
        SlhDsaAddress skadrs = adrs;
        skadrs.SetType(SlhDsaAddressType::WotsPrf);
        skadrs.SetKeyPair(adrs.GetKeyPair());

        UINT8 tmp[WOTS_LEN * N];
        UINT8 sk[N];
        for ( INT32 i = 0; i < WOTS_LEN; i++ )
        {
            skadrs.SetChain(i);
            Hash::PRF(sk, pkseed, skseed, skadrs);
            adrs.SetChain(i);
            chain(&tmp[i * N], sk, 0, WOTS_W - 1, pkseed, adrs);
        }

        SlhDsaAddress wotspkadrs = adrs;
        wotspkadrs.SetType(SlhDsaAddressType::WotsPk);
        wotspkadrs.SetKeyPair(adrs.GetKeyPair());
        Hash::T_l(out, pkseed, wotspkadrs, tmp, sizeof(tmp));
        secure_zero(sk, sizeof(sk));
    }

    VOID messageToByte(UINT8 digits[WOTS_LEN], const UINT8 msg[N])
    {
        UINT32 csum = 0;
        for ( INT32 i = 0; i < N; i++ )
        {
            digits[2 * i] = msg[i] >> 4;
            digits[2 * i + 1] = msg[i] & 0x0f;
            csum += 15 - digits[2 * i];
            csum += 15 - digits[2 * i + 1];
        }
        digits[2 * N]     = (csum >> 8) & 0x0f;
        digits[2 * N + 1] = (csum >> 4) & 0x0f;
        digits[2 * N + 2] = csum & 0x0f;
    }

    VOID wots_sign(
        UINT8 sig[WOTS_LEN * N],
        const UINT8 msg[N],
        const UINT8 skseed[N],
        const UINT8 pkseed[N],
        SlhDsaAddress adrs)
    {
        UINT8 digits[WOTS_LEN];
        messageToByte(digits, msg);

        SlhDsaAddress skadrs = adrs;
        skadrs.SetType(SlhDsaAddressType::WotsPrf);
        skadrs.SetKeyPair(adrs.GetKeyPair());

        UINT8 sk[N];
        for ( UINT32 i = 0; i < WOTS_LEN; i++ )
        {
            skadrs.SetChain(i);
            Hash::PRF(sk, pkseed, skseed, skadrs);
            adrs.SetChain(i);
            chain(sig + i * N, sk, 0, digits[i], pkseed, adrs);
        }

        secure_zero(sk, sizeof(sk));
    }

    VOID wots_pkFromSig(
        UINT8 pk[N],
        const UINT8 sig[N * WOTS_LEN],
        const UINT8 msg[N],
        const UINT8 pkseed[N],
        SlhDsaAddress adrs)
    {
        UINT8 digits[WOTS_LEN];
        messageToByte(digits, msg);

        UINT8 tmp[WOTS_LEN * N];
        for ( UINT32 i = 0; i < WOTS_LEN; i++ )
        {
            adrs.SetChain(i);
            chain(tmp + i * N, sig + i * N, digits[i], WOTS_W - 1 - digits[i], pkseed, adrs);
        }

        SlhDsaAddress wotspkadrs = adrs;
        wotspkadrs.SetType(SlhDsaAddressType::WotsPk);
        wotspkadrs.SetKeyPair(adrs.GetKeyPair());
        Hash::T_l(pk, pkseed, wotspkadrs, tmp, sizeof(tmp));
    }

    VOID xmss_node(
        UINT8 node[N],
        const UINT8 skseed[N],
        UINT32 i,
        UINT32 z,
        const UINT8 pkseed[N],
        SlhDsaAddress adrs)
    {
        if ( z == 0 )
        {
            adrs.SetType(SlhDsaAddressType::WotsHash);
            adrs.SetKeyPair(i);
            wots_pkGen(node, skseed, pkseed, adrs);
        }
        else
        {
            UINT8 nodes[2][N];
            xmss_node(nodes[0], skseed, i * 2, z - 1, pkseed, adrs);
            xmss_node(nodes[1], skseed, i * 2 + 1, z - 1, pkseed, adrs);
            adrs.SetType(SlhDsaAddressType::Tree);
            adrs.SetTreeHeight(z);
            adrs.SetTreeIndex(i);
            Hash::H(node, pkseed, adrs, &nodes[0][0]);
        }
    }

    VOID xmss_treeHash(
        UINT8 node[N],
        UINT8 auth[],
        UINT32 idx,
        const UINT8 skseed[N],
        const UINT8 pkseed[N],
        SlhDsaAddress adrs)
    {
        SlhDsaTreeWorkspace<N, MAX_H_PRIME> work;
        UINT8 current[N];
        UINT8 buf[N * 2];

        UINT32 count = 1U << m_param->h_prime;

        for ( UINT32 j = 0; j < count; j++ )
        {
            SlhDsaAddress leafadrs = adrs;
            leafadrs.SetType(SlhDsaAddressType::WotsHash);
            leafadrs.SetKeyPair(j);

            wots_pkGen(current, skseed, pkseed, leafadrs);

            // AUTH at 0
            if ( (j ^ 1) == idx )
            {
                memcpy(auth, current, N);
            }

            UINT32 height = 0;
            UINT32 n = j;

            while ( (n & 1) != 0 )
            {
                SlhDsaAddress treeadrs = adrs;
                treeadrs.SetType(SlhDsaAddressType::Tree);
                treeadrs.SetTreeHeight(height + 1);
                treeadrs.SetTreeIndex(j >> (height + 1));

                memcpy(buf, work.nodes[height], N);
                memcpy(buf + N, current, N);

                Hash::H(current, pkseed, treeadrs, buf);

                n >>= 1;
                height++;

                // AUTH at height
                if ( (height < (UINT32)m_param->h_prime) && ((j >> height) == ((idx >> height) ^ 1)) )
                {
                    memcpy(auth + height * N, current, N);
                }
            }
            memcpy(work.nodes[height], current, N);
        }
        memcpy(node, current, N);
    }

    VOID xmss_sign(
        UINT8 sig[],
        UINT8 root[N],
        const UINT8 msg[N],
        const UINT8 skseed[N],
        UINT32 idx,
        const UINT8 pkseed[N],
        SlhDsaAddress adrs)
    {
        xmss_treeHash(root, sig + WOTS_LEN * N, idx, skseed, pkseed, adrs);
        adrs.SetType(SlhDsaAddressType::WotsHash);
        adrs.SetKeyPair(idx);
        wots_sign(sig, msg, skseed, pkseed, adrs);
    }

    VOID xmss_pkFromSig(
        UINT8 pk[N],
        UINT32 idx,
        const UINT8 sig[],
        const UINT8 msg[N],
        const UINT8 pkseed[N],
        SlhDsaAddress adrs)
    {
        UINT8 node0[N];
        UINT8 node1[N];
        UINT8 buf[N * 2];

        adrs.SetType(SlhDsaAddressType::WotsHash);
        adrs.SetKeyPair(idx);
        wots_pkFromSig(node0, sig, msg, pkseed, adrs);

        adrs.SetType(SlhDsaAddressType::Tree);
        adrs.SetTreeIndex(idx);
        const UINT8 * auth = sig + N * WOTS_LEN;
        for ( INT32 k = 0; k < m_param->h_prime; k++ )
        {
            adrs.SetTreeHeight(k + 1);
            if ( ((idx >> k) & 1) == 0 )
            {
                adrs.SetTreeIndex(adrs.GetTreeIndex() / 2);
                memcpy(buf, node0, N);
                memcpy(buf + N, auth, N);
            }
            else
            {
                adrs.SetTreeIndex((adrs.GetTreeIndex() - 1) / 2);
                memcpy(buf, auth, N);
                memcpy(buf + N, node0, N);
            }
            Hash::H(node1, pkseed, adrs, buf);
            memcpy(node0, node1, N);
            auth += N;
        }
        memcpy(pk, node0, N);
    }

    VOID ht_sign(
        UINT8 sig[],
        const UINT8 msg[N],
        const UINT8 skseed[N],
        const UINT8 pkseed[N],
        UINT64 idxtree,
        UINT32 idxleaf)
    {
        SlhDsaAddress adrs;
        adrs.SetTree(idxtree);

        UINT8 sigtmp[N * (WOTS_LEN + MAX_H_PRIME)];
        UINT8 root[N];
        xmss_sign(sigtmp, root, msg, skseed, idxleaf, pkseed, adrs);
        memcpy(sig, sigtmp, N * (WOTS_LEN + m_param->h_prime));

        UINT32 mask = (1 << m_param->h_prime) - 1;
        for ( INT32 j = 1; j < m_param->d; j++ )
        {
            idxleaf = idxtree & mask;
            idxtree >>= m_param->h_prime;
            adrs.SetLayer(j);
            adrs.SetTree(idxtree);

            UINT8 root2[N];
            xmss_sign(sigtmp, root2, root, skseed, idxleaf, pkseed, adrs);
            UINT8 * sigptr = sig + (WOTS_LEN + m_param->h_prime) * N * j;
            memcpy(sigptr, sigtmp, N * (WOTS_LEN + m_param->h_prime));
            if ( j < m_param->d - 1 )
            {
                memcpy(root, root2, N);
            }
        }
    }

    BOOL ht_verify(
        const UINT8 msg[N],
        const UINT8 sig[],
        const UINT8 pkseed[N],
        UINT64 idxtree,
        UINT32 idxleaf,
        const UINT8 root[N])
    {
        SlhDsaAddress adrs;
        adrs.SetTree(idxtree);

        UINT8 node[N];
        xmss_pkFromSig(node, idxleaf, sig, msg, pkseed, adrs);

        UINT32 mask = (1 << m_param->h_prime) - 1;
        for ( INT32 j = 1; j < m_param->d; j++ )
        {
            idxleaf = idxtree & mask;
            idxtree >>= m_param->h_prime;
            adrs.SetLayer(j);
            adrs.SetTree(idxtree);
            const UINT8 * sigtmp = sig + (WOTS_LEN + m_param->h_prime) * N * j;
            xmss_pkFromSig(node, idxleaf, sigtmp, node, pkseed, adrs);
        }
        return secure_equal(node, root, N);
    }

    VOID fors_skGen(
        UINT8 sk[N],
        const UINT8 skseed[N],
        const UINT8 pkseed[N],
        const SlhDsaAddress & adrs,
        UINT32 idx)
    {
        SlhDsaAddress skadrs = adrs;
        skadrs.SetType(SlhDsaAddressType::ForsPrf);
        skadrs.SetKeyPair(adrs.GetKeyPair());
        skadrs.SetTreeIndex(idx);
        Hash::PRF(sk, pkseed, skseed, skadrs);
    }

    VOID fors_node(
        UINT8 node[N],
        const UINT8 skseed[N],
        UINT32 i,
        UINT32 z,
        const UINT8 pkseed[N],
        SlhDsaAddress adrs)
    {
        if ( z == 0 )
        {
            UINT8 sk[N];
            fors_skGen(sk, skseed, pkseed, adrs, i);
            adrs.SetTreeHeight(0);
            adrs.SetTreeIndex(i);
            Hash::F(node, pkseed, adrs, sk);
            secure_zero(sk, sizeof(sk));
        }
        else
        {
            UINT8 nodes[2][N];
            fors_node(nodes[0], skseed, i * 2, z - 1, pkseed, adrs);
            fors_node(nodes[1], skseed, i * 2 + 1, z - 1, pkseed, adrs);
            adrs.SetTreeHeight(z);
            adrs.SetTreeIndex(i);
            Hash::H(node, pkseed, adrs, &nodes[0][0]);
        }
    }

    VOID fors_treeHash(
        UINT8 root[N],
        UINT8 auth[],
        UINT32 idx,
        const UINT8 skseed[N],
        UINT32 tree,
        const UINT8 pkseed[N],
        SlhDsaAddress adrs)
    {
        SlhDsaTreeWorkspace<N, MAX_A> work;
        UINT8 current[N];
        UINT8 buf[N * 2];

        UINT32 first = tree << m_param->a;
        UINT32 count = 1U << m_param->a;
        UINT8 sk[N];

        for ( UINT32 i = 0; i < count; i++ )
        {
            UINT32 leaf = first + i;

            fors_skGen(sk, skseed, pkseed, adrs, leaf);

            SlhDsaAddress leafadrs = adrs;
            leafadrs.SetTreeHeight(0);
            leafadrs.SetTreeIndex(leaf);

            Hash::F(current, pkseed, leafadrs, sk);

            UINT32 height = 0;
            UINT32 n = i;

            // AUTH at 0
            if ( i == (idx ^ 1) )
            {
                memcpy(auth, current, N);
            }

            while ( (n & 1) != 0 )
            {
                SlhDsaAddress treeadrs = adrs;
                treeadrs.SetTreeHeight(height + 1);
                treeadrs.SetTreeIndex(leaf >> (height + 1));

                memcpy(buf, work.nodes[height], N);
                memcpy(buf + N, current, N);

                Hash::H(current, pkseed, treeadrs, buf);

                n >>= 1;
                height++;

                // AUTH at height
                if ( (height < (UINT32)m_param->a) && ((i >> height) == ((idx >> height) ^ 1)) )
                {
                    memcpy(auth + height * N, current, N);
                }
            }
            memcpy(work.nodes[height], current, N);
        }
        memcpy(root, current, N);
        secure_zero(sk, sizeof(sk));
    }

    VOID mdToByte(
        UINT16 indices[],
        const UINT8 md[])
    {
        UINT32 total = 0;
        INT32 bits = 0;
        INT32 in = 0;
        UINT32 mask = (1 << m_param->a) - 1;
        for ( INT32 i = 0; i < m_param->k; i++ )
        {
            while ( bits < m_param->a )
            {
                total = (total << 8) | md[in++];
                bits += 8;
            }
            bits -= m_param->a;
            indices[i] = (UINT16)((total >> bits) & mask);
        }
    }

    VOID fors_sign(
        UINT8 sig[],
        UINT8 pkfors[N],
        const UINT8 md[],
        const UINT8 skseed[N],
        const UINT8 pkseed[N],
        const SlhDsaAddress & adrs)
    {
        UINT16 indices[MAX_K];
        mdToByte(indices, md);

        UINT8 roots[MAX_K * N];

        for ( INT32 i = 0; i < m_param->k; i++ )
        {
            UINT8 * p = sig + N * (1 + m_param->a) * i;

            fors_skGen(p, skseed, pkseed, adrs, (i << m_param->a) | indices[i]);
            fors_treeHash(roots + i * N, p + N, indices[i], skseed, i, pkseed, adrs);
        }

        SlhDsaAddress forspkadrs = adrs;
        forspkadrs.SetType(SlhDsaAddressType::ForsRoots);
        forspkadrs.SetKeyPair(adrs.GetKeyPair());

        Hash::T_l(pkfors, pkseed, forspkadrs, roots, m_param->k * N);
    }

    VOID fors_pkFromSig(
        UINT8 pk[N],
        const UINT8 sig[],
        const UINT8 md[],
        const UINT8 pkseed[N],
        SlhDsaAddress adrs)
    {
        UINT16 indices[MAX_K];
        mdToByte(indices, md);

        UINT8 node0[N];
        UINT8 node1[N];
        UINT8 root[N * MAX_K];
        for ( INT32 i = 0; i < m_param->k; i++ )
        {
            const UINT8 * sk = sig + i * (m_param->a + 1) * N;
            adrs.SetTreeHeight(0);
            adrs.SetTreeIndex((i << m_param->a) | indices[i]);
            Hash::F(node0, pkseed, adrs, sk);
            const UINT8 * auth = sk + N;
            UINT8 buf[N * 2];
            for ( INT32 j = 0; j < m_param->a; j++ )
            {
                adrs.SetTreeHeight(j + 1);
                if ( ((indices[i] >> j) & 1) == 0 )
                {
                    adrs.SetTreeIndex(adrs.GetTreeIndex() / 2);
                    memcpy(buf, node0, N);
                    memcpy(buf + N, auth, N);
                    Hash::H(node1, pkseed, adrs, buf);
                }
                else
                {
                    adrs.SetTreeIndex((adrs.GetTreeIndex() - 1) / 2);
                    memcpy(buf, auth, N);
                    memcpy(buf + N, node0, N);
                    Hash::H(node1, pkseed, adrs, buf);
                }
                memcpy(node0, node1, N);
                auth += N;
            }
            memcpy(&root[i * N], node0, N);
        }
        SlhDsaAddress forspkadrs = adrs;
        forspkadrs.SetType(SlhDsaAddressType::ForsRoots);
        forspkadrs.SetKeyPair(adrs.GetKeyPair());
        Hash::T_l(pk, pkseed, forspkadrs, root, N * m_param->k);
    }

    VOID slh_keygen_internal(
        UINT8 sk[N * 4],
        UINT8 pk[N * 2],
        const UINT8 skseed[N],
        const UINT8 skprf[N],
        const UINT8 pkseed[N])
    {
        SlhDsaAddress adrs;
        adrs.SetLayer(m_param->d - 1);

        UINT8 pkroot[N];
        UINT8 buf[N * MAX_H_PRIME];
        // xmss_node(pkroot, skseed, 0, m_param->h_prime, pkseed, adrs);
        xmss_treeHash(pkroot, buf, 0, skseed, pkseed, adrs);

        memcpy(sk, skseed, N);
        memcpy(sk + N, skprf, N);
        memcpy(sk + N * 2, pkseed, N);
        memcpy(sk + N * 3, pkroot, N);

        memcpy(pk, pkseed, N);
        memcpy(pk + N, pkroot, N);
    }

    static UINT64 toInt(const UINT8 * b, SIZE_T len)
    {
        UINT64 total = 0;
        for ( INT32 i = 0; i < (INT32)len; i++ )
        {
            total = (total << 8) | b[i];
        }
        return total;
    }

    VOID slh_sign_internal(
        UINT8 sig[],
        const UINT8 * pre,
        SIZE_T prelen,
        const UINT8 * msg,
        SIZE_T msglen,
        const UINT8 sk[N * 4],
        const UINT8 * addrnd)
    {
        const UINT8 * skseed = sk;
        const UINT8 * skprf  = sk + N;
        const UINT8 * pkseed = sk + N * 2;
        const UINT8 * pkroot = sk + N * 3;

        Hash::PRF_msg(sig, skprf, addrnd ? addrnd : pkseed, pre, prelen, msg, msglen);

        UINT8 digest[MAX_M];
        SIZE_T mdsize = (m_param->k * m_param->a + 7) / 8;
        SIZE_T treesize = (m_param->h - m_param->h / m_param->d + 7) / 8;
        SIZE_T leafsize = (m_param->h + m_param->d * 8 - 1) / (8 * m_param->d);
        Hash::H_msg(digest, mdsize + treesize + leafsize, sig, pkseed, pkroot, pre, prelen, msg, msglen);
        const UINT8 * md = digest;
        const UINT8 * tree = md + mdsize;
        const UINT8 * leaf = tree + treesize;
        UINT32 bits = m_param->h - m_param->h / m_param->d;
        UINT64 treemask = (bits == 64) ? (UINT64)-1 : (1ULL << bits) - 1;
        UINT64 leafmask = (1ULL << (m_param->h / m_param->d)) - 1;
        UINT64 idxtree = toInt(tree, treesize) & treemask;
        UINT32 idxleaf = (UINT32)(toInt(leaf, leafsize) & leafmask);

        SlhDsaAddress adrs;
        adrs.SetTree(idxtree);
        adrs.SetType(SlhDsaAddressType::ForsTree);
        adrs.SetKeyPair(idxleaf);

        UINT8 pkfors[N];
        fors_sign(sig + N, pkfors, md, skseed, pkseed, adrs);
        ht_sign(sig + N + m_param->k * (m_param->a + 1) * N, pkfors, skseed, pkseed, idxtree, idxleaf);
    }

    BOOL slh_verify_internal(
        const UINT8 * pre,
        SIZE_T prelen,
        const UINT8 * msg,
        SIZE_T msglen,
        const UINT8 * sig,
        SIZE_T siglen,
        const UINT8 pk[N * 2])
    {
        if ( siglen != (1 + m_param->k * (1 + m_param->a) + m_param->h + m_param->d * WOTS_LEN) * N )
        {
            return FALSE;
        }

        const UINT8 * r = sig;
        const UINT8 * sigfors = r + N;
        const UINT8 * sight = sigfors + m_param->k * (1 + m_param->a) * N;

        const UINT8 * pkseed = pk;
        const UINT8 * pkroot = pk + N;

        UINT8 digest[MAX_M];
        SIZE_T mdsize = (m_param->k * m_param->a + 7) / 8;
        SIZE_T treesize = (m_param->h - m_param->h / m_param->d + 7) / 8;
        SIZE_T leafsize = (m_param->h + m_param->d * 8 - 1) / (8 * m_param->d);
        Hash::H_msg(digest, mdsize + treesize + leafsize, r, pkseed, pkroot, pre, prelen, msg, msglen);
        const UINT8 * md = digest;
        const UINT8 * tree = md + mdsize;
        const UINT8 * leaf = tree + treesize;
        UINT32 bits = m_param->h - m_param->h / m_param->d;
        UINT64 treemask = (bits == 64) ? (UINT64)-1 : (1ULL << bits) - 1;
        UINT64 leafmask = (1ULL << (m_param->h / m_param->d)) - 1;
        UINT64 idxtree = toInt(tree, treesize) & treemask;
        UINT32 idxleaf = (UINT32)(toInt(leaf, leafsize) & leafmask);

        SlhDsaAddress adrs;
        adrs.SetTree(idxtree);
        adrs.SetType(SlhDsaAddressType::ForsTree);
        adrs.SetKeyPair(idxleaf);
        UINT8 pkfors[N];
        fors_pkFromSig(pkfors, sigfors, md, pkseed, adrs);

        return ht_verify(pkfors, sight, pkseed, idxtree, idxleaf, pkroot);
    }

    const SlhDsaParams * m_param;
};

#endif // _SLHDSA_H_

