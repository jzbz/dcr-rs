// SPDX-License-Identifier: ISC
//! Decred transaction wire format (`wire/msgtx.go`).
//!
//! A Decred tx serializes as two concatenated parts:
//!   * **prefix** (TxSerializeNoWitness): version, inputs (outpoint+sequence),
//!     outputs, locktime, expiry.
//!   * **witness** (TxSerializeOnlyWitness): per-input valueIn, blockHeight,
//!     blockIndex, signatureScript.
//!
//! The serialized version word is `version | (serType << 16)` little-endian.
//! NOTE: the *sighash* uses a different witness layout — see [`crate::sighash`].

use alloc::vec::Vec;

use crate::Error;

/// Serialization type word for a full (prefix + witness) transaction.
pub const SER_FULL: u16 = 0;
/// Serialization type word for the prefix alone.
pub const SER_NO_WITNESS: u16 = 1;
/// Serialization type word for the witness alone.
pub const SER_ONLY_WITNESS: u16 = 2;

/// Sentinel for "unknown" witness block height (dcrd `wire.NullBlockHeight`,
/// which references the genesis block and so is **zero**, not all-ones).
pub const NULL_BLOCK_HEIGHT: u32 = 0x0000_0000;
/// Sentinel for "unknown" witness block index (dcrd `wire.NullBlockIndex`).
pub const NULL_BLOCK_INDEX: u32 = 0xffff_ffff;
/// Sentinel for "unknown" witness input value (dcrd `wire.NullValueIn`).
pub const NULL_VALUE_IN: i64 = -1;

/// Largest input sequence number (dcrd `wire.MaxTxInSequenceNum`), which
/// ordinary sends carry on every input.
///
/// Finality is a property of the whole transaction, not of one input. dcrd's
/// `IsFinalizedTransaction` (`internal/blockchain/validate.go`) calls a
/// transaction final when its lock time is zero or already passed, and
/// otherwise only when EVERY input carries exactly this value; a transaction
/// that is not finalized is non-standard, so the mempool will not relay it. One
/// input a single unit below this is therefore enough to hold a whole
/// transaction back until its lock time arrives.
pub const MAX_TX_IN_SEQUENCE: u32 = 0xffff_ffff;

/// Cap on the element count a parser pre-allocates for. `read_count` already
/// bounds a hostile count by the bytes left in the buffer, but the per-element
/// struct is wider than its minimum wire size (a `TxOut` is ~40 bytes for an
/// 11-byte minimum), so a large buffer would still amplify. Beyond this the
/// `Vec` simply grows as items are actually read.
const PREALLOC_LIMIT: usize = 1024;

/// Reference to a previous transaction output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutPoint {
    /// Transaction hash (internal byte order).
    pub hash: [u8; 32],
    /// Output index within that transaction.
    pub index: u32,
    /// Tree the output lives in: 0 = regular, 1 = stake.
    pub tree: u8,
}

/// A transaction input, including its witness fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxIn {
    /// The output being spent.
    pub previous_outpoint: OutPoint,
    /// Input sequence number.
    pub sequence: u32,
    /// Witness: value of the output being spent, in atoms.
    pub value_in: i64,
    /// Witness: block height of the prevout ([`NULL_BLOCK_HEIGHT`] if unknown).
    pub block_height: u32,
    /// Witness: block index of the prevout ([`NULL_BLOCK_INDEX`] if unknown).
    pub block_index: u32,
    /// Witness: the signature script satisfying the prevout script.
    pub signature_script: Vec<u8>,
}

/// Borrowed view of a single transaction output inside a raw prefix buffer.
#[cfg(any(feature = "airgap", test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TxOutRef<'a> {
    pub value: i64,
    pub version: u16,
    pub pk_script: &'a [u8],
}

/// A transaction output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxOut {
    /// Amount in atoms.
    pub value: i64,
    /// Script version (0 for all standard scripts).
    pub version: u16,
    /// The public key script.
    pub pk_script: Vec<u8>,
}

/// A Decred transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MsgTx {
    /// Transaction version.
    pub version: u16,
    /// Inputs.
    pub tx_in: Vec<TxIn>,
    /// Outputs.
    pub tx_out: Vec<TxOut>,
    /// Lock time.
    pub lock_time: u32,
    /// Expiry height (0 = no expiry).
    pub expiry: u32,
}

// ---- varint (compact size), dcrd-compatible ----

/// Append a dcrd-compatible compact-size varint.
pub fn put_varint(out: &mut Vec<u8>, val: u64) {
    if val < 0xfd {
        out.push(val as u8);
    } else if val <= 0xffff {
        out.push(0xfd);
        out.extend_from_slice(&(val as u16).to_le_bytes());
    } else if val <= 0xffff_ffff {
        out.push(0xfe);
        out.extend_from_slice(&(val as u32).to_le_bytes());
    } else {
        out.push(0xff);
        out.extend_from_slice(&val.to_le_bytes());
    }
}

/// Write a dcrd-compatible compact-size varint into `buf`, returning bytes
/// written. Caller must ensure `buf.len() >= varint_size(val)`.
#[inline]
pub(crate) fn put_varint_slice(buf: &mut [u8], val: u64) -> usize {
    if val < 0xfd {
        buf[0] = val as u8;
        1
    } else if val <= 0xffff {
        buf[0] = 0xfd;
        buf[1..3].copy_from_slice(&(val as u16).to_le_bytes());
        3
    } else if val <= 0xffff_ffff {
        buf[0] = 0xfe;
        buf[1..5].copy_from_slice(&(val as u32).to_le_bytes());
        5
    } else {
        buf[0] = 0xff;
        buf[1..9].copy_from_slice(&val.to_le_bytes());
        9
    }
}

/// Feed a dcrd-compatible compact-size varint directly into a BLAKE-256 hasher
/// in a single `update` call.
pub(crate) fn update_varint(h: &mut crate::blake256::Blake256, val: u64) {
    let mut buf = [0u8; 9];
    let n = put_varint_slice(&mut buf, val);
    h.update(&buf[..n]);
}

/// Feed a dcrd-compatible compact-size varint into a non-wiping public
/// BLAKE-256 hasher in a single `update` call.
pub(crate) fn update_varint_public(h: &mut crate::blake256::PublicBlake256, val: u64) {
    let mut buf = [0u8; 9];
    let n = put_varint_slice(&mut buf, val);
    h.update(&buf[..n]);
}

/// Number of bytes [`put_varint`] writes for `val`.
pub const fn varint_size(val: u64) -> usize {
    if val < 0xfd {
        1
    } else if val <= 0xffff {
        3
    } else if val <= 0xffff_ffff {
        5
    } else {
        9
    }
}

/// Read a compact-size varint, rejecting non-canonical encodings exactly as
/// dcrd's `wire.ReadVarInt` does (`ErrNonCanonicalVarInt`): a value must use
/// the shortest form that can hold it. Without this check two distinct byte
/// strings decode to the same transaction, so `parse_full` would not be the
/// inverse of `serialize_full` and a signer would accept bytes dcrd refuses.
fn read_varint(buf: &[u8], pos: &mut usize) -> Result<u64, Error> {
    let first = *buf.get(*pos).ok_or(Error::Parse)?;
    *pos += 1;
    let v = match first {
        0xff => {
            let b = buf.get(*pos..*pos + 8).ok_or(Error::Parse)?;
            *pos += 8;
            let v = u64::from_le_bytes(b.try_into().unwrap());
            if v <= 0xffff_ffff {
                return Err(Error::Parse);
            }
            v
        }
        0xfe => {
            let b = buf.get(*pos..*pos + 4).ok_or(Error::Parse)?;
            *pos += 4;
            let v = u32::from_le_bytes(b.try_into().unwrap()) as u64;
            if v <= 0xffff {
                return Err(Error::Parse);
            }
            v
        }
        0xfd => {
            let b = buf.get(*pos..*pos + 2).ok_or(Error::Parse)?;
            *pos += 2;
            let v = u16::from_le_bytes(b.try_into().unwrap()) as u64;
            if v < 0xfd {
                return Err(Error::Parse);
            }
            v
        }
        n => n as u64,
    };
    Ok(v)
}

/// Read an item count, rejecting any value that could not possibly fit in the
/// remaining bytes (each item needs at least `min_item_size` bytes). This
/// bounds `Vec::with_capacity` so a hostile count varint cannot force a huge
/// allocation before per-item reads would fail anyway.
fn read_count(buf: &[u8], pos: &mut usize, min_item_size: usize) -> Result<usize, Error> {
    let v = read_varint(buf, pos)?;
    let remaining = buf.len().saturating_sub(*pos) as u64;
    if v > remaining / (min_item_size as u64) {
        return Err(Error::Parse);
    }
    Ok(v as usize)
}

/// Read a length-prefixed byte string, checking the declared length against
/// the remaining buffer as u64 first (a `as usize` cast of a hostile 64-bit
/// length would silently truncate on 32-bit targets).
fn read_var_bytes<'a>(buf: &'a [u8], pos: &mut usize) -> Result<&'a [u8], Error> {
    let n = read_varint(buf, pos)?;
    if n > buf.len().saturating_sub(*pos) as u64 {
        return Err(Error::Parse);
    }
    read_bytes(buf, pos, n as usize)
}

fn read_bytes<'a>(buf: &'a [u8], pos: &mut usize, n: usize) -> Result<&'a [u8], Error> {
    let s = buf.get(*pos..*pos + n).ok_or(Error::Parse)?;
    *pos += n;
    Ok(s)
}

fn read_u32(buf: &[u8], pos: &mut usize) -> Result<u32, Error> {
    Ok(u32::from_le_bytes(
        read_bytes(buf, pos, 4)?.try_into().unwrap(),
    ))
}
fn read_u16(buf: &[u8], pos: &mut usize) -> Result<u16, Error> {
    Ok(u16::from_le_bytes(
        read_bytes(buf, pos, 2)?.try_into().unwrap(),
    ))
}
fn read_i64(buf: &[u8], pos: &mut usize) -> Result<i64, Error> {
    Ok(i64::from_le_bytes(
        read_bytes(buf, pos, 8)?.try_into().unwrap(),
    ))
}

impl MsgTx {
    fn ser_version(&self, ser_type: u16) -> u32 {
        (self.version as u32) | ((ser_type as u32) << 16)
    }

    /// Exact byte length of [`Self::write_prefix_body`], so the serializers can
    /// size their buffers once instead of growing by doubling.
    pub(crate) fn prefix_body_size(&self) -> usize {
        varint_size(self.tx_in.len() as u64)
            + self.tx_in.len() * 41
            + varint_size(self.tx_out.len() as u64)
            + self
                .tx_out
                .iter()
                .map(|o| 8 + 2 + varint_size(o.pk_script.len() as u64) + o.pk_script.len())
                .sum::<usize>()
            + 4
            + 4
    }

    /// Exact byte length of [`Self::write_witness_body`].
    fn witness_body_size(&self) -> usize {
        varint_size(self.tx_in.len() as u64)
            + self
                .tx_in
                .iter()
                .map(|i| {
                    8 + 4
                        + 4
                        + varint_size(i.signature_script.len() as u64)
                        + i.signature_script.len()
                })
                .sum::<usize>()
    }

    fn write_prefix_body(&self, o: &mut Vec<u8>) {
        put_varint(o, self.tx_in.len() as u64);
        for ti in &self.tx_in {
            o.extend_from_slice(&ti.previous_outpoint.hash);
            o.extend_from_slice(&ti.previous_outpoint.index.to_le_bytes());
            o.push(ti.previous_outpoint.tree);
            o.extend_from_slice(&ti.sequence.to_le_bytes());
        }
        put_varint(o, self.tx_out.len() as u64);
        for to in &self.tx_out {
            o.extend_from_slice(&(to.value as u64).to_le_bytes());
            o.extend_from_slice(&to.version.to_le_bytes());
            put_varint(o, to.pk_script.len() as u64);
            o.extend_from_slice(&to.pk_script);
        }
        o.extend_from_slice(&self.lock_time.to_le_bytes());
        o.extend_from_slice(&self.expiry.to_le_bytes());
    }

    /// Encode the no-witness prefix serialization into a fixed stack buffer,
    /// returning `None` if it exceeds `buf.len()`.
    fn encode_prefix_into(&self, buf: &mut [u8]) -> Option<usize> {
        let cap = buf.len();
        if cap < 4 {
            return None;
        }
        buf[0..4].copy_from_slice(&self.ser_version(SER_NO_WITNESS).to_le_bytes());
        let mut off = 4usize;

        let vi_in = varint_size(self.tx_in.len() as u64);
        if vi_in > cap - off {
            return None;
        }
        off += put_varint_slice(&mut buf[off..], self.tx_in.len() as u64);
        if self.tx_in.len().saturating_mul(41) > cap - off {
            return None;
        }
        for ti in &self.tx_in {
            buf[off..off + 32].copy_from_slice(&ti.previous_outpoint.hash);
            buf[off + 32..off + 36].copy_from_slice(&ti.previous_outpoint.index.to_le_bytes());
            buf[off + 36] = ti.previous_outpoint.tree;
            buf[off + 37..off + 41].copy_from_slice(&ti.sequence.to_le_bytes());
            off += 41;
        }

        let vi_out = varint_size(self.tx_out.len() as u64);
        if vi_out > cap - off {
            return None;
        }
        off += put_varint_slice(&mut buf[off..], self.tx_out.len() as u64);
        for to in &self.tx_out {
            let vi_s = varint_size(to.pk_script.len() as u64);
            let need = 10usize
                .saturating_add(vi_s)
                .saturating_add(to.pk_script.len());
            if need > cap - off {
                return None;
            }
            buf[off..off + 8].copy_from_slice(&(to.value as u64).to_le_bytes());
            buf[off + 8..off + 10].copy_from_slice(&to.version.to_le_bytes());
            off += 10;
            off += put_varint_slice(&mut buf[off..], to.pk_script.len() as u64);
            buf[off..off + to.pk_script.len()].copy_from_slice(&to.pk_script);
            off += to.pk_script.len();
        }

        if 8 > cap - off {
            return None;
        }
        buf[off..off + 4].copy_from_slice(&self.lock_time.to_le_bytes());
        buf[off + 4..off + 8].copy_from_slice(&self.expiry.to_le_bytes());
        Some(off + 8)
    }

    /// Stream the no-witness prefix serialization into `PublicBlake256` with
    /// staged per-input (41 B), per-output header (10 B), and footer (8 B)
    /// chunks so large transactions hash in O(1) stack memory with minimal
    /// `update` calls and no secret-wiping fences on public wire bytes.
    fn hash_prefix_streaming(&self) -> [u8; 32] {
        let mut h = crate::blake256::PublicBlake256::new();
        h.update(&self.ser_version(SER_NO_WITNESS).to_le_bytes());
        update_varint_public(&mut h, self.tx_in.len() as u64);
        let mut in_buf = [0u8; 41];
        for ti in &self.tx_in {
            in_buf[..32].copy_from_slice(&ti.previous_outpoint.hash);
            in_buf[32..36].copy_from_slice(&ti.previous_outpoint.index.to_le_bytes());
            in_buf[36] = ti.previous_outpoint.tree;
            in_buf[37..41].copy_from_slice(&ti.sequence.to_le_bytes());
            h.update(&in_buf);
        }
        update_varint_public(&mut h, self.tx_out.len() as u64);
        let mut out_hdr = [0u8; 10];
        for to in &self.tx_out {
            out_hdr[..8].copy_from_slice(&(to.value as u64).to_le_bytes());
            out_hdr[8..10].copy_from_slice(&to.version.to_le_bytes());
            h.update(&out_hdr);
            update_varint_public(&mut h, to.pk_script.len() as u64);
            h.update(&to.pk_script);
        }
        let mut tail = [0u8; 8];
        tail[..4].copy_from_slice(&self.lock_time.to_le_bytes());
        tail[4..8].copy_from_slice(&self.expiry.to_le_bytes());
        h.update(&tail);
        h.finalize()
    }

    fn write_witness_body(&self, o: &mut Vec<u8>) {
        put_varint(o, self.tx_in.len() as u64);
        for ti in &self.tx_in {
            o.extend_from_slice(&(ti.value_in as u64).to_le_bytes());
            o.extend_from_slice(&ti.block_height.to_le_bytes());
            o.extend_from_slice(&ti.block_index.to_le_bytes());
            put_varint(o, ti.signature_script.len() as u64);
            o.extend_from_slice(&ti.signature_script);
        }
    }

    /// Prefix serialization (TxSerializeNoWitness).
    pub fn serialize_prefix(&self) -> Vec<u8> {
        let mut o = Vec::with_capacity(4 + self.prefix_body_size());
        o.extend_from_slice(&self.ser_version(SER_NO_WITNESS).to_le_bytes());
        self.write_prefix_body(&mut o);
        o
    }

    /// Witness serialization (TxSerializeOnlyWitness) — the real broadcast
    /// witness (valueIn/height/index/sigScript), NOT the sighash witness.
    pub fn serialize_witness(&self) -> Vec<u8> {
        let mut o = Vec::with_capacity(4 + self.witness_body_size());
        o.extend_from_slice(&self.ser_version(SER_ONLY_WITNESS).to_le_bytes());
        self.write_witness_body(&mut o);
        o
    }

    /// Full serialization (prefix ‖ witness) — the bytes a wallet broadcasts.
    pub fn serialize_full(&self) -> Vec<u8> {
        let mut o = Vec::with_capacity(4 + self.prefix_body_size() + self.witness_body_size());
        o.extend_from_slice(&self.ser_version(SER_FULL).to_le_bytes());
        self.write_prefix_body(&mut o);
        self.write_witness_body(&mut o);
        o
    }

    /// TxHash (txid) = blake256 of the prefix serialization, in internal byte
    /// order. Reverse it for the display/RPC form.
    ///
    /// Uses a 256-byte stack buffer fast path for typical small transactions
    /// and falls back to staged O(1)-memory streaming for larger ones.
    pub fn tx_hash(&self) -> [u8; 32] {
        const PREFIX_STACK_CAP: usize = 256;
        let mut stack = [0u8; PREFIX_STACK_CAP];
        if let Some(len) = self.encode_prefix_into(&mut stack) {
            return crate::blake256::sum256_public(&stack[..len]);
        }
        self.hash_prefix_streaming()
    }

    /// Parse the shared prefix body (`tx_in`, `tx_out`, `lock_time`, `expiry`)
    /// after the version word, initializing each input's witness `value_in` to
    /// `default_value_in`. Shared by [`Self::parse_full`] and
    /// [`Self::parse_prefix`] so the two cannot drift.
    fn parse_prefix_body(
        buf: &[u8],
        pos: &mut usize,
        default_value_in: i64,
    ) -> Result<(Vec<TxIn>, Vec<TxOut>, u32, u32), Error> {
        // Minimum sizes: prefix input 41 B, output 11 B.
        // `read_count` guarantees `n_in * 41 <= buf.len() - *pos`.
        let n_in = read_count(buf, pos, 41)?;
        let mut tx_in = Vec::with_capacity(n_in.min(PREALLOC_LIMIT));
        let in_bytes = read_bytes(buf, pos, n_in * 41)?;
        for chunk in in_bytes.chunks_exact(41) {
            let mut hash = [0u8; 32];
            hash.copy_from_slice(&chunk[..32]);
            let index = u32::from_le_bytes(chunk[32..36].try_into().unwrap());
            let tree = chunk[36];
            let sequence = u32::from_le_bytes(chunk[37..41].try_into().unwrap());
            tx_in.push(TxIn {
                previous_outpoint: OutPoint { hash, index, tree },
                sequence,
                value_in: default_value_in,
                block_height: NULL_BLOCK_HEIGHT,
                block_index: NULL_BLOCK_INDEX,
                signature_script: Vec::new(),
            });
        }

        let n_out = read_count(buf, pos, 11)?;
        let mut tx_out = Vec::with_capacity(n_out.min(PREALLOC_LIMIT));
        for _ in 0..n_out {
            let rem = &buf[*pos..];
            if rem.len() >= 11 && rem[10] < 0xfd {
                let slen = rem[10] as usize;
                let total = 11 + slen;
                if rem.len() >= total {
                    let value = i64::from_le_bytes(rem[0..8].try_into().unwrap());
                    let version = u16::from_le_bytes(rem[8..10].try_into().unwrap());
                    let pk_script = rem[11..total].to_vec();
                    *pos += total;
                    tx_out.push(TxOut {
                        value,
                        version,
                        pk_script,
                    });
                    continue;
                }
            }
            let value = read_i64(buf, pos)?;
            let version = read_u16(buf, pos)?;
            let pk_script = read_var_bytes(buf, pos)?.to_vec();
            tx_out.push(TxOut {
                value,
                version,
                pk_script,
            });
        }

        let lock_time = read_u32(buf, pos)?;
        let expiry = read_u32(buf, pos)?;

        Ok((tx_in, tx_out, lock_time, expiry))
    }

    /// Parse a full (prefix+witness) Decred transaction.
    pub fn parse_full(buf: &[u8]) -> Result<MsgTx, Error> {
        let mut pos = 0usize;
        let ver_word = read_u32(buf, &mut pos)?;
        let version = (ver_word & 0xffff) as u16;
        let ser_type = ((ver_word >> 16) & 0xffff) as u16;
        if ser_type != SER_FULL {
            return Err(Error::Parse);
        }

        let (mut tx_in, tx_out, lock_time, expiry) = Self::parse_prefix_body(buf, &mut pos, 0)?;

        // Witness (minimum witness input size: 17 B).
        let n_wit = read_count(buf, &mut pos, 17)?;
        if n_wit != tx_in.len() {
            return Err(Error::Parse);
        }
        for inp in &mut tx_in {
            let rem = &buf[pos..];
            if rem.len() >= 17 && rem[16] < 0xfd {
                let slen = rem[16] as usize;
                let total = 17 + slen;
                if rem.len() >= total {
                    inp.value_in = i64::from_le_bytes(rem[0..8].try_into().unwrap());
                    inp.block_height = u32::from_le_bytes(rem[8..12].try_into().unwrap());
                    inp.block_index = u32::from_le_bytes(rem[12..16].try_into().unwrap());
                    inp.signature_script = rem[17..total].to_vec();
                    pos += total;
                    continue;
                }
            }
            inp.value_in = read_i64(buf, &mut pos)?;
            inp.block_height = read_u32(buf, &mut pos)?;
            inp.block_index = read_u32(buf, &mut pos)?;
            inp.signature_script = read_var_bytes(buf, &mut pos)?.to_vec();
        }

        // Reject trailing bytes. A signer must not accept a buffer that carries
        // anything beyond the transaction it thinks it parsed: padding after a
        // complete tx is invisible to `serialize_full`, so accepting it would
        // make `parse_full` non-injective the same way a non-canonical varint
        // does.
        if pos != buf.len() {
            return Err(Error::Parse);
        }

        Ok(MsgTx {
            version,
            tx_in,
            tx_out,
            lock_time,
            expiry,
        })
    }

    /// Parse a prefix-only (TxSerializeNoWitness) Decred transaction. The
    /// witness fields of every input are set to the dcrd null sentinels and the
    /// signature scripts are empty, because prefix bytes do not carry them.
    ///
    /// This is enough to recompute a txid — [`Self::tx_hash`] hashes only the
    /// prefix — so a caller verifying what a prevout paid needs nothing more.
    pub fn parse_prefix(buf: &[u8]) -> Result<MsgTx, Error> {
        let mut pos = 0usize;
        let ver_word = read_u32(buf, &mut pos)?;
        let version = (ver_word & 0xffff) as u16;
        let ser_type = ((ver_word >> 16) & 0xffff) as u16;
        if ser_type != SER_NO_WITNESS {
            return Err(Error::Parse);
        }

        let (tx_in, tx_out, lock_time, expiry) =
            Self::parse_prefix_body(buf, &mut pos, NULL_VALUE_IN)?;

        if pos != buf.len() {
            return Err(Error::Parse);
        }

        Ok(MsgTx {
            version,
            tx_in,
            tx_out,
            lock_time,
            expiry,
        })
    }

    /// Validate a prefix-only (TxSerializeNoWitness) Decred transaction without
    /// allocating and return the borrowed output at `out_index`, if that index
    /// is in range.
    ///
    /// Enforces the exact same wire format rules as [`Self::parse_prefix`]
    /// (serialization type, canonical varints, remaining-byte count bounds,
    /// lock_time/expiry, and no trailing bytes) in O(1) memory.
    #[cfg(any(feature = "airgap", test))]
    pub(crate) fn extract_prefix_output(
        buf: &[u8],
        out_index: u32,
    ) -> Result<Option<TxOutRef<'_>>, Error> {
        Self::extract_prefix_output_inner(buf, out_index, false)
    }

    /// Extract the borrowed output at `out_index` from a prefix buffer that was
    /// **already** canonically validated to EOF by [`Self::extract_prefix_output`],
    /// stopping immediately once `out_index` is reached (or returning `Ok(None)`
    /// without scanning if `out_index >= n_out`).
    #[cfg(feature = "airgap")]
    pub(crate) fn extract_prefix_output_verified(
        buf: &[u8],
        out_index: u32,
    ) -> Result<Option<TxOutRef<'_>>, Error> {
        Self::extract_prefix_output_inner(buf, out_index, true)
    }

    #[cfg(any(feature = "airgap", test))]
    fn extract_prefix_output_inner(
        buf: &[u8],
        out_index: u32,
        stop_after_target: bool,
    ) -> Result<Option<TxOutRef<'_>>, Error> {
        let mut pos = 0usize;
        let ver_word = read_u32(buf, &mut pos)?;
        let ser_type = ((ver_word >> 16) & 0xffff) as u16;
        if ser_type != SER_NO_WITNESS {
            return Err(Error::Parse);
        }

        let n_in = read_count(buf, &mut pos, 41)?;
        let _ = read_bytes(buf, &mut pos, n_in * 41)?;

        let n_out = read_count(buf, &mut pos, 11)?;
        let target = out_index as usize;
        if stop_after_target && target >= n_out {
            return Ok(None);
        }
        let mut found = None;
        for i in 0..n_out {
            let rem = &buf[pos..];
            let (value, version, pk_script) = if rem.len() >= 11 && rem[10] < 0xfd {
                let slen = rem[10] as usize;
                let total = 11 + slen;
                if rem.len() < total {
                    return Err(Error::Parse);
                }
                let value = i64::from_le_bytes(rem[0..8].try_into().unwrap());
                let version = u16::from_le_bytes(rem[8..10].try_into().unwrap());
                let pk_script = &rem[11..total];
                pos += total;
                (value, version, pk_script)
            } else {
                let value = read_i64(buf, &mut pos)?;
                let version = read_u16(buf, &mut pos)?;
                let pk_script = read_var_bytes(buf, &mut pos)?;
                (value, version, pk_script)
            };
            if i == target {
                let out = TxOutRef {
                    value,
                    version,
                    pk_script,
                };
                if stop_after_target {
                    return Ok(Some(out));
                }
                found = Some(out);
            }
        }

        let _lock_time = read_u32(buf, &mut pos)?;
        let _expiry = read_u32(buf, &mut pos)?;

        if pos != buf.len() {
            return Err(Error::Parse);
        }

        Ok(found)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn sample_tx() -> MsgTx {
        MsgTx {
            version: 1,
            tx_in: vec![
                TxIn {
                    previous_outpoint: OutPoint {
                        hash: [0x11; 32],
                        index: 0,
                        tree: 0,
                    },
                    sequence: MAX_TX_IN_SEQUENCE,
                    value_in: 100_000,
                    block_height: NULL_BLOCK_HEIGHT,
                    block_index: NULL_BLOCK_INDEX,
                    signature_script: vec![0xaa; 107],
                },
                TxIn {
                    previous_outpoint: OutPoint {
                        hash: [0x22; 32],
                        index: 3,
                        tree: 0,
                    },
                    sequence: 0xffff_fffe,
                    value_in: 200_000,
                    block_height: NULL_BLOCK_HEIGHT,
                    block_index: NULL_BLOCK_INDEX,
                    signature_script: vec![0xbb; 107],
                },
            ],
            tx_out: vec![
                TxOut {
                    value: 150_000,
                    version: 0,
                    pk_script: vec![0x76, 0xa9, 0x14, 0x01, 0x88, 0xac],
                },
                TxOut {
                    value: 140_000,
                    version: 1,
                    pk_script: vec![0xa9, 0x14, 0x02, 0x87],
                },
            ],
            lock_time: 123,
            expiry: 456,
        }
    }

    #[test]
    fn extract_prefix_output_matches_parse_prefix() {
        let tx = sample_tx();
        let prefix = tx.serialize_prefix();

        for idx in 0..4u32 {
            let parsed = MsgTx::parse_prefix(&prefix).unwrap();
            let want = parsed.tx_out.get(idx as usize).map(|o| TxOutRef {
                value: o.value,
                version: o.version,
                pk_script: o.pk_script.as_slice(),
            });
            assert_eq!(MsgTx::extract_prefix_output(&prefix, idx).unwrap(), want);
        }

        // Every truncation fails identically to parse_prefix.
        for cut in 0..prefix.len() {
            assert_eq!(
                MsgTx::extract_prefix_output(&prefix[..cut], 0),
                Err(Error::Parse),
                "truncation at {cut}"
            );
        }

        // Trailing bytes and full serialization are refused.
        let mut padded = prefix.clone();
        padded.push(0x00);
        assert_eq!(MsgTx::extract_prefix_output(&padded, 0), Err(Error::Parse));
        assert_eq!(
            MsgTx::extract_prefix_output(&tx.serialize_full(), 0),
            Err(Error::Parse)
        );

        // Non-canonical varint after the targeted output still fails (no early exit).
        let mut bad_after_target = prefix.clone();
        // Second output's script len byte is near the end: 8 (lock_time+expiry) + 4 (script) + 1 = 13 from end.
        let second_len_pos = bad_after_target.len() - 8 - 4 - 1;
        assert_eq!(bad_after_target[second_len_pos], 4);
        bad_after_target.splice(second_len_pos..=second_len_pos, [0xfd, 0x04, 0x00]);
        assert_eq!(MsgTx::parse_prefix(&bad_after_target), Err(Error::Parse));
        assert_eq!(
            MsgTx::extract_prefix_output(&bad_after_target, 0),
            Err(Error::Parse)
        );
    }

    #[test]
    fn tx_hash_commits_to_ser_no_witness_prefix_not_full_serialization() {
        let tx = sample_tx();
        assert_eq!(
            tx.tx_hash(),
            crate::blake256::sum256(&tx.serialize_prefix())
        );
        assert_ne!(tx.tx_hash(), crate::blake256::sum256(&tx.serialize_full()));
    }

    #[test]
    fn tx_hash_and_parsers_match_across_stack_and_varint_boundaries() {
        // Exercise prefix sizes below, equal to, and above the 256-byte stack
        // threshold as well as >= 253-byte scripts (3-byte varint fallback).
        for script_len in [0usize, 25, 190, 191, 192, 252, 253, 300] {
            let tx = MsgTx {
                version: 1,
                tx_in: vec![TxIn {
                    previous_outpoint: OutPoint {
                        hash: [0x42; 32],
                        index: 1,
                        tree: 0,
                    },
                    sequence: MAX_TX_IN_SEQUENCE,
                    value_in: 500_000,
                    block_height: NULL_BLOCK_HEIGHT,
                    block_index: NULL_BLOCK_INDEX,
                    signature_script: vec![0xab; script_len],
                }],
                tx_out: vec![TxOut {
                    value: 490_000,
                    version: 0,
                    pk_script: vec![0xcd; script_len],
                }],
                lock_time: 10,
                expiry: 20,
            };

            let prefix = tx.serialize_prefix();
            assert_eq!(
                tx.tx_hash(),
                crate::blake256::sum256(&prefix),
                "tx_hash mismatch for script_len={script_len}, prefix_len={}",
                prefix.len()
            );

            let full = tx.serialize_full();
            assert_eq!(MsgTx::parse_full(&full).unwrap(), tx);

            let parsed_prefix = MsgTx::parse_prefix(&prefix).unwrap();
            assert_eq!(parsed_prefix.tx_out, tx.tx_out);

            let extracted = MsgTx::extract_prefix_output(&prefix, 0).unwrap().unwrap();
            assert_eq!(extracted.value, tx.tx_out[0].value);
            assert_eq!(extracted.version, tx.tx_out[0].version);
            assert_eq!(extracted.pk_script, tx.tx_out[0].pk_script.as_slice());

            // Truncated output script must fail identically on fast and slow paths.
            if script_len > 0 {
                let cut = prefix.len() - 9;
                assert_eq!(MsgTx::parse_prefix(&prefix[..cut]), Err(Error::Parse));
                assert_eq!(
                    MsgTx::extract_prefix_output(&prefix[..cut], 0),
                    Err(Error::Parse)
                );
            }
        }
    }
}
