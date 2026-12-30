//! Independently seal large structured bodies before placing them in SQLCipher.
use anyhow::{Result, anyhow, ensure};
use ring::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    rand::{SecureRandom, SystemRandom},
};
use rusqlite::Connection;
use zeroize::Zeroizing;

fn key(db: &Connection) -> Result<LessSafeKey> {
    let bytes = Zeroizing::new(db.query_row(
        "SELECT material FROM body_key WHERE id=1",
        [],
        |row| row.get::<_, Vec<u8>>(0),
    )?);
    Ok(LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, &bytes).map_err(|_| anyhow!("invalid payload key"))?,
    ))
}
pub fn seal(db: &Connection, id: i64, mut data: Vec<u8>) -> Result<Vec<u8>> {
    let mut nonce = [0u8; 12];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| anyhow!("random source unavailable"))?;
    key(db)?
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(id.to_be_bytes()),
            &mut data,
        )
        .map_err(|_| anyhow!("payload encryption failed"))?;
    data.extend_from_slice(&nonce);
    Ok(data)
}
pub fn open(db: &Connection, id: i64, data: &mut [u8]) -> Result<usize> {
    ensure!(data.len() >= 28, "incomplete payload");
    let (ciphertext, nonce) = data.split_at_mut(data.len() - 12);
    let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| anyhow!("invalid nonce"))?;
    Ok(key(db)?
        .open_in_place(nonce, Aad::from(id.to_be_bytes()), ciphertext)
        .map_err(|_| anyhow!("payload authentication failed"))?
        .len())
}
